//! Functional tests for CLI flags and basic operations

mod version_and_help {
    use std::process::Command;

    #[test]
    fn test_version_flags_print_the_package_version() {
        let expected = format!("dalfox {}", env!("CARGO_PKG_VERSION"));

        for flag in ["--version", "-V"] {
            let output = Command::new(env!("CARGO_BIN_EXE_dalfox"))
                .arg(flag)
                .output()
                .unwrap_or_else(|e| panic!("Failed to execute dalfox {flag}: {e}"));

            assert!(
                output.status.success(),
                "dalfox {flag} exited with {}",
                output.status
            );
            assert!(
                output.stderr.is_empty(),
                "dalfox {flag} wrote to stderr: {}",
                String::from_utf8_lossy(&output.stderr)
            );

            let stdout = String::from_utf8_lossy(&output.stdout);
            // Exactly one line, no banner, with an optional final line ending.
            let line = stdout.strip_suffix('\n').unwrap_or(&stdout);
            let line = line.strip_suffix('\r').unwrap_or(line);
            assert_eq!(
                line, expected,
                "dalfox {flag} printed an unexpected version line: {stdout:?}"
            );
            assert!(
                !line.contains('\n'),
                "dalfox {flag} printed more than one line: {stdout:?}"
            );
        }
    }

    #[test]
    fn test_help_flag() {
        let output = Command::new(env!("CARGO_BIN_EXE_dalfox"))
            .arg("--help")
            .output()
            .expect("Failed to execute command");

        let stdout = String::from_utf8_lossy(&output.stdout);
        // Help output should contain usage information
        assert!(
            stdout.contains("Usage:") || stdout.contains("usage"),
            "Help output should contain usage information: {}",
            stdout
        );
    }

    #[test]
    fn test_short_help_flag() {
        let output = Command::new(env!("CARGO_BIN_EXE_dalfox"))
            .arg("-h")
            .output()
            .expect("Failed to execute command");

        let stdout = String::from_utf8_lossy(&output.stdout);
        // Help output should contain usage information
        assert!(
            stdout.contains("Usage:") || stdout.contains("usage"),
            "Short help output should contain usage information: {}",
            stdout
        );
    }
}

mod subcommand_help {
    use std::process::Command;

    #[test]
    fn test_scan_help() {
        let output = Command::new(env!("CARGO_BIN_EXE_dalfox"))
            .args(["scan", "--help"])
            .output()
            .expect("Failed to execute command");

        let stdout = String::from_utf8_lossy(&output.stdout);
        // Scan help should contain scan-specific options
        assert!(
            stdout.contains("scan") || stdout.contains("Scan"),
            "Scan help should contain 'scan': {}",
            stdout
        );
    }

    #[test]
    fn test_server_help() {
        let output = Command::new(env!("CARGO_BIN_EXE_dalfox"))
            .args(["server", "--help"])
            .output()
            .expect("Failed to execute command");

        let stdout = String::from_utf8_lossy(&output.stdout);
        // Server help should contain server-specific options
        assert!(
            stdout.contains("server") || stdout.contains("Server") || stdout.contains("API"),
            "Server help should contain 'server' or 'API': {}",
            stdout
        );
    }

    #[test]
    fn test_payload_help() {
        let output = Command::new(env!("CARGO_BIN_EXE_dalfox"))
            .args(["payload", "--help"])
            .output()
            .expect("Failed to execute command");

        let stdout = String::from_utf8_lossy(&output.stdout);
        // Payload help should contain payload-specific options
        assert!(
            stdout.contains("payload") || stdout.contains("Payload"),
            "Payload help should contain 'payload': {}",
            stdout
        );
    }
}
