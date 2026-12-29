use std::process::Command;

fn invoke(binary: &str, args: &[&str]) -> capulus::process::CommandOutput {
    capulus::process::CaptureOptions::default()
        .validate()
        .unwrap()
        .run(Command::new(binary).args(args), None)
        .unwrap()
}

#[test]
fn ordinary_cli_has_no_deployment_commands() {
    let binary = env!("CARGO_BIN_EXE_aegis");
    let help = invoke(binary, &["--help"]);
    assert!(help.status.success());
    assert!(help.stdout.contains("manage"));
    assert!(help.stdout.contains("pick"));
    assert!(!help.stdout.contains("setup"));
    assert!(help.stderr.is_empty());
    for command in ["admin", "setup", "authorize"] {
        let result = invoke(binary, &[command]);
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stderr.contains("unrecognized subcommand"));
    }
}

#[test]
fn default_command_and_pick_require_a_terminal_instead_of_showing_help() {
    for args in [&[][..], &["pick"][..]] {
        let output = invoke(env!("CARGO_BIN_EXE_aegis"), args);
        assert_eq!(output.status.code(), Some(1), "{}", output.stderr);
        assert!(output.stdout.is_empty());
        assert!(
            output
                .stderr
                .contains("host selection requires an interactive terminal"),
            "{}",
            output.stderr
        );
        assert!(!output.stderr.contains("Usage:"));
    }
    for args in [
        ["--help"].as_slice(),
        ["help"].as_slice(),
        ["pick", "--help"].as_slice(),
    ] {
        let output = invoke(env!("CARGO_BIN_EXE_aegis"), args);
        assert!(output.status.success(), "{}", output.stderr);
        assert!(output.stdout.contains("Usage:"));
    }
}

#[test]
fn invalid_endpoint_is_a_command_error_instead_of_a_panic() {
    let directory = tempfile::tempdir().unwrap();
    let output = capulus::process::CaptureOptions::default()
        .validate()
        .unwrap()
        .run(
            Command::new(env!("CARGO_BIN_EXE_aegis"))
                .env("HOME", directory.path())
                .args([
                    "--progress",
                    "plain",
                    "--color",
                    "never",
                    "--api-base",
                    "invalid",
                    "list",
                ]),
            None,
        )
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{}", output.stderr);
    assert!(output.stdout.is_empty());
    assert!(!output.stderr.contains("panicked"));
}

#[test]
fn recovery_requires_an_explicit_version_and_wait() {
    for args in [
        vec!["--recover-worker", "--wait"],
        vec!["--recover-worker", "--version", "1.2.3"],
        vec!["--recover-worker", "--version", "1.2.3", "--wait", "--json"],
    ] {
        let mut command = vec!["advanced", "redeploy"];
        command.extend(args);
        let result = invoke(env!("CARGO_BIN_EXE_aegis"), &command);
        assert_eq!(result.status.code(), Some(2), "{}", result.stderr);
    }
}

#[test]
fn bootstrap_reports_all_untrusted_ancestors_before_installing() {
    let script = include_str!("../assets/bootstrap.sh");
    let (_, checks) = script.split_once("check_system_directories()").unwrap();
    let (checks, _) = checks.split_once("aegis_bootstrap_version=").unwrap();
    let fixture = format!(
        r#"set -euo pipefail
system_directory=/usr/local/bin
root_group=root
file_owner() {{ case "$1" in /usr|/usr/local|/usr/local/bin) echo 1000:1000 ;; *) echo 0:0 ;; esac; }}
file_mode() {{ echo 775; }}
check_system_directories(){checks}"#
    );
    let output = Command::new("/bin/bash")
        .args(["-c", &fixture])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr).unwrap();
    for path in ["/usr", "/usr/local", "/usr/local/bin"] {
        assert!(
            error.contains(&format!("{path} must be owned by root")),
            "{error}"
        );
    }
    assert!(error.contains("found 1000:1000"), "{error}");
    assert!(error.contains("found mode 775"), "{error}");
}
