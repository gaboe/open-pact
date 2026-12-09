mod common;

#[cfg(unix)]
use common::StubBin;
use common::temp_repo;
use std::process::Command;

const COMMANDS: &[&str] = &[
    "release-version",
    "windows-imports",
    "release-metadata",
    "release-notes",
    "image-notes",
    "rerun-no-runner",
    "publish-winget",
    "checkpoint-proxy",
    "log-lookup-gate",
    "linux-docker",
    "smoke",
    "demo",
    "check-helm",
    "check-helm-upgrade",
    "check-nonce-durability",
    "linux-checks",
    "linux-selftest",
];

fn xtask() -> Command {
    Command::new(env!("CARGO_BIN_EXE_xtask"))
}

#[test]
fn test_help_lists_every_command_from_a_subfolder() {
    let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let out = xtask().arg("--help").current_dir(folder).output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    for command in COMMANDS {
        assert!(
            text.lines().any(|l| l.trim_start().starts_with(command)),
            "--help does not list {command}"
        );
    }
}

#[test]
fn test_a_declared_command_says_it_is_not_implemented_and_exits_2() {
    for args in [
        vec!["rerun-no-runner"],
        vec!["smoke", "http://localhost:8080"],
    ] {
        let out = xtask().args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("not implemented yet"),
            "{args:?}"
        );
    }
}

#[test]
fn test_a_bad_argument_is_a_usage_error() {
    let out = xtask().args(["windows-imports"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn test_repo_root_is_found_from_a_subfolder() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    std::env::set_current_dir(root.join("crates/xtask/src")).unwrap();
    assert_eq!(xtask::repo::root().unwrap().canonicalize().unwrap(), root);
}

#[cfg(unix)]
#[test]
fn test_proc_error_names_the_command_line_and_stderr() {
    let error = xtask::proc::output("sh", &["-c", "echo broken >&2; exit 3"])
        .unwrap_err()
        .to_string();
    assert!(error.contains("sh -c echo broken >&2; exit 3"), "{error}");
    assert!(error.contains("broken"), "{error}");
}

#[cfg(unix)]
#[test]
fn test_stub_bin_round_trips_arguments_with_control_characters() {
    let stubs = StubBin::new();
    stubs.add("gh", ":");
    let args = ["one\ntwo", "a\tb", "q\"uote", "back\\slash", "bell\u{7}"];
    let status = Command::new("gh")
        .args(args)
        .env("PATH", stubs.path_env())
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(stubs.calls("gh"), vec![args.map(String::from).to_vec()]);
}

#[cfg(unix)]
#[test]
fn test_stub_bin_logs_argv_and_answers() {
    let stubs = StubBin::new();
    stubs.add("gh", "echo '{\"ok\":true}'");
    let out = Command::new("gh")
        .args(["api", "a \"quoted\" arg"])
        .env("PATH", stubs.path_env())
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "{\"ok\":true}");
    assert_eq!(
        stubs.calls("gh"),
        vec![vec!["api".to_string(), "a \"quoted\" arg".to_string()]]
    );
}

#[test]
fn test_temp_repo_has_the_root_marker() {
    let repo = temp_repo();
    assert!(repo.path().join("crates/xtask/Cargo.toml").is_file());
}
