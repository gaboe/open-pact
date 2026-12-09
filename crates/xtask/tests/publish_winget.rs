#![cfg(unix)]

#[path = "common/argv_stub.rs"]
mod argv_stub;
mod common;

use argv_stub::Stubs;
use common::{temp_repo, write};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Output};
use tempfile::TempDir;

const MSI: &str = "open-pact-client-x86_64-pc-windows-msvc.msi";
const SUM: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

const MOCK_GH: &str = r#"
case "$1 $2" in
  "release download")
    dir=
    while [ $# -gt 0 ]; do case "$1" in --dir) dir=$2; shift 2 ;; *) shift ;; esac; done
    mkdir -p "$dir"
    cp "$MANIFESTS"/*.yaml "$dir"/ ;;
  "api user")
    case " $* " in *" .login "*) echo tester ;; *) echo 123 ;; esac ;;
  "pr list")
    [ -z "$MOCK_PR_URL" ] || echo "$MOCK_PR_URL" ;;
  "api repos/microsoft/winget-pkgs/contents/"*)
    exit "$MOCK_EXISTS_STATUS" ;;
esac
exit 0
"#;

type Manifests = Vec<(String, String)>;

fn manifests() -> Manifests {
    let url = format!("https://github.com/example/project/releases/download/v1.2.3/{MSI}");
    vec![
        (
            "Example.Pact.yaml".into(),
            "PackageIdentifier: Example.Pact\nPackageVersion: 1.2.3\nDefaultLocale: en-US\nManifestType: version\nManifestVersion: 1.6.0\n".into(),
        ),
        (
            "Example.Pact.installer.yaml".into(),
            format!(
                "PackageIdentifier: Example.Pact\nPackageVersion: 1.2.3\nInstallers:\n  - Architecture: x64\n    InstallerType: wix\n    InstallerUrl: {url}\n    InstallerSha256: {}\nManifestType: installer\nManifestVersion: 1.6.0\n",
                SUM.to_uppercase()
            ),
        ),
        (
            "Example.Pact.locale.en-US.yaml".into(),
            "PackageIdentifier: Example.Pact\nPackageVersion: 1.2.3\nPackageLocale: en-US\nPackageName: Example\nManifestType: defaultLocale\nManifestVersion: 1.6.0\n".into(),
        ),
    ]
}

/// Edits the text of one manifest.
fn edited(file: &str, from: &str, to: &str) -> Manifests {
    manifests()
        .into_iter()
        .map(|(name, text)| {
            if name == file {
                (name, text.replace(from, to))
            } else {
                (name, text)
            }
        })
        .collect()
}

struct Run {
    result: Output,
    gh_calls: Vec<Vec<String>>,
}

fn run(args: &[&str], manifests: &Manifests, sums: &str, env: &[(&str, &str)]) -> Run {
    let repo = temp_repo();
    let verified = TempDir::new().unwrap();
    fs::write(verified.path().join("SHA256SUMS"), sums).unwrap();
    let fixtures = TempDir::new().unwrap();
    for (name, text) in manifests {
        fs::write(fixtures.path().join(name), text).unwrap();
    }
    let script = repo.path().join("scripts/verify-client-release.sh");
    write(
        repo.path(),
        "scripts/verify-client-release.sh",
        "#!/bin/sh\necho 'a line of progress'\necho \"verified files: $VERIFIED\"\n",
    );
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let stubs = Stubs::new();
    stubs.add("gh", MOCK_GH);
    let mut command = Command::new(env!("CARGO_BIN_EXE_xtask"));
    command
        .arg("publish-winget")
        .args(args)
        .current_dir(repo.path())
        .env("PATH", stubs.path_env())
        .env("GH_REPO", "example/project")
        .env("VERIFIED", verified.path())
        .env("MANIFESTS", fixtures.path())
        .env("MOCK_PR_URL", "")
        .env("MOCK_EXISTS_STATUS", "1");
    for (key, value) in env {
        command.env(key, value);
    }
    Run {
        result: command.output().unwrap(),
        gh_calls: stubs.calls("gh"),
    }
}

fn good_sums() -> String {
    format!("{SUM}  {MSI}\n{}  NOTICE\n", "f".repeat(64))
}

fn stdout(run: &Run) -> String {
    String::from_utf8_lossy(&run.result.stdout).into_owned()
}

fn stderr(run: &Run) -> String {
    String::from_utf8_lossy(&run.result.stderr).into_owned()
}

fn refused(run: &Run, message: &str) {
    assert_eq!(run.result.status.code(), Some(1), "{}", stderr(run));
    assert!(stderr(run).contains(message), "{}", stderr(run));
    assert!(
        !run.gh_calls.iter().any(|c| c[0] == "repo"),
        "nothing is forked"
    );
}

#[test]
fn test_a_dry_run_names_a_new_package_and_pushes_nothing() {
    let run = run(&["v1.2.3", "--dry-run"], &manifests(), &good_sums(), &[]);
    assert_eq!(run.result.status.code(), Some(0), "{}", stderr(&run));
    assert_eq!(
        stdout(&run),
        format!(
            "verified: Example.Pact 1.2.3, {MSI} sha256 {SUM}\npull request: New package: Example.Pact version 1.2.3, branch tester:Example.Pact-1.2.3, path manifests/e/Example/Pact/1.2.3\n"
        )
    );
    assert!(
        !run.gh_calls
            .iter()
            .any(|c| c[0] == "repo" || c[..2] == ["pr", "list"])
    );
}

#[test]
fn test_a_dry_run_for_a_known_package_names_a_new_version() {
    let run = run(
        &["v1.2.3", "--dry-run"],
        &manifests(),
        &good_sums(),
        &[("MOCK_EXISTS_STATUS", "0")],
    );
    assert_eq!(run.result.status.code(), Some(0), "{}", stderr(&run));
    assert!(stdout(&run).contains("pull request: New version: Example.Pact version 1.2.3"));
}

#[test]
fn test_a_tag_that_is_not_stable_exits_2() {
    let run = run(&["v1.2.3-rc.1"], &manifests(), &good_sums(), &[]);
    assert_eq!(run.result.status.code(), Some(2));
    assert!(stderr(&run).contains("is not a stable release tag"));
    assert!(run.gh_calls.is_empty());
}

#[test]
fn test_a_missing_gh_exits_127() {
    let empty = TempDir::new().unwrap();
    let run = run(
        &["v1.2.3"],
        &manifests(),
        &good_sums(),
        &[("PATH", empty.path().to_str().unwrap())],
    );
    assert_eq!(run.result.status.code(), Some(127));
    assert_eq!(stderr(&run), "gh is required\n");
}

#[test]
fn test_an_installer_hash_that_differs_from_the_sums_is_refused() {
    let sums = format!("{}  {MSI}\n", "e".repeat(64));
    refused(
        &run(&["v1.2.3", "--dry-run"], &manifests(), &sums, &[]),
        "does not match SHA256SUMS",
    );
}

#[test]
fn test_a_release_whose_sums_do_not_cover_the_msi_is_refused() {
    let sums = format!("{}  NOTICE\n", "e".repeat(64));
    refused(
        &run(&["v1.2.3", "--dry-run"], &manifests(), &sums, &[]),
        "does not match SHA256SUMS",
    );
}

#[test]
fn test_an_installer_url_of_another_release_is_refused() {
    let manifests = edited("Example.Pact.installer.yaml", "/v1.2.3/", "/v1.2.2/");
    refused(
        &run(&["v1.2.3", "--dry-run"], &manifests, &good_sums(), &[]),
        "InstallerUrl is not",
    );
}

#[test]
fn test_a_manifest_of_another_version_is_refused() {
    let manifests = edited(
        "Example.Pact.locale.en-US.yaml",
        "PackageVersion: 1.2.3",
        "PackageVersion: 1.2.4",
    );
    refused(
        &run(&["v1.2.3", "--dry-run"], &manifests, &good_sums(), &[]),
        "names another version",
    );
}

#[test]
fn test_a_manifest_of_another_package_is_refused() {
    let manifests = edited(
        "Example.Pact.yaml",
        "PackageIdentifier: Example.Pact",
        "PackageIdentifier: Example.Other",
    );
    refused(
        &run(&["v1.2.3", "--dry-run"], &manifests, &good_sums(), &[]),
        "names another package",
    );
}

#[test]
fn test_a_second_installer_is_refused() {
    let manifests = edited(
        "Example.Pact.installer.yaml",
        "ManifestType: installer",
        "  - Architecture: arm64\n    InstallerUrl: https://example.invalid/x.msi\n    InstallerSha256: AA\nManifestType: installer",
    );
    refused(
        &run(&["v1.2.3", "--dry-run"], &manifests, &good_sums(), &[]),
        "must list exactly one installer",
    );
}

#[test]
fn test_two_manifests_instead_of_three_are_refused() {
    let two: Manifests = manifests().into_iter().take(2).collect();
    refused(
        &run(&["v1.2.3", "--dry-run"], &two, &good_sums(), &[]),
        "expected 3 winget manifests, found 2",
    );
}

#[test]
fn test_manifest_types_other_than_version_installer_and_locale_are_refused() {
    let manifests = edited(
        "Example.Pact.yaml",
        "ManifestType: version",
        "ManifestType: singleton",
    );
    refused(
        &run(&["v1.2.3", "--dry-run"], &manifests, &good_sums(), &[]),
        "unexpected manifest types: defaultLocale installer singleton ",
    );
}

#[test]
fn test_an_installer_manifest_with_the_wrong_file_name_is_refused() {
    let renamed: Manifests = manifests()
        .into_iter()
        .map(|(name, text)| {
            (
                name.replace("Example.Pact.installer", "Example.Pact.setup"),
                text,
            )
        })
        .collect();
    refused(
        &run(&["v1.2.3", "--dry-run"], &renamed, &good_sums(), &[]),
        "is not named Example.Pact.installer.yaml",
    );
}

#[test]
fn test_an_open_pull_request_is_reported_and_nothing_is_pushed() {
    let url = "https://example.invalid/pull/1";
    let run = run(
        &["v1.2.3"],
        &manifests(),
        &good_sums(),
        &[("MOCK_PR_URL", url)],
    );
    assert_eq!(run.result.status.code(), Some(0), "{}", stderr(&run));
    assert!(
        stdout(&run).ends_with(&format!("already open: {url}\n")),
        "{}",
        stdout(&run)
    );
    assert!(!run.gh_calls.iter().any(|c| c[0] == "repo"));
}
