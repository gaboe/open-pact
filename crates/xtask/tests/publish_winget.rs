//! Tests for the publish-winget command: the checks of the manifests and hashes, with stub tools.

mod common;

use common::{StubBin, temp_repo, write};
use std::process::{Command, Output};
use tempfile::TempDir;

const MSI: &str = "open-pact-client-x86_64-pc-windows-msvc.msi";

fn hash(c: char) -> String {
    c.to_string().repeat(64)
}

/// The three manifests of a release, as the gh stub downloads them.
fn manifest_script(sha: &str, files: &[&str]) -> String {
    let url = format!("https://github.com/gaboe/open-pact/releases/download/v1.2.3/{MSI}");
    let mut script = String::new();
    for file in files {
        let body = match *file {
            "gaboe.open-pact.yaml" => "PackageIdentifier: gaboe.open-pact\nPackageVersion: \"1.2.3\"\nManifestType: version\n".to_string(),
            "gaboe.open-pact.installer.yaml" => format!(
                "PackageIdentifier: gaboe.open-pact\nPackageVersion: \"1.2.3\"\nInstallers:\n  - Architecture: x64\n    InstallerUrl: \"{url}\"\n    InstallerSha256: \"{}\"\nManifestType: installer\n",
                sha.to_uppercase()
            ),
            _ => "PackageIdentifier: gaboe.open-pact\nPackageVersion: \"1.2.3\"\nManifestType: defaultLocale\n".to_string(),
        };
        script.push_str(&format!("cat > \"$d/{file}\" <<'EOF'\n{body}EOF\n"));
    }
    script
}

fn run(tag: &str, sha_in_manifest: &str, files: &[&str]) -> (Output, StubBin) {
    let repo = temp_repo();
    let verified = TempDir::new().unwrap().keep();
    std::fs::write(
        verified.join("SHA256SUMS"),
        format!("{}  {MSI}\n{}  other\n", hash('a'), hash('b')),
    )
    .unwrap();
    write(
        repo.path(),
        "scripts/verify-client-release.sh",
        &format!(
            "#!/bin/sh\necho checking\necho 'verified files: {}'\n",
            verified.display()
        ),
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = repo.path().join("scripts/verify-client-release.sh");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let stubs = StubBin::new();
    stubs.add("git", "exit 0");
    stubs.add(
        "gh",
        &format!(
            "case \"$*\" in\n  \"release download\"*) while [ $# -gt 0 ]; do [ \"$1\" = --dir ] && d=$2; shift; done; mkdir -p \"$d\"\n{}\n;;\n  \"api user --jq .login\") echo tester;;\n  \"api user --jq .id\") echo 42;;\n  \"api repos/\"*) exit 1;;\nesac\n",
            manifest_script(sha_in_manifest, files)
        ),
    );
    let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["publish-winget", tag, "--dry-run"])
        .env("PATH", stubs.path_env())
        .env_remove("GH_REPO")
        .current_dir(repo.path())
        .output()
        .unwrap();
    (output, stubs)
}

const ALL: [&str; 3] = [
    "gaboe.open-pact.yaml",
    "gaboe.open-pact.installer.yaml",
    "gaboe.open-pact.locale.en-US.yaml",
];

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn test_a_dry_run_checks_the_release_and_pushes_nothing() {
    let (output, stubs) = run("v1.2.3", &hash('a'), &ALL);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let out = text(&output.stdout);
    assert!(
        out.contains(&format!(
            "verified: gaboe.open-pact 1.2.3, {MSI} sha256 {}",
            hash('a')
        )),
        "{out}"
    );
    assert!(out.contains("pull request: New package: gaboe.open-pact version 1.2.3, branch tester:gaboe.open-pact-1.2.3, path manifests/g/gaboe/open-pact/1.2.3"), "{out}");
    assert!(
        stubs
            .calls("gh")
            .iter()
            .all(|c| c[0] != "pr" && c[0] != "repo")
    );
}

#[test]
fn test_a_manifest_hash_that_differs_from_the_checksums_stops_the_command() {
    let (output, _) = run("v1.2.3", &hash('c'), &ALL);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        text(&output.stderr).contains("does not match SHA256SUMS"),
        "{}",
        text(&output.stderr)
    );
}

#[test]
fn test_two_manifests_instead_of_three_stop_the_command() {
    let (output, _) = run("v1.2.3", &hash('a'), &ALL[..2]);
    assert_eq!(output.status.code(), Some(1));
    assert!(text(&output.stderr).contains("expected 3 winget manifests, found 2"));
}

#[test]
fn test_a_prerelease_tag_is_a_usage_error() {
    let (output, _) = run("v1.2.3-rc.1", &hash('a'), &ALL);
    assert_eq!(output.status.code(), Some(2));
    assert!(text(&output.stderr).contains("is not a stable release tag"));
}
