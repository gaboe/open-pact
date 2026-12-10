//! Tests for the release notes command (port of ReleaseNotesTest of test_release_workflows.py).

use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use tempfile::TempDir;

mod common;

fn installers(tag: &str) -> Vec<String> {
    // Sample release file names. The test picks them freely: the command must link whatever dist holds.
    let version = &tag[1..];
    vec![
        format!("open-pact-desktop-{version}-macos.pkg"),
        format!("open-pact-desktop-admin-{version}-macos.pkg"),
        "open-pact-client-x86_64-pc-windows-msvc.msi".to_string(),
        format!("open-pact-desktop-{version}-windows-x64.zip"),
        format!("open-pact-client_{version}_amd64.deb"),
        format!("open-pact-client-{version}-1.x86_64.rpm"),
    ]
}

// Files of a real dist folder that no installer rule may pick.
const OTHER_FILES: [&str; 9] = [
    "NOTICE",
    "SHA256SUMS",
    "SHA256SUMS.sigstore.json",
    "open-pact-client-x86_64-unknown-linux-musl",
    "open-pact-client-x86_64-pc-windows-msvc.msi.sigstore.json",
    "open-pact-client-job-x86_64-pc-windows-msvc.exe",
    "open-pact-desktop-1.2.3-macos.pkg.sigstore.json",
    "open-pact-desktop-admin-1.2.3-macos.pkg.sigstore.json",
    "open-pact-client_1.2.3_amd64.deb.sigstore.json",
];

struct Result {
    code: i32,
    stdout: String,
    stderr: String,
}

fn release_notes_in(cwd: &Path, tag: &str, dist: Option<&Path>, repo: &str) -> Result {
    let mut command = Command::new(env!("CARGO_BIN_EXE_xtask"));
    command.args(["release-notes", tag, repo]).current_dir(cwd);
    if let Some(dist) = dist {
        command.arg("--dist").arg(dist);
    }
    let Output {
        status,
        stdout,
        stderr,
    } = command.output().unwrap();
    Result {
        code: status.code().unwrap(),
        stdout: String::from_utf8(stdout).unwrap(),
        stderr: String::from_utf8(stderr).unwrap(),
    }
}

fn release_notes(tag: &str, dist: Option<&Path>, repo: &str) -> Result {
    release_notes_in(Path::new(env!("CARGO_MANIFEST_DIR")), tag, dist, repo)
}

fn notes(tag: &str, dist: &Path) -> Result {
    release_notes(tag, Some(dist), "owner/repo")
}

fn dist<S: AsRef<str>>(names: &[S]) -> TempDir {
    let tmp = TempDir::new().unwrap();
    for name in names {
        fs::write(tmp.path().join(name.as_ref()), "").unwrap();
    }
    tmp
}

#[test]
fn test_the_notes_file_of_the_tag_follows_the_table_when_it_exists() {
    let repo = common::temp_repo();
    let tag = "v9.9.9";
    let path = repo.path().join(format!("docs/release-notes/{tag}.md"));
    let dist = dist(&installers(tag));
    let run = |cwd: &Path| release_notes_in(cwd, tag, Some(dist.path()), "owner/repo");
    let without = run(repo.path());
    assert_eq!(without.code, 0, "{}", without.stderr);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, "# open-pact 9.9.9\n\nUpgrade first.\n").unwrap();
    let with_notes = run(repo.path());
    assert_eq!(with_notes.code, 0, "{}", with_notes.stderr);
    assert!(with_notes.stdout.starts_with(&without.stdout));
    assert!(
        with_notes
            .stdout
            .ends_with("\n# open-pact 9.9.9\n\nUpgrade first.\n")
    );
    assert!(!without.stdout.contains("Upgrade first."));
}

#[test]
fn test_the_table_links_the_six_installers_under_the_names_dist_holds() {
    for tag in ["v1.2.3", "v1.2.3-rc.1"] {
        let names = installers(tag);
        let all: Vec<&str> = names
            .iter()
            .map(String::as_str)
            .chain(OTHER_FILES)
            .collect();
        let result = notes(tag, dist(&all).path());
        assert_eq!(result.code, 0, "{}", result.stderr);
        let base = format!("https://github.com/owner/repo/releases/download/{tag}/");
        for name in &names {
            assert!(
                result.stdout.contains(&format!("[{name}]({base}{name})")),
                "{name}"
            );
        }
    }
}

#[test]
fn test_the_macos_row_names_only_apple_silicon() {
    let names = installers("v1.2.3");
    let all: Vec<&str> = names
        .iter()
        .map(String::as_str)
        .chain(OTHER_FILES)
        .collect();
    let result = notes("v1.2.3", dist(&all).path());
    assert_eq!(result.code, 0, "{}", result.stderr);
    assert!(result.stdout.contains("| **macOS** (Apple Silicon) |"));
    assert!(!result.stdout.contains("Intel"));
}

#[test]
fn test_a_name_that_does_not_carry_the_tag_version_is_linked_as_it_is() {
    let names = [
        "open-pact-desktop-7.0.0-macos.pkg",
        "open-pact-desktop-admin-7.0.0-macos.pkg",
        "open-pact-client-x86_64-pc-windows-msvc.msi",
        "open-pact-desktop-7.0.0-windows-x64.zip",
        "open-pact-client_7.0.0-rc1_amd64.deb",
        "open-pact-client-7.0.0-2.x86_64.rpm",
    ];
    let result = notes("v1.2.3", dist(&names).path());
    assert_eq!(result.code, 0, "{}", result.stderr);
    for name in names {
        assert!(
            result
                .stdout
                .contains(&format!("/releases/download/v1.2.3/{name})")),
            "{name}"
        );
    }
    assert!(
        result
            .stdout
            .contains(&format!("sudo apt install ./{}", names[4]))
    );
    assert!(
        result
            .stdout
            .contains(&format!("sudo dnf install ./{}", names[5]))
    );
}

#[test]
fn test_each_missing_installer_exits_non_zero_and_is_named() {
    let names = installers("v1.2.3");
    let expected = [
        (&names[0], "open-pact-desktop-*-macos.pkg"),
        (&names[1], "open-pact-desktop-admin-*-macos.pkg"),
        (&names[2], "open-pact-client-x86_64-pc-windows-msvc.msi"),
        (&names[3], "open-pact-desktop-*-windows-x64.zip"),
        (&names[4], "open-pact-client*.deb"),
        (&names[5], "open-pact-client*.rpm"),
    ];
    for (missing, pattern) in expected {
        let kept: Vec<&String> = names.iter().filter(|n| *n != missing).collect();
        let result = notes("v1.2.3", dist(&kept).path());
        assert_eq!(result.code, 1, "{missing}");
        assert!(result.stderr.contains("missing"), "{missing}");
        assert!(result.stderr.contains(pattern), "{missing}");
        assert_eq!(result.stdout, "", "{missing}");
    }
}

#[test]
fn test_a_deb_or_rpm_with_another_name_is_missing() {
    let names = installers("v1.2.3");
    let cases = [
        (
            "open-pact-agent_1.2.3_amd64.deb",
            [&names[..4], &names[5..]].concat(),
            "open-pact-client*.deb",
        ),
        (
            "open-pact-agent-1.2.3-1.x86_64.rpm",
            names[..5].to_vec(),
            "open-pact-client*.rpm",
        ),
    ];
    for (other, kept, pattern) in cases {
        let mut files = kept;
        files.push(other.to_string());
        let result = notes("v1.2.3", dist(&files).path());
        assert_eq!(result.code, 1, "{other}");
        assert!(
            result
                .stderr
                .contains(&format!("missing: no file matches {pattern}")),
            "{other}"
        );
        assert_eq!(result.stdout, "", "{other}");
    }
}

#[test]
fn test_every_missing_installer_is_named_at_once() {
    let result = notes("v1.2.3", dist(&OTHER_FILES).path());
    assert_eq!(result.code, 1);
    assert_eq!(
        result.stderr.matches("missing").count(),
        6,
        "{}",
        result.stderr
    );
}

#[test]
fn test_the_admin_package_is_not_taken_for_the_employee_package() {
    let names = installers("v1.2.3");
    let kept: Vec<&String> = names.iter().filter(|n| !n.contains("admin")).collect();
    let result = notes("v1.2.3", dist(&kept).path());
    assert_eq!(result.code, 1);
    assert!(
        result
            .stderr
            .contains("open-pact-desktop-admin-*-macos.pkg")
    );
}

#[test]
fn test_two_files_for_one_installer_exit_non_zero_and_name_both() {
    let names = installers("v1.2.3");
    // The msi has no second name.
    let extra = [
        "open-pact-client_1.2.4_amd64.deb",
        "open-pact-client-1.2.4-1.x86_64.rpm",
        "open-pact-desktop-1.2.4-windows-x64.zip",
        "open-pact-desktop-1.2.4-macos.pkg",
        "open-pact-desktop-admin-1.2.4-macos.pkg",
    ];
    for other in extra {
        let all: Vec<&str> = names.iter().map(String::as_str).chain([other]).collect();
        let result = notes("v1.2.3", dist(&all).path());
        assert_eq!(result.code, 1, "{other}");
        assert!(result.stderr.contains("ambiguous"), "{other}");
        assert!(result.stderr.contains(other), "{other}");
    }
}

#[test]
fn test_a_name_github_would_rewrite_exits_non_zero() {
    let mut names: Vec<String> = installers("v1.2.3")
        .into_iter()
        .filter(|n| !n.ends_with(".deb"))
        .collect();
    names.push("open-pact-client_1.2.3~rc1_amd64.deb".to_string());
    let result = notes("v1.2.3", dist(&names).path());
    assert_eq!(result.code, 1);
    assert!(result.stderr.contains("1.2.3~rc1"));
}

#[test]
fn test_a_release_candidate_says_so_and_a_release_does_not() {
    for (tag, says) in [("v1.2.3-rc.1", true), ("v1.2.3", false)] {
        let result = notes(tag, dist(&installers(tag)).path());
        assert_eq!(result.code, 0, "{}", result.stderr);
        assert_eq!(
            result
                .stdout
                .contains("This is a release candidate for testing."),
            says,
            "{tag}"
        );
        assert_eq!(result.stdout.contains("release candidate"), says, "{tag}");
    }
}

#[test]
fn test_a_bad_tag_repository_or_folder_exits_2_with_a_message() {
    let dist = dist(&installers("v1.2.3"));
    for tag in ["1.2.3", "v1.2", "v1.2.3-", "v1.2.3;echo", "v1.2.3\n"] {
        let result = notes(tag, dist.path());
        assert_eq!(result.code, 2, "{tag}");
        assert!(!result.stderr.is_empty(), "{tag}");
    }
    for repo in ["owner", "owner/repo/extra", "own er/repo", "owner/repo;x"] {
        let result = release_notes("v1.2.3", Some(dist.path()), repo);
        assert_eq!(result.code, 2, "{repo}");
        assert!(!result.stderr.is_empty(), "{repo}");
    }
    let absent = dist.path().join("absent");
    for bad in [None, Some(absent.as_path())] {
        let result = release_notes("v1.2.3", bad, "owner/repo");
        assert_eq!(result.code, 2, "{bad:?}");
        assert!(!result.stderr.is_empty(), "{bad:?}");
    }
}
