//! Tests for the release workflows (port of the workflow text tests of
//! scripts/packaging/test_release_workflows.py). Each test keeps the name of its Python test method.
//!
//! client-release.yml is the only workflow that creates, uploads to, checks and publishes the
//! release. image.yml only adds its notes to that release. The classes that ran the notes script,
//! the verify script and the release notes live in image_notes.rs, verify_client_release.rs and
//! release_notes.rs.

#![allow(
    clippy::panic,
    reason = "integration test: a failed check panics with its message"
)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn workflows() -> PathBuf {
    root().join(".github/workflows")
}

fn workflow_text(name: &str) -> String {
    fs::read_to_string(workflows().join(name)).unwrap()
}

/// A job header: two spaces, a lowercase name of letters, digits and dashes, a colon and the line end.
fn is_job_header(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("  ") else {
        return false;
    };
    let Some(name) = rest.strip_suffix(":\n") else {
        return false;
    };
    let mut chars = name.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// The text of each job of a workflow, without its header line.
fn jobs(workflow: &str) -> BTreeMap<String, String> {
    let text = workflow_text(workflow);
    let (_, body) = text.split_once("\njobs:\n").expect("the workflow has jobs");
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    let mut current: Option<String> = None;
    for line in body.split_inclusive('\n') {
        if is_job_header(line) {
            let name = line.trim_start().trim_end_matches(":\n").to_string();
            out.insert(name.clone(), String::new());
            current = Some(name);
        } else if let Some(name) = &current {
            out.get_mut(name).unwrap().push_str(line);
        }
    }
    out
}

#[track_caller]
fn has(text: &str, needle: &str) {
    assert!(text.contains(needle), "missing: {needle}");
}

#[track_caller]
fn lacks(text: &str, needle: &str) {
    assert!(!text.contains(needle), "found: {needle}");
}

/// str.index: a missing text is a ValueError in Python and a panic here.
#[track_caller]
fn ix(text: &str, needle: &str) -> usize {
    text.find(needle)
        .unwrap_or_else(|| panic!("substring not found: {needle}"))
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// The pattern owner/repo@<40 lowercase hex digits>, with word characters, dots and dashes in the names.
fn pinned(action: &str) -> bool {
    let name_char = |c: char| is_word(c) || c == '.' || c == '-';
    let Some((name, sha)) = action.split_once('@') else {
        return false;
    };
    let Some((owner, repo)) = name.split_once('/') else {
        return false;
    };
    !owner.is_empty()
        && !repo.is_empty()
        && owner.chars().all(name_char)
        && repo.chars().all(name_char)
        && sha.len() == 40
        && sha.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
}

/// The actions of the lines that start with white space, an optional "- " and "uses: ".
fn uses(job: &str) -> Vec<String> {
    let mut found = Vec::new();
    for line in job.lines() {
        if !line.starts_with(char::is_whitespace) {
            continue;
        }
        let rest = line.trim_start();
        let rest = rest.strip_prefix("- ").unwrap_or(rest);
        if let Some(rest) = rest.strip_prefix("uses: ") {
            let action: String = rest.chars().take_while(|c| !c.is_whitespace()).collect();
            if !action.is_empty() {
                found.push(action);
            }
        }
    }
    found
}

/// The jobs that the line "    needs: ..." of a job names.
fn needs(job: &str) -> Vec<String> {
    let Some(rest) = job.lines().find_map(|line| {
        line.strip_prefix("    needs: ")
            .filter(|rest| !rest.is_empty())
    }) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    let mut current = String::new();
    for c in rest.chars() {
        if current.is_empty() {
            if c.is_ascii_lowercase() {
                current.push(c);
            }
        } else if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' {
            current.push(c);
        } else {
            names.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        names.push(current);
    }
    names
}

/// The values of every "id-token: <word>" in a job.
fn id_token_values(job: &str) -> Vec<String> {
    job.match_indices("id-token: ")
        .filter_map(|(at, found)| {
            let value: String = job[at + found.len()..]
                .chars()
                .take_while(|c| is_word(*c))
                .collect();
            (!value.is_empty()).then_some(value)
        })
        .collect()
}

// OneCreatorTest

#[test]
fn test_only_the_client_workflow_creates_or_publishes_a_release() {
    let image = workflow_text("image.yml");
    for forbidden in [
        "gh release create",
        "--draft",
        "--prerelease",
        "gh release upload",
    ] {
        lacks(&image, forbidden);
    }
    let client = workflow_text("client-release.yml");
    assert_eq!(client.matches("gh release create").count(), 1);
    assert_eq!(client.matches("--draft=false").count(), 1);
}

#[test]
fn test_every_other_workflow_leaves_releases_alone() {
    for entry in fs::read_dir(workflows()).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|extension| extension != "yml") {
            continue;
        }
        let name = path.file_name().unwrap().to_str().unwrap().to_string();
        if name == "client-release.yml" {
            continue;
        }
        assert!(
            !fs::read_to_string(&path)
                .unwrap()
                .contains("gh release create"),
            "{name}"
        );
    }
}

#[test]
fn test_the_release_note_job_uses_the_waiting_script() {
    let note = &jobs("image.yml")["release-note"];
    has(note, "cargo xtask image-notes");
    has(note, "actions/checkout");
}

// ReleaseVerifyGateTest

#[test]
fn test_the_release_job_verifies_the_signed_sums_before_it_generates_or_uploads() {
    let release = &jobs("client-release.yml")["release"];
    has(release, "dtolnay/rust-toolchain@1.100.0");
    has(release, "--example verify_release");
    has(release, "dist/SHA256SUMS.sigstore.json");
    let verify = ix(release, "--example verify_release");
    assert!(verify < ix(release, "cargo xtask release-metadata"));
    assert!(verify < ix(release, "gh release create"));
    assert!(verify < ix(release, "gh release upload"));
}

#[test]
fn test_the_verify_step_checks_the_exact_files_and_cannot_be_skipped() {
    let release = &jobs("client-release.yml")["release"];
    let header = "      - name: Verify that the release workflow signed SHA256SUMS\n";
    let start = release
        .match_indices(header)
        .map(|(at, _)| at)
        .find(|at| *at == 0 || release[..*at].ends_with('\n'))
        .expect("the verify step exists");
    // The step runs to the next line that starts a step.
    let mut step = String::new();
    for line in release[start + header.len()..].split_inclusive('\n') {
        if line.starts_with("      - ") {
            break;
        }
        step.push_str(line);
    }
    let run = "        run: cargo run --locked --release -p open-pact-client --example verify_release -- \"$TAG\" \"$GITHUB_REPOSITORY\" dist/SHA256SUMS dist/SHA256SUMS.sigstore.json";
    assert!(
        step.lines().any(|line| line == run),
        "the verify command changed:\n{step}"
    );
    lacks(&step, "continue-on-error");
    lacks(&step, "always()");
    lacks(&step, "if:");
}

#[test]
fn test_the_release_job_does_not_keep_the_checkout_token() {
    let release = &jobs("client-release.yml")["release"];
    assert_eq!(release.matches("actions/checkout@v6").count(), 1);
    has(
        release,
        "      - uses: actions/checkout@v6\n        with:\n          persist-credentials: false\n",
    );
}

// ImageVersionGateTest

#[test]
fn test_each_image_push_job_checks_the_tag_version_before_it_pushes() {
    let all_jobs = jobs("image.yml");
    for name in ["gateway", "witness"] {
        let job = &all_jobs[name];
        let gate_command = "cargo xtask release-version";
        has(job, gate_command);
        let gate_at = ix(job, gate_command);
        assert!(gate_at < ix(job, "docker/login-action"), "{name}");
        assert!(gate_at < ix(job, "build-push-action"), "{name}");
        let gate = &job[..gate_at];
        let step = gate.rsplit("- ").next().unwrap();
        has(step, "github.ref_type == 'tag'");
        has(job, "\"$GITHUB_REF_NAME\"");
    }
}

// AssetNameTest

#[test]
fn test_the_package_job_keeps_every_asset_name_as_github_stores_it() {
    let package = &jobs("client-release.yml")["package"];
    has(package, r#"mv "$path" "${path//\~/-}""#);
    let rename = ix(package, "mv \"$path\"");
    assert!(rename < ix(package, "sha256sum open-pact-client*"));
    assert!(ix(package, "^[A-Za-z0-9._-]+$") < ix(package, "sha256sum open-pact-client*"));
}

#[test]
fn test_the_checksums_and_the_name_check_cover_the_macos_packages() {
    let package = &jobs("client-release.yml")["package"];
    has(
        package,
        "for name in open-pact-client* open-pact-desktop-*.zip open-pact-desktop-*.pkg NOTICE",
    );
    has(
        package,
        "sha256sum open-pact-client* open-pact-desktop-*.zip open-pact-desktop-*.pkg NOTICE",
    );
}

// MacosPackageTest: the Apple signing values reach one job, which builds nothing and cannot mint a release signature.

fn macos_steps(job: &str) -> String {
    // The job without its comment lines, so a comment may name cargo.
    job.lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn test_it_holds_no_identity_token_and_only_reads_the_repository() {
    let job = &jobs("client-release.yml")["macos-package"];
    lacks(job, "id-token");
    has(job, "permissions:\n      contents: read\n");
    assert_eq!(needs(job), ["desktop-macos"]);
}

#[test]
fn test_it_builds_nothing_and_runs_no_release_tool() {
    let steps = macos_steps(&jobs("client-release.yml")["macos-package"]);
    for forbidden in [
        "cargo",
        "rust-toolchain",
        "rustup",
        "cosign",
        "gh release",
        "setup-",
    ] {
        lacks(&steps, forbidden);
    }
}

#[test]
fn test_every_action_in_it_is_pinned_by_commit_sha() {
    let job = &jobs("client-release.yml")["macos-package"];
    let found = uses(job);
    let mut names: Vec<&str> = found.iter().map(|a| a.split('@').next().unwrap()).collect();
    names.sort();
    assert_eq!(
        names,
        [
            "actions/checkout",
            "actions/download-artifact",
            "actions/upload-artifact"
        ]
    );
    for action in &found {
        assert!(pinned(action), "not pinned by commit SHA: {action}");
    }
}

#[test]
fn test_it_is_the_only_job_that_names_an_apple_secret() {
    let all_jobs = jobs("client-release.yml");
    for (name, job) in &all_jobs {
        assert_eq!(
            job.contains("secrets.APPLE_"),
            name == "macos-package",
            "{name}"
        );
    }
    // The switch is a variable: a job-level if cannot read a secret.
    let job = &all_jobs["macos-package"];
    has(job, "vars.APPLE_TEAM_ID");
    lacks(job, "secrets.APPLE_TEAM_ID");
}

#[test]
fn test_the_build_job_hands_the_unsigned_apps_over_under_a_name_the_release_never_globs() {
    let all_jobs = jobs("client-release.yml");
    let build = &all_jobs["desktop-macos"];
    has(build, "name: macos-apps");
    lacks(build, "name: desktop-");
    lacks(build, "secrets.");
    lacks(&all_jobs["package"], "name: macos-apps");
    has(&all_jobs["macos-package"], "name: desktop-macos");
}

#[test]
fn test_the_package_job_waits_for_the_signed_packages_not_the_unsigned_build() {
    let package_needs = needs(&jobs("client-release.yml")["package"]);
    assert!(package_needs.contains(&"macos-package".to_string()));
    assert!(!package_needs.contains(&"desktop-macos".to_string()));
}

#[test]
fn test_the_release_checks_both_package_names_and_uploads_them() {
    let release = &jobs("client-release.yml")["release"];
    for name in [
        "open-pact-desktop-$version-macos.pkg",
        "open-pact-desktop-admin-$version-macos.pkg",
    ] {
        has(release, name);
        has(release, &format!("{name}.sigstore.json"));
    }
    assert!(ix(release, "open-pact-desktop-$version-macos.pkg") < ix(release, "gh release upload"));
    has(
        release,
        "dist/open-pact-desktop-*.pkg dist/open-pact-desktop-*.pkg.sigstore.json",
    );
}

#[test]
fn test_cosign_still_signs_the_packages_only_in_the_sign_job() {
    let text = workflow_text("client-release.yml");
    assert_eq!(text.matches("cosign sign-blob").count(), 2);
    lacks(&jobs("client-release.yml")["macos-package"], "cosign");
}

// SigningJobTest: only a minimal job may mint the Cosign signature that the updater trusts.

#[test]
fn test_only_the_sign_job_can_request_an_identity_token() {
    let text = workflow_text("client-release.yml");
    let top = text.split("\njobs:\n").next().unwrap();
    lacks(top, "id-token");
    lacks(top, "write-all");
    for (name, job) in &jobs("client-release.yml") {
        lacks(job, "write-all");
        if name == "sign" || job.contains("uses: ./.github/workflows/authenticode.yml") {
            // The authenticode jobs mint a token that names authenticode.yml, not this workflow.
            assert_eq!(id_token_values(job), ["write"], "{name}");
        } else {
            assert!(!job.contains("id-token"), "{name}");
        }
    }
}

#[test]
fn test_only_the_sign_job_runs_cosign() {
    for (name, job) in &jobs("client-release.yml") {
        assert_eq!(job.contains("cosign sign-blob"), name == "sign", "{name}");
    }
    assert_eq!(
        workflow_text("client-release.yml")
            .matches("cosign sign-blob")
            .count(),
        2
    );
}

#[test]
fn test_every_action_of_the_sign_job_is_pinned_by_commit_sha() {
    let found = uses(&jobs("client-release.yml")["sign"]);
    assert!(!found.is_empty());
    for action in &found {
        assert!(pinned(action), "not pinned by commit SHA: {action}");
    }
    let mut names: Vec<&str> = found.iter().map(|a| a.split('@').next().unwrap()).collect();
    names.sort();
    assert_eq!(
        names,
        [
            "actions/download-artifact",
            "actions/upload-artifact",
            "sigstore/cosign-installer",
        ]
    );
}

/// The text "cosign-release: v<digits>.<digits>.<digits>" and a line end.
fn has_cosign_release_pin(job: &str) -> bool {
    job.match_indices("cosign-release: v").any(|(at, found)| {
        let rest = &job[at + found.len()..];
        let Some(line) = rest.split_once('\n').map(|(line, _)| line) else {
            return false;
        };
        let parts: Vec<&str> = line.split('.').collect();
        parts.len() == 3
            && parts
                .iter()
                .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()))
    })
}

#[test]
fn test_the_sign_job_pins_the_cosign_release_and_keeps_no_other_step_type() {
    let sign = &jobs("client-release.yml")["sign"];
    assert!(
        has_cosign_release_pin(sign),
        "no cosign-release: vX.Y.Z line"
    );
    lacks(sign, "actions/checkout");
    assert_eq!(needs(sign), ["package"]);
}

#[test]
fn test_the_sign_job_checks_every_sum_strictly_before_it_signs() {
    let sign = &jobs("client-release.yml")["sign"];
    has(sign, "sha256sum --check --strict SHA256SUMS");
    assert!(ix(sign, "sha256sum --check --strict") < ix(sign, "cosign sign-blob"));
}

#[test]
fn test_the_release_job_waits_for_the_signatures_and_holds_no_signing_right() {
    let release = &jobs("client-release.yml")["release"];
    assert!(needs(release).contains(&"sign".to_string()));
    has(release, "name: release-signatures");
    has(release, "contents: write");
}

// ClientReleaseMsiTest

const MSI: &str = "open-pact-client-x86_64-pc-windows-msvc.msi";

#[test]
fn test_the_msi_job_builds_from_the_release_client_and_holds_no_identity_token() {
    let msi = &jobs("client-release.yml")["msi"];
    has(msi, "client-x86_64-pc-windows-msvc");
    has(msi, "./scripts/packaging/install-wix.ps1");
    has(msi, "./scripts/packaging/build-msi.ps1");
    has(msi, "name: client-msi");
    assert_eq!(needs(msi), ["desktop-windows", "authenticode-exes"]);
    lacks(msi, "id-token");
    lacks(msi, "cosign");
}

#[test]
fn test_the_msi_job_packs_the_app_of_the_same_run() {
    let msi = &jobs("client-release.yml")["msi"];
    has(msi, "-App $app");
    has(msi, "VersionInfo.ProductVersion");
    has(msi, "cargo xtask windows-imports $app");
    assert_eq!(needs(msi), ["desktop-windows", "authenticode-exes"]);
}

#[test]
fn test_the_package_job_waits_for_the_msi() {
    assert!(needs(&jobs("client-release.yml")["package"]).contains(&"msi".to_string()));
}

#[test]
fn test_the_package_job_takes_the_signed_msi_and_never_globs_the_unsigned_one() {
    let package = &jobs("client-release.yml")["package"];
    lacks(package, "pattern: client-*\n");
    has(package, "name: client-msi-signed");
    has(package, "name: client-msi\n");
    has(package, "vars.ARTIFACT_SIGNING_ACCOUNT != ''");
    // Each MSI download step pairs the signed name with signing on and the plain name with it off.
    let steps: Vec<&str> = package.split("- uses: ").collect();
    let signed: Vec<&&str> = steps
        .iter()
        .filter(|s| s.contains("name: client-msi-signed"))
        .collect();
    let plain: Vec<&&str> = steps
        .iter()
        .filter(|s| s.contains("name: client-msi\n"))
        .collect();
    assert_eq!(signed.len(), 1);
    assert_eq!(plain.len(), 1);
    has(signed[0], "vars.ARTIFACT_SIGNING_ACCOUNT != ''");
    has(plain[0], "vars.ARTIFACT_SIGNING_ACCOUNT == ''");
}

#[test]
fn test_the_release_checks_the_exact_msi_names_before_it_uploads() {
    let release = &jobs("client-release.yml")["release"];
    has(release, &format!("{MSI}.sigstore.json"));
    assert!(ix(release, MSI) < ix(release, "gh release upload"));
}

#[test]
fn test_the_job_program_is_checked_as_a_gui_program_and_ships_with_the_client() {
    let client = jobs("client-release.yml");
    let job = "open-pact-client-job";
    has(
        &client["build"],
        "open-pact-client-job.exe\" --subsystem gui",
    );
    has(
        &client["build"],
        "open-pact-client.exe\" --subsystem console",
    );
    has(&client["desktop-windows"], "stage/open-pact-client-job.exe");
    has(&client["authenticode-exes"], &format!("{job}.exe"));
    has(&client["msi"], "$job --subsystem gui");
    has(&client["msi"], "-Job $job");
    has(&client["msi"], &format!("{job}-x86_64-pc-windows-msvc.exe"));
    let release = &client["release"];
    has(
        release,
        &format!("{job}-x86_64-pc-windows-msvc.exe.sigstore.json"),
    );
    assert!(ix(release, job) < ix(release, "gh release upload"));
}

#[test]
fn test_only_the_sign_job_still_runs_cosign() {
    assert_eq!(
        workflow_text("client-release.yml")
            .matches("cosign sign-blob")
            .count(),
        2
    );
    lacks(&jobs("client-release.yml")["msi"], "cosign");
}

// MachinePackageWorkflowTest

#[test]
fn test_the_pr_job_runs_the_install_sequence_and_keeps_its_fixtures() {
    let job = &jobs("windows-packaging.yml")["machine-package"];
    has(job, "runs-on: windows-latest");
    has(job, "./scripts/packaging/install-wix.ps1");
    has(job, "./packaging/windows/tests/machine-package.ps1");
    has(job, "name: machine-package-fixtures");
}

// ScoopJobProgramCheckTest

#[test]
fn test_the_check_reads_the_version_of_the_gui_program_through_a_waited_process() {
    let job = &jobs("windows-packaging.yml")["scoop-local-manifest"];
    // A GUI program that is the one command of a PowerShell line runs in the background and
    // prints nothing to the caller. Start-Process waits for it and writes its output to a file.
    lacks(job, "(& $installed --version)");
    has(job, "Start-Process -FilePath $installed");
    has(job, "-Wait");
    has(job, "-RedirectStandardOutput");
}

// WixInstallerPinTest

#[test]
fn test_the_wix_package_is_pinned_by_hash_and_read_from_an_isolated_feed() {
    let text = fs::read_to_string(root().join("scripts/packaging/install-wix.ps1")).unwrap();
    let pinned_hash = text.match_indices("$sha256 = '").any(|(at, found)| {
        let rest = &text[at + found.len()..];
        rest.len() > 64
            && rest[..64]
                .chars()
                .all(|c| matches!(c, '0'..='9' | 'a'..='f'))
            && rest[64..].starts_with('\'')
    });
    assert!(pinned_hash, "no $sha256 = '<64 hex digits>' line");
    has(&text, "$version = '5.0.2'");
    has(&text, "<clear />");
}

// ReleaseNotesWiringTest

#[test]
fn test_the_release_is_created_with_the_notes_built_from_dist() {
    let text = workflow_text("client-release.yml");
    let create_lines: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("gh release create"))
        .collect();
    assert_eq!(create_lines.len(), 1);
    lacks(create_lines[0], "--notes \"\"");
    has(create_lines[0], "--notes-file \"$notes\"");
    let generate = "notes=$(mktemp)\n          cargo xtask release-notes \"$TAG\" \"$GH_REPO\" --dist dist > \"$notes\"";
    assert_eq!(text.matches(generate).count(), 1);
    assert!(ix(&text, generate) < ix(&text, "gh release create"));
    assert!(ix(&text, generate) < ix(&text, "if ! gh release view \"$TAG\""));
    assert_eq!(
        text.matches("gh release edit \"$TAG\" --notes-file \"$notes\"")
            .count(),
        1
    );
    let guard = "is_draft=$(gh release view \"$TAG\" --json isDraft --jq .isDraft)\n            if [[ \"$is_draft\" == \"true\" ]]; then\n              gh release edit \"$TAG\" --notes-file \"$notes\"";
    assert_eq!(text.matches(guard).count(), 1);
}

#[test]
fn test_the_notes_are_built_after_the_release_files_are_complete_in_dist() {
    let release = &jobs("client-release.yml")["release"];
    let calls = ix(release, "cargo xtask release-notes");
    for step in [
        "name: release-dist",
        "name: release-signatures",
        "Check the machine package, the job program and the macOS packages are in the release set",
    ] {
        assert!(ix(release, step) < calls, "{step}");
    }
}
