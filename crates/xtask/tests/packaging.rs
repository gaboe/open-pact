//! Tests for the release packaging commands (port of scripts/packaging/test_packaging.py).
//! Each test keeps the name of its Python test method.

#![allow(
    clippy::panic,
    reason = "integration test: a failed check panics with its message"
)]

use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::LazyLock;
use tempfile::TempDir;
use xtask::release_metadata::{Args, MSI_FILE, generate};
use xtask::release_version::{
    check, msi_product_code, msi_version, release_order, workspace_version,
};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn read(relative: &str) -> String {
    fs::read_to_string(root().join(relative)).unwrap()
}

// Text helpers: ix is str.index (a missing text is a ValueError, here a panic).

#[track_caller]
fn ix(s: &str, needle: &str) -> usize {
    s.find(needle)
        .unwrap_or_else(|| panic!("substring not found: {needle}"))
}

/// str.index(needle, from): the absolute index of the first match at or after from.
#[track_caller]
fn ixf(s: &str, needle: &str, from: usize) -> usize {
    from + s[from..]
        .find(needle)
        .unwrap_or_else(|| panic!("substring not found: {needle}"))
}

/// s[ix(a):ix(b)], empty when b comes before a, like a Python slice.
#[track_caller]
fn span<'a>(s: &'a str, a: &str, b: &str) -> &'a str {
    let (start, end) = (ix(s, a), ix(s, b));
    if end < start { "" } else { &s[start..end] }
}

#[track_caller]
fn has(s: &str, needle: &str) {
    assert!(s.contains(needle), "missing: {needle}");
}

#[track_caller]
fn lacks(s: &str, needle: &str) {
    assert!(!s.contains(needle), "found: {needle}");
}

fn panics(f: impl FnOnce()) -> bool {
    catch_unwind(AssertUnwindSafe(f)).is_err()
}

/// A replacement that must change the text, like assertNotEqual(mutant, original).
#[track_caller]
fn mutate(script: &str, from: &str, to: &str) -> String {
    let mutant = script.replacen(from, to, 1);
    assert_ne!(mutant, script, "the mutation did not apply: {from}");
    mutant
}

const VERSION: &str = "1.2.3";

fn sums() -> Vec<(&'static str, String)> {
    vec![
        ("open-pact-client-aarch64-apple-darwin", "a".repeat(64)),
        ("open-pact-client-x86_64-unknown-linux-musl", "c".repeat(64)),
        (
            "open-pact-client-x86_64-pc-windows-msvc.exe",
            "d".repeat(64),
        ),
        (
            "open-pact-client-job-x86_64-pc-windows-msvc.exe",
            "1".repeat(64),
        ),
        ("open-pact-desktop-1.2.3-macos.zip", "e".repeat(64)),
        ("open-pact-desktop-1.2.3-windows-x64.zip", "f".repeat(64)),
        ("NOTICE", "0".repeat(64)),
    ]
}

fn write_sums(dir: &Path, sums: &[(&str, String)]) -> PathBuf {
    let path = dir.join("SHA256SUMS");
    let text: String = sums
        .iter()
        .map(|(name, digest)| format!("{digest}  {name}\n"))
        .collect();
    fs::write(&path, text).unwrap();
    path
}

fn base_args(version: &str, checksums: &Path) -> Args {
    Args {
        version: version.to_string(),
        checksums: checksums.to_path_buf(),
        homebrew_dir: None,
        scoop_dir: None,
        scoop_url: None,
        scoop_only: false,
        desktop: false,
        placeholder_hashes: false,
        winget_dir: None,
        winget_only: false,
        winget_test: false,
    }
}

fn run_generator(args: &Args) -> anyhow::Result<Vec<PathBuf>> {
    generate(args, "gaboe/open-pact", &root())
}

fn json_file(path: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

/// The generator with a Formula and a bucket folder, like GeneratorTest.generate.
fn generate_full(
    dir: &Path,
    sums: &[(&str, String)],
    extra: impl FnOnce(&mut Args),
) -> anyhow::Result<PathBuf> {
    let checksums = write_sums(dir, sums);
    let mut args = base_args(VERSION, &checksums);
    args.homebrew_dir = Some(dir.join("Formula"));
    args.scoop_dir = Some(dir.join("bucket"));
    extra(&mut args);
    run_generator(&args)?;
    Ok(dir.join("bucket"))
}

fn without(sums: Vec<(&'static str, String)>, part: &str) -> Vec<(&'static str, String)> {
    sums.into_iter()
        .filter(|(name, _)| !name.contains(part))
        .collect()
}

fn all_text(dir: &Path) -> String {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, out);
            } else {
                out.push(path);
            }
        }
    }
    let mut files = Vec::new();
    walk(dir, &mut files);
    files.sort();
    files
        .iter()
        .map(|p| fs::read_to_string(p).unwrap())
        .collect()
}

// GeneratorTest

#[test]
fn test_desktop_manifest_has_no_bin_and_the_zip_hash() {
    let tmp = TempDir::new().unwrap();
    let bucket = generate_full(tmp.path(), &sums(), |a| a.desktop = true).unwrap();
    let manifest = json_file(&bucket.join("open-pact-desktop.json"));
    assert!(manifest.get("bin").is_none());
    assert_eq!(manifest["version"], VERSION);
    assert_eq!(
        manifest["architecture"]["64bit"],
        json!({
            "url": "https://github.com/gaboe/open-pact/releases/download/v1.2.3/open-pact-desktop-1.2.3-windows-x64.zip",
            "hash": "f".repeat(64),
        })
    );
    let names: Vec<&str> = manifest["shortcuts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s[1].as_str().unwrap())
        .collect();
    assert_eq!(names, ["open-pact", "open-pact admin"]);
    let autoupdate = &manifest["autoupdate"];
    has(
        autoupdate["architecture"]["64bit"]["url"].as_str().unwrap(),
        "v$version/open-pact-desktop-$version-windows-x64.zip",
    );
    assert!(
        autoupdate["hash"]["url"]
            .as_str()
            .unwrap()
            .ends_with("/v$version/SHA256SUMS")
    );
}

#[test]
fn test_the_cli_manifest_keeps_its_shim_and_no_desktop_file_without_the_flag() {
    let tmp = TempDir::new().unwrap();
    let bucket = generate_full(tmp.path(), &sums(), |_| {}).unwrap();
    let cli = json_file(&bucket.join("open-pact.json"));
    assert_eq!(
        cli["bin"],
        json!([[
            "open-pact-client-x86_64-pc-windows-msvc.exe",
            "open-pact-client"
        ]])
    );
    assert!(!bucket.join("open-pact-desktop.json").exists());
}

static SCRIPT: LazyLock<String> = LazyLock::new(|| read("desktop/scripts/install-desktop.ps1"));

fn update_rs() -> String {
    read("desktop/crates/runner/src/update.rs")
}

#[test]
fn test_the_zip_installer_swaps_the_files_under_one_lock_and_leaves_the_task_to_the_app() {
    let script = SCRIPT.as_str();
    let lock = ix(script, r"Local\open-pact-install");
    let copy = ix(script, "Copy-Item -LiteralPath $_.FullName");
    let release = ix(script, "$lock.ReleaseMutex()");
    let shortcuts = ix(script, "CreateShortcut");
    // The lock covers the swap; the shortcuts come after it.
    assert!(lock < copy);
    assert!(copy < release);
    assert!(release < shortcuts);
    // The app moves the task to the job program at its start, so the installer runs no client.
    lacks(script, "fix-actions");
    lacks(script, "'schedule'");
    // The lock is the one the desktop app takes, and the cleanup deletes only its own old copies.
    let client = read("desktop/crates/runner/src/client.rs");
    has(&client, r#""Local\\open-pact-install""#);
    has(script, "$asides.Add($aside)");
    lacks(script, r#"-Filter "$name.*.old""#);
    has(script, "$locked = $true");
}

#[test]
fn test_the_cli_manifest_installs_the_job_program_beside_the_client() {
    let tmp = TempDir::new().unwrap();
    let bucket = generate_full(tmp.path(), &sums(), |_| {}).unwrap();
    let cli = json_file(&bucket.join("open-pact.json"));
    let base = "https://github.com/gaboe/open-pact/releases/download/v1.2.3/";
    assert_eq!(
        cli["architecture"]["64bit"],
        json!({
            "url": [
                format!("{base}open-pact-client-x86_64-pc-windows-msvc.exe"),
                format!("{base}open-pact-client-job-x86_64-pc-windows-msvc.exe#/open-pact-client-job.exe"),
            ],
            "hash": ["d".repeat(64), "1".repeat(64)],
        })
    );
    let update = &cli["autoupdate"];
    let urls = update["architecture"]["64bit"]["url"].as_array().unwrap();
    assert_eq!(urls.len(), 2);
    assert!(
        urls[1]
            .as_str()
            .unwrap()
            .ends_with("#/open-pact-client-job.exe")
    );
    assert_eq!(update["hash"].as_array().unwrap().len(), 2);
    has(
        update["hash"][1]["regex"].as_str().unwrap(),
        "open-pact-client-job-x86_64-pc-windows-msvc[.]exe",
    );
}

#[test]
fn test_a_release_without_the_job_program_checksum_is_refused() {
    let tmp = TempDir::new().unwrap();
    let error = generate_full(tmp.path(), &without(sums(), "client-job"), |_| {}).unwrap_err();
    has(
        &error.to_string(),
        "open-pact-client-job-x86_64-pc-windows-msvc.exe",
    );
}

#[test]
fn test_a_local_scoop_url_names_the_job_program_in_the_same_folder() {
    let tmp = TempDir::new().unwrap();
    let checksums = write_sums(tmp.path(), &sums());
    let mut args = base_args(VERSION, &checksums);
    args.scoop_only = true;
    args.scoop_dir = Some(tmp.path().join("bucket"));
    args.scoop_url =
        Some("http://127.0.0.1:8765/open-pact-client-x86_64-pc-windows-msvc.exe".to_string());
    run_generator(&args).unwrap();
    let cli = json_file(&tmp.path().join("bucket/open-pact.json"));
    assert_eq!(
        cli["architecture"]["64bit"]["url"][1],
        "http://127.0.0.1:8765/open-pact-client-job-x86_64-pc-windows-msvc.exe#/open-pact-client-job.exe"
    );
}

#[test]
fn test_the_desktop_flag_needs_the_windows_zip_checksum() {
    let tmp = TempDir::new().unwrap();
    let error = generate_full(tmp.path(), &without(sums(), "windows-x64"), |a| {
        a.desktop = true
    })
    .unwrap_err();
    has(
        &error.to_string(),
        "open-pact-desktop-1.2.3-windows-x64.zip",
    );
}

#[test]
fn test_extra_checksum_lines_do_not_break_the_cli_files() {
    let tmp = TempDir::new().unwrap();
    let bucket = generate_full(tmp.path(), &sums(), |_| {}).unwrap();
    assert!(bucket.join("open-pact.json").exists());
    assert!(tmp.path().join("Formula/open-pact.rb").exists());
}

#[test]
fn test_the_formula_refuses_intel_macs_after_its_url_and_hash() {
    let tmp = TempDir::new().unwrap();
    generate_full(tmp.path(), &sums(), |_| {}).unwrap();
    let formula = fs::read_to_string(tmp.path().join("Formula/open-pact.rb")).unwrap();
    has(&formula, "depends_on arch: :arm64");
    assert!(ix(&formula, "sha256 \"") < ix(&formula, "depends_on arch: :arm64"));
}

// ForkRepositoryTest: a fork's release workflow sets GITHUB_REPOSITORY, so every URL names the fork.

fn generate_for(repository: &str, dir: &Path) -> String {
    let checksums = write_sums(dir, &sums());
    let out = dir.join("out");
    let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["release-metadata", VERSION])
        .arg(&checksums)
        .arg("--homebrew-dir")
        .arg(out.join("Formula"))
        .arg("--scoop-dir")
        .arg(out.join("bucket"))
        .arg("--desktop")
        .env("GITHUB_REPOSITORY", repository)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    all_text(&out)
}

#[test]
fn test_a_fork_value_replaces_the_repository_in_every_url() {
    let tmp = TempDir::new().unwrap();
    let text = generate_for("contoso/open-pact", tmp.path());
    has(
        &text,
        "https://github.com/contoso/open-pact/releases/download/v1.2.3/",
    );
    lacks(&text, "gaboe/open-pact");
}

#[test]
fn test_without_the_variable_the_repository_is_this_one() {
    // The command reads GITHUB_REPOSITORY and falls back to this repository when it is unset.
    let tmp = TempDir::new().unwrap();
    let checksums = write_sums(tmp.path(), &sums());
    let out = tmp.path().join("out");
    let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["release-metadata", VERSION])
        .arg(&checksums)
        .arg("--homebrew-dir")
        .arg(out.join("Formula"))
        .arg("--scoop-dir")
        .arg(out.join("bucket"))
        .arg("--desktop")
        .env_remove("GITHUB_REPOSITORY")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = all_text(&out);
    has(
        &text,
        "https://github.com/gaboe/open-pact/releases/download/v1.2.3/",
    );
    lacks(&text, "contoso");
}

// WingetTest

static MSI_HASH: LazyLock<String> = LazyLock::new(|| "9".repeat(64));

fn winget_sums(dir: &Path) -> PathBuf {
    write_sums(
        dir,
        &[(
            "open-pact-client-x86_64-pc-windows-msvc.msi",
            MSI_HASH.clone(),
        )],
    )
}

fn upgrade_code() -> String {
    xtask::release_metadata::upgrade_code(&root()).unwrap()
}

fn file_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn test_stable_manifests_name_the_msi_hash_product_code_and_display_version() {
    let tmp = TempDir::new().unwrap();
    let sums = winget_sums(tmp.path());
    let winget = tmp.path().join("winget");
    let mut args = base_args(VERSION, &sums);
    args.winget_only = true;
    args.winget_dir = Some(winget.clone());
    run_generator(&args).unwrap();
    assert_eq!(
        file_names(&winget),
        [
            "gaboe.open-pact.installer.yaml",
            "gaboe.open-pact.locale.en-US.yaml",
            "gaboe.open-pact.yaml"
        ]
    );
    let installer = fs::read_to_string(winget.join("gaboe.open-pact.installer.yaml")).unwrap();
    let product_code = msi_product_code(&upgrade_code(), VERSION).unwrap();
    has(
        &installer,
        &format!(
            r#"InstallerUrl: "https://github.com/gaboe/open-pact/releases/download/v{VERSION}/open-pact-client-x86_64-pc-windows-msvc.msi""#
        ),
    );
    has(
        &installer,
        &format!(r#"InstallerSha256: "{}""#, MSI_HASH.as_str()),
    );
    has(&installer, &format!(r#"ProductCode: "{product_code}""#));
    has(&installer, &format!(r#"UpgradeCode: "{}""#, upgrade_code()));
    has(&installer, &format!(r#"DisplayVersion: "{VERSION}""#));
    has(&installer, "InstallerType: wix");
    has(&installer, "Scope: machine");
    has(&installer, "Architecture: x64");
    let version = fs::read_to_string(winget.join("gaboe.open-pact.yaml")).unwrap();
    has(&version, "PackageIdentifier: gaboe.open-pact\n");
    has(&version, &format!(r#"PackageVersion: "{VERSION}""#));
    has(&version, "winget-manifest.version.1.28.0.schema.json");
    has(&version, "ManifestVersion: 1.28.0");
    has(&installer, "winget-manifest.installer.1.28.0.schema.json");
    has(&installer, "ManifestVersion: 1.28.0");
    let locale = fs::read_to_string(winget.join("gaboe.open-pact.locale.en-US.yaml")).unwrap();
    has(&locale, "winget-manifest.defaultLocale.1.28.0.schema.json");
    has(&locale, "ManifestVersion: 1.28.0");
    has(
        &locale,
        "\nPrivacyUrl: https://github.com/gaboe/open-pact/blob/main/docs/privacy.md\n",
    );
    has(&locale, "proof of concept, not for production");
    // The URL above points at this file; a move or a delete must not leave it dead.
    assert!(root().join("docs/privacy.md").is_file());
}

#[test]
fn test_stable_winget_needs_the_msi_checksum() {
    let tmp = TempDir::new().unwrap();
    let sums = write_sums(
        tmp.path(),
        &[(
            "open-pact-client-x86_64-pc-windows-msvc.exe",
            "d".repeat(64),
        )],
    );
    let mut args = base_args(VERSION, &sums);
    args.winget_only = true;
    args.winget_dir = Some(tmp.path().join("w"));
    let error = run_generator(&args).unwrap_err();
    has(
        &error.to_string(),
        "open-pact-client-x86_64-pc-windows-msvc.msi",
    );
}

#[test]
fn test_winget_is_refused_for_a_prerelease_without_the_test_flag() {
    let tmp = TempDir::new().unwrap();
    let sums = winget_sums(tmp.path());
    let mut args = base_args("1.2.3-rc.1", &sums);
    args.winget_only = true;
    args.winget_dir = Some(tmp.path().join("w"));
    assert!(run_generator(&args).is_err());
    assert!(!tmp.path().join("w").exists());
}

#[test]
fn test_the_test_flag_writes_the_test_identifier_for_a_prerelease() {
    let tmp = TempDir::new().unwrap();
    let sums = winget_sums(tmp.path());
    let winget = tmp.path().join("winget");
    let mut args = base_args("1.2.3-rc.1", &sums);
    args.winget_only = true;
    args.winget_test = true;
    args.winget_dir = Some(winget.clone());
    run_generator(&args).unwrap();
    assert!(winget.join("gaboe.open-pact.test.installer.yaml").exists());
    let installer = fs::read_to_string(winget.join("gaboe.open-pact.test.installer.yaml")).unwrap();
    has(&installer, "PackageIdentifier: gaboe.open-pact.test\n");
    has(
        &installer,
        r#"InstallerUrl: "https://github.com/gaboe/open-pact/releases/download/v1.2.3-rc.1/open-pact-client-x86_64-pc-windows-msvc.msi""#,
    );
    has(&installer, r#"DisplayVersion: "1.2.3""#);
}

#[test]
fn test_the_test_flag_needs_a_winget_directory() {
    let tmp = TempDir::new().unwrap();
    let sums = winget_sums(tmp.path());
    let mut args = base_args("1.2.3-rc.1", &sums);
    args.winget_test = true;
    assert!(run_generator(&args).is_err());
}

#[test]
fn test_winget_only_writes_no_scoop_or_formula_files() {
    let tmp = TempDir::new().unwrap();
    let sums = winget_sums(tmp.path());
    let mut args = base_args(VERSION, &sums);
    args.winget_only = true;
    args.winget_dir = Some(tmp.path().join("w"));
    run_generator(&args).unwrap();
    assert!(!tmp.path().join("bucket").exists());
    assert!(!tmp.path().join("Formula").exists());
}

#[test]
fn test_the_full_run_adds_the_winget_files_beside_the_other_metadata() {
    let tmp = TempDir::new().unwrap();
    let mut all = sums();
    all.push((
        "open-pact-client-x86_64-pc-windows-msvc.msi",
        MSI_HASH.to_string(),
    ));
    let checksums = write_sums(tmp.path(), &all);
    let mut args = base_args(VERSION, &checksums);
    args.homebrew_dir = Some(tmp.path().join("Formula"));
    args.scoop_dir = Some(tmp.path().join("bucket"));
    args.desktop = true;
    args.winget_dir = Some(tmp.path().join("winget"));
    run_generator(&args).unwrap();
    assert!(tmp.path().join("Formula/open-pact.rb").exists());
    assert!(tmp.path().join("bucket/open-pact-desktop.json").exists());
    assert!(tmp.path().join("winget/gaboe.open-pact.yaml").exists());
}

// VersionGateTest

fn manifests(root: &Path, root_version: &str, desktop_version: &str) {
    fs::create_dir_all(root.join("desktop")).unwrap();
    for (path, version) in [
        ("Cargo.toml", root_version),
        ("desktop/Cargo.toml", desktop_version),
    ] {
        fs::write(
            root.join(path),
            format!("[workspace]\nmembers = []\n\n[workspace.package]\nversion = \"{version}\"\n"),
        )
        .unwrap();
    }
}

#[test]
fn test_matching_versions_pass() {
    let tmp = TempDir::new().unwrap();
    manifests(tmp.path(), "1.2.3", "1.2.3");
    assert_eq!(check("v1.2.3", tmp.path()).unwrap(), "1.2.3");
}

#[test]
fn test_a_prerelease_tag_needs_the_prerelease_version() {
    let tmp = TempDir::new().unwrap();
    manifests(tmp.path(), "1.2.3-rc.1", "1.2.3-rc.1");
    assert_eq!(check("v1.2.3-rc.1", tmp.path()).unwrap(), "1.2.3-rc.1");
    assert!(check("v1.2.3", tmp.path()).is_err());
}

#[test]
fn test_a_stale_desktop_version_fails_and_names_the_file() {
    let tmp = TempDir::new().unwrap();
    manifests(tmp.path(), "1.2.3", "0.1.0");
    has(
        &check("v1.2.3", tmp.path()).unwrap_err().to_string(),
        "desktop/Cargo.toml",
    );
}

#[test]
fn test_a_stale_root_version_fails() {
    let tmp = TempDir::new().unwrap();
    manifests(tmp.path(), "1.2.2", "1.2.3");
    has(
        &check("v1.2.3", tmp.path()).unwrap_err().to_string(),
        "Cargo.toml",
    );
}

#[test]
fn test_a_tag_without_v_fails() {
    let tmp = TempDir::new().unwrap();
    manifests(tmp.path(), "1.2.3", "1.2.3");
    assert!(check("1.2.3", tmp.path()).is_err());
}

#[test]
fn test_the_repository_versions_agree_with_each_other() {
    let root = root();
    let version = workspace_version(&root.join("Cargo.toml")).unwrap();
    assert_eq!(check(&format!("v{version}"), &root).unwrap(), version);
}

// MsiVersionTest

#[test]
fn test_the_product_version_is_the_release_version() {
    for (version, product) in [
        ("0.11.0", "0.11.0"),
        ("0.11.0-rc.2", "0.11.0"),
        ("0.0.2-rc.1", "0.0.2"),
        ("0.0.3", "0.0.3"),
    ] {
        assert_eq!(msi_version(version).unwrap(), product, "{version}");
    }
}

#[test]
fn test_an_rc_and_its_stable_release_get_distinct_product_codes() {
    let upgrade = "{E1B7C572-13D3-4628-AFF3-453C870603F6}";
    let codes: BTreeSet<String> = ["0.11.0-rc.1", "0.11.0-rc.2", "0.11.0"]
        .iter()
        .map(|v| msi_product_code(upgrade, v).unwrap())
        .collect();
    assert_eq!(codes.len(), 3);
}

#[test]
fn test_the_largest_values_are_accepted() {
    assert_eq!(msi_version("255.255.65535").unwrap(), "255.255.65535");
}

#[test]
fn test_values_outside_the_scheme_are_refused() {
    for version in [
        "256.0.0",
        "0.256.0",
        "0.0.65536",
        "0.0.0-rc.0",
        "0.0.1-beta.1",
        "1.2",
        "01.2.3",
        "1.2.3-rc.01",
    ] {
        assert!(msi_version(version).is_err(), "{version}");
    }
}

// ReleaseOrderTest

#[test]
fn test_a_stable_release_ranks_above_every_rc_of_its_version() {
    assert_eq!(release_order("0.11.0").unwrap(), 99);
    assert_eq!(release_order("0.11.0-rc.1").unwrap(), 1);
    assert_eq!(release_order("0.11.0-rc.2").unwrap(), 2);
    assert_eq!(release_order("0.11.0-rc.98").unwrap(), 98);
    let mut orders: Vec<u32> = [1, 2, 10, 98]
        .iter()
        .map(|n| release_order(&format!("0.11.0-rc.{n}")).unwrap())
        .collect();
    orders.push(release_order("0.11.0").unwrap());
    let mut sorted = orders.clone();
    sorted.sort();
    assert_eq!(orders, sorted);
}

#[test]
fn test_an_rc_number_above_the_limit_is_refused() {
    for version in ["0.11.0-rc.99", "0.11.0-rc.100"] {
        assert!(release_order(version).is_err(), "{version}");
    }
}

#[test]
fn test_a_version_outside_the_scheme_has_no_order() {
    assert!(release_order("0.11.0-beta.1").is_err());
}

// MsiProductCodeTest

const UPGRADE: &str = "{E1B7C572-13D3-4628-AFF3-453C870603F6}";

/// {XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX} in upper-case hex; strict also wants UUID version 5 and
/// variant 8 to B.
fn is_guid(text: &str, strict: bool) -> bool {
    let Some(inner) = text.strip_prefix('{').and_then(|t| t.strip_suffix('}')) else {
        return false;
    };
    let parts: Vec<&str> = inner.split('-').collect();
    let lengths = [8, 4, 4, 4, 12];
    parts.len() == 5
        && parts
            .iter()
            .zip(lengths)
            .all(|(p, n)| p.len() == n && p.bytes().all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'F')))
        && (!strict || (parts[2].starts_with('5') && parts[3].starts_with(['8', '9', 'A', 'B'])))
}

#[test]
fn test_the_product_code_follows_the_version() {
    let code = msi_product_code(UPGRADE, "0.9.0").unwrap();
    assert_eq!(code, msi_product_code(UPGRADE, "0.9.0").unwrap());
    assert_ne!(code, msi_product_code(UPGRADE, "0.9.0-rc.1").unwrap());
    assert!(is_guid(&code, true), "{code}");
}

#[test]
fn test_the_command_prints_the_product_version_and_code() {
    let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["release-version", "--msi", "0.9.0-rc.1", UPGRADE])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert!(output.status.success());
    let out = String::from_utf8(output.stdout).unwrap();
    let words: Vec<&str> = out.split_whitespace().collect();
    let [version, code, order] = words[..] else {
        panic!("{out}")
    };
    assert_eq!(version, "0.9.0");
    assert_eq!(code, msi_product_code(UPGRADE, "0.9.0-rc.1").unwrap());
    assert_eq!(order, "1");
}

// TagSchemeTest

#[test]
fn test_a_tag_the_msi_scheme_cannot_order_fails_before_any_build() {
    let tmp = TempDir::new().unwrap();
    manifests(tmp.path(), "1.2.3-beta.1", "1.2.3-beta.1");
    assert!(check("v1.2.3-beta.1", tmp.path()).is_err());
}

// WixSourceTest: a small tree of the XML elements, by local name.

struct Node {
    tag: String,
    attrs: Vec<(String, String)>,
    children: Vec<Node>,
    text: String,
    /// The default namespace in force at this element.
    ns: String,
}

impl Node {
    fn get(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    fn find(&self, tag: &str) -> Option<&Node> {
        self.children.iter().find(|c| c.tag == tag)
    }

    fn findall<'a>(&'a self, tag: &str) -> Vec<&'a Node> {
        self.children.iter().filter(|c| c.tag == tag).collect()
    }

    /// Every element at or below this one, with its parent.
    fn iter<'a>(&'a self, out: &mut Vec<(Option<&'a Node>, &'a Node)>, parent: Option<&'a Node>) {
        out.push((parent, self));
        for child in &self.children {
            child.iter(out, Some(self));
        }
    }

    fn all(&self, tag: &str) -> Vec<&Node> {
        let mut out = Vec::new();
        self.iter(&mut out, None);
        out.into_iter()
            .filter(|(_, n)| n.tag == tag)
            .map(|(_, n)| n)
            .collect()
    }
}

fn parse_xml(text: &str) -> Node {
    use quick_xml::events::Event;
    let mut reader = quick_xml::Reader::from_str(text);
    let mut stack: Vec<Node> = vec![Node {
        tag: String::new(),
        attrs: vec![],
        children: vec![],
        text: String::new(),
        ns: String::new(),
    }];
    // An unprefixed element outside the WiX namespace gets its namespace in its tag, so a lookup
    // by a WiX name does not find it, as ElementTree does not.
    let open = |e: &quick_xml::events::BytesStart, parent_ns: &str| {
        let attrs: Vec<(String, String)> = e
            .attributes()
            .map(|a| {
                let a = a.unwrap();
                (
                    a.key.as_ref().to_string(),
                    a.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                        .unwrap()
                        .into_owned(),
                )
            })
            .collect();
        let ns = attrs
            .iter()
            .find(|(k, _)| k == "xmlns")
            .map_or(parent_ns, |(_, v)| v.as_str())
            .to_string();
        let local = String::from_utf8_lossy(e.local_name().as_ref().as_bytes()).into_owned();
        let prefixed = e.name().as_ref().as_bytes().contains(&b':');
        let tag = if prefixed || ns == WIX_NAMESPACE {
            local
        } else {
            format!("{{{ns}}}{local}")
        };
        Node {
            tag,
            attrs,
            children: vec![],
            text: String::new(),
            ns,
        }
    };
    loop {
        match reader.read_event().unwrap() {
            Event::Start(e) => {
                let node = open(&e, &stack.last().unwrap().ns);
                stack.push(node);
            }
            Event::Empty(e) => {
                let node = open(&e, &stack.last().unwrap().ns);
                stack.last_mut().unwrap().children.push(node);
            }
            Event::End(_) => {
                let node = stack.pop().unwrap();
                stack.last_mut().unwrap().children.push(node);
            }
            Event::Text(t) => stack.last_mut().unwrap().text.push_str(t.as_ref()),
            Event::Eof => break,
            _ => {}
        }
    }
    let mut roots = stack.pop().unwrap().children;
    assert_eq!(roots.len(), 1, "an XML document has one root element");
    roots.pop().unwrap()
}

const WIX_NAMESPACE: &str = "http://wixtoolset.org/schemas/v4/wxs";

fn wix(relative: &str) -> Node {
    let node = parse_xml(&read(relative));
    assert_eq!(node.get("xmlns"), Some(WIX_NAMESPACE));
    node
}

#[test]
fn test_both_sources_are_well_formed_and_share_one_upgrade_code() {
    let mut codes = BTreeSet::new();
    for path in [
        "packaging/windows/open-pact-client.wxs",
        "packaging/windows/tests/fail-late.wxs",
    ] {
        let root = wix(path);
        codes.insert(
            root.find("Package")
                .unwrap()
                .get("UpgradeCode")
                .unwrap()
                .to_string(),
        );
    }
    assert_eq!(codes.len(), 1);
    assert!(is_guid(codes.iter().next().unwrap(), false));
}

#[test]
fn test_the_release_source_has_the_client_the_job_program_and_the_app() {
    let text = read("packaging/windows/open-pact-client.wxs");
    assert_eq!(text.matches("<File ").count(), 3);
    has(&text, r#"Name="open-pact-client-job.exe""#);
    assert_eq!(text.matches("<Shortcut ").count(), 1);
    has(&text, r#"Advertise="no""#);
    has(&text, r#"Name="open-pact-client.exe""#);
    has(&text, r#"Name="open-pact.exe""#);
    has(&text, "ARPPRODUCTICON");
    has(&text, r#"Name="PATH""#);
}

#[test]
fn test_the_release_source_launches_the_app_unelevated_after_a_full_ui_install_only() {
    let package = wix("packaging/windows/open-pact-client.wxs");
    let action = package
        .all("CustomAction")
        .into_iter()
        .find(|a| a.get("Id") == Some("LaunchApp"))
        .unwrap();
    assert_eq!(action.get("DllEntry"), Some("WixUnelevatedShellExec"));
    assert_eq!(action.get("BinaryRef"), Some("Wix4UtilCA_X64"));
    assert_eq!(action.get("Execute"), Some("immediate"));
    assert_eq!(action.get("Return"), Some("ignore"));
    let target = package
        .all("Property")
        .into_iter()
        .find(|p| p.get("Id") == Some("WixUnelevatedShellExecTarget"))
        .unwrap();
    assert_eq!(target.get("Value"), Some("[#AppExe]"));
    let mut pairs = Vec::new();
    package.iter(&mut pairs, None);
    let scheduled: Vec<_> = pairs
        .iter()
        .filter(|(_, n)| n.tag == "Custom" && n.get("Action") == Some("LaunchApp"))
        .collect();
    assert_eq!(scheduled.len(), 1);
    let (parent, custom) = scheduled[0];
    assert_eq!(parent.unwrap().tag, "InstallExecuteSequence");
    let names: BTreeSet<&str> = custom.attrs.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(names, BTreeSet::from(["Action", "After", "Condition"]));
    assert_eq!(custom.get("After"), Some("InstallFinalize"));
    assert_eq!(
        custom.get("Condition"),
        Some("UILevel = 5 AND NOT Installed AND NOT REMOVE")
    );
    assert!(custom.text.trim().is_empty());
}

#[test]
fn test_the_release_source_registers_the_link_in_hklm_from_the_app_component() {
    let package = wix("packaging/windows/open-pact-client.wxs");
    let component = package
        .all("Component")
        .into_iter()
        .find(|c| c.get("Id") == Some("App"))
        .unwrap();
    let key = component.find("RegistryKey").unwrap();
    assert_eq!(
        (key.get("Root"), key.get("Key")),
        (Some("HKLM"), Some(r"Software\Classes\open-pact"))
    );
    let values: Vec<(Option<&str>, Option<&str>)> = key
        .findall("RegistryValue")
        .iter()
        .map(|v| (v.get("Name"), v.get("Value")))
        .collect();
    // {None: "URL:open-pact", "URL Protocol": ""}
    assert_eq!(values.len(), 2);
    assert!(values.contains(&(None, Some("URL:open-pact"))));
    assert!(values.contains(&(Some("URL Protocol"), Some(""))));
    let command = key.find("RegistryKey").unwrap();
    assert_eq!(command.get("Key"), Some(r"shell\open\command"));
    let commands: Vec<Option<&str>> = command
        .findall("RegistryValue")
        .iter()
        .map(|v| v.get("Value"))
        .collect();
    assert_eq!(commands, [Some(r#""[#AppExe]" "%1""#)]);
}

#[test]
fn test_the_release_source_refuses_a_lower_release_of_the_installed_version() {
    let text = read("packaging/windows/open-pact-client.wxs");
    has(
        &text,
        r#"Name="ReleaseOrder" Type="raw" Bitness="always64""#,
    );
    has(
        &text,
        r#"Name="ProductVersion" Type="raw" Bitness="always64""#,
    );
    // <Launch Condition='...'\s+Message="...">
    let at = ix(&text, "<Launch Condition='");
    let rest = &text[at + "<Launch Condition='".len()..];
    let (condition, rest) = rest.split_once('\'').expect("the launch condition ends");
    let after = rest.trim_start();
    assert!(
        rest.len() > after.len(),
        "the launch condition has a message"
    );
    let message = after
        .strip_prefix("Message=\"")
        .expect("the launch condition has a message");
    let (message, _) = message.split_once('"').unwrap();
    assert_eq!(
        condition,
        concat!(
            "Installed OR REMOVE OR NOT INSTALLEDRELEASEORDER",
            " OR INSTALLEDPRODUCTVERSION &lt;&gt; \"$(var.ProductVersion)\"",
            " OR INSTALLEDRELEASEORDER &lt;= $(var.ReleaseOrder)"
        )
    );
    assert_eq!(
        message,
        "A newer build of this open-pact version is already installed."
    );
    let package = parse_xml(&text);
    let component = package
        .all("Component")
        .into_iter()
        .find(|c| c.get("Id") == Some("InstallRecord"))
        .unwrap();
    let value = |name: &str| {
        let v = component
            .findall("RegistryValue")
            .into_iter()
            .find(|v| v.get("Name") == Some(name))
            .unwrap();
        (
            v.get("Root").unwrap(),
            v.get("Type").unwrap(),
            v.get("Value").unwrap(),
        )
    };
    assert_eq!(
        value("ReleaseOrder"),
        ("HKLM", "string", "$(var.ReleaseOrder)")
    );
    assert_eq!(
        value("ProductVersion"),
        ("HKLM", "string", "$(var.ProductVersion)")
    );
}

#[test]
fn test_the_fail_late_fixture_is_the_release_source_plus_its_failing_action() {
    let release_text = read("packaging/windows/open-pact-client.wxs");
    let fixture_text = read("packaging/windows/tests/fail-late.wxs");
    let release: Vec<&str> = release_text.lines().collect();
    let fixture: Vec<&str> = fixture_text.lines().collect();
    assert!(release.iter().all(|l| fixture.contains(l)));
    let added: Vec<&str> = fixture
        .iter()
        .copied()
        .filter(|l| !release.contains(l))
        .collect();
    assert!(added.iter().any(|l| l.contains(r#"Id="FailLate""#)));
    assert!(added.iter().all(|l| {
        let l = l.trim();
        l.starts_with('<')
            || l.starts_with("Execute")
            || l.starts_with("Impersonate")
            || l.is_empty()
    }));
}

// InstallDesktopScriptTest: no PowerShell runs here; the checks read the text of the script.

fn msi_branch() -> &'static str {
    let script = SCRIPT.as_str();
    let start = ix(script, "if ($viaMsi) {\n    #");
    &script[start..ixf(script, "    return\n  }", start)]
}

fn registered_msi_check(script: &str) -> &str {
    let start = ix(script, "function Test-RegisteredMsiFolder");
    &script[start..ixf(script, "# What the app is:", start)]
}

#[test]
fn test_the_release_msi_update_checks_its_download_and_runs_elevated() {
    let script = SCRIPT.as_str();
    let branch = msi_branch();
    // The install kind comes only from the app, which reads the registry of Windows Installer: a
    // folder under Program Files decides nothing.
    lacks(script, "$env:ProgramFiles");
    lacks(script, "Test-UnderFolder");
    // The default folder of the MSI is read only inside the registry check.
    assert_eq!(script.matches("$env:ProgramW6432").count(), 2);
    has(registered_msi_check(script), "$env:ProgramW6432");
    has(script, &format!("$msiName = '{MSI_FILE}'"));
    has(branch, "$startInfo.Verb = 'runas'");
    has(branch, "/qn /norestart");
    has(branch, "msiexec.exe");
}

#[test]
fn test_the_app_names_its_install_kind_and_the_folder_decides_only_without_it() {
    let script = SCRIPT.as_str();
    has(script, "$env:OPEN_PACT_INSTALL_KIND");
    has(script, "@('msi', 'msi-machine', 'zip') -notcontains $kind");
    // A kind that the app gave wins: a zip under Program Files stays a zip, and an app in Scoop
    // can ask for the MSI of the whole computer.
    let decision = span(script, "$kind = $env:OPEN_PACT_INSTALL_KIND", "$viaMsi = ");
    has(decision, "} else {");
    has(
        &decision[ix(decision, "} else {")..],
        "{ 'msi' } else { 'zip' }",
    );
    has(script, "$viaMsi = $kind -ne 'zip'");
    has(script, "$forComputer = $kind -eq 'msi-machine'");
    // The MSI of the whole computer says so, and does not talk about closing the running app.
    let branch = msi_branch();
    has(branch, "if ($forComputer) {");
    has(branch, "Installed for the whole computer.");
}

/// An app of v0.10.2 sets OPEN_PACT_INSTALL_DIR and no kind: the MSI folder in the registry decides.
fn check_old_msi_app_is_detected(script: &str) {
    let function = registered_msi_check(script);
    has(function, r"SOFTWARE\open-pact\open-pact-client");
    has(function, "'InstallLocation'");
    has(
        function,
        r"SOFTWARE\Classes\Installer\UpgradeCodes\' + $msiPackedUpgradeCode",
    );
    has(script, "'275C7B1E3D318264FA3F54C37860306F'");
    has(function, "Join-Path $env:ProgramW6432 'open-pact-client'");
    // The default folder is a candidate whenever the product is registered.
    has(
        function,
        "if ($installed -and $env:ProgramW6432) { $candidates.Add(",
    );
    // Case and a trailing backslash do not matter: -eq and -ieq both compare without case, and
    // -ceq would not.
    has(function, r"$folder.TrimEnd('\')");
    assert!(
        function.contains(r"$candidate.TrimEnd('\') -ieq $want")
            || function.contains(r"$candidate.TrimEnd('\') -eq $want"),
        "{function}"
    );
    // A failed read of the registry says no, never an error.
    has(function, "} catch { }\n  return $false");
    // The detection decides the kind only when the app named none, and only to msi.
    let decision = span(script, "$kind = $env:OPEN_PACT_INSTALL_KIND", "$viaMsi = ");
    has(
        decision,
        "$kind = if (Test-RegisteredMsiFolder $env:OPEN_PACT_INSTALL_DIR) { 'msi' } else { 'zip' }",
    );
    assert!(ix(decision, "} else {") < ix(decision, "Test-RegisteredMsiFolder"));
}

#[test]
fn test_an_old_msi_app_that_names_only_its_folder_takes_the_msi_path() {
    let script = SCRIPT.as_str();
    check_old_msi_app_is_detected(script);
    // The check fails when the detection is removed or weakened.
    let removed = mutate(
        script,
        "$kind = if (Test-RegisteredMsiFolder $env:OPEN_PACT_INSTALL_DIR) { 'msi' } else { 'zip' }",
        "$kind = 'zip'",
    );
    assert!(panics(|| check_old_msi_app_is_detected(&removed)));
    let no_registry = script.replace("'275C7B1E3D318264FA3F54C37860306F'", "'0'");
    assert!(panics(|| check_old_msi_app_is_detected(&no_registry)));
    // -eq on strings ignores case like -ieq: it is no defect. -ceq is one.
    check_old_msi_app_is_detected(&script.replace("-ieq $want", "-eq $want"));
    let case_sensitive = script.replace("-ieq $want", "-ceq $want");
    assert_ne!(case_sensitive, script);
    assert!(panics(|| check_old_msi_app_is_detected(&case_sensitive)));
    // The default folder of an older MSI is never switched off.
    let no_default = script.replace(
        "if ($installed -and $env:ProgramW6432)",
        "if ($false -and $env:ProgramW6432)",
    );
    assert_ne!(no_default, script);
    assert!(panics(|| check_old_msi_app_is_detected(&no_default)));
}

#[test]
fn test_the_msi_branch_never_copies_into_program_files_or_stops_the_app() {
    let branch = msi_branch();
    for forbidden in [
        "Stop-Process",
        "Copy-Item -LiteralPath $_.FullName",
        "Start-Process -FilePath (Join-Path $dir",
    ] {
        lacks(branch, forbidden);
    }
    // Windows Installer closes the app through Restart Manager and opens it again.
    lacks(branch, "open-pact.exe");
}

#[test]
fn test_only_the_zip_branch_reads_the_default_folder_from_localappdata() {
    let script = SCRIPT.as_str();
    // The computer-wide MSI call runs without LOCALAPPDATA and without OPEN_PACT_INSTALL_DIR: a
    // Join-Path on the empty variable stops the script before the MSI.
    let default = "Join-Path $env:LOCALAPPDATA 'open-pact-desktop'";
    assert_eq!(script.matches(default).count(), 1);
    assert_eq!(script.matches("$dir = ").count(), 1);
    let at = ix(script, default);
    assert!(at > ix(script, "Expand-Archive"));
    assert!(at > ix(script, "if ($viaMsi) {"));
    lacks(msi_branch(), default);
    // Before the install kind is chosen, nothing reads the variable without a guard.
    let before = &script[..ix(script, "$kind = $env:OPEN_PACT_INSTALL_KIND")];
    let code: Vec<&str> = before
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect();
    lacks(&code.join("\n"), "LOCALAPPDATA");
}

#[test]
fn test_the_msi_and_the_zip_pass_the_same_checksum_check() {
    let script = SCRIPT.as_str();
    assert_eq!(script.matches("function Get-VerifiedAsset").count(), 1);
    assert_eq!(script.matches("Get-VerifiedAsset $asset").count(), 1);
    assert_eq!(
        script
            .matches("Get-FileHash -Algorithm SHA256 -Path")
            .count(),
        1
    );
    // The checked copy sits where the user can write: the elevated step copies it into an
    // administrator-only folder and checks it again before msiexec runs.
    let branch = msi_branch();
    has(branch, "SetAccessRuleProtection");
    assert!(ix(branch, "Get-FileHash -LiteralPath $msi") < ix(branch, "msiexec.exe"));
    has(branch, "$code = 4000");
}

#[test]
fn test_a_cancelled_prompt_and_a_cancelled_install_stop_the_update() {
    let branch = msi_branch();
    // Process.Start keeps the Win32 error of a cancelled prompt; error 1223 is the cancelled prompt.
    lacks(branch, "Start-Process -FilePath $powershell");
    has(branch, "[Diagnostics.Process]::Start($startInfo)");
    has(branch, "$startInfo.Verb = 'runas'");
    has(branch, "$startInfo.UseShellExecute = $true");
    has(branch, "$reason -isnot [ComponentModel.Win32Exception]");
    has(
        branch,
        "$reason.NativeErrorCode -eq 1223) { $cause = 'uac-cancelled'; Fail 'the update was cancelled",
    );
    // Any other start failure is a failure with its own words, never a cancelled prompt.
    has(branch, r#"Fail "the administrator process did not start:"#);
    has(branch, "1602 { Fail 'the update was cancelled.' }");
    has(branch, "3010 {");
    // The app words the cancelled prompt itself: the outcome carries a code next to the text.
    has(&SCRIPT, "cause = $cause");
}

#[test]
fn test_the_elevated_script_checks_the_work_folder_before_it_writes_or_runs_anything() {
    let branch = msi_branch();
    let made = ix(
        branch,
        "$made = [IO.Directory]::CreateDirectory($folder, $security)",
    );
    let check = ixf(branch, "Test-ProtectedFolder $made.FullName", made);
    let copy = ixf(branch, "Copy-Item -LiteralPath $source", made);
    let msiexec = ixf(branch, "Start-Process -FilePath $msiexec", made);
    assert!(made < check);
    assert!(check < copy);
    assert!(check < msiexec);
    // A folder that fails the check stops the install with its own code and message.
    has(branch, "{ $code = 4001 }");
    has(
        branch,
        "4001 { Fail 'the work folder of the installer is not protected",
    );
    // The check: a real folder (no link), an administrator as owner, and no other account that
    // can write, delete or change the rights.
    let start = ix(branch, "function Test-ProtectedFolder");
    let body = &branch[start..ixf(branch, "$code = 1", start)];
    has(body, "Test-AdminItem $path");
    has(body, "PSIsContainer");
    for right in [
        "WriteData",
        "AppendData",
        "Delete",
        "DeleteSubdirectoriesAndFiles",
        "ChangePermissions",
        "TakeOwnership",
    ] {
        has(body, right);
    }
    has(body, "(Get-Acl -LiteralPath $path).Access");
    has(body, "$admin -notcontains $who");
    // A folder that failed the check is not deleted: only a trusted one is cleaned up.
    let cleanup = &branch[ix(branch, "if ($trusted) {")..];
    assert!(
        ix(cleanup, "if ($trusted) {")
            < ix(cleanup, "Remove-Item -LiteralPath $folder -Recurse -Force")
    );
}

const QUOTES: [char; 5] = ['\'', '\u{2018}', '\u{2019}', '\u{201a}', '\u{201b}'];

/// ConvertTo-PsLiteral as the script writes it: the pattern is read from the script.
fn literal(text: &str) -> String {
    let marker = "[regex]::Replace($text, \"";
    let rest = &SCRIPT[ix(&SCRIPT, marker) + marker.len()..];
    let (class, after) = rest
        .split_once('"')
        .expect("the quoting function is missing");
    assert!(
        after.starts_with(", '$0$0')"),
        "the quoting function is missing"
    );
    let inner = class
        .strip_prefix('[')
        .and_then(|c| c.strip_suffix(']'))
        .expect("the quoting function is missing");
    let escape = r"\u";
    let mut chars = Vec::new();
    let mut rest = inner;
    while let Some(c) = rest.chars().next() {
        if let Some(hex) = rest.strip_prefix(escape) {
            chars.push(char::from_u32(u32::from_str_radix(&hex[..4], 16).unwrap()).unwrap());
            rest = &hex[4..];
        } else {
            chars.push(c);
            rest = &rest[c.len_utf8()..];
        }
    }
    let doubled: String = text
        .chars()
        .flat_map(|c| {
            if chars.contains(&c) {
                vec![c, c]
            } else {
                vec![c]
            }
        })
        .collect();
    format!("'{doubled}'")
}

/// Reads one PowerShell single-quoted string: two quotes in a row are one, one alone ends it.
fn read_literal(text: &str) -> (String, String) {
    let chars: Vec<char> = text.chars().collect();
    assert!(QUOTES.contains(&chars[0]), "{text}");
    let (mut out, mut at) = (String::new(), 1);
    while at < chars.len() {
        let letter = chars[at];
        if QUOTES.contains(&letter) {
            if at + 1 < chars.len() && QUOTES.contains(&chars[at + 1]) {
                out.push(letter);
                at += 2;
                continue;
            }
            return (out, chars[at + 1..].iter().collect());
        }
        out.push(letter);
        at += 1;
    }
    panic!("the literal does not end: {text}")
}

#[test]
fn test_every_text_in_the_administrator_script_goes_through_one_quoting_function() {
    let script = SCRIPT.as_str();
    assert_eq!(script.matches("function ConvertTo-PsLiteral").count(), 1);
    let branch = msi_branch();
    for name in ["SOURCE", "HASH", "NAME", "ATTEMPT"] {
        has(branch, &format!("@{name}@"));
        has(branch, &format!("{name} = (ConvertTo-PsLiteral "));
    }
    lacks(branch, ".Replace('@");
    // No other quoting of a path, and the script goes to PowerShell with -EncodedCommand.
    lacks(script, r#".Replace("'", "''")"#);
    has(branch, "'-NoProfile -EncodedCommand ' + $encoded");
    lacks(branch, "'-Command'");
    // The function holds each quote character as an escape (a script without a byte order mark
    // is read in the code page of the computer), and the pattern covers all five.
    assert!(script.is_ascii());
    for escape in [r"\u2018", r"\u2019", r"\u201A", r"\u201B"] {
        has(script, escape);
    }
    let nasty = "C:\\Users\\O'a\u{2018}b\u{2019}c\u{201a}d\u{201b}e;f$g (x)\\open-pact.msi";
    assert_eq!(
        read_literal(&literal(nasty)),
        (nasty.to_string(), String::new())
    );
    // Followed by more script text, a quote at the end of the path stays data.
    assert_eq!(
        read_literal(&(literal("end'") + "\n$want = 1")),
        ("end'".to_string(), "\n$want = 1".to_string())
    );
}

#[test]
fn test_the_markers_are_replaced_in_one_pass_so_a_path_with_a_marker_stays_a_path() {
    let branch = msi_branch();
    // The template is filled by one regex pass: '@(NAME|NAME)@' then the evaluator.
    let marker = "[regex]::Replace($inner, '@(";
    let rest = &branch[ix(branch, marker) + marker.len()..];
    let (alternatives, after) = rest
        .split_once(")@'")
        .expect("the template is filled by one regex pass");
    assert!(
        after.starts_with(", [Text.RegularExpressions.MatchEvaluator]"),
        "the template is filled by one regex pass"
    );
    assert!(
        alternatives
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b == b'|')
    );
    let names: Vec<&str> = alternatives.split('|').collect();
    // Run the same pass on the template text with a temp path that holds a marker.
    let start = ix(branch, "$inner = @'") + "$inner = @'".len();
    let template = &branch[start..ix(branch, "\n'@")];
    let path = "C:\\Temp\\@HASH@\\open-pact-client-x86_64-pc-windows-msvc.msi";
    let value = |name: &str| match name {
        "SOURCE" => literal(path),
        "HASH" => literal("abc123"),
        "NAME" => literal("open-pact-client-x86_64-pc-windows-msvc.msi"),
        "ATTEMPT" => literal(&"0".repeat(32)),
        other => panic!("{other}"),
    };
    let (mut filled, mut at) = (String::new(), 0);
    'scan: while at < template.len() {
        for name in &names {
            let token = format!("@{name}@");
            if template[at..].starts_with(&token) {
                filled.push_str(&value(name));
                at += token.len();
                continue 'scan;
            }
        }
        let c = template[at..].chars().next().unwrap();
        filled.push(c);
        at += c.len_utf8();
    }
    has(&filled, &format!("$source = {}", literal(path)));
    has(&filled, "$want = 'abc123'");
    // The path kept its own marker: it was not replaced by the hash.
    lacks(&filled, r"C:\Temp\'abc123'");
}

#[test]
fn test_the_state_file_write_is_guarded_like_the_read_and_runs_under_a_named_mutex() {
    let branch = msi_branch();
    // No plain write over a path that nobody checked.
    lacks(branch, "WriteAllText($stateFile");
    has(branch, "[IO.FileMode]::CreateNew");
    // The read, the delete and the write of the state file take turns under one named mutex.
    has(
        branch,
        r"New-Object Threading.Mutex($false, 'Global\open-pact-msi-state')",
    );
    has(branch, "$mutex.WaitOne()");
    has(branch, "$mutex.ReleaseMutex()");
    let wait = ix(branch, "$mutex.WaitOne()");
    let read = ix(branch, "Get-Content -LiteralPath $stateFile");
    let write = ix(branch, "[IO.FileMode]::CreateNew");
    let release = ix(branch, "$mutex.ReleaseMutex()");
    assert!(wait < read);
    assert!(read < write);
    assert!(write < release);
    // A path that no administrator owns is cleared first (a link goes by its entry), or the write
    // is skipped and the note says why.
    let guard = &branch[ix(branch, "$existing = Get-Item -LiteralPath $stateFile")..write];
    has(guard, "-not (Test-AdminItem $stateFile)");
    has(guard, "Remove-Item -LiteralPath $stateFile -Force");
    lacks(guard, "-Recurse");
    has(guard, "The state file was skipped");
    has(branch, "state-note.log");
}

#[test]
fn test_the_outcome_names_the_kind_of_install() {
    has(&SCRIPT, "kind = $kind");
    has(&update_rs(), r#""msi-machine""#);
}

#[test]
fn test_only_msiexec_is_waited_for_and_only_listed_finished_folders_go() {
    let branch = msi_branch();
    lacks(branch, " -Wait");
    assert_eq!(branch.matches(".WaitForExit()").count(), 2);
    // Each attempt has its own folder and its own log, named by a random id that the script of
    // the user passes in and the administrator script checks.
    has(branch, "$attempt = @ATTEMPT@");
    has(branch, "-notmatch '^[0-9a-f]{32}$') { exit 1 }");
    has(branch, "Join-Path $data ($prefix + $attempt)");
    has(branch, "'open-pact-install-failed-' + $attempt + '.log'");
    lacks(&SCRIPT, "open-pact-install-failed.log");
    // A good install deletes only the folders that the state file of an administrator lists as
    // finished, never a folder that only has a name of the same shape.
    lacks(branch, "-Filter 'open-pact-install-*'");
    has(branch, "open-pact-install-state.json");
    has(branch, "if (Test-AdminItem $stateFile)");
    has(branch, "-notmatch '^open-pact-install-[0-9a-f]{32}$'");
    has(
        branch,
        "if (Test-AdminItem $path) { Remove-Item -LiteralPath $path",
    );
    has(branch, "finished = @($newest)");
    // A failed attempt deletes only its own folder.
    has(branch, "Remove-Item -LiteralPath $folder -Recurse -Force");
    // Only an item that administrators own, and no link, counts.
    has(branch, "ReparsePoint");
    has(branch, "$admin -contains $owner");
}

#[test]
fn test_the_message_names_the_log_only_when_the_attempt_left_one() {
    let branch = msi_branch();
    has(branch, "if (Test-Path -LiteralPath $failedLog)");
    has(branch, "Its log is $failedLog.");
    assert!(
        ix(branch, "if (Test-Path -LiteralPath $failedLog)") < ix(branch, "Its log is $failedLog.")
    );
}

/// The 3010 branch writes the marker, then sets the exit code 3010, and nothing resets it.
fn check_the_restart_branch_ends_with_its_code(script: &str) {
    let start = ix(script, "      3010 {");
    let branch = &script[start..ixf(script, "      1602 {", start)];
    assert_eq!(branch.matches("$exitCode").count(), 1, "{branch}");
    assert!(branch.contains("$exitCode = 3010"), "{branch}");
    assert!(
        ix(branch, "[void](Write-RestartPending)") < ix(branch, "$exitCode = 3010"),
        "{branch}"
    );
    assert!(
        branch.trim_end().ends_with("$exitCode = 3010\n      }"),
        "{branch}"
    );
    // Nothing after the switch resets the code either: between the end of the switch and the
    // return of the branch the code is set twice at most and never to 0.
    let switch = ix(script, "    switch ($install.ExitCode) {");
    let after = &script[switch..ixf(script, "    return\n  }", switch)];
    assert_eq!(after.matches("$exitCode").count(), 2, "{after}");
    assert!(!after.contains("$exitCode = 0"), "{after}");
}

#[test]
fn test_a_reset_of_the_restart_code_after_the_marker_is_caught() {
    let script = SCRIPT.as_str();
    check_the_restart_branch_ends_with_its_code(script);
    for defect in [
        "$exitCode = 3010\n        $exitCode = 0",
        "$exitCode = 3010\n        $exitCode = 4002",
    ] {
        let mutant = mutate(script, "$exitCode = 3010", defect);
        assert!(
            panics(|| check_the_restart_branch_ends_with_its_code(&mutant)),
            "{defect}"
        );
    }
    let after_the_switch = mutate(
        script,
        "    }\n    return\n  }",
        "    }\n    $exitCode = 0\n    return\n  }",
    );
    assert!(panics(|| check_the_restart_branch_ends_with_its_code(
        &after_the_switch
    )));
    let without = script.replacen("        $exitCode = 3010\n", "", 1);
    assert!(panics(|| check_the_restart_branch_ends_with_its_code(
        &without
    )));
}

#[test]
fn test_the_script_writes_how_it_ended_to_the_file_the_app_names() {
    let script = SCRIPT.as_str();
    let branch = msi_branch();
    // The app reads the same file, with the same three outcomes, as its own code.
    let runner = update_rs();
    has(&runner, r#""OPEN_PACT_UPDATE_OUTCOME""#);
    has(script, "$env:OPEN_PACT_UPDATE_OUTCOME");
    for outcome in ["updated", "failed"] {
        has(&runner, &format!(r#""{outcome}" =>"#));
        has(script, &format!("Write-Outcome '{outcome}'"));
    }
    // A restart is no outcome: it is the state in its own file, and the exit code says it too.
    lacks(&runner, r#""restart-windows" =>"#);
    lacks(script, "Write-Outcome 'restart-windows'");
    has(
        &runner,
        r#"const RESTART_ENV: &str = "OPEN_PACT_RESTART_PENDING";"#,
    );
    // The app names itself on every call, so the exit code reaches it without an outcome file.
    has(
        &runner,
        r#"const FROM_APP_ENV: &str = "OPEN_PACT_FROM_APP";"#,
    );
    has(script, "$env:OPEN_PACT_FROM_APP");
    has(branch, "3010 {");
    has(branch, "[void](Write-RestartPending)");
    check_the_restart_branch_ends_with_its_code(script);
    has(&runner, "EXIT_RESTART: i32 = 3010");
    has(&runner, "EXIT_NOT_RECORDED: i32 = 4002");
    assert_eq!(script.matches("$exitCode = 4002").count(), 3);
    has(
        script,
        "if (-not (Write-Outcome 'failed' $_.Exception.Message)) { $exitCode = 4002 }\n  throw",
    );
    has(
        script,
        "if ($exitCode -and ($env:OPEN_PACT_FROM_APP -or $env:OPEN_PACT_UPDATE_OUTCOME)) { exit $exitCode }",
    );
}

#[test]
fn test_the_restart_is_a_state_that_the_script_writes_to_its_own_file() {
    let script = SCRIPT.as_str();
    let start = ix(script, "function Write-RestartPending");
    let body = &script[start..ixf(script, "$exitCode = 0", start)];
    has(body, "$env:OPEN_PACT_RESTART_PENDING");
    has(body, "version = $outcomeVersion");
    has(body, "time = ");
    // No script reads, keeps or deletes a restart: the outcome writer holds no restart rule.
    let outcome = &script[ix(script, "function Write-Outcome")..start];
    lacks(outcome, "restart-windows");
    lacks(script, "LastBootUpTime");
}

fn check_the_atomic_writer(script: &str) {
    let start = ix(script, "function Write-Atomic");
    let body = &script[start..ixf(script, "# The result of this run", start)];
    // The writer never writes into the target itself: whole temp file first, in the same folder.
    assert!(!body.contains("WriteAllText($path"));
    let temp = ix(body, "$temp = ");
    let write = ix(body, "WriteAllText($temp");
    // The backup argument is [NullString]::Value: a plain $null is an empty string in Windows
    // PowerShell 5.1, and .NET rejects it as a path.
    let replace = ix(
        body,
        "[IO.File]::Replace($temp, $path, [NullString]::Value)",
    );
    let moved = ix(body, "[IO.File]::Move($temp, $path)");
    assert!(!body.contains("$path, $null)"));
    assert!(temp < write && write < replace && write < moved);
    assert!(body[temp..write].contains(".tmp"));
    // Replace onto a file that is there, Move onto none: the target is never deleted first, by
    // any call, and a busy file is retried 5 times, 200 ms apart.
    assert!(body.contains("if (Test-Path -LiteralPath $path)"));
    for delete in [
        "Move-Item",
        "Delete(",
        "Remove-Item -LiteralPath $path",
        "Remove-Item $path",
        "Remove-Item -Path $path",
        "Clear-Content",
    ] {
        assert!(!body.contains(delete), "{delete}");
    }
    // Every removal in the writer removes the temp file and nothing else.
    let removals: Vec<&str> = body.split("Remove-Item").skip(1).collect();
    assert!(
        !removals.is_empty()
            && removals
                .iter()
                .all(|part| part.starts_with(" -LiteralPath $temp"))
    );
    // The aliases of Remove-Item and of the other deleting commands count too.
    let bytes = body.as_bytes();
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    for at in 0..body.len() {
        if at > 0 && (word(bytes[at - 1]) || matches!(bytes[at - 1], b'$' | b'.' | b'-')) {
            continue;
        }
        for alias in ["ri", "rm", "rd", "del", "erase", "rmdir", "rni", "clc"] {
            let end = at + alias.len();
            if body[at..].starts_with(alias)
                && !bytes
                    .get(end)
                    .is_some_and(|&b| word(b) || b == b'.' || b == b'-')
            {
                assert!(body[end..].starts_with(" -LiteralPath $temp"), "{alias}");
            }
        }
    }
    assert!(body.contains("$attempt -le 5"));
    assert!(body.contains("Start-Sleep -Milliseconds 200"));
    // A final failure is logged, and the caller gets $false.
    assert!(body.contains("could not write"));
    assert!(body.contains("return $false"));
    assert!(script.contains("return (Write-Atomic $env:OPEN_PACT_UPDATE_OUTCOME $json)"));
}

#[test]
fn test_the_outcome_is_written_whole_to_a_temp_file_and_put_in_place_without_a_delete() {
    check_the_atomic_writer(&SCRIPT);
}

#[test]
fn test_a_writer_that_deletes_the_target_or_passes_a_plain_null_is_caught() {
    let script = SCRIPT.as_str();
    for (from, to) in [
        (
            "      for ($attempt = 1;",
            "      [IO.File]::Delete($path)\n      for ($attempt = 1;",
        ),
        (
            "[IO.File]::Replace($temp, $path, [NullString]::Value)",
            "[IO.File]::Replace($temp, $path, $null)",
        ),
        (
            "          if (Test-Path -LiteralPath $path) {",
            "          Remove-Item -LiteralPath $path -Force\n          if (Test-Path -LiteralPath $path) {",
        ),
        (
            "      for ($attempt = 1;",
            "      Clear-Content -LiteralPath $path\n      for ($attempt = 1;",
        ),
        (
            "          if (Test-Path -LiteralPath $path) {",
            "          ri -LiteralPath $path -Force\n          if (Test-Path -LiteralPath $path) {",
        ),
        (
            "          if (Test-Path -LiteralPath $path) {",
            "          del $path\n          if (Test-Path -LiteralPath $path) {",
        ),
    ] {
        let mutant = mutate(script, from, to);
        assert!(panics(|| check_the_atomic_writer(&mutant)), "{from}");
    }
}

fn check_the_release_lookup_writes_the_failed_outcome(script: &str) {
    // The lookup and the download sit in the same try as the install, so their failure is
    // recorded too.
    let try_start = ix(
        script,
        "New-Item -ItemType Directory -Path $work | Out-Null\ntry {",
    );
    let catch = ix(script, "} catch {\n  if (-not (Write-Outcome 'failed'");
    for needle in [
        "Invoke-RestMethod -Uri $api",
        "Get-VerifiedAsset $asset $zip",
        "the release has no desktop apps",
    ] {
        let position = ix(script, needle);
        assert!(try_start < position && position < catch, "{needle}");
    }
    // The lookup's own handler throws at once: any statement before the throw (a return, an
    // exit) would end the script without the failed outcome.
    let marker = "catch { Fail \"no such release";
    let from = match script.find(marker) {
        Some(at) => at,
        None => ixf(script, "catch {", ix(script, "Invoke-RestMethod -Uri $api")),
    };
    let handler = &script[from..];
    assert!(
        handler.starts_with("catch { Fail \"no such release on GitHub:"),
        "{}",
        &handler[..80.min(handler.len())]
    );
    // Every Fail of the script is the first statement of its block: nothing returns before it.
    for return_before_fail in [
        "return; Fail",
        "return\n  Fail",
        "exit; Fail",
        "return Fail",
    ] {
        assert!(!script.contains(return_before_fail), "{return_before_fail}");
    }
    // The outer handler records the failure before it throws again.
    let outer = &script[catch..];
    assert!(ix(outer, "Write-Outcome 'failed'") < ix(outer, "throw"));
}

/// Only an app that names itself (OPEN_PACT_FROM_APP) or an outcome file gets the exit code, so a
/// new app that has no place for an outcome file still gets 3010; the marker is written either way.
fn check_the_legacy_app_gets_exit_zero(script: &str) {
    let exits: Vec<&str> = script
        .lines()
        .filter(|l| l.contains("{ exit $exitCode }"))
        .map(str::trim)
        .collect();
    assert_eq!(
        exits,
        [
            "if ($exitCode -and ($env:OPEN_PACT_FROM_APP -or $env:OPEN_PACT_UPDATE_OUTCOME)) { exit $exitCode }"
        ]
    );
    assert!(script.contains("[void](Write-RestartPending)"));
}

#[test]
fn test_an_old_msi_app_gets_its_restart_by_marker_and_exit_code() {
    let script = SCRIPT.as_str();
    // An app of v0.10.2 passes no outcome file and no restart file: the restart that its MSI
    // asks for must still reach it and the next start.
    has(
        script,
        "$legacyMsiApp = $viaMsi -and -not $env:OPEN_PACT_INSTALL_KIND",
    );
    let start = ix(script, "function Write-RestartPending");
    let body = &script[start..ixf(script, "$exitCode = 0", start)];
    has(body, "elseif ($legacyMsiApp -and $env:LOCALAPPDATA)");
    has(body, "'restart-pending-client.json'");
    has(body, "'restart-pending-admin.json'");
    has(body, "Join-Path $env:LOCALAPPDATA 'open-pact'");
    // The file that the app names wins, and the default is read from the same place as the app.
    assert!(ix(body, "if ($env:OPEN_PACT_RESTART_PENDING)") < ix(body, "elseif ($legacyMsiApp"));
    has(&update_rs(), r#""restart-pending-{}.json""#);
    // The exit code reaches only an app that named itself or an outcome file: an old app reads 3010
    // as an error, so it gets the marker and the exit code 0. The one-line command of a user never
    // closes the window of its user either.
    check_the_legacy_app_gets_exit_zero(script);
    let canonical = "if ($exitCode -and ($env:OPEN_PACT_FROM_APP -or $env:OPEN_PACT_UPDATE_OUTCOME)) { exit $exitCode }";
    for mutant in [
        "if ($exitCode -and ($env:OPEN_PACT_FROM_APP -or $env:OPEN_PACT_UPDATE_OUTCOME -or $legacyMsiApp)) { exit $exitCode }",
        "if ($exitCode -and $env:OPEN_PACT_UPDATE_OUTCOME) { exit $exitCode }",
        "if ($exitCode) { exit $exitCode }",
    ] {
        let defect = mutate(script, canonical, mutant);
        assert!(
            panics(|| check_the_legacy_app_gets_exit_zero(&defect)),
            "{mutant}"
        );
    }
    assert!(ix(script, "$legacyMsiApp = ") < ix(script, "function Write-RestartPending"));
}

#[test]
fn test_the_restart_file_records_the_boot_counter_that_the_app_reads() {
    // The app compares the boot counter for equality, so the script writes it in the restart file
    // from the registry value that the app reads (BootId of the prefetcher), and only when it is
    // there: a file without it is read by the time of its write.
    let script = SCRIPT.as_str();
    let start = ix(script, "function Write-RestartPending");
    let body = &script[start..ixf(script, "$exitCode = 0", start)];
    has(body, "$boot = Get-BootId");
    has(body, "if ($null -ne $boot) { $record['boot'] = $boot }");
    let getter = &script[ix(script, "function Get-BootId")..start];
    let path =
        r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters";
    has(getter, path);
    has(getter, "-Name BootId");
    has(getter, "catch {}");
    has(&update_rs(), path);
}

#[test]
fn test_a_late_older_install_never_deletes_the_source_of_a_newer_one() {
    let branch = msi_branch();
    // The time of an install is the last write of its log, else the creation of the folder.
    has(branch, "function Get-InstallTime");
    has(branch, "Join-Path $path 'install.log'");
    // The folder that ended last stays, whatever the order of the writes of the state file: a
    // listed folder with a later time takes its place and this one goes.
    has(branch, "$newestTime = Get-InstallTime $folder");
    has(
        branch,
        "if ($time -gt $newestTime) { $older.Add($newest); $newest = $listed; $newestTime = $time } else { $older.Add($listed) }",
    );
    has(branch, "finished = @($newest)");
    // Nothing is deleted inside the loop that reads the list: the folders that go are listed first.
    let reading = span(
        branch,
        "foreach ($listed in $old)",
        "foreach ($goes in $older)",
    );
    lacks(reading, "Remove-Item");
    let goes = &branch[ix(branch, "foreach ($goes in $older)")..];
    assert!(
        ix(
            goes,
            "if (Test-AdminItem $path) { Remove-Item -LiteralPath $path -Recurse -Force"
        ) < ix(goes, "$existing = Get-Item -LiteralPath $stateFile")
    );
}

#[test]
fn test_the_release_lookup_and_the_download_write_the_failed_outcome() {
    check_the_release_lookup_writes_the_failed_outcome(&SCRIPT);
}

#[test]
fn test_a_lookup_handler_that_returns_before_it_fails_is_caught() {
    let script = SCRIPT.as_str();
    let mutant = mutate(
        script,
        "catch { Fail \"no such release",
        "catch { return; Fail \"no such release",
    );
    assert!(panics(|| {
        check_the_release_lookup_writes_the_failed_outcome(&mutant)
    }));
    let mutant = mutate(
        script,
        "} catch {\n  if (-not (Write-Outcome 'failed' $_.Exception.Message)) { $exitCode = 4002 }\n  throw",
        "} catch {\n  throw",
    );
    assert!(panics(|| {
        check_the_release_lookup_writes_the_failed_outcome(&mutant)
    }));
}

#[test]
fn test_a_restart_of_windows_and_an_elevated_app_get_their_own_words() {
    let branch = msi_branch();
    // An app that runs as administrator is not opened again by Restart Manager.
    has(
        branch,
        "IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)",
    );
    has(branch, "Open open-pact again.");
    has(branch, "Windows opens open-pact again.");
}

#[test]
fn test_the_msi_records_its_install_folder_for_the_app_to_find() {
    let wxs = read("packaging/windows/open-pact-client.wxs");
    lacks(&wxs, "ARPINSTALLLOCATION");
    has(
        &wxs,
        r#"Key="SOFTWARE\open-pact\open-pact-client" Name="InstallLocation""#,
    );
    has(
        &wxs,
        r#"Type="string" Value="[InstallFolder]" KeyPath="yes" />"#,
    );
    has(&wxs, r#"<ComponentRef Id="InstallRecord" />"#);
    // The app reads HKLM, so the value must sit under the HKLM root, in the package and in the
    // package that fails late for the tests.
    for name in ["open-pact-client.wxs", "tests/fail-late.wxs"] {
        let text = read(&format!("packaging/windows/{name}"));
        let root = text.match_indices("<RegistryValue").find_map(|(at, _)| {
            let rest = &text[at + "<RegistryValue".len()..];
            let after = rest.trim_start();
            if after.len() == rest.len() {
                return None;
            }
            let mut tokens = after.split_whitespace();
            let (root, key, name) = (tokens.next()?, tokens.next()?, tokens.next()?);
            (key == r#"Key="SOFTWARE\open-pact\open-pact-client""#
                && name == r#"Name="InstallLocation""#)
                .then(|| {
                    root.strip_prefix("Root=\"")?
                        .strip_suffix('"')
                        .map(str::to_string)
                })?
        });
        assert_eq!(
            root.as_deref(),
            Some("HKLM"),
            "{name} records InstallLocation"
        );
    }
}

#[test]
fn test_the_zip_path_keeps_stopping_the_app_and_renaming_files_aside() {
    let script = SCRIPT.as_str();
    let rest = &script[ix(script, "    return\n  }")..];
    has(rest, "Stop-Process -Force");
    has(
        rest,
        "Move-Item -LiteralPath $destination -Destination $aside",
    );
}
