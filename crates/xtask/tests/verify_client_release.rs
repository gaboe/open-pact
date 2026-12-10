//! Tests for scripts/verify-client-release.sh: the cases of the old VerifyClientReleaseTest and
//! of the old tests/verify-client-release.sh mock test.
#![cfg(unix)]

mod common;

use common::StubBin;
use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::TempDir;

const MOCK_MKTEMP: &str = r####"#!/usr/bin/env bash
set -euo pipefail
dir=$("$REAL_MKTEMP" "$@")
dir=$(cd "$dir" && pwd -P)
printf '%s\n' "$dir" > "$MOCK_WORK_PATH_FILE"
printf '%s\n' "$dir"
"####;
const MOCK_GH: &str = r####"#!/usr/bin/env bash
set -euo pipefail
if [ "${MOCK_GH_FAIL:-}" = 1 ]; then
  echo "mock GitHub download failed" >&2
  exit 9
fi
[ "$1" = release ] || exit 90
shift
# A release of an older tag has no job program.
without_job() {
  local kept=() asset
  for asset in "$@"; do
    [ "${MOCK_NO_JOB:-}" = 1 ] && [ "$asset" = open-pact-client-job-x86_64-pc-windows-msvc.exe ] && continue
    kept+=("$asset")
  done
  assets=("${kept[@]}")
}
case "$1" in
  view)
    shift
    [ "$1" = "${MOCK_RELEASE_TAG:-v1.2.3}" ] || exit 91
    shift
    [ "$1" = --repo ] && [ "$2" = example/project ] || exit 92
    shift 2
    [ "$1" = --json ] && [ "$2" = assets ] || exit 93
    shift 2
    [ "$1" = --jq ] && [ "$2" = '.assets[].name' ] || exit 94
    assets=(
      open-pact-client-aarch64-apple-darwin
      open-pact-client-x86_64-unknown-linux-musl
      open-pact-client-x86_64-pc-windows-msvc.exe
      open-pact-client-job-x86_64-pc-windows-msvc.exe
      NOTICE
      SHA256SUMS
    )
    without_job "${assets[@]}"
    if [ "${MOCK_PACKAGE_ASSETS:-}" = 1 ]; then
      if [ "${MOCK_PRERELEASE:-}" = 1 ]; then
        assets+=(open-pact-client_0.3.1-rc.1_amd64.deb open-pact-client-0.3.1-rc.1-1.x86_64.rpm)
      else
        assets+=(open-pact-client_1.2.3_amd64.deb open-pact-client-1.2.3-1.x86_64.rpm)
      fi
    fi
    if [ "${MOCK_DESKTOP_ASSETS:-}" = 1 ]; then
      if [ "${MOCK_PRERELEASE:-}" = 1 ]; then
        assets+=(open-pact-desktop-0.3.1-rc.1-macos.zip open-pact-desktop-0.3.1-rc.1-windows-x64.zip open-pact-desktop-0.3.1-rc.1-macos.pkg open-pact-desktop-admin-0.3.1-rc.1-macos.pkg)
      else
        assets+=(open-pact-desktop-1.2.3-macos.zip open-pact-desktop-1.2.3-windows-x64.zip open-pact-desktop-1.2.3-macos.pkg open-pact-desktop-admin-1.2.3-macos.pkg)
      fi
    fi
        for file in "${assets[@]}"; do
      printf '%s\n%s.sigstore.json\n' "$file" "$file"
    done
    exit 0
    ;;
  download) shift ;;
  *) exit 90 ;;
esac
[ "$1" = "${MOCK_RELEASE_TAG:-v1.2.3}" ] || exit 95
shift
patterns=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    --repo) [ "$2" = example/project ] || exit 92; shift 2 ;;
    --dir) dest=$2; shift 2 ;;
    --pattern) patterns+=("$2"); shift 2 ;;
    *) exit 93 ;;
  esac
done
assets=(
  open-pact-client-aarch64-apple-darwin
  open-pact-client-x86_64-unknown-linux-musl
  open-pact-client-x86_64-pc-windows-msvc.exe
  open-pact-client-job-x86_64-pc-windows-msvc.exe
  NOTICE
  SHA256SUMS
)
without_job "${assets[@]}"
if [ "${MOCK_PACKAGE_ASSETS:-}" = 1 ]; then
  if [ "${MOCK_PRERELEASE:-}" = 1 ]; then
    assets+=(open-pact-client_0.3.1-rc.1_amd64.deb open-pact-client-0.3.1-rc.1-1.x86_64.rpm)
  else
    assets+=(open-pact-client_1.2.3_amd64.deb open-pact-client-1.2.3-1.x86_64.rpm)
  fi
fi
if [ "${MOCK_DESKTOP_ASSETS:-}" = 1 ]; then
  if [ "${MOCK_PRERELEASE:-}" = 1 ]; then
    assets+=(open-pact-desktop-0.3.1-rc.1-macos.zip open-pact-desktop-0.3.1-rc.1-windows-x64.zip open-pact-desktop-0.3.1-rc.1-macos.pkg open-pact-desktop-admin-0.3.1-rc.1-macos.pkg)
  else
    assets+=(open-pact-desktop-1.2.3-macos.zip open-pact-desktop-1.2.3-windows-x64.zip open-pact-desktop-1.2.3-macos.pkg open-pact-desktop-admin-1.2.3-macos.pkg)
  fi
fi
expected_patterns=()
for file in "${assets[@]}"; do
  expected_patterns+=("$file" "$file.sigstore.json")
done
[ "${#patterns[@]}" -eq "${#expected_patterns[@]}" ] || exit 94
for ((i=0; i < ${#expected_patterns[@]}; i++)); do
  [ "${patterns[$i]}" = "${expected_patterns[$i]}" ] || exit 95
done
for file in "${assets[@]}"; do
  [ "${MOCK_MISSING:-}" = "$file" ] && continue
  printf 'fictional release asset %s\n' "$file" > "$dest/$file"
  [ "${MOCK_MISSING_BUNDLE:-}" = "$file" ] || printf '{"fictional":true}\n' > "$dest/$file.sigstore.json"
done
(
  cd "$dest"
  if [ "${MOCK_MISSING:-}" != SHA256SUMS ]; then
    : > SHA256SUMS
    for file in "${assets[@]}"; do
      [ "$file" = SHA256SUMS ] && continue
      if [ -f "$file" ]; then
        if [ "$CHECKSUM_COMMAND" = sha256sum ]; then
          "$CHECKSUM_COMMAND" "$file" >> SHA256SUMS
        else
          "$CHECKSUM_COMMAND" -a 256 "$file" >> SHA256SUMS
        fi
      fi
    done
  fi
)
if [ "${MOCK_BAD_CHECKSUM:-}" = 1 ]; then
  printf 'modified after checksum\n' >> "$dest/NOTICE"
fi
"####;
const MOCK_COSIGN: &str = r####"#!/usr/bin/env bash
set -euo pipefail
[ "$1" = verify-blob ] || exit 90
for ((i=1; i <= $#; i++)); do
  if [ "${!i}" = --bundle ]; then
    j=$((i + 1))
    [ -f "${!j}" ] || exit 91
  fi
done
last=${!#}
if [ "${MOCK_COSIGN_FAIL:-}" = "$(basename "$last")" ]; then
  echo "mock signature verification failed for $last" >&2
  exit 9
fi
"####;

const MSI: &str = "open-pact-client-x86_64-pc-windows-msvc.msi";
const INTEL: &str = "open-pact-client-x86_64-apple-darwin";
const MAC_PACKAGES: [&str; 2] = [
    "open-pact-desktop-0.9.0-macos.pkg",
    "open-pact-desktop-admin-0.9.0-macos.pkg",
];
const CORE_ASSETS: [&str; 5] = [
    "open-pact-client-aarch64-apple-darwin",
    "open-pact-client-x86_64-unknown-linux-musl",
    "open-pact-client-x86_64-pc-windows-msvc.exe",
    "open-pact-client-job-x86_64-pc-windows-msvc.exe",
    "NOTICE",
];

fn script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/verify-client-release.sh")
}

// The fixture stubs: gh serves files from MOCK_FIXTURES, cosign logs what it is asked to verify.
const FIXTURE_GH: &str = r#"
if [ "$1 $2" = "release view" ]; then
  case " $* " in *" --jq "*) ;; *) exit 99 ;; esac
  printf '%s\n' "$MOCK_RELEASE_ASSETS"
elif [ "$1 $2" = "release download" ]; then
  target=
  while [ $# -gt 0 ]; do
    case "$1" in
      --dir) target=$2; shift 2 ;;
      --pattern)
        [ -e "$MOCK_FIXTURES/$2" ] || exit 1
        cp "$MOCK_FIXTURES/$2" "$target/$2"
        shift 2 ;;
      *) shift ;;
    esac
  done
else
  exit 99
fi
"#;
const FIXTURE_COSIGN: &str = r#"
for last; do :; done
printf '%s\n' "$last" >> "$MOCK_COSIGN_LOG"
"#;

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn run_verify(shipped: &[&str], listed: &[&str]) -> (Output, Vec<String>) {
    let tmp = TempDir::new().unwrap();
    let fixtures = tmp.path().join("fixtures");
    fs::create_dir(&fixtures).unwrap();
    for name in shipped {
        fs::write(fixtures.join(name), name.as_bytes()).unwrap();
    }
    let sums: String = shipped
        .iter()
        .map(|name| format!("{}  {name}\n", sha256_hex(name.as_bytes())))
        .collect();
    fs::write(fixtures.join("SHA256SUMS"), sums).unwrap();
    for name in shipped.iter().chain(&["SHA256SUMS"]) {
        fs::write(fixtures.join(format!("{name}.sigstore.json")), "{}").unwrap();
    }
    let stubs = StubBin::new();
    stubs.put("gh", &format!("#!/bin/sh\n{FIXTURE_GH}"));
    stubs.put("cosign", &format!("#!/bin/sh\n{FIXTURE_COSIGN}"));
    let log = tmp.path().join("cosign.log");
    let assets: Vec<&str> = listed.iter().copied().chain(["SHA256SUMS"]).collect();
    let result = Command::new("bash")
        .arg(script())
        .arg("v0.9.0")
        .env_clear()
        .env("PATH", stubs.path_env())
        .env("TMPDIR", tmp.path())
        .env("MOCK_RELEASE_ASSETS", assets.join("\n"))
        .env("MOCK_FIXTURES", &fixtures)
        .env("MOCK_COSIGN_LOG", &log)
        .output()
        .unwrap();
    let verified = fs::read_to_string(&log)
        .map(|text| text.lines().map(String::from).collect())
        .unwrap_or_default();
    (result, verified)
}

fn stderr(result: &Output) -> String {
    String::from_utf8_lossy(&result.stderr).into_owned()
}

fn with_core(extra: &[&str]) -> Vec<&'static str> {
    let mut all: Vec<&'static str> = CORE_ASSETS.to_vec();
    all.extend(MAC_PACKAGES.iter().copied().filter(|p| extra.contains(p)));
    all
}

#[test]
fn test_a_release_with_the_machine_package_verifies_the_msi_too() {
    let mut shipped: Vec<&str> = CORE_ASSETS.to_vec();
    shipped.push(MSI);
    let (result, verified) = run_verify(&shipped, &shipped);
    assert_eq!(result.status.code(), Some(0), "{}", stderr(&result));
    assert!(verified.iter().any(|v| v == MSI));
}

#[test]
fn test_an_older_release_without_the_msi_still_verifies() {
    let (result, verified) = run_verify(&CORE_ASSETS, &CORE_ASSETS);
    assert_eq!(result.status.code(), Some(0), "{}", stderr(&result));
    assert!(!verified.iter().any(|v| v == MSI));
}

#[test]
fn test_an_older_release_without_the_job_program_still_verifies() {
    let older: Vec<&str> = CORE_ASSETS
        .iter()
        .copied()
        .filter(|n| !n.contains("-job-"))
        .collect();
    let (result, verified) = run_verify(&older, &older);
    assert_eq!(result.status.code(), Some(0), "{}", stderr(&result));
    assert!(!verified.iter().any(|v| v.contains("-job-")));
}

#[test]
fn test_a_listed_job_program_that_was_not_downloaded_fails() {
    let older: Vec<&str> = CORE_ASSETS
        .iter()
        .copied()
        .filter(|n| !n.contains("-job-"))
        .collect();
    let (result, _) = run_verify(&older, &CORE_ASSETS);
    assert!(!result.status.success());
}

#[test]
fn test_a_listed_msi_that_was_not_downloaded_fails() {
    let mut listed: Vec<&str> = CORE_ASSETS.to_vec();
    listed.push(MSI);
    let (result, _) = run_verify(&CORE_ASSETS, &listed);
    assert!(!result.status.success());
}

#[test]
fn test_a_release_with_the_macos_packages_verifies_them() {
    let shipped = with_core(&MAC_PACKAGES);
    let (result, verified) = run_verify(&shipped, &shipped);
    assert_eq!(result.status.code(), Some(0), "{}", stderr(&result));
    for name in MAC_PACKAGES {
        assert!(verified.iter().any(|v| v == name), "{name}");
    }
}

#[test]
fn test_an_older_release_without_the_macos_packages_still_verifies() {
    let (result, verified) = run_verify(&CORE_ASSETS, &CORE_ASSETS);
    assert_eq!(result.status.code(), Some(0), "{}", stderr(&result));
    assert!(!verified.iter().any(|v| v.ends_with(".pkg")));
}

#[test]
fn test_a_listed_macos_package_that_was_not_downloaded_fails() {
    for missing in MAC_PACKAGES {
        let shipped: Vec<&str> = CORE_ASSETS
            .iter()
            .copied()
            .chain(MAC_PACKAGES.iter().copied().filter(|n| *n != missing))
            .collect();
        let listed = with_core(&MAC_PACKAGES);
        let (result, _) = run_verify(&shipped, &listed);
        assert!(!result.status.success(), "{missing}");
    }
}

#[test]
fn test_an_older_release_with_the_intel_client_still_verifies() {
    let mut shipped: Vec<&str> = CORE_ASSETS.to_vec();
    shipped.push(INTEL);
    let (result, verified) = run_verify(&shipped, &shipped);
    assert_eq!(result.status.code(), Some(0), "{}", stderr(&result));
    assert!(verified.iter().any(|v| v == INTEL));
}

#[test]
fn test_a_listed_intel_client_that_was_not_downloaded_fails() {
    let mut listed: Vec<&str> = CORE_ASSETS.to_vec();
    listed.push(INTEL);
    let (result, _) = run_verify(&CORE_ASSETS, &listed);
    assert!(!result.status.success());
}

// The cases of the old tests/verify-client-release.sh: mock gh, cosign and mktemp that build the
// release themselves.

struct Mock {
    stubs: StubBin,
    tmp: TempDir,
}

impl Mock {
    fn new() -> Self {
        let stubs = StubBin::new();
        stubs.put("mktemp", MOCK_MKTEMP);
        stubs.put("gh", MOCK_GH);
        stubs.put("cosign", MOCK_COSIGN);
        Self {
            stubs,
            tmp: TempDir::new().unwrap(),
        }
    }

    /// Runs the script for tag v1.2.3 (or MOCK_RELEASE_TAG) with these MOCK_ settings.
    fn run(&self, name: &str, settings: &[(&str, &str)]) -> (Output, PathBuf, PathBuf) {
        let marker = self.tmp.path().join(format!("{name}.work-path"));
        let tag = settings
            .iter()
            .find(|(k, _)| *k == "MOCK_RELEASE_TAG")
            .map_or("v1.2.3", |(_, v)| v);
        let checksum = if Command::new("sh")
            .args(["-c", "command -v sha256sum"])
            .output()
            .unwrap()
            .status
            .success()
        {
            "sha256sum"
        } else {
            "shasum"
        };
        let mut command = Command::new(script());
        command
            .arg(tag)
            .env("LC_ALL", "C")
            .env("TMPDIR", self.tmp.path())
            .env("PATH", self.stubs.path_env())
            .env("REAL_MKTEMP", real_mktemp())
            .env("CHECKSUM_COMMAND", checksum)
            .env("GH_REPO", "example/project")
            .env("MOCK_WORK_PATH_FILE", &marker);
        for (key, value) in settings {
            command.env(key, value);
        }
        let result = command.output().unwrap();
        let work = fs::read_to_string(&marker)
            .map(|t| PathBuf::from(t.trim_end()))
            .unwrap_or_default();
        (result, marker, work)
    }
}

fn real_mktemp() -> String {
    let out = Command::new("sh")
        .args(["-c", "command -v mktemp"])
        .output()
        .unwrap();
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn expected_files(settings: &[(&str, &str)]) -> Vec<String> {
    let has = |k: &str| settings.contains(&(k, "1"));
    let rc = has("MOCK_PRERELEASE");
    let version = if rc { "0.3.1-rc.1" } else { "1.2.3" };
    let mut assets: Vec<String> = CORE_ASSETS.iter().map(|s| s.to_string()).collect();
    assets.push("SHA256SUMS".into());
    if has("MOCK_NO_JOB") {
        assets.retain(|a| !a.contains("-job-"));
    }
    if has("MOCK_PACKAGE_ASSETS") {
        assets.push(format!("open-pact-client_{version}_amd64.deb"));
        assets.push(format!("open-pact-client-{version}-1.x86_64.rpm"));
    }
    if has("MOCK_DESKTOP_ASSETS") {
        for name in [
            format!("open-pact-desktop-{version}-macos.zip"),
            format!("open-pact-desktop-{version}-windows-x64.zip"),
            format!("open-pact-desktop-{version}-macos.pkg"),
            format!("open-pact-desktop-admin-{version}-macos.pkg"),
        ] {
            assets.push(name);
        }
    }
    let mut files: Vec<String> = assets
        .iter()
        .flat_map(|a| [a.clone(), format!("{a}.sigstore.json")])
        .collect();
    files.sort();
    files
}

fn gone(path: &Path) -> bool {
    !path.exists() && path.symlink_metadata().is_err()
}

#[test]
fn test_mocked_downloads_keep_exactly_the_verified_files_in_a_private_folder() {
    let rc = [
        ("MOCK_PACKAGE_ASSETS", "1"),
        ("MOCK_PRERELEASE", "1"),
        ("MOCK_RELEASE_TAG", "v0.3.1-rc.1"),
    ];
    let cases: Vec<(&str, Vec<(&str, &str)>)> = vec![
        ("successful-download", vec![]),
        (
            "release-without-the-job-program",
            vec![("MOCK_NO_JOB", "1")],
        ),
        ("package-download", vec![("MOCK_PACKAGE_ASSETS", "1")]),
        ("prerelease-package-download", rc.to_vec()),
        (
            "desktop-download",
            vec![("MOCK_PACKAGE_ASSETS", "1"), ("MOCK_DESKTOP_ASSETS", "1")],
        ),
        (
            "prerelease-desktop-download",
            [rc.to_vec(), vec![("MOCK_DESKTOP_ASSETS", "1")]].concat(),
        ),
    ];
    for (name, settings) in cases {
        let mock = Mock::new();
        let (result, _, work) = mock.run(name, &settings);
        assert_eq!(result.status.code(), Some(0), "{name}: {}", stderr(&result));
        let stdout = String::from_utf8_lossy(&result.stdout).into_owned();
        let last = stdout.lines().last().unwrap();
        let printed = last
            .strip_prefix("verified files: ")
            .unwrap_or_else(|| panic!("{name} did not print its verified directory last"));
        assert!(
            printed.starts_with('/'),
            "{name} did not print an absolute path"
        );
        assert_eq!(
            Path::new(printed),
            work,
            "{name} printed a different directory"
        );
        assert!(work.is_dir(), "{name} did not keep its verified directory");
        assert_eq!(
            fs::metadata(&work).unwrap().permissions().mode() & 0o777,
            0o700,
            "{name} directory mode was not 700"
        );
        let mut actual = Vec::new();
        for entry in fs::read_dir(&work).unwrap() {
            let entry = entry.unwrap();
            assert!(
                entry.file_type().unwrap().is_file(),
                "{name} directory contains a non-file"
            );
            actual.push(entry.file_name().to_string_lossy().into_owned());
        }
        actual.sort();
        assert_eq!(
            actual,
            expected_files(&settings),
            "{name} directory did not contain exactly the verified files"
        );
    }
}

#[test]
fn test_mocked_failures_leave_no_working_directory() {
    let base = [
        "open-pact-client-aarch64-apple-darwin",
        "open-pact-client-x86_64-unknown-linux-musl",
        "open-pact-client-x86_64-pc-windows-msvc.exe",
        "open-pact-client-job-x86_64-pc-windows-msvc.exe",
        "NOTICE",
        "SHA256SUMS",
    ];
    let mut cases: Vec<(String, Vec<(&str, &str)>)> = vec![
        ("github-download".into(), vec![("MOCK_GH_FAIL", "1")]),
        ("bad-checksum".into(), vec![("MOCK_BAD_CHECKSUM", "1")]),
        (
            "signature-check".into(),
            vec![("MOCK_COSIGN_FAIL", "NOTICE")],
        ),
        (
            "missing-desktop-bundle".into(),
            vec![
                ("MOCK_DESKTOP_ASSETS", "1"),
                ("MOCK_MISSING_BUNDLE", "open-pact-desktop-1.2.3-macos.zip"),
            ],
        ),
        (
            "missing-macos-package-bundle".into(),
            vec![
                ("MOCK_DESKTOP_ASSETS", "1"),
                ("MOCK_MISSING_BUNDLE", "open-pact-desktop-1.2.3-macos.pkg"),
            ],
        ),
        (
            "missing-admin-package-bundle".into(),
            vec![
                ("MOCK_DESKTOP_ASSETS", "1"),
                (
                    "MOCK_MISSING_BUNDLE",
                    "open-pact-desktop-admin-1.2.3-macos.pkg",
                ),
            ],
        ),
        (
            "missing-package-bundle".into(),
            vec![
                ("MOCK_PACKAGE_ASSETS", "1"),
                ("MOCK_MISSING_BUNDLE", "open-pact-client_1.2.3_amd64.deb"),
            ],
        ),
        (
            "missing-rpm-bundle".into(),
            vec![
                ("MOCK_PACKAGE_ASSETS", "1"),
                ("MOCK_MISSING_BUNDLE", "open-pact-client-1.2.3-1.x86_64.rpm"),
            ],
        ),
    ];
    for file in base {
        cases.push((
            format!("missing-bundle-{file}"),
            vec![("MOCK_MISSING_BUNDLE", file)],
        ));
    }
    for (name, settings) in cases {
        let mock = Mock::new();
        let (result, marker, work) = mock.run(&name, &settings);
        assert!(!result.status.success(), "{name} unexpectedly succeeded");
        assert!(
            fs::metadata(&marker).is_ok_and(|m| m.len() > 0),
            "{name} did not create a working directory"
        );
        assert!(gone(&work), "{name} left its working directory");
    }
}

#[test]
fn test_a_mocked_missing_asset_gets_its_diagnostic_and_leaves_no_working_directory() {
    let mut cases: Vec<(&str, Vec<(&str, &str)>)> = [
        "open-pact-client-aarch64-apple-darwin",
        "open-pact-client-x86_64-unknown-linux-musl",
        "open-pact-client-x86_64-pc-windows-msvc.exe",
        "open-pact-client-job-x86_64-pc-windows-msvc.exe",
        "NOTICE",
        "SHA256SUMS",
    ]
    .iter()
    .map(|f| (*f, vec![]))
    .collect();
    for (file, setting) in [
        ("open-pact-client_1.2.3_amd64.deb", "MOCK_PACKAGE_ASSETS"),
        ("open-pact-client-1.2.3-1.x86_64.rpm", "MOCK_PACKAGE_ASSETS"),
        ("open-pact-desktop-1.2.3-macos.zip", "MOCK_DESKTOP_ASSETS"),
        (
            "open-pact-desktop-1.2.3-windows-x64.zip",
            "MOCK_DESKTOP_ASSETS",
        ),
        ("open-pact-desktop-1.2.3-macos.pkg", "MOCK_DESKTOP_ASSETS"),
        (
            "open-pact-desktop-admin-1.2.3-macos.pkg",
            "MOCK_DESKTOP_ASSETS",
        ),
    ] {
        cases.push((file, vec![(setting, "1")]));
    }
    for (file, mut settings) in cases {
        settings.push(("MOCK_MISSING", file));
        let mock = Mock::new();
        let (result, _, work) = mock.run(&format!("missing-{file}"), &settings);
        assert!(
            !result.status.success(),
            "missing-{file} unexpectedly succeeded"
        );
        assert_eq!(
            stderr(&result),
            format!("missing release asset: {file}\n"),
            "missing-{file} returned the wrong diagnostic"
        );
        assert!(
            !work.as_os_str().is_empty(),
            "missing-{file} did not create a working directory"
        );
        assert!(gone(&work), "missing-{file} left its working directory");
    }
}
