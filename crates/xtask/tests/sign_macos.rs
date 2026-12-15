//! Tests for desktop/scripts/sign-macos.sh with stub Apple tools.
//!
//! The stubs record each call and answer as the real tools do on success, so these tests check
//! the order and the arguments of the signing flow and that it stops at the first failure. They
//! cannot check that Apple accepts the files: only a release tag in a repository with the Apple
//! values does.

#![allow(
    clippy::panic,
    reason = "integration test: a failed check panics with its message"
)]
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};
use tempfile::TempDir;

const TEAM: &str = "ABCDE12345";
const APP_IDENTITY: &str = "0123456789ABCDEF0123456789ABCDEF01234567";
const INSTALLER_IDENTITY: &str = "2123456789ABCDEF0123456789ABCDEF01234567";

fn identities() -> String {
    format!(
        "  1) 0123456789ABCDEF0123456789ABCDEF01234567 \"Developer ID Application: Fictional Org ({TEAM})\"\n  2) 1123456789ABCDEF0123456789ABCDEF01234567 \"Developer ID Application: Other Org (ZZZZZ99999)\"\n  3) 2123456789ABCDEF0123456789ABCDEF01234567 \"Developer ID Installer: Fictional Org ({TEAM})\"\n     3 valid identities found\n"
    )
}

/// What each stub does after it has logged its call.
const STUBS: &[(&str, &str)] = &[
    (
        "security",
        r#"
case "$1" in
  find-identity) printf '%s' "$STUB_IDENTITIES" ;;
  list-keychains) case " $* " in *" -s "*) ;; *) echo '    "/Users/fictional/Library/Keychains/login.keychain-db"' ;; esac ;;
esac
"#,
    ),
    ("uuidgen", "echo fictional-password"),
    ("base64", "cat"),
    (
        "codesign",
        r#"
if [ "$1" = -dv ]; then printf 'TeamIdentifier=%s\nflags=0x10000(runtime)\n' "$STUB_TEAM" >&2; fi
"#,
    ),
    (
        "pkgutil",
        r#"
if [ "$1" = --check-signature ]; then
  echo "Status: signed by a developer certificate issued by Apple for distribution"
  echo "   1. Developer ID Installer: Fictional Org"
  echo "   Signed with a trusted timestamp on: 2026-11-30 12:00:00 +0000"
fi
"#,
    ),
    (
        "spctl",
        r#"
for last; do :; done
printf '%s: accepted\nsource=Notarized Developer ID\n' "$last"
"#,
    ),
    (
        "xcrun",
        r#"
if [ "$1" = notarytool ] && [ "$2" = submit ]; then
  printf '{"id": "fictional-id", "status": "%s"}\n' "$STUB_NOTARY"
fi
"#,
    ),
    (
        "plutil",
        r#"
if [ "$1" = -extract ]; then sed -n 's/.*"'"$2"'": *"\([^"]*\)".*/\1/p'; fi
"#,
    ),
    (
        "ditto",
        r#"
prev=; last=
for a in "$@"; do prev=$last; last=$a; done
case " $* " in
  *" -c "*) printf zip > "$last" ;;
  *) mkdir -p "$(dirname "$last")"; cp -R "$prev" "$last" ;;
esac
"#,
    ),
    ("pkgbuild", r#"for last; do :; done; : > "$last""#),
    ("productbuild", r#"for last; do :; done; : > "$last""#),
];

fn script() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../desktop/scripts/sign-macos.sh")
}

fn make_executable(path: &Path) {
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// Runs the script once. Returns its result, the log of tool calls and the output file names.
fn run_script(
    notary: &str,
    identities: &str,
    env_extra: &[(&str, &str)],
) -> (Output, Vec<String>, Vec<String>) {
    let tmp = TempDir::new().unwrap();
    let bin = tmp.path().join("bin");
    fs::create_dir(&bin).unwrap();
    let log = tmp.path().join("calls.log");
    fs::write(&log, "").unwrap();
    for (name, body) in STUBS {
        let path = bin.join(name);
        let text = format!("#!/bin/sh\nprintf '%s\\n' \"{name} $*\" >> \"$STUB_LOG\"\n{body}\n");
        fs::write(&path, text).unwrap();
        make_executable(&path);
    }
    let apps = tmp.path().join("apps");
    for app in ["open-pact", "open-pact-admin"] {
        let mut helpers = vec!["open-pact-client"];
        if app == "open-pact" {
            helpers.push("open-pact-tray.app/Contents/MacOS/open-pact-tray");
        }
        for helper_name in helpers {
            let helper = apps.join(format!("{app}.app/Contents/Helpers/{helper_name}"));
            fs::create_dir_all(helper.parent().unwrap()).unwrap();
            fs::write(&helper, "#!/bin/sh\n").unwrap();
            make_executable(&helper);
        }
    }
    let mut path =
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).collect::<Vec<_>>();
    path.insert(0, bin);
    let out = tmp.path().join("out");
    let mut command = Command::new("sh");
    command
        .arg(script())
        .arg(&apps)
        .arg("0.9.0")
        .arg(&out)
        .env("PATH", std::env::join_paths(path).unwrap())
        .env("TMPDIR", tmp.path())
        .env("STUB_LOG", &log)
        .env("STUB_IDENTITIES", identities)
        .env("STUB_TEAM", TEAM)
        .env("STUB_NOTARY", notary)
        .env("APPLE_TEAM_ID", TEAM)
        .env("APPLE_NOTARY_KEY_ID", "FICTIONALKEY")
        .env(
            "APPLE_NOTARY_ISSUER",
            "00000000-0000-0000-0000-000000000000",
        )
        .env("APPLE_DEVELOPER_ID_P12", "ZmljdGlvbmFs")
        .env("APPLE_DEVELOPER_ID_P12_PASSWORD", "fictional")
        .env("APPLE_NOTARY_KEY", "fictional key");
    for (name, value) in env_extra {
        command.env(name, value);
    }
    let result = command.output().unwrap();
    let calls = fs::read_to_string(&log)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    let mut outputs: Vec<String> = fs::read_dir(&out)
        .map(|entries| {
            entries
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    outputs.sort();
    (result, calls, outputs)
}

fn stderr(result: &Output) -> String {
    String::from_utf8_lossy(&result.stderr).into_owned()
}

fn starting(calls: &[String], prefix: &str) -> Vec<usize> {
    (0..calls.len())
        .filter(|i| calls[*i].starts_with(prefix))
        .collect()
}

fn index(calls: &[String], prefix: &str) -> usize {
    match starting(calls, prefix).first() {
        Some(position) => *position,
        None => panic!("no call starts with {prefix:?} in {calls:?}"),
    }
}

#[test]
fn test_a_good_run_signs_inside_out_then_notarizes_then_staples_then_zips() {
    let (result, calls, outputs) = run_script("Accepted", &identities(), &[]);
    assert_eq!(result.status.code(), Some(0), "{}", stderr(&result));
    assert_eq!(
        outputs,
        [
            "open-pact-desktop-0.9.0-macos.pkg",
            "open-pact-desktop-0.9.0-macos.zip",
            "open-pact-desktop-admin-0.9.0-macos.pkg",
        ]
    );
    let signing: Vec<&String> = calls
        .iter()
        .filter(|c| c.starts_with("codesign --force"))
        .collect();
    assert_eq!(signing.len(), 5);
    for call in &signing {
        assert!(call.contains(&format!("--sign {APP_IDENTITY}")), "{call}");
        assert!(call.contains("--options runtime"), "{call}");
        assert!(call.contains("--timestamp"), "{call}");
        assert!(!call.contains("--deep"), "{call}");
    }
    // The tools inside a bundle are signed before the bundle, and the helper app of the tray before
    // the tools. Only the client app has the tray.
    assert!(signing[0].ends_with("open-pact.app/Contents/Helpers/open-pact-tray.app"));
    assert!(signing[1].ends_with("open-pact.app/Contents/Helpers/open-pact-client"));
    assert!(signing[2].ends_with("open-pact.app"));
    assert!(signing[3].ends_with("open-pact-admin.app/Contents/Helpers/open-pact-client"));
    assert!(signing[4].ends_with("open-pact-admin.app"));
    assert!(
        !signing
            .iter()
            .any(|c| c.contains("open-pact-admin.app/Contents/Helpers/open-pact-tray.app"))
    );
    // The packages are signed with the Installer identity of this team.
    let product: Vec<&String> = calls
        .iter()
        .filter(|c| c.starts_with("productbuild"))
        .collect();
    assert_eq!(product.len(), 2);
    for call in &product {
        assert!(
            call.contains(&format!("--sign {INSTALLER_IDENTITY}")),
            "{call}"
        );
        assert!(call.contains("--timestamp"), "{call}");
    }
    let submits: Vec<&String> = calls
        .iter()
        .filter(|c| c.starts_with("xcrun notarytool submit"))
        .collect();
    assert_eq!(submits.len(), 2);
    assert!(
        submits[0]
            .split_whitespace()
            .nth(3)
            .unwrap()
            .ends_with("open-pact-desktop-0.9.0-macos.pkg")
    );
    assert!(submits[0].contains("--wait"));
    let first_staple = index(&calls, "xcrun stapler staple");
    assert!(index(&calls, "xcrun notarytool submit") < first_staple);
    assert!(index(&calls, "productbuild") < index(&calls, "xcrun notarytool submit"));
    let staples = starting(&calls, "xcrun stapler staple");
    assert!(*staples.iter().max().unwrap() < index(&calls, "ditto -c -k"));
    assert_eq!(staples.len(), 4);
    assert!(index(&calls, "security delete-keychain") > index(&calls, "ditto -c -k"));
}

#[test]
fn test_a_package_that_the_notary_rejects_stops_the_release_before_any_ticket_or_zip() {
    let (result, calls, outputs) = run_script("Invalid", &identities(), &[]);
    assert!(!result.status.success());
    assert!(stderr(&result).contains("did not accept"));
    assert!(!starting(&calls, "xcrun notarytool log").is_empty());
    assert!(starting(&calls, "xcrun stapler").is_empty());
    assert!(!outputs.contains(&"open-pact-desktop-0.9.0-macos.zip".to_string()));
}

#[test]
fn test_a_p12_without_the_installer_identity_of_the_team_stops_before_any_signature() {
    let only_app: String = identities()
        .lines()
        .filter(|l| !l.contains("Installer"))
        .map(|l| format!("{l}\n"))
        .collect();
    let (result, calls, _) = run_script("Accepted", &only_app, &[]);
    assert!(!result.status.success());
    assert!(stderr(&result).contains("Developer ID Installer"));
    assert!(starting(&calls, "codesign").is_empty());
}

#[test]
fn test_an_identity_of_another_team_is_never_used() {
    let other = identities().replace(TEAM, "ZZZZZ99999");
    let (result, calls, _) = run_script("Accepted", &other, &[("APPLE_TEAM_ID", TEAM)]);
    assert!(!result.status.success());
    assert!(starting(&calls, "codesign --force").is_empty());
}

#[test]
fn test_each_missing_value_stops_a_half_configured_run_before_any_tool_runs() {
    for name in [
        "APPLE_NOTARY_KEY_ID",
        "APPLE_NOTARY_ISSUER",
        "APPLE_DEVELOPER_ID_P12",
        "APPLE_DEVELOPER_ID_P12_PASSWORD",
        "APPLE_NOTARY_KEY",
    ] {
        let (result, calls, outputs) = run_script("Accepted", &identities(), &[(name, "")]);
        assert!(!result.status.success(), "{name}");
        assert!(stderr(&result).contains(name), "{name}");
        assert!(calls.is_empty(), "{name}");
        assert!(outputs.is_empty(), "{name}");
    }
}

#[test]
fn test_the_keychain_is_deleted_when_the_run_fails() {
    let (_, calls, _) = run_script("Invalid", &identities(), &[]);
    assert!(!starting(&calls, "security delete-keychain").is_empty());
}
