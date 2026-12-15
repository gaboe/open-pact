#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test: a failed step ends the test"
)]
//! The two macOS packages that scripts/sign-macos.sh builds from the app bundles. This ties the
//! shell scripts to the paths and receipts in `runner::client::Package`. Nothing is installed: each
//! test expands a package with `pkgutil` in a temporary folder.
#![cfg(target_os = "macos")]

use runner::client::{PATHS_FILE, Package};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output},
};

/// The executable of the menu bar helper app, inside the contents of the app.
const TRAY: &str = "Helpers/open-pact-tray.app/Contents/MacOS/open-pact-tray";

fn scripts() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts")
}

/// A fake bundle with the files of a built app: an Info.plist, the app executable and the command
/// line tool in Helpers.
fn fake_app(folder: &Path, name: &str) {
    let app = folder.join(format!("{name}.app/Contents"));
    fs::create_dir_all(app.join("MacOS")).unwrap();
    fs::create_dir_all(app.join("Helpers")).unwrap();
    fs::write(
        app.join("Info.plist"),
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict>\
             <key>CFBundleExecutable</key><string>{name}</string>\
             <key>CFBundleIdentifier</key><string>org.open-pact.{name}</string>\
             <key>CFBundlePackageType</key><string>APPL</string></dict></plist>"
        ),
    )
    .unwrap();
    let mut executables = vec![
        app.join("MacOS").join(name),
        app.join("Helpers/open-pact-client"),
    ];
    if name == "open-pact" {
        executables.push(app.join(TRAY));
    }
    for executable in executables {
        fs::create_dir_all(executable.parent().unwrap()).unwrap();
        fs::write(&executable, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

fn run(program: &str, args: &[&str]) -> Output {
    Command::new(program).args(args).output().unwrap()
}

fn sign_script(apps: &Path, out: &Path, env: &[(&str, &str)]) -> Output {
    let mut command = Command::new("/bin/sh");
    command
        .arg(scripts().join("sign-macos.sh"))
        .arg(apps)
        .arg("0.0.1")
        .arg(out)
        .env_remove("APPLE_TEAM_ID");
    for (name, value) in env {
        command.env(name, value);
    }
    command.output().unwrap()
}

/// Both packages built without any Apple value, each expanded into its own folder.
struct Built {
    _work: tempfile::TempDir,
    out: PathBuf,
    client: PathBuf,
    admin: PathBuf,
}

fn built() -> Built {
    let work = tempfile::tempdir().unwrap();
    let apps = work.path().join("apps");
    for name in ["open-pact", "open-pact-admin"] {
        fake_app(&apps, name);
    }
    let out = work.path().join("out");
    let output = sign_script(&apps, &out, &[]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let expand = |asset: &str, folder: &str| {
        let target = work.path().join(folder);
        let output = run(
            "pkgutil",
            &[
                "--expand-full",
                out.join(asset).to_str().unwrap(),
                target.to_str().unwrap(),
            ],
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        target
    };
    Built {
        client: expand("open-pact-desktop-0.0.1-macos.pkg", "client"),
        admin: expand("open-pact-desktop-admin-0.0.1-macos.pkg", "admin"),
        out,
        _work: work,
    }
}

fn package_info(expanded: &Path, component: &str) -> String {
    fs::read_to_string(expanded.join(component).join("PackageInfo")).unwrap()
}

#[test]
fn without_apple_values_the_script_builds_the_zip_and_two_unsigned_packages() {
    let built = built();
    let mut names: Vec<String> = fs::read_dir(&built.out)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            "open-pact-desktop-0.0.1-macos.pkg",
            "open-pact-desktop-0.0.1-macos.zip",
            "open-pact-desktop-admin-0.0.1-macos.pkg",
        ]
    );
    for asset in [
        "open-pact-desktop-0.0.1-macos.pkg",
        "open-pact-desktop-admin-0.0.1-macos.pkg",
    ] {
        let output = run(
            "pkgutil",
            &["--check-signature", built.out.join(asset).to_str().unwrap()],
        );
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(text.contains("no signature"), "{text}");
    }
}

#[test]
fn the_client_package_installs_the_app_and_the_path_entry_under_the_known_receipt() {
    let built = built();
    let info = package_info(&built.client, "open-pact.pkg");
    for expected in [
        format!("identifier=\"{}\"", Package::Client.id()),
        "relocatable=\"false\"".to_owned(),
        "version=\"0.0.1\"".to_owned(),
        "install-location=\"/\"".to_owned(),
        "<atomic-update-bundle/>".to_owned(),
    ] {
        assert!(
            info.contains(&expected),
            "{expected} is missing from {info}"
        );
    }
    let payload = built.client.join("open-pact.pkg/Payload");
    let cli = payload.join(Package::Client.cli().trim_start_matches('/'));
    assert!(fs::metadata(&cli).unwrap().permissions().mode() & 0o111 != 0);
    let tray = payload
        .join("Applications/open-pact.app/Contents")
        .join(TRAY);
    assert!(fs::metadata(&tray).unwrap().permissions().mode() & 0o111 != 0);
    // /etc is a symbolic link on macOS, so the payload holds the path under private.
    let paths = payload
        .join("private")
        .join(PATHS_FILE.trim_start_matches('/'));
    let line = fs::read_to_string(paths).unwrap();
    assert_eq!(
        line.trim_end(),
        Path::new(Package::Client.cli())
            .parent()
            .unwrap()
            .to_str()
            .unwrap()
    );
    assert!(
        built
            .client
            .join("open-pact.pkg/Scripts/postinstall")
            .is_file()
    );
    let distribution = fs::read_to_string(built.client.join("Distribution")).unwrap();
    assert!(
        distribution.contains("os-version min=\"11.0\""),
        "{distribution}"
    );
    assert!(
        distribution.contains("hostArchitectures=\"arm64\""),
        "{distribution}"
    );
}

#[test]
fn the_admin_package_installs_the_admin_app_and_nothing_else() {
    let built = built();
    let info = package_info(&built.admin, "open-pact-admin.pkg");
    assert!(
        info.contains(&format!("identifier=\"{}\"", Package::Admin.id())),
        "{info}"
    );
    assert!(info.contains("relocatable=\"false\""), "{info}");
    let payload = built.admin.join("open-pact-admin.pkg/Payload");
    assert!(
        payload
            .join(Package::Admin.cli().trim_start_matches('/'))
            .is_file()
    );
    assert!(
        !payload
            .join("Applications/open-pact-admin.app/Contents/Helpers/open-pact-tray.app")
            .exists()
    );
    let top: Vec<String> = fs::read_dir(&payload)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(top, ["Applications"]);
    assert!(!built.admin.join("open-pact-admin.pkg/Scripts").exists());
}

#[test]
fn no_package_holds_an_apple_double_file_inside_a_signed_bundle() {
    let built = built();
    for expanded in [&built.client, &built.admin] {
        let found = run("find", &[expanded.to_str().unwrap(), "-name", "._*"]);
        assert_eq!(String::from_utf8_lossy(&found.stdout).trim(), "");
    }
}

#[test]
fn the_zip_holds_both_apps_at_its_top_level() {
    let built = built();
    let unzipped = built.out.join("unzipped");
    let output = run(
        "ditto",
        &[
            "-x",
            "-k",
            built
                .out
                .join("open-pact-desktop-0.0.1-macos.zip")
                .to_str()
                .unwrap(),
            unzipped.to_str().unwrap(),
        ],
    );
    assert!(output.status.success());
    assert!(
        unzipped
            .join("open-pact.app/Contents/Helpers/open-pact-client")
            .is_file()
    );
    assert!(unzipped.join("open-pact-admin.app").is_dir());
}

#[test]
fn a_half_configured_repository_builds_nothing() {
    let work = tempfile::tempdir().unwrap();
    let apps = work.path().join("apps");
    for name in ["open-pact", "open-pact-admin"] {
        fake_app(&apps, name);
    }
    let out = work.path().join("out");
    let output = sign_script(&apps, &out, &[("APPLE_TEAM_ID", "ABCDE12345")]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    for name in [
        "APPLE_NOTARY_KEY_ID",
        "APPLE_NOTARY_ISSUER",
        "APPLE_DEVELOPER_ID_P12",
        "APPLE_DEVELOPER_ID_P12_PASSWORD",
        "APPLE_NOTARY_KEY",
    ] {
        assert!(stderr.contains(name), "{stderr}");
    }
    assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
}

#[test]
fn the_postinstall_never_fails_the_install() {
    let built = built();
    let script = built.client.join("open-pact.pkg/Scripts/postinstall");
    let empty = tempfile::tempdir().unwrap();
    // $2 is the install location. Without an app there, the script ends quietly in both modes.
    for command_line in [None, Some("1")] {
        let mut command = Command::new(&script);
        command.args(["pkg", &format!("{}/", empty.path().display())]);
        command.env_remove("COMMAND_LINE_INSTALL");
        if let Some(value) = command_line {
            command.env("COMMAND_LINE_INSTALL", value);
        }
        assert!(command.status().unwrap().success());
    }
}

/// How the package is installed: by the Installer app, or by `installer -pkg` on a command line.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Install {
    Interactive,
    CommandLine,
}

/// The postinstall with its system tools swapped for stubs: a console user, and a receipt that
/// exists when the file `receipt` does. `launchctl` logs the command that would open the app.
struct Postinstall {
    work: tempfile::TempDir,
    script: PathBuf,
}

impl Postinstall {
    fn new() -> Self {
        let work = tempfile::tempdir().unwrap();
        let bin = work.path().join("bin");
        fs::create_dir_all(&bin).unwrap();
        let stub = |name: &str, body: &str| {
            let path = bin.join(name);
            fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        };
        stub("stat", "echo fictionaluser");
        stub("id", "echo 501");
        stub("sleep", "/bin/sleep 0.1");
        let receipt = work.path().join("receipt");
        stub("pkgutil", &format!("[ -e {} ]", receipt.display()));
        stub(
            "launchctl",
            &format!("echo \"$*\" >> {}", work.path().join("launched").display()),
        );
        // The script names every tool by its full path. Point each at the stub of the same name.
        let original = fs::read_to_string(scripts().join("macos-pkg-postinstall")).unwrap();
        let swapped = original
            .replace("/usr/bin/", "@BIN@")
            .replace("/usr/sbin/", "@BIN@")
            .replace("/bin/", "@BIN@")
            .replace("@BIN@", &format!("{}/", bin.display()));
        let script = work.path().join("postinstall");
        fs::write(&script, swapped).unwrap();
        Self { work, script }
    }

    fn run(&self, install: Install) -> std::time::Duration {
        let destination = self.work.path().join("dest");
        fs::create_dir_all(destination.join("Applications/open-pact.app")).unwrap();
        let mut command = Command::new("/bin/sh");
        command
            .arg(&self.script)
            .args(["pkg", &format!("{}/", destination.display()), "/"])
            .env_remove("COMMAND_LINE_INSTALL");
        if install == Install::CommandLine {
            command.env("COMMAND_LINE_INSTALL", "1");
        }
        let started = std::time::Instant::now();
        assert!(command.output().unwrap().status.success());
        started.elapsed()
    }

    fn launched(&self) -> String {
        fs::read_to_string(self.work.path().join("launched")).unwrap_or_default()
    }

    fn write_receipt(&self) {
        fs::write(self.work.path().join("receipt"), "").unwrap();
    }
}

/// The app reads the receipt to learn that a package installed it, and the installer writes the
/// receipt after the postinstall ends. So the postinstall returns at once and a detached helper
/// opens the app once the receipt is there.
#[test]
fn the_postinstall_opens_the_app_only_after_the_receipt_exists() {
    let postinstall = Postinstall::new();
    let elapsed = postinstall.run(Install::Interactive);
    assert!(elapsed < std::time::Duration::from_secs(2), "{elapsed:?}");
    std::thread::sleep(std::time::Duration::from_millis(600));
    assert_eq!(
        postinstall.launched(),
        "",
        "the app opened before the receipt"
    );
    postinstall.write_receipt();
    let mut waited = 0;
    while postinstall.launched().is_empty() && waited < 100 {
        std::thread::sleep(std::time::Duration::from_millis(100));
        waited += 1;
    }
    let launched = postinstall.launched();
    assert!(
        launched.contains("asuser 501") && launched.contains("sudo -u fictionaluser"),
        "{launched}"
    );
    assert!(
        launched.contains("/Applications/open-pact.app"),
        "{launched}"
    );
}

#[test]
fn the_postinstall_opens_nothing_for_a_command_line_install() {
    let postinstall = Postinstall::new();
    postinstall.write_receipt();
    postinstall.run(Install::CommandLine);
    std::thread::sleep(std::time::Duration::from_millis(600));
    assert_eq!(postinstall.launched(), "");
}
