#![allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test: a failed check panics with its message"
)]

//! The running() check of scripts/install-desktop.sh decides only by its exit status. It must not
//! print anything, because the in-app update logs the installer output. The package mode of the
//! script runs with stub tools, so no test installs anything. The script runs as a copy whose
//! `/usr/bin/osascript` is the stub `osascript`, and that stub runs the privileged shell text it
//! gets as an argument, with stub `installer`, `pkgutil` and `stat` in place of the system tools. The
//! script starts it through `env -i`, so the stubs read what they need from values baked into
//! their own text, not from the environment.
#![cfg(unix)]

use runner::shell_quote;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

fn running_function() -> String {
    let script = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/install-desktop.sh"),
    )
    .unwrap();
    let start = script
        .find("running() {")
        .expect("the script defines running()");
    let rest = &script[start..];
    let end = rest
        .find("\n}\n")
        .expect("running() ends with a closing brace")
        + 3;
    rest[..end].to_owned()
}

/// Runs `running open-pact` with a fake `ps` that prints `ps_lines`, where `{dir}` stands for the
/// install folder. Returns what it printed on stdout and stderr, and its exit status.
fn run(ps_lines: &str) -> (String, String, Option<i32>) {
    let work = tempfile::tempdir().unwrap();
    let bin = work.path().join("bin");
    fs::create_dir(&bin).unwrap();
    let dir = work.path().join("Applications (Work)");
    let dir_text = dir.display().to_string();
    let fake = bin.join("ps");
    fs::write(
        &fake,
        format!(
            "#!/bin/sh\ncat <<'LINES'\n{}\nLINES\n",
            ps_lines.replace("{dir}", &dir_text)
        ),
    )
    .unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
    let script = format!(
        "dir={}\n{}\nrunning open-pact\n",
        shell_quote(&dir_text),
        running_function()
    );
    let output = Command::new("/bin/sh")
        .arg("-c")
        .arg(script)
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .output()
        .unwrap();
    (
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
        output.status.code(),
    )
}

#[test]
fn running_prints_nothing_when_the_app_runs() {
    let (stdout, stderr, status) =
        run("/usr/bin/unrelated --example\n{dir}/open-pact.app/Contents/MacOS/open-pact --example");
    assert_eq!(status, Some(0));
    assert_eq!((stdout.as_str(), stderr.as_str()), ("", ""));
}

#[test]
fn running_prints_nothing_when_the_app_does_not_run() {
    let (stdout, stderr, status) = run(
        "/usr/bin/unrelated --example\n{dir}/open-pact-admin.app/Contents/MacOS/open-pact-admin",
    );
    assert_eq!(status, Some(1));
    assert_eq!((stdout.as_str(), stderr.as_str()), ("", ""));
}

/// A stub `osascript`. The script gives it the AppleScript lines and then eight arguments: the shell
/// text of the administrator command, the package, its SHA-256, the team, the package identifier,
/// the version, the installed app and its device and inode. The stub runs that text as the current
/// user with `sh -c TEXT sh PACKAGE HASH TEAM IDENTIFIER VERSION APP DEVINO`, with the system tools
/// it names swapped for stubs. Like the real one, a failed command gives its standard error as the
/// error text, and its standard output only when that is empty. `OSA_MODE` is `cancel` (the person
/// cancels the prompt), or one change while the prompt is open: `swap` (the downloaded file),
/// `pipe` (the downloaded file becomes a named pipe), `linkpkg` (it becomes a link), `replace` (the
/// installed app is another folder), `link` (it is a link) or `forget` (the receipt is gone). With
/// no mode nothing changes. It writes its own environment to `ENVLOG` and the shell text to `CMD`.
/// The quit calls of the zip path only land in the log.
#[cfg(target_os = "macos")]
const OSASCRIPT: &str = r#"env > ENVLOG
PATH=/usr/bin:/bin
printf '%s\n' "$(printf '%s' "$*" | tr '\n' ' ')" >> LOG
if [ "$OSA_MODE" = cancel ]; then echo 'execution error: User canceled. (-128)' >&2; exit 1; fi
while [ "$1" = -e ]; do shift 2; done
[ $# -eq 8 ] || exit 0
printf '%s\n' "$1" > CMD
case "$OSA_MODE" in
  swap) echo changed > "$2" ;;
  pipe) /bin/rm -f "$2" && /usr/bin/mkfifo "$2" ;;
  linkpkg) /bin/mv "$2" "$2.real" && /bin/ln -s "$2.real" "$2" ;;
  replace) /bin/mv "$7" "$7.old" && /bin/mkdir "$7" ;;
  link) /bin/mv "$7" "$7.old" && /bin/ln -s "$7.old" "$7" ;;
  forget) /usr/bin/touch GONE ;;
esac
cmd=$(printf '%s' "$1" | sed 's#/usr/sbin/installer#BIN/installer#; s#/usr/sbin/pkgutil#BIN/pkgutil#; s#/usr/bin/stat#BIN/stat#')
e=$(/usr/bin/mktemp)
out=$(/bin/sh -c "$cmd" sh "$2" "$3" "$4" "$5" "$6" "$7" "$8" 2>"$e"); status=$?
err=$(cat "$e"); /bin/rm -f "$e"
[ -n "$err" ] || err=$out
if [ "$status" -ne 0 ]; then printf 'execution error: %s (%s)\n' "$err" "$status" >&2; exit 1; fi
printf '%s\n' "$out""#;

/// `pkgutil`: the receipts named in `RECEIPTS`, and a signature by the team in `SIGNED_BY`.
/// `SIG_MODE` bends the signature: `untrusted` (another status line), `fail` (a good text and a
/// failing exit), `middle` (the team inside the name, with another team at its end) or empty.
/// `--expand` writes the PackageInfo of one component, `PKG_ID` at `PKG_VERSION`, and of a second
/// one when `PKG_ALSO` names an identifier, and the Distribution with the one location
/// `#component.pkg` that productbuild writes. `EXPAND_MODE` `fail` makes it fail, `INFO_MODE`
/// `comment` puts the right identifier and version in a comment and other values in the element,
/// and `DIST_MODE` `url` gives the location as a URL. `--pkg-info` finds no receipt once the file
/// `GONE` exists.
#[cfg(target_os = "macos")]
const PKGUTIL: &str = r#"case "$1" in
  --pkg-info) [ ! -e GONE ] || exit 1; case " $RECEIPTS " in *" $2 "*) exit 0 ;; esac; exit 1 ;;
  --check-signature)
    if [ -z "$SIGNED_BY" ]; then echo '   Status: no signature'; exit 1; fi
    status='signed by a developer certificate issued by Apple for distribution'
    [ "$SIG_MODE" != untrusted ] || status='signed by a certificate that is not trusted'
    name="Fictional Org ($SIGNED_BY)"
    [ "$SIG_MODE" != middle ] || name="Fictional Org ($SIGNED_BY) Ltd (OTHER99999)"
    printf 'Package:\n   Status: %s\n   Certificate Chain:\n    1. Developer ID Installer: %s\n    2. Developer ID Certification Authority\n' "$status" "$name"
    [ "$SIG_MODE" != fail ] || exit 1 ;;
  --expand)
    [ "$EXPAND_MODE" != fail ] || exit 1
    /bin/mkdir -p "$3/component.pkg" || exit 1
    if [ "$INFO_MODE" = comment ]; then
      printf '<?xml version="1.0"?>\n<!-- identifier="%s" version="%s" -->\n<pkg-info identifier="org.example.other" version="0.0.1" format-version="2"></pkg-info>\n' "$PKG_ID" "$PKG_VERSION" > "$3/component.pkg/PackageInfo"
    else
      printf '<?xml version="1.0"?>\n<pkg-info overwrite-permissions="true" identifier="%s" postinstall-action="none" version="%s" format-version="2"></pkg-info>\n' "$PKG_ID" "$PKG_VERSION" > "$3/component.pkg/PackageInfo"
    fi
    if [ -n "$PKG_ALSO" ]; then
      /bin/mkdir -p "$3/also.pkg" || exit 1
      printf '<pkg-info identifier="%s" version="%s" format-version="2"></pkg-info>\n' "$PKG_ALSO" "$PKG_VERSION" > "$3/also.pkg/PackageInfo"
    fi
    where='#component.pkg'
    [ "$DIST_MODE" != url ] || where='https://example.test/component.pkg'
    printf '<?xml version="1.0"?>\n<installer-gui-script minSpecVersion="2">\n    <choice id="x"><pkg-ref id="x"/></choice>\n    <pkg-ref id="x" version="1" onConclusion="none">%s</pkg-ref>\n    <pkg-ref id="x">\n        <bundle-version/>\n    </pkg-ref>\n</installer-gui-script>\n' "$where" > "$3/Distribution" ;;
esac"#;

/// A stub `codesign`: every bundle verifies. The installed app has the team in `INSTALLED_TEAM`
/// (or none, an ad hoc signature). `CODESIGN_MODE` is `unreadable` (a failing exit), `garbled` (no
/// team line) or empty.
#[cfg(target_os = "macos")]
const CODESIGN: &str = r#"case "$1" in --verify) exit 0 ;; esac
[ "$CODESIGN_MODE" != unreadable ] || { echo 'open-pact.app: code object is not signed at all' >&2; exit 1; }
[ "$CODESIGN_MODE" != garbled ] || { echo 'Identifier=open-pact' >&2; exit 0; }
echo "TeamIdentifier=${INSTALLED_TEAM:-not set}" >&2"#;

/// A stub `stat`: the owner of the app is `APP_OWNER` (the user, a test cannot make a file of root),
/// and every other format is the system tool's, so the device and inode are real.
#[cfg(target_os = "macos")]
const STAT: &str = r#"if [ "$2" = %u ]; then echo "$APP_OWNER"; else exec /usr/bin/stat "$@"; fi"#;

/// `INSTALLER_MODE` `term` sends TERM to its parent, the privileged shell, and then ends.
/// `INSTALLER_SAYS` is its output.
#[cfg(target_os = "macos")]
const INSTALLER: &str = r#"printf '%s %s\n' "$*" "$(/usr/bin/shasum -a 256 "$2" | /usr/bin/cut -d' ' -f1)" >> LOG
echo 'installer: fictional output'
[ "$INSTALLER_MODE" != term ] || kill -TERM "$PPID"
[ "$INSTALLER_EXIT" -eq 0 ] || { printf '%s\n' "$INSTALLER_SAYS" >&2; exit "$INSTALLER_EXIT"; }"#;

/// A stub `mktemp` for the user side: with `BASE` it makes the work folder there, else it is the
/// system tool. The privileged shell calls `/usr/bin/mktemp`, which stays the real one.
#[cfg(target_os = "macos")]
const MKTEMP: &str = r#"if [ -n "$BASE" ]; then mkdir -p "$BASE/work" && printf '%s\n' "$BASE/work"; else exec /usr/bin/mktemp "$@"; fi"#;

/// Shell lines that set the given values, to put in front of a stub that `env -i` strips of its
/// environment.
#[cfg(target_os = "macos")]
fn baked(vars: &[(&str, &str)]) -> String {
    vars.iter()
        .map(|(name, value)| format!("{name}={}\n", shell_quote(value)))
        .collect()
}

#[cfg(target_os = "macos")]
const BOTH_RECEIPTS: &str = "org.open-pact.pkg.open-pact org.open-pact.pkg.open-pact-admin";

/// The script on a Mac with stub tools. The stub release lists the zip and both packages.
/// `wrong_hash` gives its SHA256SUMS a hash that no file has.
#[cfg(target_os = "macos")]
struct Setup {
    package: &'static str,
    osascript: &'static str,
    wrong_hash: bool,
    installer_exit: i32,
    installed_team: &'static str,
    signed_by: &'static str,
    /// The identifier and the version that the package says it has: "" for the right ones of the
    /// package and the release. `pkg_also` adds a second component with that identifier.
    pkg_id: &'static str,
    pkg_version: &'static str,
    pkg_also: &'static str,
    expand_mode: &'static str,
    info_mode: &'static str,
    dist_mode: &'static str,
    receipts: &'static str,
    /// The owner that `stat` reports for the installed app: "0" (root) or another user id.
    app_owner: &'static str,
    /// "link" makes the installed app a link to a folder.
    app_form: &'static str,
    /// The name of a folder under the work folder that holds the download folder, or "" for the
    /// system one.
    tmpdir: &'static str,
    /// OPEN_PACT_INSTALL_DIR: "" for none, "work" for a folder under the work folder, "link" for a
    /// link to the stand-in for /Applications under the work folder, "system" for that stand-in
    /// (or a path that starts with "system"), or a path.
    install_dir: &'static str,
    ps: &'static str,
    /// What the privileged shell and its tools do wrong: see the stubs.
    codesign: &'static str,
    sig_mode: &'static str,
    installer_mode: &'static str,
    installer_says: &'static str,
}

#[cfg(target_os = "macos")]
impl Default for Setup {
    fn default() -> Self {
        Self {
            package: "client",
            osascript: "",
            wrong_hash: false,
            installer_exit: 0,
            installed_team: "ABCDE12345",
            signed_by: "ABCDE12345",
            pkg_id: "",
            pkg_version: "",
            pkg_also: "",
            expand_mode: "",
            info_mode: "",
            dist_mode: "",
            receipts: BOTH_RECEIPTS,
            app_owner: "0",
            app_form: "",
            tmpdir: "",
            install_dir: "",
            ps: "",
            codesign: "",
            sig_mode: "",
            installer_mode: "",
            installer_says: "installer: the volume cannot be written",
        }
    }
}

#[cfg(target_os = "macos")]
struct PackageRun {
    work: tempfile::TempDir,
    status: Option<i32>,
    stdout: String,
    stderr: String,
    osascript: Vec<String>,
    /// The environment that the stub `osascript` ran with.
    osascript_env: String,
    /// The shell text that `osascript` was given for the root shell.
    root_command: String,
    /// One line per installer run: its arguments and the SHA-256 of the package it was given.
    installs: Vec<String>,
    opened: bool,
}

#[cfg(target_os = "macos")]
fn lines(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

#[cfg(target_os = "macos")]
fn sha256(path: &Path) -> String {
    let out = Command::new("/usr/bin/shasum")
        .args(["-a", "256"])
        .arg(path)
        .output()
        .unwrap();
    String::from_utf8(out.stdout)
        .unwrap()
        .split(' ')
        .next()
        .unwrap()
        .to_owned()
}

#[cfg(target_os = "macos")]
fn package_run(setup: Setup) -> PackageRun {
    let work = tempfile::tempdir().unwrap();
    let bin = work.path().join("bin");
    let fixtures = work.path().join("fixtures");
    fs::create_dir(&bin).unwrap();
    fs::create_dir(&fixtures).unwrap();
    let assets = [
        "open-pact-desktop-1.2.3-macos.zip",
        "open-pact-desktop-1.2.3-macos.pkg",
        "open-pact-desktop-admin-1.2.3-macos.pkg",
    ];
    let mut release = String::new();
    let mut sums = String::new();
    for asset in assets {
        fs::write(fixtures.join(asset), format!("fictional {asset}")).unwrap();
        let hash = if setup.wrong_hash {
            "0".repeat(64)
        } else {
            sha256(&fixtures.join(asset))
        };
        sums.push_str(&format!("{hash}  {asset}\n"));
        release.push_str(&format!(
            "{{\"browser_download_url\": \"https://example.test/dl/{asset}\"}},"
        ));
    }
    fs::write(fixtures.join("SHA256SUMS"), sums).unwrap();
    fs::write(fixtures.join("release.json"), release).unwrap();
    // The identifier that the package of the setup really has.
    let pkg_id = match (setup.pkg_id, setup.package) {
        ("", "admin") => "org.open-pact.pkg.open-pact-admin",
        ("", _) => "org.open-pact.pkg.open-pact",
        (given, _) => given,
    };
    let log = work.path().join("osascript.log");
    let install_log = work.path().join("installer.log");
    let env_log = work.path().join("osascript.env");
    let command_log = work.path().join("osascript.cmd");
    let gone = work.path().join("receipt-gone");
    // The stand-in for /Applications, with both apps in it.
    let system = work.path().join("system");
    for app in ["open-pact.app", "open-pact-admin.app"] {
        fs::create_dir_all(system.join(app)).unwrap();
    }
    if setup.app_form == "link" {
        let elsewhere = work.path().join("elsewhere.app");
        fs::create_dir(&elsewhere).unwrap();
        fs::remove_dir(system.join("open-pact.app")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, system.join("open-pact.app")).unwrap();
    }
    let download_base = if setup.tmpdir.is_empty() {
        PathBuf::new()
    } else {
        let path = work.path().join(setup.tmpdir);
        fs::create_dir(&path).unwrap();
        path
    };
    let stub = |name: &str, body: &str| {
        let path = bin.join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    };
    stub(
        "curl",
        &format!(
            r#"out=; url=; while [ $# -gt 0 ]; do case "$1" in -o) out=$2; shift ;; http*) url=$1 ;; esac; shift; done
if [ -z "$out" ]; then cat {fixtures}/release.json; else cp "{fixtures}/$(basename "$url")" "$out"; fi"#,
            fixtures = fixtures.display()
        ),
    );
    stub(
        "osascript",
        &(baked(&[("OSA_MODE", setup.osascript)])
            + &OSASCRIPT
                .replace("ENVLOG", &env_log.display().to_string())
                .replace("LOG", &log.display().to_string())
                .replace("CMD", &command_log.display().to_string())
                .replace("GONE", &gone.display().to_string())
                .replace("BIN", &bin.display().to_string())),
    );
    stub(
        "pkgutil",
        &(baked(&[
            ("RECEIPTS", setup.receipts),
            ("SIGNED_BY", setup.signed_by),
            ("SIG_MODE", setup.sig_mode),
            ("PKG_ID", pkg_id),
            (
                "PKG_VERSION",
                if setup.pkg_version.is_empty() {
                    "1.2.3"
                } else {
                    setup.pkg_version
                },
            ),
            ("PKG_ALSO", setup.pkg_also),
            ("EXPAND_MODE", setup.expand_mode),
            ("INFO_MODE", setup.info_mode),
            ("DIST_MODE", setup.dist_mode),
        ]) + &PKGUTIL.replace("GONE", &gone.display().to_string())),
    );
    stub("stat", &(baked(&[("APP_OWNER", setup.app_owner)]) + STAT));
    stub("codesign", CODESIGN);
    stub(
        "installer",
        &(baked(&[
            ("INSTALLER_EXIT", &setup.installer_exit.to_string()),
            ("INSTALLER_MODE", setup.installer_mode),
            ("INSTALLER_SAYS", setup.installer_says),
        ]) + &INSTALLER.replace("LOG", &install_log.display().to_string())),
    );
    stub(
        "mktemp",
        &(baked(&[("BASE", &download_base.display().to_string())]) + MKTEMP),
    );
    stub(
        "ditto",
        r#"mkdir -p "$4/open-pact.app" "$4/open-pact-admin.app""#,
    );
    stub("ps", r#"printf '%s\n' "$PS_LINES""#);
    stub(
        "open",
        &format!("touch {}", work.path().join("opened").display()),
    );
    // The script calls /usr/bin/osascript (through env -i) and /usr/bin/codesign by their full paths;
    // the test runs a copy that finds the stubs. The system tools that tell whether a package owns
    // an app are set in variables, and the copy points them at the stubs; the privileged shell text
    // keeps its own full paths. The copy also takes the stand-in for /Applications.
    let original = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/install-desktop.sh"),
    )
    .unwrap();
    assert!(original.contains("/usr/bin/env -i /usr/bin/osascript"));
    assert!(original.contains("/usr/bin/codesign"));
    for line in [
        "pkgutil=/usr/sbin/pkgutil\n",
        "stat=/usr/bin/stat\n",
        "applications=/Applications\n",
    ] {
        assert!(original.contains(line), "{line}");
    }
    let script = work.path().join("install-desktop.sh");
    fs::write(
        &script,
        original
            .replace(
                "/usr/bin/osascript",
                &bin.join("osascript").display().to_string(),
            )
            .replace("/usr/bin/codesign", "codesign")
            .replace(
                "pkgutil=/usr/sbin/pkgutil\n",
                &format!("pkgutil={}\n", bin.join("pkgutil").display()),
            )
            .replace(
                "stat=/usr/bin/stat\n",
                &format!("stat={}\n", bin.join("stat").display()),
            )
            .replace(
                "applications=/Applications\n",
                &format!("applications={}\n", system.display()),
            ),
    )
    .unwrap();
    let mut command = Command::new("/bin/sh");
    command
        .arg(&script)
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .env("HOME", work.path())
        .env("OPEN_PACT_CANARY", "from the user environment")
        .env("OPEN_PACT_PACKAGE", setup.package)
        .env("OPEN_PACT_DESKTOP_VERSION", "1.2.3")
        .env("OPEN_PACT_REPOSITORY", "example/open-pact")
        .env("OSA_MODE", setup.osascript)
        .env("INSTALLED_TEAM", setup.installed_team)
        .env("CODESIGN_MODE", setup.codesign)
        .env("PS_LINES", setup.ps);
    match setup.install_dir {
        "" => {}
        "work" => {
            command.env("OPEN_PACT_INSTALL_DIR", work.path().join("Applications"));
        }
        "link" => {
            let link = work.path().join("Applications");
            std::os::unix::fs::symlink(&system, &link).unwrap();
            command.env("OPEN_PACT_INSTALL_DIR", link);
        }
        path => {
            command.env(
                "OPEN_PACT_INSTALL_DIR",
                path.replacen("system", &system.display().to_string(), 1),
            );
        }
    }
    let output = command.output().unwrap();
    PackageRun {
        status: output.status.code(),
        stdout: String::from_utf8(output.stdout).unwrap(),
        stderr: String::from_utf8(output.stderr).unwrap(),
        osascript: lines(&log),
        osascript_env: fs::read_to_string(&env_log).unwrap_or_default(),
        root_command: fs::read_to_string(&command_log).unwrap_or_default(),
        installs: lines(&install_log),
        opened: work.path().join("opened").exists(),
        work,
    }
}

/// The package path in an installer log line.
#[cfg(target_os = "macos")]
fn installed_package(line: &str) -> &str {
    line.split(' ').nth(1).unwrap()
}

#[cfg(target_os = "macos")]
#[test]
fn the_client_package_installs_from_a_private_copy_with_one_administrator_prompt() {
    let run = package_run(Setup::default());
    assert_eq!(run.status, Some(0), "{}", run.stderr);
    assert_eq!(run.osascript.len(), 1);
    let line = &run.osascript[0];
    assert!(line.contains("with administrator privileges"), "{line}");
    // The package path and its hash are arguments of osascript, after the shell text.
    assert!(
        line.contains("/open-pact-desktop-1.2.3-macos.pkg "),
        "{line}"
    );
    let command = &run.root_command;
    assert!(
        command.contains("/usr/bin/mktemp -d /var/tmp/open-pact-pkg."),
        "{command}"
    );
    assert!(command.contains("/bin/cp \"$1\" "), "{command}");
    assert!(command.contains("/usr/bin/shasum -a 256 "), "{command}");
    // The installer got the root-owned copy, which holds the bytes that were checked.
    assert_eq!(run.installs.len(), 1);
    let package = installed_package(&run.installs[0]);
    assert!(package.starts_with("/var/tmp/open-pact-pkg."), "{package}");
    assert!(package.ends_with("/p.pkg"), "{package}");
    assert!(
        run.installs[0].ends_with(&sha256(
            &run.work
                .path()
                .join("fixtures/open-pact-desktop-1.2.3-macos.pkg")
        ))
    );
    // The private folder is gone, and the script neither moves apps nor opens one.
    assert!(!Path::new(package).parent().unwrap().exists());
    assert!(!run.opened);
}

/// The privileged shell starts from an empty environment: a variable of the user, such as one set
/// with launchctl, reaches neither a shell function nor the Perl of shasum.
#[cfg(target_os = "macos")]
#[test]
fn the_privileged_shell_inherits_no_environment() {
    let run = package_run(Setup::default());
    assert_eq!(run.status, Some(0), "{}", run.stderr);
    assert!(!run.osascript_env.is_empty());
    for name in ["OPEN_PACT_", "HOME=", "TMPDIR=", "PATH=", "LANG=", "USER="] {
        assert!(
            !run.osascript_env.lines().any(|line| line.starts_with(name)),
            "{name} in {}",
            run.osascript_env
        );
    }
}

/// Every tool of the privileged shell text has a full path, so a copy earlier on PATH cannot
/// stand in for it.
#[cfg(target_os = "macos")]
#[test]
fn the_privileged_command_line_names_every_tool_by_its_full_path() {
    let run = package_run(Setup {
        installed_team: "ABCDE12345",
        signed_by: "ABCDE12345",
        ..Setup::default()
    });
    assert_eq!(run.status, Some(0), "{}", run.stderr);
    let command = &run.root_command;
    for tool in [
        "mktemp",
        "cp",
        "shasum",
        "installer",
        "pkgutil",
        "grep",
        "rm",
        "find",
        "xmllint",
        "stat",
    ] {
        let mut found = false;
        for (at, _) in command.match_indices(tool) {
            let before = &command[..at];
            // Words that only contain the tool name, such as "package" or "private", have no slash.
            if before.ends_with(' ') || before.ends_with('/') || before.ends_with('(') {
                found = true;
                assert!(
                    before.ends_with("/usr/bin/")
                        || before.ends_with("/bin/")
                        || before.ends_with("/usr/sbin/"),
                    "{tool} at {at} has no full path in {command}"
                );
            }
        }
        assert!(found, "{tool} is missing from {command}");
    }
}

#[cfg(target_os = "macos")]
#[test]
fn the_admin_package_is_not_mistaken_for_the_client_package() {
    let run = package_run(Setup {
        package: "admin",
        ..Setup::default()
    });
    assert_eq!(run.status, Some(0), "{}", run.stderr);
    assert_eq!(run.osascript.len(), 1);
    assert!(run.osascript[0].contains("/open-pact-desktop-admin-1.2.3-macos.pkg "));
}

#[cfg(target_os = "macos")]
#[test]
fn a_package_that_does_not_match_its_checksum_is_never_installed() {
    let run = package_run(Setup {
        wrong_hash: true,
        ..Setup::default()
    });
    assert_eq!(run.status, Some(1));
    assert!(
        run.stderr.contains("does not match its checksum"),
        "{}",
        run.stderr
    );
    assert!(run.osascript.is_empty());
}

#[cfg(target_os = "macos")]
#[test]
fn a_package_swapped_after_the_check_is_not_installed() {
    let run = package_run(Setup {
        osascript: "swap",
        ..Setup::default()
    });
    assert_eq!(run.status, Some(1));
    assert!(
        run.stderr.contains("changed after the download check"),
        "{}",
        run.stderr
    );
    assert!(run.installs.is_empty());
}

#[cfg(target_os = "macos")]
#[test]
fn a_cancelled_password_prompt_ends_the_update_with_a_plain_message() {
    let run = package_run(Setup {
        osascript: "cancel",
        ..Setup::default()
    });
    assert_eq!(run.status, Some(1));
    assert!(run.stderr.contains("cancelled"), "{}", run.stderr);
    assert!(
        run.stderr.contains("Nothing was installed"),
        "{}",
        run.stderr
    );
    assert!(run.installs.is_empty());
}

#[cfg(target_os = "macos")]
#[test]
fn a_failed_installer_shows_its_output_and_is_not_called_a_cancel() {
    let run = package_run(Setup {
        installer_exit: 7,
        ..Setup::default()
    });
    assert_eq!(run.status, Some(1));
    assert!(
        run.stderr.contains("the installer failed"),
        "{}",
        run.stderr
    );
    assert!(
        run.stderr.contains("the volume cannot be written"),
        "{}",
        run.stderr
    );
    // The installer prints its detail on standard output and its error on standard error: both
    // reach the message, because the privileged shell merges the streams.
    assert!(
        run.stderr.contains("installer: fictional output"),
        "{}",
        run.stderr
    );
    assert!(!run.stderr.contains("cancelled"), "{}", run.stderr);
    assert!(
        !run.stderr.contains("Nothing was installed"),
        "{}",
        run.stderr
    );
}

/// The cancel message follows the AppleScript error number, which ends the error text. An
/// installer that prints "(-128)" is still a failed installer.
#[cfg(target_os = "macos")]
#[test]
fn installer_output_that_says_minus_128_is_not_a_cancel() {
    let run = package_run(Setup {
        installer_exit: 7,
        installer_says: "installer: stopped (-128)",
        ..Setup::default()
    });
    assert_eq!(run.status, Some(1));
    assert!(
        run.stderr.contains("the installer failed"),
        "{}",
        run.stderr
    );
    assert!(run.stderr.contains("stopped (-128)"), "{}", run.stderr);
    assert!(!run.stderr.contains("cancelled"), "{}", run.stderr);
}

/// TERM reaches the privileged shell after it made its folder: it leaves through its EXIT trap,
/// so no copy of the package stays in /var/tmp.
#[cfg(target_os = "macos")]
#[test]
fn a_signal_to_the_privileged_shell_removes_its_folder() {
    let run = package_run(Setup {
        installer_mode: "term",
        ..Setup::default()
    });
    assert_eq!(run.status, Some(1), "{}", run.stderr);
    assert_eq!(run.installs.len(), 1);
    let package = installed_package(&run.installs[0]);
    assert!(package.starts_with("/var/tmp/open-pact-pkg."), "{package}");
    assert!(!Path::new(package).parent().unwrap().exists());
}

/// The privileged shell starts with its own PATH and in /, and sets its traps before it makes the
/// folder. The EXIT trap does nothing while the folder name is empty, so a signal in the window
/// before the folder exists removes nothing it should not.
#[test]
fn the_privileged_shell_sets_its_traps_before_it_makes_its_folder() {
    let script = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/install-desktop.sh"),
    )
    .unwrap();
    let start = script
        .find("cmd='PATH=/usr/bin:/bin:/usr/sbin:/sbin\n")
        .expect("the privileged shell starts with its own PATH");
    let text = &script[start + "cmd='".len()..];
    let mut lines = text.lines();
    assert_eq!(lines.next(), Some("PATH=/usr/bin:/bin:/usr/sbin:/sbin"));
    assert_eq!(lines.next(), Some("cd / || exit 5"));
    assert_eq!(lines.next(), Some("d="));
    assert_eq!(
        lines.next(),
        Some("trap \"[ -z \\\"\\$d\\\" ] || /bin/rm -rf \\\"\\$d\\\"\" EXIT")
    );
    assert_eq!(lines.next(), Some("trap \"exit 1\" HUP INT TERM"));
    // mktemp runs with the three signals ignored, so none of them can end it after it made the
    // folder and before its name reaches $d. The traps stay in this shell.
    assert_eq!(
        lines.next(),
        Some(
            "d=$( (trap \"\" HUP INT TERM; exec /usr/bin/mktemp -d /var/tmp/open-pact-pkg.XXXXXX) ) || exit 5"
        )
    );
}

/// The ignored signals reach the program that `exec` starts, so mktemp ignores them too.
#[test]
fn a_subshell_that_ignores_a_signal_passes_that_to_the_program_it_starts() {
    let output = Command::new("/bin/sh")
        .arg("-c")
        .arg(r#"d=$( (trap "" TERM; exec /bin/sh -c 'kill -TERM $$; echo survived') ) || exit 5; echo "$d""#)
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "survived");
}

#[cfg(target_os = "macos")]
#[test]
fn a_signed_app_takes_only_a_package_signed_by_its_team() {
    let signed = |installed_team, signed_by| {
        package_run(Setup {
            installed_team,
            signed_by,
            ..Setup::default()
        })
    };
    let same = signed("ABCDE12345", "ABCDE12345");
    assert_eq!(same.status, Some(0), "{}", same.stderr);
    assert_eq!(same.installs.len(), 1);
    for other in [signed("ABCDE12345", "ZZZZZ99999"), signed("ABCDE12345", "")] {
        assert_eq!(other.status, Some(1));
        assert!(
            other.stderr.contains("not signed by the team"),
            "{}",
            other.stderr
        );
        assert!(other.installs.is_empty());
    }
}

/// An app with an ad hoc or no signature has no team to compare. The update stops before the
/// password prompt and tells the person to install the new package by hand, whatever the package
/// is signed with.
#[cfg(target_os = "macos")]
#[test]
fn an_app_without_a_team_is_not_updated_by_a_package() {
    for signed_by in ["", "ABCDE12345"] {
        let run = package_run(Setup {
            installed_team: "",
            signed_by,
            ..Setup::default()
        });
        assert_eq!(run.status, Some(1), "{}", run.stderr);
        assert!(
            run.stderr.contains("by hand"),
            "{signed_by}: {}",
            run.stderr
        );
        assert!(run.osascript.is_empty(), "{signed_by}");
        assert!(run.installs.is_empty(), "{signed_by}");
    }
}

/// The root shell reads the identifier and the version from the attributes of the root element of
/// the one PackageInfo, and the one location of the Distribution must name that component. A
/// package of the other app, of another version, with a second component, with the values only in a
/// comment, with a URL as its location, or that cannot be read is refused, although the hash and
/// the team are right.
#[cfg(target_os = "macos")]
#[test]
fn only_the_package_of_this_app_and_this_release_is_installed() {
    let cases = [
        (
            "the admin package under the client name",
            Setup {
                pkg_id: "org.open-pact.pkg.open-pact-admin",
                ..Setup::default()
            },
        ),
        (
            "the client package under the admin name",
            Setup {
                package: "admin",
                pkg_id: "org.open-pact.pkg.open-pact",
                ..Setup::default()
            },
        ),
        (
            "an older version",
            Setup {
                pkg_version: "1.2.2",
                ..Setup::default()
            },
        ),
        (
            "a second component",
            Setup {
                pkg_also: "org.open-pact.pkg.open-pact-admin",
                ..Setup::default()
            },
        ),
        (
            "an unreadable package",
            Setup {
                expand_mode: "fail",
                ..Setup::default()
            },
        ),
        (
            "the right identifier and version only in a comment",
            Setup {
                info_mode: "comment",
                ..Setup::default()
            },
        ),
        (
            "a location that is a URL",
            Setup {
                dist_mode: "url",
                ..Setup::default()
            },
        ),
    ];
    for (what, setup) in cases {
        let run = package_run(setup);
        assert_eq!(run.status, Some(1), "{what}: {}", run.stderr);
        assert!(run.installs.is_empty(), "{what}");
        assert!(
            run.stderr.contains("the package is not")
                || run.stderr.contains("could not read the package"),
            "{what}: {}",
            run.stderr
        );
    }
    // Both apps pass with their own identifier and the release version.
    for package in ["client", "admin"] {
        let run = package_run(Setup {
            package,
            ..Setup::default()
        });
        assert_eq!(run.status, Some(0), "{package}: {}", run.stderr);
        assert_eq!(run.installs.len(), 1, "{package}");
    }
}

/// The package name carries the release version, and the app passes the version that its button
/// shows: a name of another version stops before the prompt.
#[cfg(target_os = "macos")]
#[test]
fn the_privileged_shell_gets_the_identifier_and_the_version_as_arguments() {
    let run = package_run(Setup::default());
    assert_eq!(run.status, Some(0), "{}", run.stderr);
    let line = &run.osascript[0];
    let app = run.work.path().join("system/open-pact.app");
    assert!(
        line.contains(&format!(
            " ABCDE12345 org.open-pact.pkg.open-pact 1.2.3 {} ",
            app.display()
        )),
        "{line}"
    );
    // The last argument is the device and the inode of the app, read before the prompt.
    let identity = Command::new("/usr/bin/stat")
        .args(["-f", "%d %i"])
        .arg(&app)
        .output()
        .unwrap();
    let identity = String::from_utf8(identity.stdout).unwrap();
    assert!(line.ends_with(&format!(" {}", identity.trim())), "{line}");
}

/// A package whose signature is not trusted, whose check fails, or whose certificate name only
/// holds the team in the middle is refused, although a line of the output names the team.
#[cfg(target_os = "macos")]
#[test]
fn a_package_must_pass_the_signature_check_with_the_team_at_the_end_of_the_certificate_name() {
    for mode in ["untrusted", "fail", "middle"] {
        let run = package_run(Setup {
            installed_team: "ABCDE12345",
            signed_by: "ABCDE12345",
            sig_mode: mode,
            ..Setup::default()
        });
        assert_eq!(run.status, Some(1), "{mode}: {}", run.stderr);
        assert!(
            run.stderr.contains("not signed by the team"),
            "{mode}: {}",
            run.stderr
        );
        assert!(run.installs.is_empty(), "{mode}");
    }
}

/// The installed app is read with /usr/bin/codesign. A read error stops the update before the
/// administrator prompt, and so does a result without a team line.
#[cfg(target_os = "macos")]
#[test]
fn an_unreadable_signature_of_the_installed_app_stops_the_update() {
    let unreadable = package_run(Setup {
        codesign: "unreadable",
        ..Setup::default()
    });
    assert_eq!(unreadable.status, Some(1));
    assert!(
        unreadable.stderr.contains("could not read the signature"),
        "{}",
        unreadable.stderr
    );
    // An app with no signature at all gets the same advice as one with an ad hoc signature.
    assert!(
        unreadable.stderr.contains("by hand"),
        "{}",
        unreadable.stderr
    );
    assert!(unreadable.osascript.is_empty());
    let garbled = package_run(Setup {
        codesign: "garbled",
        ..Setup::default()
    });
    assert_eq!(garbled.status, Some(1));
    assert!(
        garbled.stderr.contains("could not read the team"),
        "{}",
        garbled.stderr
    );
    assert!(garbled.stderr.contains("by hand"), "{}", garbled.stderr);
    assert!(garbled.osascript.is_empty());
}

/// macOS names some per-user temp folders with an underscore.
#[cfg(target_os = "macos")]
#[test]
fn a_temp_folder_with_an_underscore_still_updates() {
    let run = package_run(Setup {
        tmpdir: "kc__c7gs_1tn7ty8",
        ..Setup::default()
    });
    assert_eq!(run.status, Some(0), "{}", run.stderr);
    assert_eq!(run.installs.len(), 1);
}

/// The path reaches the privileged shell as its own argument, so a space or a quote in it is
/// plain text: it is neither refused nor run.
#[cfg(target_os = "macos")]
#[test]
fn a_temp_folder_with_a_space_or_a_quote_still_updates() {
    for tmpdir in ["work folder", "it's a $HOME \"folder\" $(exit 9) ;"] {
        let run = package_run(Setup {
            tmpdir,
            ..Setup::default()
        });
        assert_eq!(run.status, Some(0), "{tmpdir}: {}", run.stderr);
        assert_eq!(run.installs.len(), 1, "{tmpdir}");
        assert!(
            run.installs[0].ends_with(&sha256(
                &run.work
                    .path()
                    .join("fixtures/open-pact-desktop-1.2.3-macos.pkg")
            )),
            "{tmpdir}"
        );
    }
}

#[cfg(target_os = "macos")]
#[test]
fn an_unknown_package_name_installs_nothing() {
    let run = package_run(Setup {
        package: "both",
        ..Setup::default()
    });
    assert_eq!(run.status, Some(1));
    assert!(run.osascript.is_empty());
}

/// Both apps in /Applications came from packages, and the client runs. A zip update must not quit
/// them, move them or open anything, and must say so.
#[cfg(target_os = "macos")]
#[test]
fn a_zip_update_leaves_apps_that_packages_installed_alone() {
    let run = package_run(Setup {
        package: "",
        install_dir: "system",
        receipts: BOTH_RECEIPTS,
        ps: "/Applications/open-pact.app/Contents/MacOS/open-pact",
        ..Setup::default()
    });
    assert_eq!(run.status, Some(1), "{}", run.stderr);
    assert!(run.stdout.contains("Skipping open-pact:"), "{}", run.stdout);
    assert!(
        run.stdout.contains("Skipping open-pact-admin:"),
        "{}",
        run.stdout
    );
    assert!(
        run.stderr.contains("Nothing was installed"),
        "{}",
        run.stderr
    );
    // No quit call, no move, no open.
    assert!(run.osascript.is_empty());
    assert!(!run.opened);
}

/// The same folder under another name is still /Applications: a trailing dot, or a link to it.
#[cfg(target_os = "macos")]
#[test]
fn a_zip_update_leaves_package_apps_alone_under_any_name_of_the_folder() {
    for install_dir in ["system/.", "system//", "link"] {
        let run = package_run(Setup {
            package: "",
            install_dir,
            receipts: BOTH_RECEIPTS,
            ps: "/Applications/open-pact.app/Contents/MacOS/open-pact",
            ..Setup::default()
        });
        assert_eq!(run.status, Some(1), "{install_dir}: {}", run.stderr);
        assert!(
            run.stdout.contains("Skipping open-pact:"),
            "{install_dir}: {}",
            run.stdout
        );
        assert!(
            run.stdout.contains("Skipping open-pact-admin:"),
            "{install_dir}: {}",
            run.stdout
        );
        assert!(run.osascript.is_empty(), "{install_dir}");
        assert!(!run.opened, "{install_dir}");
    }
}

/// A zip app in another folder has no package behind it, whatever receipts exist.
#[cfg(target_os = "macos")]
#[test]
fn a_zip_update_replaces_the_apps_of_a_zip_folder() {
    let run = package_run(Setup {
        package: "",
        install_dir: "work",
        receipts: BOTH_RECEIPTS,
        ..Setup::default()
    });
    assert_eq!(run.status, Some(0), "{}", run.stderr);
    for app in ["open-pact.app", "open-pact-admin.app"] {
        assert!(run.work.path().join("Applications").join(app).is_dir());
    }
    assert!(run.opened);
}

/// The text of the function `name` of the script, up to its closing brace.
fn script_function(name: &str) -> String {
    let script = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/install-desktop.sh"),
    )
    .unwrap();
    let start = script
        .find(&format!("\n{name}() {{"))
        .unwrap_or_else(|| panic!("the script defines {name}()"))
        + 1;
    let rest = &script[start..];
    rest[..rest.find("\n}\n").unwrap() + 3].to_owned()
}

/// managed() decides from the folder, the receipt, the owner and the kind of the app together.
#[cfg(target_os = "macos")]
#[test]
fn a_package_receipt_makes_an_app_in_applications_managed() {
    let functions = format!(
        "{}\n{}",
        script_function("package_owns"),
        script_function("managed")
    );
    assert!(functions.contains("\"$pkgutil\" --pkg-info"));
    let work = tempfile::tempdir().unwrap();
    let bin = work.path().join("bin");
    fs::create_dir(&bin).unwrap();
    for (name, body) in [("pkgutil", PKGUTIL.to_owned()), ("stat", STAT.to_owned())] {
        let path = bin.join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    // The stand-in for /Applications, and a folder that holds a link to an app elsewhere.
    let system = work.path().join("system");
    for app in ["open-pact.app", "open-pact-admin.app"] {
        fs::create_dir_all(system.join(app)).unwrap();
    }
    let managed = |dir: &str, app: &str, receipts: &str, owner: &str| {
        Command::new("/bin/sh")
            .arg("-c")
            .arg(format!(
                "pkgutil={}\nstat={}\napplications={}\ndir={}\n{functions}\nmanaged {app}\n",
                shell_quote(&bin.join("pkgutil").display().to_string()),
                shell_quote(&bin.join("stat").display().to_string()),
                shell_quote(&system.display().to_string()),
                shell_quote(dir)
            ))
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .env("RECEIPTS", receipts)
            .env("APP_OWNER", owner)
            .status()
            .unwrap()
            .success()
    };
    let system_text = system.display().to_string();
    let client = "org.open-pact.pkg.open-pact";
    assert!(managed(&system_text, "open-pact", client, "0"));
    assert!(!managed(&system_text, "open-pact-admin", client, "0"));
    assert!(managed(&system_text, "open-pact-admin", BOTH_RECEIPTS, "0"));
    assert!(!managed(&system_text, "open-pact", "", "0"));
    // Another folder has no package behind it, whatever receipts exist.
    assert!(!managed(
        "/Users/ana/Applications",
        "open-pact",
        BOTH_RECEIPTS,
        "0"
    ));
    // The same folder under another name, and a link to it.
    assert!(managed(
        &format!("{system_text}/."),
        "open-pact",
        client,
        "0"
    ));
    assert!(managed(
        &format!("{system_text}/../system"),
        "open-pact",
        client,
        "0"
    ));
    let link = work.path().join("Applications");
    std::os::unix::fs::symlink(&system, &link).unwrap();
    assert!(managed(link.to_str().unwrap(), "open-pact", client, "0"));
    assert!(!managed(
        link.to_str().unwrap(),
        "open-pact-admin",
        client,
        "0"
    ));
    // A zip copy that a person put in the place of the app, under a receipt that is left over, is
    // theirs: root does not own it.
    assert!(!managed(&system_text, "open-pact", BOTH_RECEIPTS, "501"));
    // A link in the place of the app is no app of the package, although root owns what stat reads.
    let elsewhere = work.path().join("elsewhere.app");
    fs::create_dir(&elsewhere).unwrap();
    fs::remove_dir(system.join("open-pact.app")).unwrap();
    std::os::unix::fs::symlink(&elsewhere, system.join("open-pact.app")).unwrap();
    assert!(!managed(&system_text, "open-pact", client, "0"));
    // No app at all: nothing is managed.
    fs::remove_file(system.join("open-pact.app")).unwrap();
    assert!(!managed(&system_text, "open-pact", client, "0"));
}

/// A zip copy that a person put in the place of a package app, under the receipt that the package
/// left, is a zip copy: the zip update replaces it and does not skip it.
#[cfg(target_os = "macos")]
#[test]
fn a_zip_update_replaces_a_zip_copy_that_sits_under_a_stale_receipt() {
    let run = package_run(Setup {
        package: "",
        install_dir: "system",
        app_owner: "501",
        ..Setup::default()
    });
    assert_eq!(run.status, Some(0), "{}", run.stderr);
    assert!(!run.stdout.contains("Skipping"), "{}", run.stdout);
    assert!(run.stdout.contains("Installed"), "{}", run.stdout);
    assert!(run.opened);
    // The copy of the user is moved aside and the new one stands in its place.
    assert!(run.work.path().join("system/open-pact.app").is_dir());
}

/// The package updates only an app that it owns: a user's copy under a stale receipt, a link, and
/// an app that no receipt names stop the update before the password prompt.
#[cfg(target_os = "macos")]
#[test]
fn a_package_update_stops_before_the_prompt_for_an_app_the_package_does_not_own() {
    let cases = [
        (
            "owned by the user",
            Setup {
                app_owner: "501",
                ..Setup::default()
            },
        ),
        (
            "a link",
            Setup {
                app_form: "link",
                ..Setup::default()
            },
        ),
        (
            "no receipt",
            Setup {
                receipts: "org.open-pact.pkg.open-pact-admin",
                ..Setup::default()
            },
        ),
    ];
    for (what, setup) in cases {
        let run = package_run(setup);
        assert_eq!(run.status, Some(1), "{what}: {}", run.stderr);
        assert!(run.stderr.contains("by hand"), "{what}: {}", run.stderr);
        assert!(run.osascript.is_empty(), "{what}");
        assert!(run.installs.is_empty(), "{what}");
    }
}

/// The root shell checks the app again right before the installer. An app that another folder
/// replaced, or a link that took its place, while the password prompt was open is not touched, and
/// neither is an app whose receipt went away.
#[cfg(target_os = "macos")]
#[test]
fn an_app_that_changed_during_the_prompt_is_not_overwritten() {
    for (what, mode, message) in [
        (
            "another folder",
            "replace",
            "changed while the password prompt",
        ),
        ("a link", "link", "changed while the password prompt"),
        ("the receipt gone", "forget", "is gone"),
    ] {
        let run = package_run(Setup {
            osascript: mode,
            ..Setup::default()
        });
        assert_eq!(run.status, Some(1), "{what}: {}", run.stderr);
        assert!(run.stderr.contains(message), "{what}: {}", run.stderr);
        assert!(run.installs.is_empty(), "{what}");
    }
    // The same run without a change installs.
    let run = package_run(Setup::default());
    assert_eq!(run.status, Some(0), "{}", run.stderr);
    assert_eq!(run.installs.len(), 1);
}

/// A downloaded file that turns into a named pipe or a link while the prompt is open is refused
/// before the copy, which would otherwise wait on the pipe. The check and the copy still leave a
/// short window, which a root shell that reads the file through one open descriptor would close.
#[cfg(target_os = "macos")]
#[test]
fn a_downloaded_file_that_is_no_plain_file_is_not_copied() {
    for mode in ["pipe", "linkpkg"] {
        let run = package_run(Setup {
            osascript: mode,
            ..Setup::default()
        });
        assert_eq!(run.status, Some(1), "{mode}: {}", run.stderr);
        assert!(
            run.stderr.contains("not a regular file"),
            "{mode}: {}",
            run.stderr
        );
        assert!(run.installs.is_empty(), "{mode}");
    }
}

/// Runs install-desktop.sh on a Mac of the machine type `machine` (what uname -m prints) whose
/// hardware reports `hw_arm64` for sysctl hw.optional.arm64 (1 on Apple Silicon, empty on Intel). The
/// stub curl records a call; the guard must stop the script before its first download.
fn run_installer_on(machine: &str, hw_arm64: &str) -> (std::process::Output, bool) {
    let work = tempfile::tempdir().unwrap();
    let bin = work.path().join("bin");
    fs::create_dir(&bin).unwrap();
    let called = work.path().join("curl-called");
    let stubs = [
        (
            "uname",
            format!("case \"$1\" in -s) echo Darwin ;; -m) echo {machine} ;; esac\n"),
        ),
        (
            "sysctl",
            format!(
                "case \"$*\" in \"-n hw.optional.arm64\") echo '{hw_arm64}' ;; *) exit 1 ;; esac\n"
            ),
        ),
        ("curl", format!("touch {}\nexit 99\n", called.display())),
    ];
    for (name, body) in stubs {
        let path = bin.join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    // The script names sysctl by its full path in a variable. The test runs a copy that points it at the stub.
    let original = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/install-desktop.sh"),
    )
    .unwrap();
    assert!(original.contains("sysctl=/usr/sbin/sysctl\n"));
    let script = work.path().join("install-desktop.sh");
    fs::write(
        &script,
        original.replace(
            "sysctl=/usr/sbin/sysctl\n",
            &format!("sysctl={}\n", bin.join("sysctl").display()),
        ),
    )
    .unwrap();
    let output = Command::new("/bin/sh")
        .arg(&script)
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .output()
        .unwrap();
    (output, called.exists())
}

#[test]
fn an_intel_mac_is_refused_before_anything_is_downloaded() {
    let (output, called) = run_installer_on("x86_64", "");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(
        stderr.contains("open-pact supports only Apple Silicon Macs (arm64). This Mac is x86_64."),
        "{stderr}"
    );
    assert!(!called, "{stderr}");
}

#[test]
fn an_apple_silicon_mac_passes_the_machine_check() {
    let (output, called) = run_installer_on("arm64", "1");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(called, "{stderr}");
    assert!(!stderr.contains("Apple Silicon Macs"), "{stderr}");
}

#[test]
fn an_apple_silicon_mac_under_rosetta_passes_the_machine_check() {
    let (output, called) = run_installer_on("x86_64", "1");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(called, "{stderr}");
    assert!(!stderr.contains("Apple Silicon Macs"), "{stderr}");
}
