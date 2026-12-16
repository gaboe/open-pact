//! The check for a newer desktop release and the command that installs it. Everything here is
//! pure or runs through the `Runner`, so the Terminal strip shows each command.
#![cfg_attr(
    dylint_lib = "gmac_lints",
    allow(large_file, reason = "split pending; tracked by the 800-line cap")
)]

use crate::words::Words;
use crate::{
    Runner, args,
    client::{InstallKind, version_key},
};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// The repository that releases this app. The release workflow sets `OPEN_PACT_REPOSITORY` when it
/// builds, so a fork's build updates from the fork.
pub const REPOSITORY: &str = match option_env!("OPEN_PACT_REPOSITORY") {
    Some(repository) => repository,
    None => DEFAULT_REPOSITORY,
};
const DEFAULT_REPOSITORY: &str = "gaboe/open-pact";
pub const CURRENT: &str = env!("CARGO_PKG_VERSION");
pub const CHECK_EVERY: Duration = Duration::from_secs(24 * 60 * 60);
const SCOOP_PACKAGE: &str = "open-pact-desktop";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Platform {
    Mac,
    Windows,
    Other,
}

impl Platform {
    pub fn current() -> Self {
        if cfg!(windows) {
            Self::Windows
        } else if cfg!(target_os = "macos") {
            Self::Mac
        } else {
            Self::Other
        }
    }
}

/// A program, its arguments, and the environment variables it adds, as the Runner runs and the
/// Terminal strip shows them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invocation {
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    /// The command outlives the app: the app starts it, does not wait for it and quits.
    pub detached: bool,
    /// An install script that can wait for a person (the prompt of the administrator) or for a slow
    /// `msiexec`: the app waits for it [`INSTALL_WAIT`] and, when that is over, leaves it running
    /// instead of stopping it. Any other command is stopped after [`COMMAND_WAIT`]. The kind of the
    /// install says which it is, not the presence of a file or a variable.
    pub long_wait: bool,
}

impl Invocation {
    fn new(program: &str, words: &[&str]) -> Self {
        Self {
            program: program.into(),
            args: args(words),
            env: Vec::new(),
            detached: false,
            long_wait: false,
        }
    }
}

/// A program of the Windows system folder, by its full path. An elevated or hash-checking step
/// never starts a program from `PATH`. Off Windows the folder is the default one, so the text is
/// the same in every test.
pub fn windows_system_program(relative: &str) -> String {
    windows_program_in(&windows_system_folder(), relative)
}

/// The Windows system folder of this machine, as text.
pub fn windows_system_folder() -> String {
    #[cfg(feature = "client")]
    let folder = open_pact_client::machine::system_folder()
        .to_string_lossy()
        .into_owned();
    #[cfg(not(feature = "client"))]
    let folder = system_folder_text();
    folder
}

/// A program at `relative` below `folder`, by its full path. Tests pass a fixed folder here, so
/// their expected text does not depend on the folder of the runner.
pub fn windows_program_in(folder: &str, relative: &str) -> String {
    // Windows paths, whatever the host: a plain join would put a `/` into the path on a Mac.
    format!("{}\\{relative}", folder.trim_end_matches(['\\', '/']))
}

/// The system folder for an app that does not link the typed client library (the admin app
/// alone): Windows says it (`GetSystemDirectoryW`), and a Windows that does not falls back to
/// `SystemRoot`. Off Windows it is the default folder, so the text is the same in every test.
#[cfg(not(feature = "client"))]
fn system_folder_text() -> String {
    #[cfg(windows)]
    let asked = {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
        }
        let mut buffer = [0u16; 520];
        // SAFETY: the buffer is valid for the number of units given, and the call writes at most
        // that many.
        let length = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) };
        (length > 0 && (length as usize) < buffer.len())
            .then(|| String::from_utf16_lossy(&buffer[..length as usize]))
    };
    #[cfg(not(windows))]
    let asked = None;
    #[cfg(windows)]
    let root = std::env::var("SystemRoot").ok();
    #[cfg(not(windows))]
    let root = None;
    system_folder_from(asked, root)
}

/// The system folder from what Windows said, else from `SystemRoot`, else the default.
#[cfg(any(test, not(feature = "client")))]
fn system_folder_from(asked: Option<String>, system_root: Option<String>) -> String {
    let filled = |text: Option<String>| text.filter(|text| !text.trim().is_empty());
    filled(asked)
        .or_else(|| {
            filled(system_root)
                .map(|root| format!("{}\\System32", root.trim_end_matches(['\\', '/'])))
        })
        .unwrap_or_else(|| r"C:\Windows\System32".to_owned())
}

/// `curl.exe` of the Windows system folder.
fn windows_curl() -> String {
    windows_system_program("curl.exe")
}

/// The Windows PowerShell of the system folder.
pub fn windows_powershell() -> String {
    windows_system_program(r"WindowsPowerShell\v1.0\powershell.exe")
}

/// `OPEN_PACT_NO_UPDATE_CHECK` set to anything but empty or `0` turns the check off.
pub fn checks_enabled(variable: Option<&str>) -> bool {
    matches!(variable, None | Some("" | "0"))
}

/// The call for the latest release. Both platforms ship curl.
pub fn check_invocation(platform: Platform) -> Invocation {
    let output = if platform == Platform::Windows {
        "NUL"
    } else {
        "/dev/null"
    };
    Invocation::new(
        &if platform == Platform::Windows {
            windows_curl()
        } else {
            "curl".to_owned()
        },
        &[
            "-fsS",
            "-o",
            output,
            "-w",
            "%{redirect_url}",
            "--connect-timeout",
            "5",
            "-m",
            "20",
            &format!("https://github.com/{REPOSITORY}/releases/latest"),
        ],
    )
}

/// The call for the notes of the release `version`: the release note file at its tag. Both
/// platforms ship curl.
pub fn notes_invocation(platform: Platform, version: &str) -> Invocation {
    let url = format!(
        "https://raw.githubusercontent.com/{REPOSITORY}/v{version}/docs/release-notes/v{version}.md"
    );
    Invocation::new(
        &if platform == Platform::Windows {
            windows_curl()
        } else {
            "curl".to_owned()
        },
        &["-fsS", "--connect-timeout", "5", "-m", "10", url.as_str()],
    )
}

/// The Scoop bucket that lists the desktop package, as the owner of the repository publishes it.
/// `scoop update` installs what this manifest says, and the manifest is published after the
/// release, so a Scoop install offers the version of the manifest, not the one of the release.
fn scoop_manifest_url() -> String {
    let owner = REPOSITORY.split('/').next().unwrap_or("gaboe");
    format!(
        "https://raw.githubusercontent.com/{owner}/scoop-bucket/HEAD/bucket/{SCOOP_PACKAGE}.json"
    )
}

/// Where a check looks for the newest version of the app that runs from `exe`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckSource {
    /// The latest GitHub release.
    Release,
    /// The manifest of the Scoop bucket.
    ScoopBucket,
}

/// The source of the check: a Windows app that Scoop installed asks the bucket, because that is
/// what its update installs. Any other app asks GitHub.
pub fn check_source(platform: Platform, exe: &str) -> CheckSource {
    if platform == Platform::Windows && windows_install_here(exe) == WindowsInstall::Scoop {
        CheckSource::ScoopBucket
    } else {
        CheckSource::Release
    }
}

/// The call for the version that `source` offers.
pub fn source_invocation(platform: Platform, source: CheckSource) -> Invocation {
    match source {
        CheckSource::Release => check_invocation(platform),
        CheckSource::ScoopBucket => Invocation::new(
            &windows_curl(),
            &["-fsSL", "-m", "5", &scoop_manifest_url()],
        ),
    }
}

/// The version in `version` of a Scoop manifest, without a leading `v`.
pub fn manifest_version(manifest: &str) -> Option<String> {
    let value: Value = serde_json::from_str(manifest).ok()?;
    let version = value.get("version")?.as_str()?.trim();
    let version = version.strip_prefix('v').unwrap_or(version);
    release_version(version)
}

/// `text` when it is a release version: semver with no build part and nothing else around it. The
/// notes of an offered version go into a URL, so nothing else may pass.
fn release_version(text: &str) -> Option<String> {
    semver::Version::parse(text)
        .ok()
        .filter(|version| version.build.is_empty())
        .map(|_| text.to_owned())
}

/// The version in a GitHub latest-release redirect URL, without a leading `v`.
pub fn latest_version(redirect_url: &str) -> Result<String, &'static str> {
    let path = redirect_url
        .strip_prefix("https://github.com/")
        .ok_or("latest release URL is not an HTTPS GitHub URL")?;
    let (_, tag) = path
        .split_once("/releases/tag/")
        .ok_or("latest release URL is missing /releases/tag/")?;
    if tag.is_empty() || tag.contains('/') {
        return Err("latest release URL has an invalid tag path");
    }
    let version = tag.strip_prefix('v').unwrap_or(tag);
    release_version(version).ok_or("latest release URL has an invalid version tag")
}

/// True when `latest` is a higher version than `current` by semver precedence: a prerelease sorts
/// before its release, and `rc.1` before `rc.2`.
pub fn newer(latest: &str, current: &str) -> bool {
    matches!((version_key(latest), version_key(current)), (Some(latest), Some(current)) if latest > current)
}

/// How the Windows app that runs from `exe` was installed. It decides how the app updates and
/// how the computer-wide task gets its helper program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowsInstall {
    /// The release MSI: per machine, in Program Files. Windows Installer owns the files.
    Msi,
    /// `scoop install open-pact-desktop`.
    Scoop,
    /// The zip or the install script: any folder the user can write, no administrator needed.
    /// A zip that somebody unpacked under Program Files is this too.
    Zip,
}

/// The install kind of `exe`. It is the MSI only when the exe is inside the install location of an
/// open-pact MSI product that Windows Installer has registered (`msi_locations`); the folder name
/// alone proves nothing. Under `apps\open-pact-desktop` it is Scoop. Anything else is the zip.
pub fn windows_install(exe: &str, msi_locations: &[String]) -> WindowsInstall {
    windows_install_with(exe, msi_locations, &long_form)
}

/// `windows_install`, with the way that a path is written in full given, so a test sets it.
fn windows_install_with(
    exe: &str,
    msi_locations: &[String],
    expand: &dyn Fn(&str) -> String,
) -> WindowsInstall {
    // The exe may come in its 8.3 short form (`C:\PROGRA~1\...`) while the registry holds the long
    // one: each side counts as it is and as written in full.
    let exes = [exe.to_owned(), expand(exe)];
    if msi_locations.iter().any(|location| {
        let locations = [location.clone(), expand(location)];
        exes.iter()
            .any(|exe| locations.iter().any(|location| under_folder(exe, location)))
    }) {
        WindowsInstall::Msi
    } else if exes.iter().any(|exe| under_scoop(exe)) {
        WindowsInstall::Scoop
    } else {
        WindowsInstall::Zip
    }
}

/// `path` with its 8.3 short names written in full. Windows reads the long form from the file
/// system; a path that does not exist (or any path off Windows) stays as it is.
fn long_form(path: &str) -> String {
    #[cfg(windows)]
    {
        std::fs::canonicalize(path)
            .map(|long| long.to_string_lossy().into_owned())
            .unwrap_or_else(|_| path.to_owned())
    }
    #[cfg(not(windows))]
    {
        path.to_owned()
    }
}

/// `windows_install` with the MSI products that this computer has registered.
pub fn windows_install_here(exe: &str) -> WindowsInstall {
    windows_install(exe, &crate::ownership::msi_install_locations())
}

/// True when `path` is `folder` or inside it. Windows ignores case and reads `/` like ``.
fn under_folder(path: &str, folder: &str) -> bool {
    // Windows names one file in two forms: `C:\x` and `\\?\C:\x`. The registered location and the
    // path of the running exe may differ in this prefix only.
    let segments = |text: &str| -> Vec<String> {
        let text = plain_path(text);
        text.split(['/', '\\'])
            .filter(|part| !part.is_empty())
            .map(str::to_ascii_lowercase)
            .collect()
    };
    let folder = segments(folder);
    let path = segments(path);
    !folder.is_empty() && path.len() > folder.len() && path[..folder.len()] == folder[..]
}

/// `path` without the prefix of the long form: `\\?\C:\x` is `C:\x`, and `\\?\UNC\server\share` is
/// `\\server\share`. Any other path stays as it is.
fn plain_path(path: &str) -> String {
    let starts = |prefix: &str| {
        path.get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    };
    if starts(r"\\?\UNC\") {
        format!(r"\\{}", &path[r"\\?\UNC\".len()..])
    } else if starts(r"\\?\") {
        path[r"\\?\".len()..].to_owned()
    } else {
        path.to_owned()
    }
}

fn under_scoop(exe: &str) -> bool {
    let parts: Vec<String> = exe
        .split(['/', '\\'])
        .map(str::to_ascii_lowercase)
        .collect();
    parts
        .windows(2)
        .any(|pair| pair[0] == "apps" && pair[1] == SCOOP_PACKAGE)
}

/// The global root of Scoop, from what the computer says: the variable `SCOOP_GLOBAL`, else
/// `global_path` of the Scoop config file that Scoop reads (`configs` hold the text of the first file
/// that exists: Scoop uses that file alone), else `%ProgramData%\scoop`.
fn scoop_global_root_from(
    variable: Option<String>,
    configs: &[String],
    program_data: Option<String>,
) -> Option<String> {
    let filled = |text: Option<String>| text.filter(|text| !text.trim().is_empty());
    // Scoop reads one config file as a whole: the first that exists. A `global_path` in a file
    // that Scoop does not read is no setting.
    let configured = configs.first().and_then(|text| {
        serde_json::from_str::<Value>(text)
            .ok()
            .and_then(|value| value.get("global_path")?.as_str().map(str::to_owned))
            .filter(|path| !path.trim().is_empty())
    });
    filled(variable).or_else(|| filled(configured)).or_else(|| {
        filled(program_data)
            .map(|folder| format!("{}\\scoop", folder.trim_end_matches(['\\', '/'])))
    })
}

/// The paths of the Scoop config files, in the order that Scoop 0.6 reads them: the portable
/// `config.json` in the Scoop program root (`SCOOP`, else `scoop` in the profile: the parent of the
/// apps folder of the user), then the file under `XDG_CONFIG_HOME`, then the file under the profile
/// (`.config`). The portable file belongs to the program root of the user, never to the global
/// root that an app runs from.
fn scoop_config_paths(
    scoop: Option<String>,
    xdg: Option<String>,
    profile: Option<String>,
) -> Vec<PathBuf> {
    let filled = |text: Option<String>| text.filter(|text| !text.trim().is_empty());
    let mut paths = Vec::new();
    match (filled(scoop), filled(profile.clone())) {
        (Some(root), _) => paths.push(PathBuf::from(root).join("config.json")),
        (None, Some(profile)) => {
            paths.push(PathBuf::from(profile).join("scoop").join("config.json"))
        }
        (None, None) => {}
    }
    if let Some(xdg) = filled(xdg) {
        paths.push(PathBuf::from(xdg).join("scoop").join("config.json"));
    }
    if let Some(profile) = filled(profile) {
        paths.push(
            PathBuf::from(profile)
                .join(".config")
                .join("scoop")
                .join("config.json"),
        );
    }
    paths
}

/// The text of the first config file in `paths` that exists, as a list of one (or none): Scoop reads
/// that file and no other. A file that exists and cannot be read gives an empty text, so a later
/// file that Scoop would not read stays unread too.
fn first_config_text(paths: Vec<PathBuf>) -> Vec<String> {
    paths
        .into_iter()
        .find(|path| path.exists())
        .map(|path| std::fs::read_to_string(path).unwrap_or_default())
        .into_iter()
        .collect()
}

/// The global root of Scoop on this computer.
fn scoop_global_root() -> Option<String> {
    let configs = first_config_text(scoop_config_paths(
        std::env::var("SCOOP").ok(),
        std::env::var("XDG_CONFIG_HOME").ok(),
        std::env::var("USERPROFILE").ok(),
    ));
    scoop_global_root_from(
        std::env::var("SCOOP_GLOBAL").ok(),
        &configs,
        std::env::var("ProgramData").ok(),
    )
}

/// True when `exe` is a Scoop app under the global root `root`. A global install needs
/// administrator rights to update, so the app does not update it. Each path counts as it is and as
/// written in full (`expand`).
fn scoop_global_install(exe: &str, root: &str, expand: &dyn Fn(&str) -> String) -> bool {
    let exes = [exe.to_owned(), expand(exe)];
    let roots = [root.to_owned(), expand(root)];
    exes.iter().any(|exe| under_scoop(&plain_path(exe)))
        && exes
            .iter()
            .any(|exe| roots.iter().any(|root| under_folder(exe, root)))
}

/// True when this app is a global Scoop install (see [`scoop_global_install`]).
pub fn scoop_global_here() -> bool {
    let exe = std::env::current_exe().unwrap_or_default();
    let exe = exe.to_string_lossy();
    Platform::current() == Platform::Windows
        && scoop_global_root().is_some_and(|root| scoop_global_install(&exe, &root, &long_form))
}

/// The command that installs the newest release. `exe` is the path of the running app. There is
/// none on Linux, where the apps have no installer.
/// The folder a direct install goes to: the folder that holds the running `.app` bundle on macOS,
/// and the folder of the exe on Windows.
fn install_folder(platform: Platform, exe: &str) -> Option<&str> {
    match platform {
        Platform::Mac => parent(app_bundle(exe)?),
        Platform::Windows => parent(exe),
        Platform::Other => None,
    }
}

/// The `.app` bundle that holds the macOS executable `exe`.
fn app_bundle(exe: &str) -> Option<&str> {
    let mut path = exe;
    loop {
        let folder = parent(path)?;
        if last_segment(folder).ends_with(".app") {
            return Some(folder);
        }
        path = folder;
    }
}

/// The script of the macOS relaunch. `$1` is the process id of the app that quits, `$2` the bundle.
const MAC_RELAUNCH: &str =
    r#"while kill -0 "$1" 2>/dev/null; do sleep 0.2; done; /usr/bin/open -n "$2""#;

/// The detached command that starts the same install again once the app with process id `pid` has
/// ended. macOS opens the bundle after the process is gone. Windows starts the exe with
/// `--after-pid`, which waits for that process before it claims the window. `None` when the exe is
/// in no bundle (macOS), or the system has no desktop app (Linux).
pub fn relaunch_invocation(platform: Platform, exe: &str, pid: u32) -> Option<Invocation> {
    let pid = pid.to_string();
    let mut call = match platform {
        Platform::Mac => Invocation::new(
            "/bin/sh",
            &["-c", MAC_RELAUNCH, "open-pact", &pid, app_bundle(exe)?],
        ),
        Platform::Windows => Invocation::new(exe, &[crate::single_window::AFTER_PID, &pid]),
        Platform::Other => return None,
    };
    call.detached = true;
    Some(call)
}

fn parent(path: &str) -> Option<&str> {
    path.rfind(['/', '\\'])
        .map(|index| &path[..index])
        .filter(|folder| !folder.is_empty())
}

fn last_segment(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

fn install_dir_env(platform: Platform, exe: &str, version: &str) -> Vec<(String, String)> {
    let mut env: Vec<(String, String)> = install_folder(platform, exe)
        .map(|folder| vec![("OPEN_PACT_INSTALL_DIR".to_owned(), folder.to_owned())])
        .unwrap_or_default();
    // The install script reads this repository. Always pass the compiled one, so an inherited
    // value cannot switch the repository between the update check and the install.
    env.push(("OPEN_PACT_REPOSITORY".to_owned(), REPOSITORY.to_owned()));
    env.push(version_env(version));
    env
}

/// The script reads `/releases/latest` unless this names a version. The app passes the version
/// that its button shows, so a release made after the check cannot change what the click installs,
/// and an inherited value cannot name another one.
fn version_env(version: &str) -> (String, String) {
    ("OPEN_PACT_DESKTOP_VERSION".to_owned(), version.to_owned())
}

/// The folder of the install scripts in the source of the release `version`, not of `main`.
fn scripts_url(version: &str) -> String {
    format!("https://raw.githubusercontent.com/{REPOSITORY}/v{version}/desktop/scripts")
}

/// Downloads the installer to a temporary file and runs it. A failed download fails the command.
fn mac_installer_script(version: &str) -> String {
    let scripts = scripts_url(version);
    format!(
        "set -e; installer=$(mktemp) && trap 'rm -f \"$installer\"' EXIT && curl -fsSL -o \"$installer\" {scripts}/install-desktop.sh && sh \"$installer\""
    )
}

fn windows_installer_script(version: &str) -> String {
    let scripts = scripts_url(version);
    format!(
        "$ErrorActionPreference = 'Stop'; $installer = Join-Path $env:TEMP ('open-pact-install-' + [Guid]::NewGuid().ToString('N') + '.ps1'); try {{ Invoke-WebRequest -UseBasicParsing -Uri '{scripts}/install-desktop.ps1' -OutFile $installer; Invoke-Expression (Get-Content -Raw -Path $installer) }} finally {{ Remove-Item -Path $installer -Force -ErrorAction SilentlyContinue }}"
    )
}

/// The command that installs the newest release, `version`. The install script comes from the
/// tag of that release. `exe` is the path of the running app. There is none on Linux, where the
/// apps have no installer. Only a direct install gets the folder of the running app; scoop keeps
/// its own folder. A macOS package install gets no folder: the installer script then installs the
/// package of that app, and the system installer puts it where the first package put it.
pub fn update_invocation(
    platform: Platform,
    exe: &str,
    version: &str,
    kind: InstallKind,
) -> Option<Invocation> {
    update_invocation_at(platform, exe, version, kind, outcome_path().as_deref())
}

/// `update_invocation` with the outcome file of the app given, so a test sets it.
pub fn update_invocation_at(
    platform: Platform,
    exe: &str,
    version: &str,
    kind: InstallKind,
    outcome: Option<&Path>,
) -> Option<Invocation> {
    match platform {
        Platform::Mac => Some(Invocation {
            program: "sh".into(),
            detached: false,
            long_wait: false,
            args: args(&["-c", &mac_installer_script(version)]),
            env: match kind {
                InstallKind::Direct => {
                    let mut env = install_dir_env(platform, exe, version);
                    // An inherited package name would turn a direct update into a package install.
                    env.push(("OPEN_PACT_PACKAGE".to_owned(), String::new()));
                    env
                }
                InstallKind::MacPackage(package) => vec![
                    ("OPEN_PACT_PACKAGE".to_owned(), package.name().to_owned()),
                    ("OPEN_PACT_REPOSITORY".to_owned(), REPOSITORY.to_owned()),
                    version_env(version),
                ],
            },
        }),
        Platform::Windows => Some(windows_update(
            exe,
            version,
            windows_install_here(exe),
            outcome,
        )),
        Platform::Other => None,
    }
}

/// The Windows update of the install `kind`. A zip and an MSI app run the script of the release tag
/// and tell it which they are, so the script never guesses from the folder: the MSI update
/// downloads the release MSI, checks it against `SHA256SUMS` and runs it through one UAC prompt,
/// and the zip update replaces the files of its own folder. A Scoop app closes, and a hidden
/// PowerShell that outlives it runs `scoop update` (see [`scoop_update_script`]).
fn windows_update(
    exe: &str,
    version: &str,
    kind: WindowsInstall,
    outcome: Option<&Path>,
) -> Invocation {
    match kind {
        WindowsInstall::Scoop => Invocation {
            args: args(&[
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                &scoop_update_script(exe, version, std::process::id(), outcome),
            ]),
            detached: true,
            ..shell_invocation(Platform::Windows, "")
        },
        WindowsInstall::Msi | WindowsInstall::Zip => {
            // Only the MSI waits for a person or for `msiexec`; the zip update copies files and is
            // stopped at the limit of any command, as it was.
            let long_wait = kind == WindowsInstall::Msi;
            let mut env = install_dir_env(Platform::Windows, exe, version);
            env.push((
                INSTALL_KIND_ENV.to_owned(),
                if kind == WindowsInstall::Msi {
                    "msi"
                } else {
                    "zip"
                }
                .to_owned(),
            ));
            env.extend(outcome_env(outcome));
            env.push(from_app_env());
            Invocation {
                env,
                long_wait,
                ..shell_invocation(Platform::Windows, &windows_installer_script(version))
            }
        }
    }
}

/// The variable that tells the install script what the app is.
const INSTALL_KIND_ENV: &str = "OPEN_PACT_INSTALL_KIND";

/// The variable that says the install script was called by the app, not run by hand. The script
/// then ends with its real exit code (3010, 4002), also when the app has no place for an outcome
/// file (no `LOCALAPPDATA`); a hand-run script never exits, so it never closes the window of its user.
const FROM_APP_ENV: &str = "OPEN_PACT_FROM_APP";

fn from_app_env() -> (String, String) {
    (FROM_APP_ENV.to_owned(), "1".to_owned())
}

/// The call that installs the release MSI of `version` for the whole computer, for an app that
/// runs from a zip or Scoop. It is the call of the MSI update: the script of the release tag
/// downloads the MSI, checks it against `SHA256SUMS` and runs it through one UAC prompt. The app
/// that runs stays where it is.
pub fn machine_msi_invocation(version: &str) -> Invocation {
    machine_msi_invocation_at(version, outcome_path().as_deref())
}

/// `machine_msi_invocation` with the outcome file of the app given, so a test sets it.
pub fn machine_msi_invocation_at(version: &str, outcome: Option<&Path>) -> Invocation {
    let mut env = vec![
        (INSTALL_KIND_ENV.to_owned(), "msi-machine".to_owned()),
        ("OPEN_PACT_REPOSITORY".to_owned(), REPOSITORY.to_owned()),
        version_env(version),
    ];
    env.extend(outcome_env(outcome));
    env.push(from_app_env());
    Invocation {
        env,
        long_wait: true,
        ..shell_invocation(Platform::Windows, &windows_installer_script(version))
    }
}

/// The exe of a Scoop app by the `current` folder of its package: `apps\open-pact-desktop\current\<exe
/// name>`, whatever version folder `exe` runs from. Any other path stays as it is.
fn scoop_current_exe(exe: &str) -> String {
    scoop_current_exe_with(exe, &long_form)
}

/// `scoop_current_exe`, with the way that a path is written in full given, so a test sets it. The
/// running exe may come in its 8.3 short form (`C:\SCOOP~1\apps\OPEN-P~1\...`), and the package
/// folder is only found by its long name. The prefix of the long form goes.
fn scoop_current_exe_with(exe: &str, expand: &dyn Fn(&str) -> String) -> String {
    let exe = plain_path(&expand(exe));
    let exe = exe.as_str();
    match scoop_package_end(exe) {
        Some(end) if end < exe.len() => format!("{}\\current\\{}", &exe[..end], last_segment(exe)),
        _ => exe.to_owned(),
    }
}

/// Where the folder of the package ends in `exe`: the index after `apps\open-pact-desktop`.
fn scoop_package_end(exe: &str) -> Option<usize> {
    let separator = |c: char| c == '/' || c == '\\';
    let mut at = 0;
    let mut package_end = None;
    let mut previous: Option<&str> = None;
    for part in exe.split(separator) {
        let end = at + part.len();
        if previous.is_some_and(|before| before.eq_ignore_ascii_case("apps"))
            && part.eq_ignore_ascii_case(SCOOP_PACKAGE)
        {
            package_end = Some(end);
        }
        previous = Some(part);
        at = end + 1;
    }
    package_end
}

/// The folder of the Scoop package that `exe` runs from (`...\apps\open-pact-desktop`), when it is one.
fn scoop_package_dir(exe: &str) -> Option<String> {
    let exe = plain_path(&long_form(exe));
    scoop_package_end(&exe).map(|end| exe[..end].to_owned())
}

/// The name of the mutex that the Scoop update script holds from its start until just before it opens
/// the app again. An app that starts while it exists does not open (see `single_window`): a second
/// app that starts between the stop of the package and `scoop update` makes Scoop skip the update.
pub const SCOOP_UPDATE_LOCK: &str = "Local\\open-pact-scoop-update";

/// The script of the Scoop update. Scoop leaves a running app alone and may still end with exit
/// code 0, so the update runs after the app has quit: it waits for the process `app_pid`, stops both
/// apps of the package that still run from its folder (a second app makes Scoop skip the update, as
/// the zip update stops both), runs
/// `scoop update` (a global install never gets here: see [`scoop_global_install`]), reads the version
/// that Scoop installed from the manifest next to `exe`, writes what happened to `outcome` (through a
/// temp file and a rename, retried five times, so a reader never sees half of it; the app that
/// opens next takes it, because the process that owns the file name is gone) and opens the app again.
fn scoop_update_script(exe: &str, version: &str, app_pid: u32, outcome: Option<&Path>) -> String {
    let lock = crate::ownership::powershell_literal(SCOOP_UPDATE_LOCK);
    let literal = crate::ownership::powershell_literal;
    // Scoop moves the `current` folder to the new version, so the app of the update is found there.
    // The version folder of the running exe may be gone when the update ends. With the Scoop setting
    // `no_junction` there is no `current` folder: the script then reads the manifest from, and
    // starts, the folder that `scoop prefix` reports as installed (Scoop may have installed a newer
    // version than the wanted one, and keeps the old folders: no folder is picked by its name), or
    // else the folder of the wanted version, or else the folder of the version that ran before (the
    // package is not published yet). Any installed version that is not older than the wanted one
    // is a success.
    let package = scoop_package_dir(exe)
        .map(|folder| literal(&folder))
        .unwrap_or_else(|| "$null".to_owned());
    let exe = scoop_current_exe(exe);
    let outcome = outcome
        .map(|path| literal(&path.to_string_lossy()))
        .unwrap_or_else(|| "$null".to_owned());
    format!(
        "$ErrorActionPreference = 'Stop'; \
         $appId = {app_pid}; $exe = {exe}; $want = {want}; $was = {was}; $outcome = {outcome}; $package = {package}; \
         function Save($kind, $text) {{ if (-not $outcome) {{ return }}; try {{ \
         [void](New-Item -ItemType Directory -Force -Path (Split-Path -Parent $outcome)); \
         $json = ConvertTo-Json -Compress @{{ outcome = $kind; version = $want; error = $text }}; \
         $temp = $outcome + '.' + [Guid]::NewGuid().ToString('N') + '.tmp'; \
         try {{ [IO.File]::WriteAllText($temp, $json, (New-Object Text.UTF8Encoding($false))); \
         for ($try = 0; $try -lt 5; $try++) {{ \
         try {{ if (Test-Path -LiteralPath $outcome) {{ [IO.File]::Replace($temp, $outcome, [NullString]::Value) }} else {{ [IO.File]::Move($temp, $outcome) }}; break }} \
         catch {{ Start-Sleep -Milliseconds 200 }} }} \
         }} finally {{ Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue }} }} catch {{}} }}; \
         $kind = 'failed'; $text = ''; \
         $lock = $null; try {{ $lock = New-Object System.Threading.Mutex($false, {lock}) }} catch {{}}; \
         try {{ \
         $process = Get-Process -Id $appId -ErrorAction SilentlyContinue; \
         if ($process -and -not $process.WaitForExit(120000)) {{ throw 'open-pact did not close in two minutes, so the update did not run.' }}; \
         if ($package) {{ foreach ($name in @('open-pact', 'open-pact-admin')) {{ \
         $running = @(Get-Process -Name $name -ErrorAction SilentlyContinue | Where-Object {{ $_.Path -and $_.Path.StartsWith($package + '\\', [StringComparison]::OrdinalIgnoreCase) }}); \
         if ($running) {{ $running | Stop-Process -Force -ErrorAction SilentlyContinue; $running | Wait-Process -Timeout 10 -ErrorAction SilentlyContinue }} }} }}; \
         $ErrorActionPreference = 'Continue'; \
         $log = (& scoop update {name} 2>&1 | Out-String); \
         $ErrorActionPreference = 'Stop'; \
         if (-not (Test-Path -LiteralPath $exe)) {{ \
         $apps = Split-Path -Parent (Split-Path -Parent $exe); $leaf = Split-Path -Leaf $exe; \
         $reported = $null; \
         try {{ $ErrorActionPreference = 'Continue'; $prefix = (& scoop prefix {name} 2>$null | Out-String).Trim(); $ErrorActionPreference = 'Stop'; \
         if ($prefix -and [IO.Path]::IsPathRooted($prefix)) {{ $reported = Join-Path $prefix $leaf }} }} catch {{ $ErrorActionPreference = 'Stop' }}; \
         if ($reported -and (Test-Path -LiteralPath $reported)) {{ $exe = $reported }} \
         else {{ $exe = Join-Path (Join-Path $apps $want) $leaf; \
         if (-not (Test-Path -LiteralPath $exe)) {{ $exe = Join-Path (Join-Path $apps $was) $leaf }} }} }}; \
         $manifest = Join-Path (Split-Path -Parent $exe) 'manifest.json'; \
         if (-not (Test-Path -LiteralPath $manifest)) {{ $manifest = Join-Path (Split-Path -Parent $exe) 'scoop-manifest.json' }}; \
         $have = (Get-Content -Raw -LiteralPath $manifest | ConvertFrom-Json).version; \
         $haveCore = $null; $wantCore = $null; \
         try {{ $haveCore = [version]($have -replace '[-+].*$', '') }} catch {{}}; \
         try {{ $wantCore = [version]($want -replace '[-+].*$', '') }} catch {{}}; \
         $atLeast = $haveCore -and $wantCore -and ($haveCore -gt $wantCore -or ($haveCore -eq $wantCore -and ($have -notmatch '-' -or $want -match '-'))); \
         if ($have -eq $want -or $atLeast) {{ $kind = 'updated' }} \
         elseif ($have -eq $was) {{ $text = {not_published} }} \
         else {{ $text = 'Scoop installed ' + $have + ', not ' + $want + '. ' + $log.Trim() }} \
         }} catch {{ $text = $_.Exception.Message }}; \
         if ($lock) {{ $lock.Dispose() }}; \
         Save $kind $text; \
         Start-Process -FilePath $exe",
        exe = literal(&exe),
        want = literal(version),
        was = literal(CURRENT),
        not_published = literal(CAUSE_NOT_PUBLISHED),
        name = SCOOP_PACKAGE,
    )
}

/// Runs one command line in the platform shell. On Windows it is the PowerShell of the system
/// folder, by its full path. PowerShell finds `scoop`, which is a script.
pub fn shell_invocation(platform: Platform, line: &str) -> Invocation {
    if platform == Platform::Windows {
        Invocation::new(&windows_powershell(), &["-NoProfile", "-Command", line])
    } else {
        Invocation::new("sh", &["-c", line])
    }
}

/// What the banner knows about an update.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum UpdateState {
    #[default]
    None,
    Available(String),
    Running(String),
    /// The install script runs longer than the app waited for it (see [`INSTALL_WAIT`]). The app
    /// shows no failure: it shows how the script ended, once its process has ended. The attempt is
    /// the run of that script: only its own exit code and its own outcome file end this state.
    StillRunning(String, Attempt),
    Failed(String, String),
    Done(String),
    /// Installed, and Windows has to restart before the new version is in place (msiexec ended
    /// with 3010).
    RestartWindows(String),
    /// A newer version exists, and this app runs as administrator: such an app does not update
    /// itself. The offer says to close it and open it again without administrator rights.
    Elevated(String),
    /// A newer version exists, and this app is a global Scoop install: Scoop needs administrator
    /// rights for it, so the app does not update it. The text names the command for the administrator.
    ScoopGlobal(String),
}

impl UpdateState {
    /// The state after a check. A running or finished update keeps its state: after an install
    /// the process offers nothing until the app is reopened.
    pub fn after_check(self, found: Option<String>) -> Self {
        self.after_check_as(found, running_elevated())
            .for_scoop_global(scoop_global_here())
    }

    /// An offer of a global Scoop install is the text of the command, with no button. It names the
    /// command for the administrator also when this app runs elevated, and also in place of the
    /// retry of a failed update.
    fn for_scoop_global(self, global: bool) -> Self {
        match self {
            Self::Available(version) | Self::Elevated(version) if global => {
                Self::ScoopGlobal(version)
            }
            // A failure that offers a retry of a newer version has no button for a global app: the
            // update needs an administrator, so the text of the command takes its place.
            Self::Failed(version, _) if global && newer(&version, CURRENT) => {
                Self::ScoopGlobal(version)
            }
            state => state,
        }
    }

    /// `after_check`, for an app that runs elevated or not.
    pub fn after_check_as(self, found: Option<String>, elevated: bool) -> Self {
        match (self, found) {
            (
                state @ (Self::Running(_)
                | Self::StillRunning(..)
                | Self::Done(_)
                | Self::RestartWindows(_)),
                _,
            ) => state,
            (_, Some(found)) if elevated => Self::Elevated(found),
            (_, Some(found)) => Self::Available(found),
            (_, None) => Self::None,
        }
    }

    pub fn text(&self, w: &Words) -> Option<String> {
        let update = &w.update;
        match self {
            Self::None => None,
            Self::Available(version) => Some((update.available)(version)),
            Self::Running(version) => Some((update.running)(version)),
            Self::StillRunning(version, _) => Some((update.still_running)(version)),
            Self::Failed(version, error) => Some((update.failed)(version, &failure_text(w, error))),
            Self::Done(version) => Some((update.done)(version)),
            Self::RestartWindows(version) => Some((update.restart_windows)(version)),
            Self::Elevated(version) => Some((update.elevated)(version)),
            Self::ScoopGlobal(version) => Some((update.scoop_global)(version)),
        }
    }

    pub fn button(&self, w: &Words) -> Option<&'static str> {
        match self {
            Self::Available(_) => Some(w.update.update_button),
            Self::Failed(version, _) if newer(version, CURRENT) => Some(w.update.retry_button),
            Self::Done(_) => Some(w.update.restart_button),
            _ => None,
        }
    }

    /// The button of the banner restarts the app into the installed version. Only `Done` offers it:
    /// a restart of Windows needs no restart of the app, and a failure has none to offer.
    pub fn restartable(&self) -> bool {
        matches!(self, Self::Done(_))
    }

    /// An update runs, or its script still runs after the app stopped waiting for it.
    pub fn running(&self) -> bool {
        matches!(self, Self::Running(_) | Self::StillRunning(..))
    }

    /// The state after a click that the restart of Windows refuses. A restart that our restart file
    /// holds is the state `RestartWindows`, unless an update runs or is done. A restart that only
    /// Windows asks for blocks the SYSTEM step alone: the menu and the bar of the update of the
    /// app stay as they are.
    pub fn after_restart_click(self, version: &str, recorded: bool) -> Self {
        match self {
            Self::Running(_) | Self::StillRunning(..) | Self::Done(_) => self,
            _ if recorded => Self::RestartWindows(version.to_owned()),
            state => state,
        }
    }

    /// The state after a check in the background. A failed check keeps the last offer.
    pub fn after_background_check(self, found: Result<Option<String>, CheckError>) -> Self {
        self.after_background_check_as(found, running_elevated())
            .for_scoop_global(scoop_global_here())
    }

    /// `after_background_check`, for an app that runs elevated or not.
    pub fn after_background_check_as(
        self,
        found: Result<Option<String>, CheckError>,
        elevated: bool,
    ) -> Self {
        match (self, found) {
            // A failure read from the outcome file stays when the check finds the same version:
            // the owner dismisses it, or a newer version replaces it.
            (state @ Self::Failed(..), Ok(Some(found))) if state.startable() == Some(&found) => {
                state
            }
            (state, Ok(found)) => state.after_check_as(found, elevated),
            (state, Err(_)) => state,
        }
    }

    /// Whether an update may start: not while one runs, and not after one is installed and
    /// waits for a reopen, whatever version a dialog still shows.
    pub fn may_start(&self) -> bool {
        !matches!(
            self,
            Self::Running(_) | Self::StillRunning(..) | Self::Done(_) | Self::RestartWindows(_)
        )
    }

    /// The version that is installed and waits for a reopen.
    pub fn installed(&self) -> Option<&str> {
        match self {
            Self::Done(version) | Self::RestartWindows(version) => Some(version),
            _ => None,
        }
    }

    /// The version of an offer that nothing has installed yet: its release notes are there to read.
    /// An offer that this app cannot start itself (an administrator window, a global Scoop install)
    /// and the retry of a failed update count.
    pub fn offered(&self) -> Option<&str> {
        match self {
            Self::Available(version) | Self::Elevated(version) | Self::ScoopGlobal(version) => {
                Some(version)
            }
            Self::Failed(version, _) if newer(version, CURRENT) => Some(version),
            _ => None,
        }
    }

    /// The version an update would install, when one may start now.
    pub fn startable(&self) -> Option<&str> {
        match self {
            Self::Available(version) => Some(version),
            Self::Failed(version, _) if newer(version, CURRENT) => Some(version),
            _ => None,
        }
    }

    /// The state after one tick of the poll of a running app: the outcome files of windows that
    /// are gone and the restart of Windows are read (see [`pending_state_at`]) and show as
    /// [`Self::after_outcome`] says. A running or finished update keeps its state and leaves the
    /// files alone: a read would drop an outcome that nothing shows. The second part is a failure
    /// that the state could not show (see [`Self::after_outcome`]).
    #[must_use]
    pub fn after_poll_at(
        self,
        dir: &Path,
        restart: Option<&Path>,
        app: App,
        current: &str,
        booted: Boot,
        alive: &dyn Fn(ProcessId) -> bool,
    ) -> (Self, Option<Self>) {
        if matches!(self, Self::StillRunning(..)) {
            // While the process of the attempt lives, nothing ends it: its outcome file may be there
            // already (the script writes it, then cleans up), and it stays unread until the process
            // has ended. The file of this process is read although the process of the app lives: it
            // is the file of the script that this app started and waits for.
            let Some(end) = self.still_running_end() else {
                return (self, None);
            };
            let own = dir.join(app.outcome_file(ProcessId::this()));
            return self.after_still_running(
                take_own(&own, None),
                end,
                restart_file_at(restart, booted),
            );
        }
        if matches!(
            self,
            Self::Running(_) | Self::Done(_) | Self::RestartWindows(_)
        ) {
            return (self, None);
        }
        self.after_outcome(pending_state_at(dir, restart, app, current, booted, alive))
    }

    /// Whether the process of the attempt of this state has ended, and how. `None` while it runs,
    /// whatever its outcome file says: the state keeps its busy lock, so no second attempt starts
    /// beside the first. `Some(end)` once it has ended, with its exit code when the attempt is known
    /// (the slot of the attempt goes with this read). An attempt that no slot knows (a state made by
    /// hand) has no process to wait for.
    fn still_running_end(&self) -> Option<Option<LateEnd>> {
        let Self::StillRunning(_, attempt) = self else {
            return Some(None);
        };
        match settle_attempt(*attempt) {
            Progress::Live => None,
            Progress::Ended(end) => Some(Some(end)),
            Progress::Unknown => Some(None),
        }
    }

    /// The state of an install whose script ran on when the app stopped waiting, and whose process
    /// has ended (see [`Self::still_running_end`]). The script ends it in one of three ways, and the
    /// first that is there decides: the exit code of the script (`late`, handed over when the
    /// process ends: 3010 is a restart of Windows, 4002 a result that could not be recorded, any
    /// other code a failure whose cause the file of the attempt gives, as before the limit), the
    /// outcome that the script wrote to the file of this process (`own`), or a restart of Windows
    /// that its restart file holds. With none of them the state stays. The outcome files of other
    /// windows stay alone: nothing here shows them.
    #[must_use]
    fn after_still_running(
        self,
        own: Option<(Outcome, bool)>,
        late: Option<LateEnd>,
        restart: Option<String>,
    ) -> (Self, Option<Self>) {
        let Self::StillRunning(version, _) = &self else {
            return (self, None);
        };
        let state = match (late, own, restart) {
            (Some(late), own, _) => {
                let machine = late.machine || own.as_ref().is_some_and(|(_, machine)| *machine);
                match after_exit(&late.log, own) {
                    Ok(finished) if finished.restart_windows => {
                        Self::RestartWindows(version.clone())
                    }
                    Ok(_) if machine => Self::None,
                    Ok(_) => Self::Done(version.clone()),
                    Err(cause) => Self::Failed(version.clone(), cause),
                }
            }
            (None, Some((outcome, machine)), _) => ended_state(outcome, machine),
            (None, None, Some(version)) => Self::RestartWindows(version),
            (None, None, None) => return (self, None),
        };
        (state, None)
    }

    /// `after_poll_at` for the files of this app.
    #[must_use]
    pub fn after_poll(self) -> (Self, Option<Self>) {
        if matches!(self, Self::StillRunning(..)) {
            return match outcome_dir() {
                Some(dir) => self.after_poll_at(
                    &dir,
                    restart_pending_path().as_deref(),
                    this_app(),
                    CURRENT,
                    system_boot(),
                    &process_running,
                ),
                // No place for the files: only the exit code of the script can end the state.
                None => match self.still_running_end() {
                    Some(end) => self.after_still_running(None, end, None),
                    None => (self, None),
                },
            };
        }
        if matches!(
            self,
            Self::Running(_) | Self::Done(_) | Self::RestartWindows(_)
        ) {
            return (self, None);
        }
        self.after_outcome(pending_state())
    }

    /// The state after the outcome file of an update was read again while the app runs (`pending`
    /// is [`pending_state`]). An outcome that the script wrote after the app started shows now: a
    /// restart of Windows replaces an offer, and a failure replaces the offer of its own version or
    /// an older failure. A running or finished update keeps its state, and so does a state that
    /// no outcome touches. A failure that arrives while a newer offer is shown is not dropped: the
    /// offer stays, and the failure comes back as the second part, for the app to show as a notice.
    #[must_use]
    pub fn after_outcome(self, pending: UpdateState) -> (Self, Option<Self>) {
        let replaces = match (&self, &pending) {
            // A restart that is due replaces the state of a script that still runs only after the
            // process has ended: the busy lock holds until then.
            (Self::StillRunning(_, attempt), Self::RestartWindows(_)) => !attempt_is_live(*attempt),
            (
                Self::Running(_) | Self::StillRunning(..) | Self::Done(_) | Self::RestartWindows(_),
                _,
            ) => false,
            (_, Self::RestartWindows(_)) => true,
            (Self::None | Self::Failed(..), Self::Failed(..)) => true,
            (
                Self::Available(offer) | Self::Elevated(offer) | Self::ScoopGlobal(offer),
                Self::Failed(version, _),
            ) => offer == version,
            _ => false,
        };
        if replaces {
            if let Self::StillRunning(_, attempt) = &self {
                drop_attempt(*attempt);
            }
            return (pending, None);
        }
        // A failure that no state shows is a notice. A running or finished update keeps its own
        // text, and a restart already says what is due.
        let unseen = matches!(pending, Self::Failed(..))
            && matches!(
                self,
                Self::Available(_) | Self::Elevated(_) | Self::ScoopGlobal(_)
            );
        (self, unseen.then_some(pending))
    }
}

/// The cause of a failed update in the words of the language: a cause that the script names by a
/// code (see [`CAUSE_UAC_CANCELLED`]) is a word, and any other cause is the text as it came.
fn failure_text(w: &Words, error: &str) -> String {
    if error == CAUSE_UAC_CANCELLED {
        w.update.uac_cancelled.to_owned()
    } else if error == CAUSE_UAC_CANCELLED_TASK {
        w.update.uac_cancelled_task.to_owned()
    } else if error == CAUSE_NOT_RECORDED {
        w.update.not_recorded.to_owned()
    } else if error == CAUSE_NOT_PUBLISHED {
        w.update.not_published.to_owned()
    } else {
        error.to_owned()
    }
}

/// What a failed outcome holds in place of a cause when the script says that the owner cancelled
/// the administrator prompt (`"cause": "uac-cancelled"`): the app words it.
pub const CAUSE_UAC_CANCELLED: &str = "uac-cancelled";

/// The same cancelled prompt of the second step: the install of the SYSTEM task, after the MSI was
/// installed or while it already is. Its words must not say that nothing was installed.
pub const CAUSE_UAC_CANCELLED_TASK: &str = "uac-cancelled-task";

/// Why a check for a newer release failed. The words come when the dialog shows, so the title and
/// the detail share one language.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckError {
    NoUsableVersion,
    Run(String),
}

impl CheckError {
    pub fn text(&self, w: &Words) -> String {
        match self {
            Self::NoUsableVersion => w.update.no_usable_version.to_owned(),
            Self::Run(error) => error.clone(),
        }
    }
}

/// How much of an answer without a version the log of the check keeps.
const ANSWER_KEPT: usize = 400;

/// The first `max` bytes of `text`, cut at a character boundary.
fn head_of(text: &str, max: usize) -> &str {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Replaces the whole answer in the log of the check by what was found in it.
fn log_answer(runner: &Runner, index: usize, latest: Option<&str>, answer: &str) {
    let kept = match latest {
        Some(version) => format!("latest release: {version}"),
        None => format!(
            "{}\n(no version found; the answer is cut to {ANSWER_KEPT} bytes)",
            head_of(answer, ANSWER_KEPT)
        ),
    };
    runner.replace_stdout(index, kept);
}

/// The newer version GitHub lists, when there is one.
pub fn check(runner: &Runner) -> Result<Option<String>, CheckError> {
    let exe = std::env::current_exe().unwrap_or_default();
    let source = check_source(Platform::current(), &exe.to_string_lossy());
    let call = source_invocation(Platform::current(), source);
    check_call(runner, &call, source)
}

/// Runs the check `call` and logs its answer. A check that fails or breaks off logs the start of
/// its answer, cut, as a check without a version does: the release URL never stays in the log.
fn check_call(
    runner: &Runner,
    call: &Invocation,
    source: CheckSource,
) -> Result<Option<String>, CheckError> {
    let (index, outcome) = runner.run_logged(std::path::Path::new(&call.program), &call.args);
    let log = match outcome {
        Ok(log) => log,
        Err(error) => {
            let answer = runner
                .logs()
                .get(index)
                .map(|entry| entry.stdout.clone())
                .unwrap_or_default();
            log_answer(runner, index, None, &answer);
            return Err(CheckError::Run(error));
        }
    };
    let latest = match source {
        CheckSource::Release => latest_version(&log.stdout).ok(),
        CheckSource::ScoopBucket => manifest_version(&log.stdout),
    };
    // The log keeps the version that was found, not the whole answer of the server: hundreds of
    // lines of release files bury what IT looks for. An answer that gives no version keeps its
    // start, cut.
    log_answer(runner, log.index, latest.as_deref(), &log.stdout);
    let latest = latest.ok_or(CheckError::NoUsableVersion)?;
    Ok(newer(&latest, CURRENT).then_some(latest))
}

/// Whether this app runs with an administrator token. Such an app does not update itself: the
/// update and its files belong to the user who opened the app without administrator rights.
pub fn running_elevated() -> bool {
    #[cfg(windows)]
    {
        process_token_elevated()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Whether the token of this process is elevated. False when Windows does not say. It reads the
/// token itself, so an app built without the typed client library (the admin app alone) sees it.
#[cfg(windows)]
fn process_token_elevated() -> bool {
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION_CLASS: u32 = 20;
    #[repr(C)]
    struct TokenElevation {
        token_is_elevated: u32,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> isize;
        fn CloseHandle(handle: isize) -> i32;
    }
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(process: isize, access: u32, token: *mut isize) -> i32;
        fn GetTokenInformation(
            token: isize,
            class: u32,
            information: *mut std::ffi::c_void,
            length: u32,
            returned: *mut u32,
        ) -> i32;
    }
    let mut token: isize = 0;
    // SAFETY: the process handle is the pseudo handle of this process, and `token` is a valid
    // out pointer.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return false;
    }
    let mut elevation = TokenElevation {
        token_is_elevated: 0,
    };
    let mut returned = 0u32;
    // SAFETY: `elevation` is a TOKEN_ELEVATION of the size given, and the token is open for query.
    let read = unsafe {
        GetTokenInformation(
            token,
            TOKEN_ELEVATION_CLASS,
            (&mut elevation as *mut TokenElevation).cast::<std::ffi::c_void>(),
            size_of::<TokenElevation>() as u32,
            &mut returned,
        )
    };
    // SAFETY: the token was opened above and is closed once.
    unsafe { CloseHandle(token) };
    read != 0 && elevation.token_is_elevated != 0
}

/// How an update that did not fail ended.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Finished {
    /// The installer asks for a restart of Windows before the new version is in place.
    pub restart_windows: bool,
    /// The update goes on after this app quits: the app has to quit now.
    pub quit: bool,
    /// The install script still runs after `INSTALL_WAIT`: it is no failure and no success. The
    /// script goes on, and its outcome file says later how it ended (see
    /// [`UpdateState::StillRunning`]).
    pub still_running: bool,
    /// The attempt whose script still runs, with `still_running`: the state that shows it holds the
    /// same attempt (see [`UpdateState::StillRunning`]).
    pub attempt: Option<Attempt>,
}

/// How long the app waits for an MSI install script (the MSI update and the install for the whole
/// computer, see [`Invocation::long_wait`]). A slow download, a prompt that waits for the owner and a
/// slow `msiexec` fit in it. When it is over and the script still runs, the app does not stop it and
/// does not call it a failure.
pub const INSTALL_WAIT: Duration = Duration::from_secs(30 * 60);
/// How long any other command of an update (the shell line of a package manager) is waited for. It is
/// stopped after that.
const COMMAND_WAIT: Duration = Duration::from_secs(600);

/// The exit code of msiexec, and of the install script, when Windows has to restart.
pub const EXIT_RESTART: i32 = 3010;
/// The exit code of the install script when it could not record how it ended.
pub const EXIT_NOT_RECORDED: i32 = 4002;
/// The cause that `run` gives for [`EXIT_NOT_RECORDED`]: the app words it.
pub const CAUSE_NOT_RECORDED: &str = "result-not-recorded";
/// The cause that the Scoop update script records when `scoop update` ended with the version that ran
/// before: the bucket lists the release before the package is published. The app words it.
pub const CAUSE_NOT_PUBLISHED: &str = "package-not-published";

/// Runs the update. A command that outlives the app starts and is not waited for. Any other runs to
/// its end. The operation reads only its own outcome file, the one that the call names in
/// `OPEN_PACT_UPDATE_OUTCOME`: no other window takes it. Windows has to restart when the command
/// ends with [`EXIT_RESTART`], whether or not its restart file could be written.
pub fn run(runner: &Runner, call: &Invocation) -> Result<Finished, String> {
    run_waiting(runner, call, INSTALL_WAIT, COMMAND_WAIT)
}

/// `run`, with the two waits given: `install_wait` for a script that records an outcome (it is left
/// running when the wait is over), `command_wait` for any other command (it is stopped). A test sets them.
fn run_waiting(
    runner: &Runner,
    call: &Invocation,
    install_wait: Duration,
    command_wait: Duration,
) -> Result<Finished, String> {
    if call.detached {
        runner
            .with_env(&call.env)
            .start_detached(Path::new(&call.program), &call.args)?;
        return Ok(Finished {
            quit: true,
            ..Finished::default()
        });
    }
    let own = call
        .env
        .iter()
        .find(|(name, _)| name == OUTCOME_ENV)
        .map(|(_, path)| PathBuf::from(path));
    // The path is the same for every operation of this process. A file that an earlier operation
    // left (its read failed once) is no result of this one: it goes before the command starts.
    if let Some(stale) = &own {
        let _ = std::fs::remove_file(stale);
    }
    // An install script is left running at the deadline: it is no failure yet. Its exit code, that
    // the runner hands over when its process ends, and then its outcome file decide later (see
    // [`UpdateState::StillRunning`]). The code goes to the slot of this attempt and to no other: two
    // attempts that share an outcome file never end each other. Any other command is stopped, as
    // before.
    let attempt = call
        .long_wait
        .then(|| begin_attempt(is_machine_install(&call.env)));
    let waiting = match attempt {
        Some(attempt) => runner
            .with_timeout(install_wait)
            .keeping_running()
            .reporting_late_end(move |log| end_attempt(attempt, log)),
        None => runner.with_timeout(command_wait),
    };
    let log =
        match waiting
            .with_env(&call.env)
            .stream_any(Path::new(&call.program), &call.args, |_| {})
        {
            Ok(log) => log,
            Err(error) => {
                if let Some(attempt) = attempt {
                    drop_attempt(attempt);
                }
                return Err(error);
            }
        };
    if log.end == crate::End::Running {
        return Ok(Finished {
            still_running: true,
            attempt,
            ..Finished::default()
        });
    }
    // The command ended by itself, or it was stopped: its attempt is over, and its slot goes.
    if let Some(attempt) = attempt {
        drop_attempt(attempt);
    }
    // The script wrote how it ended. This read removes the file, so nothing else finds it.
    let outcome = own.and_then(|path| take_own(&path, None));
    after_exit(&log, outcome)
}

/// One run of an install script that the app may stop waiting for. Every run gets its own number
/// and the time it started, so the exit code and the outcome file of one run are never read as
/// the end of another, whatever outcome file the two share.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attempt {
    number: u64,
    started_ms: u64,
}

impl Attempt {
    /// The attempt that no process of this app runs: the state of a window that holds no running
    /// script (a state made by hand, in a test). It has no slot, so only the files decide.
    pub const NONE: Self = Self {
        number: 0,
        started_ms: 0,
    };

    fn start() -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        Self {
            number: NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            started_ms: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| {
                    u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
                }),
        }
    }
}

/// How an install script that the app stopped waiting for ended: its exit code and the last bytes of
/// its output (see [`crate::LATE_TAIL`]), and whether it was the install for the whole computer
/// (`msi-machine`).
#[derive(Clone, Debug)]
struct LateEnd {
    log: crate::CommandLog,
    machine: bool,
}

/// What the app holds of an attempt whose script still runs after the wait: whether it is the
/// install for the whole computer, and, once its process has ended, how it ended.
struct Slot {
    attempt: Attempt,
    machine: bool,
    ended: Option<crate::CommandLog>,
    /// When the process ended: a slot that nobody polls goes an hour after it.
    ended_at: Option<std::time::Instant>,
}

/// How long the slot of an ended attempt waits for its poll.
const ENDED_KEEP: Duration = Duration::from_secs(60 * 60);
/// The slots that stay when attempts end and nobody polls them (a running attempt always stays). A
/// window starts one attempt at a time, so the number is a safety net, not a working limit: it is
/// above what the tests of this module (which share the list and run in parallel) hold at once.
const ATTEMPTS_KEPT: usize = 16;

/// Drops the slots that nobody polls: an ended slot older than `ENDED_KEEP`, then the oldest ended
/// ones while more than `ATTEMPTS_KEPT` slots are left. A slot whose process runs is never dropped.
fn prune_attempts(slots: &mut Vec<Slot>, now: std::time::Instant) {
    slots.retain(|slot| {
        slot.ended_at
            .is_none_or(|at| now.saturating_duration_since(at) <= ENDED_KEEP)
    });
    while slots.len() > ATTEMPTS_KEPT {
        let Some(oldest) = slots.iter().position(|slot| slot.ended.is_some()) else {
            break;
        };
        slots.remove(oldest);
    }
}

/// The attempts whose script runs, or has ended and waits for its poll. A slot goes when its attempt
/// ends (see [`settle_attempt`]), so nothing stays after it.
static ATTEMPTS: std::sync::Mutex<Vec<Slot>> = std::sync::Mutex::new(Vec::new());

fn attempts() -> std::sync::MutexGuard<'static, Vec<Slot>> {
    ATTEMPTS.lock().unwrap_or_else(|e| e.into_inner())
}

/// Starts an attempt: its slot says that its script runs.
fn begin_attempt(machine: bool) -> Attempt {
    let attempt = Attempt::start();
    let mut slots = attempts();
    prune_attempts(&mut slots, std::time::Instant::now());
    slots.push(Slot {
        attempt,
        machine,
        ended: None,
        ended_at: None,
    });
    attempt
}

/// The process of `attempt` has ended with `log`: the slot keeps the exit code and the bounded tail
/// of the output, and nothing else of the log. No slot (the attempt was given up) keeps nothing.
fn end_attempt(attempt: Attempt, log: &crate::CommandLog) {
    let mut slots = attempts();
    if let Some(slot) = slots.iter_mut().find(|slot| slot.attempt == attempt) {
        slot.ended = Some(crate::CommandLog {
            stdout: crate::tail_of(&log.stdout, crate::LATE_TAIL),
            stderr: crate::tail_of(&log.stderr, crate::LATE_TAIL),
            exit: log.exit,
            end: crate::End::Ended,
            ..Default::default()
        });
        slot.ended_at = Some(std::time::Instant::now());
    }
    prune_attempts(&mut slots, std::time::Instant::now());
}

/// The attempt is over, or was never a running one: its slot goes.
fn drop_attempt(attempt: Attempt) {
    attempts().retain(|slot| slot.attempt != attempt);
}

/// Whether the process of `attempt` still runs.
fn attempt_is_live(attempt: Attempt) -> bool {
    attempts()
        .iter()
        .any(|slot| slot.attempt == attempt && slot.ended.is_none())
}

/// Where an attempt stands.
enum Progress {
    /// Its process runs.
    Live,
    /// Its process has ended; the slot is gone.
    Ended(LateEnd),
    /// No slot holds it.
    Unknown,
}

/// Reads the slot of `attempt`, and removes it when the process has ended.
fn settle_attempt(attempt: Attempt) -> Progress {
    let mut slots = attempts();
    let Some(at) = slots.iter().position(|slot| slot.attempt == attempt) else {
        return Progress::Unknown;
    };
    if slots[at].ended.is_none() {
        return Progress::Live;
    }
    let slot = slots.remove(at);
    match slot.ended {
        Some(log) => Progress::Ended(LateEnd {
            log,
            machine: slot.machine,
        }),
        None => Progress::Unknown,
    }
}

/// Whether the call installs the release MSI for the whole computer.
fn is_machine_install(env: &[(String, String)]) -> bool {
    env.iter()
        .any(|(name, value)| name == INSTALL_KIND_ENV && value == "msi-machine")
}

/// How the command ended, from its exit code and the outcome that it recorded.
fn after_exit(
    log: &crate::CommandLog,
    outcome: Option<(Outcome, bool)>,
) -> Result<Finished, String> {
    match log.exit {
        Some(0) => {}
        Some(EXIT_RESTART) => {
            return Ok(Finished {
                restart_windows: true,
                ..Finished::default()
            });
        }
        code => {
            // The script could not record its result: a file that is there is from an earlier
            // operation, and it says nothing about this one.
            if code == Some(EXIT_NOT_RECORDED) {
                return Err(CAUSE_NOT_RECORDED.to_owned());
            }
            // The script wrote why it failed, to the file of this attempt: that is the cause. The
            // output that the runner kept can end at the limit, long before the failure (a prompt
            // that was still open). The owner's cancel of the administrator prompt is such a cause
            // too: the script says it by a code, and the app words it, so it is no English
            // sentence inside a Czech text.
            if let Some((Outcome::Failed(_, cause), _)) = &outcome
                && !cause.trim().is_empty()
            {
                return Err(cause.clone());
            }
            return Err(crate::command_error(log));
        }
    }
    Ok(Finished::default())
}

impl Finished {
    /// The state of the banner after the update to `version` ended well, or has not ended yet.
    pub fn state(self, version: String) -> UpdateState {
        if self.still_running {
            UpdateState::StillRunning(version, self.attempt.unwrap_or(Attempt::NONE))
        } else if self.restart_windows {
            UpdateState::RestartWindows(version)
        } else {
            UpdateState::Done(version)
        }
    }
}

/// How an update ended, as the script of the update wrote it to its outcome file. The app that
/// the update closed cannot say it, and the app that opens next reads it once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The new version is installed.
    Updated(String),
    /// The update did not install the version. The text says why.
    Failed(String, String),
}

/// The two desktop apps. Each reads the files of its own update, so the two never take each
/// other's file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum App {
    Client,
    Admin,
}

impl App {
    /// The app that runs from `exe`: the admin app is `open-pact-admin`, any other is the client.
    pub fn of_exe(exe: &Path) -> Self {
        let name = exe
            .file_stem()
            .map(|stem| stem.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if name.contains("admin") {
            Self::Admin
        } else {
            Self::Client
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Admin => "admin",
        }
    }

    /// The outcome file of the process `who` of this app. Only that process reads it while it
    /// runs; when the process is gone, any window of the app may take it.
    fn outcome_file(self, who: ProcessId) -> String {
        format!("{OUTCOME_PREFIX}{}.{}.json", self.name(), who.tag())
    }

    /// The file that holds a restart of Windows that is still due (see [`restart_pending_at`]).
    fn restart_file(self) -> String {
        format!("restart-pending-{}.json", self.name())
    }
}

/// A process of this computer: its number and the time it started (a Windows FILETIME; 0 where the
/// start is unknown, and off Windows). A number alone is given to another process once the first
/// one has ended, so a file named by the number alone could be read as the file of a stranger.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessId {
    pub pid: u32,
    pub start: u64,
}

impl ProcessId {
    /// This process.
    pub fn this() -> Self {
        let pid = std::process::id();
        Self {
            pid,
            start: process_start(pid).unwrap_or(0),
        }
    }

    /// `<pid>-<start>`, as it is written in a file name.
    pub(crate) fn tag(self) -> String {
        format!("{}-{}", self.pid, self.start)
    }

    fn parse(tag: &str) -> Option<Self> {
        let (pid, start) = tag.split_once('-')?;
        Some(Self {
            pid: pid.parse().ok()?,
            start: start.parse().ok()?,
        })
    }
}

const OUTCOME_PREFIX: &str = "update-outcome-";
const OUTCOME_ENV: &str = "OPEN_PACT_UPDATE_OUTCOME";
const RESTART_ENV: &str = "OPEN_PACT_RESTART_PENDING";

/// The folder of the outcome files and the restart file.
pub fn outcome_dir() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .filter(|folder| !folder.is_empty())
        .map(|folder| PathBuf::from(folder).join("open-pact"))
}

fn this_app() -> App {
    App::of_exe(&std::env::current_exe().unwrap_or_default())
}

/// The file that the update scripts of this process write. The app passes its path in
/// `OPEN_PACT_UPDATE_OUTCOME`, so the app and the scripts never name it twice. The name holds the
/// process id: an operation of this process reads this file and no other window does.
pub fn outcome_path() -> Option<PathBuf> {
    outcome_path_for(this_app())
}

/// The outcome file of `app` for this process.
pub fn outcome_path_for(app: App) -> Option<PathBuf> {
    outcome_dir().map(|dir| dir.join(app.outcome_file(ProcessId::this())))
}

/// The file of a restart of Windows that is still due, for this app.
pub fn restart_pending_path() -> Option<PathBuf> {
    outcome_dir().map(|dir| dir.join(this_app().restart_file()))
}

/// The variables that tell a script where to write: the outcome file, and the restart file next to
/// it (named after the app of the outcome file).
fn outcome_env(path: Option<&Path>) -> Vec<(String, String)> {
    let Some(path) = path else {
        return Vec::new();
    };
    let mut env = vec![(OUTCOME_ENV.to_owned(), path.to_string_lossy().into_owned())];
    let app = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .and_then(|name| {
            name.strip_prefix(OUTCOME_PREFIX)
                .and_then(|rest| rest.split('.').next().map(str::to_owned))
        });
    if let Some(app) = app {
        env.push((
            RESTART_ENV.to_owned(),
            path.with_file_name(format!("restart-pending-{app}.json"))
                .to_string_lossy()
                .into_owned(),
        ));
    }
    env
}

/// The outcome in `text`: {"outcome": "updated" | "failed", "version": "...", "error": "...",
/// "kind": "msi-machine" | ...}.
pub fn parse_outcome(text: &str) -> Option<Outcome> {
    parse_recorded(text).map(|(outcome, _)| outcome)
}

/// The outcome in `text`, and whether it is the outcome of the MSI for the whole computer. That
/// install puts the version of the running app in place, so its version is never newer than the
/// running one.
fn parse_recorded(text: &str) -> Option<(Outcome, bool)> {
    let value: Value = serde_json::from_str(text.trim_start_matches('\u{feff}')).ok()?;
    let version = value.get("version")?.as_str()?.to_owned();
    let machine = value.get("kind").and_then(Value::as_str) == Some("msi-machine");
    let outcome = match value.get("outcome")?.as_str()? {
        "updated" => Outcome::Updated(version),
        "failed" => Outcome::Failed(
            version,
            if value.get("cause").and_then(Value::as_str) == Some(CAUSE_UAC_CANCELLED) {
                CAUSE_UAC_CANCELLED.to_owned()
            } else {
                value
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned()
            },
        ),
        _ => return None,
    };
    Some((outcome, machine))
}

/// Reads the outcome file of this very operation and removes it once it is read. Nobody else
/// reads it: another window takes only the files of processes that are gone. A file that cannot be
/// read now stays where it is: `restore` is the name it had before a reader renamed it (the file
/// goes back to it; when that rename fails too, the file stays under the name of this reader, and
/// [`take_orphans`] reads such a file of its own reader again), and a file of this operation stays
/// under its own name, so a later read finds it.
fn take_own(path: &Path, restore: Option<&Path>) -> Option<(Outcome, bool)> {
    let text = match std::fs::read(path) {
        // Bytes that are no text are a file that was read: it holds nothing usable and goes.
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(error) => {
            if error.kind() != std::io::ErrorKind::NotFound
                && let Some(original) = restore
            {
                let _ = std::fs::rename(path, original);
            }
            return None;
        }
    };
    // The outcome is used now, so the file must not show it a second time. A file that cannot be
    // removed (another process holds it without the right to delete) is emptied: a later read finds
    // nothing usable in it and removes it.
    if std::fs::remove_file(path).is_err() {
        let _ = std::fs::write(path, b"");
    }
    parse_recorded(&text)
}

/// The start time of the process `pid` (a FILETIME), or `None` when Windows does not say, and off
/// Windows.
pub fn process_start(pid: u32) -> Option<u64> {
    #[cfg(windows)]
    {
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        #[repr(C)]
        #[derive(Default)]
        struct FileTime {
            low: u32,
            high: u32,
        }
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
            fn GetProcessTimes(
                process: isize,
                created: *mut FileTime,
                exited: *mut FileTime,
                kernel: *mut FileTime,
                user: *mut FileTime,
            ) -> i32;
            fn CloseHandle(handle: isize) -> i32;
        }
        // SAFETY: the handle is opened for query, read once and closed once; every out pointer is
        // a valid FILETIME.
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle == 0 {
                return None;
            }
            let (mut created, mut exited, mut kernel, mut user) = (
                FileTime::default(),
                FileTime::default(),
                FileTime::default(),
                FileTime::default(),
            );
            let known =
                GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user) != 0;
            CloseHandle(handle);
            known.then(|| (u64::from(created.high) << 32) | u64::from(created.low))
        }
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        None
    }
}

/// What Windows says about a process number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
enum Probe {
    /// No process has this number.
    Gone,
    /// A process has it, and this account may not ask about it.
    Denied,
    /// A process runs under it; the second part is its start time, when Windows says it.
    Running(Option<u64>),
}

/// Whether the process that `probe` found is the process that started at `wanted`. A process that
/// this account may not ask about is not ours: the files of the apps are written by processes of
/// this account, and Windows lets an account ask about each of them (also about an elevated one). So
/// a number that is denied was given to a process of another account after ours ended, and the file
/// has no owner. Reading that as "runs" hid the file for as long as the stranger lived.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn is_process(probe: Probe, wanted: u64) -> bool {
    match probe {
        Probe::Gone | Probe::Denied => false,
        // The number runs: it is the process of the file only when it started at the same time.
        Probe::Running(started) => match (wanted, started) {
            (0, _) | (_, None) => true,
            (wanted, Some(started)) => wanted == started,
        },
    }
}

#[cfg(windows)]
fn probe_process(pid: u32) -> Probe {
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;
    const ERROR_ACCESS_DENIED: i32 = 5;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
        fn GetExitCodeProcess(process: isize, code: *mut u32) -> i32;
        fn CloseHandle(handle: isize) -> i32;
    }
    // SAFETY: the handle is opened for query, read once and closed once.
    let alive = unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle == 0 {
            return if std::io::Error::last_os_error().raw_os_error() == Some(ERROR_ACCESS_DENIED) {
                Probe::Denied
            } else {
                Probe::Gone
            };
        }
        let mut code = 0u32;
        let known = GetExitCodeProcess(handle, &mut code) != 0;
        CloseHandle(handle);
        !known || code == STILL_ACTIVE
    };
    if alive {
        Probe::Running(process_start(pid))
    } else {
        Probe::Gone
    }
}

/// Whether the process `who` runs: a process with that number and that start time. Another process
/// that was given the number later is another process.
pub fn process_running(who: ProcessId) -> bool {
    #[cfg(windows)]
    {
        is_process(probe_process(who.pid), who.start)
    }
    #[cfg(unix)]
    {
        // SAFETY: signal 0 only checks that the process exists. Off Windows no start time is kept.
        let result = unsafe { libc::kill(who.pid as i32, 0) };
        result == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = who;
        true
    }
}

/// The part of an outcome file name after `update-outcome-<app>.`, as the kind of file it is.
enum Found {
    /// `<pid>-<start>.json` of a process, or the `json` of the older versions (no process).
    Outcome(Option<ProcessId>),
    /// `<name>.json.<pid>-<start>.<count>.taking`: a read that renamed the file. The process is the
    /// reader. The second part is the name the file had before: `<name>.json`.
    Taking(ProcessId, String),
}

fn classify(app: App, name: &str) -> Option<Found> {
    let rest = name.strip_prefix(&format!("{OUTCOME_PREFIX}{}.", app.name()))?;
    if rest == "json" {
        return Some(Found::Outcome(None));
    }
    if let Some(tag) = rest.strip_suffix(".json") {
        return ProcessId::parse(tag).map(|who| Found::Outcome(Some(who)));
    }
    let claimed = rest.strip_suffix(".taking")?;
    let (before, count) = claimed.rsplit_once('.')?;
    let _count: u64 = count.parse().ok()?;
    let (original, reader) = before.rsplit_once('.')?;
    let original = format!("{OUTCOME_PREFIX}{}.{original}", app.name());
    ProcessId::parse(reader).map(|reader| Found::Taking(reader, original))
}

/// Takes the outcome files that no running process owns, oldest first: every
/// `update-outcome-<app>.<pid>-<start>.json` whose process is gone, and the file of the older versions.
/// Each file is first renamed to a name of this reader (so no other reader reads it too), then read
/// and removed after a read that worked. A file that cannot be read goes back to its own name, and
/// so does the renamed file of a reader that is gone: no file is deleted unread. A file of a process
/// that runs is left alone: that window reads it itself.
pub fn take_orphans(
    dir: &Path,
    app: App,
    alive: &dyn Fn(ProcessId) -> bool,
) -> Vec<(Outcome, bool)> {
    static TAKES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let me = ProcessId::this();
    // The file as it is now, the name it has when it waits, and when it was written.
    let mut orphans = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let found = match classify(app, &name) {
            Some(Found::Outcome(who)) if who.is_none_or(|who| !alive(who)) => Some(name),
            // A file that this process renamed and could not read or rename back (another process
            // held it for a moment) is the file of a reader that no longer reads it: it is taken
            // again, or it would wait until the next start.
            Some(Found::Taking(reader, original)) if reader == me || !alive(reader) => {
                Some(original)
            }
            _ => None,
        };
        if let Some(original) = found {
            let written = entry.metadata().and_then(|data| data.modified()).ok();
            orphans.push((written, entry.path(), dir.join(original)));
        }
    }
    orphans.sort_by_key(|(written, _, _)| *written);
    let mut taken = Vec::new();
    for (_, path, original) in orphans {
        let Some(mut name) = original.file_name().map(|name| name.to_os_string()) else {
            continue;
        };
        name.push(format!(
            ".{}.{}.taking",
            me.tag(),
            TAKES.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let claimed = original.with_file_name(name);
        if std::fs::rename(&path, &claimed).is_err() {
            continue;
        }
        if let Some(recorded) = take_own(&claimed, Some(&original)) {
            taken.push(recorded);
        }
    }
    taken
}

/// What Windows itself says about a restart that is due. The three places are the ones that Windows
/// Installer, Windows Update and the component servicing of Windows set; they hold for every account
/// of the computer and do not depend on a file of ours.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RebootSignals {
    /// `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager` value `PendingFileRenameOperations`
    /// is not empty. Windows Installer sets it when it has to replace a file that is in use.
    pub file_renames: bool,
    /// `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`
    /// exists.
    pub servicing: bool,
    /// `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`
    /// exists.
    pub windows_update: bool,
}

impl RebootSignals {
    /// Whether any of the three says that Windows has to restart.
    pub fn any(self) -> bool {
        self.file_renames || self.servicing || self.windows_update
    }

    /// The signals of this computer. Nothing is due off Windows.
    pub fn read() -> Self {
        #[cfg(windows)]
        {
            Self::from_reader(registry_signal)
        }
        #[cfg(not(windows))]
        {
            Self::default()
        }
    }

    /// The signals as `read` says each one: `Ok(true)` is a signal that is set, `Ok(false)` one
    /// that is not, and a "not found" (the key or the value is not there) is one that is not set. Any
    /// other error (access denied, a broken key) is a restart that may be due: the SYSTEM step
    /// stays on the safe side and waits. The reader is given, so a test reads no registry.
    pub fn from_reader(read: impl Fn(RebootSignal) -> std::io::Result<bool>) -> Self {
        let due = |signal| match read(signal) {
            Ok(set) => set,
            Err(error) => error.kind() != std::io::ErrorKind::NotFound,
        };
        Self {
            file_renames: due(RebootSignal::FileRenames),
            servicing: due(RebootSignal::Servicing),
            windows_update: due(RebootSignal::WindowsUpdate),
        }
    }
}

/// One of the three places in which Windows says that a restart is due.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RebootSignal {
    FileRenames,
    Servicing,
    WindowsUpdate,
}

/// The registry says whether `signal` is set. An error that is no "not found" is returned as it is.
#[cfg(windows)]
fn registry_signal(signal: RebootSignal) -> std::io::Result<bool> {
    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};
    let machine = RegKey::predef(HKEY_LOCAL_MACHINE);
    let key = |path: &str| machine.open_subkey_with_flags(path, KEY_READ | KEY_WOW64_64KEY);
    match signal {
        RebootSignal::FileRenames => key(r"SYSTEM\CurrentControlSet\Control\Session Manager")
            .and_then(|manager| manager.get_raw_value("PendingFileRenameOperations"))
            // An empty list of names is the two terminators of a REG_MULTI_SZ, at most four bytes.
            .map(|value| value.bytes.len() > 4),
        RebootSignal::Servicing => key(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
        )
        .map(|_| true),
        RebootSignal::WindowsUpdate => key(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
        )
        .map(|_| true),
    }
}

/// How the code tells one boot of Windows from the next.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Boot {
    /// The boot counter of Windows (see [`BOOT_ID_KEY`]). It changes at each boot and no change of
    /// the clock moves it. `None` when Windows does not say it, and off Windows.
    pub id: Option<u32>,
    /// When Windows started, from the clock of now minus the time that the computer has run. A change
    /// of the clock moves it: it is the fallback for a restart file that holds no boot counter.
    pub time: Option<SystemTime>,
}

impl Boot {
    /// A boot known only by its time, as the files of the older scripts are read.
    pub fn at(time: Option<SystemTime>) -> Self {
        Self { id: None, time }
    }
}

/// The restart of Windows that is still due: the version that was installed, or `current` when only
/// Windows says so. Two sources count and either one is enough: the restart file at `path` that our
/// script wrote after an MSI ended with 3010, and `windows` (see [`RebootSignals`]). The file is a
/// state, not an event: no reader removes it. It counts while it was written in the boot `booted`
/// (see [`restart_marker`]); a file from an earlier boot is stale and is ignored, and the script
/// replaces it at the next 3010.
///
/// This is what the step for the SYSTEM task asks. The state of the banner takes the file alone
/// (see [`restart_file_at`]): a restart that only Windows asks for must not hide an update of the app.
pub fn restart_pending_at(
    path: Option<&Path>,
    booted: Boot,
    windows: RebootSignals,
    current: &str,
) -> Option<String> {
    restart_file_at(path, booted).or_else(|| windows.any().then(|| current.to_owned()))
}

/// The version in the restart file at `path`, when it counts (see [`restart_marker`]).
fn restart_file_at(path: Option<&Path>, booted: Boot) -> Option<String> {
    path.and_then(|path| restart_marker(path, booted))
}

/// The version in the restart file at `path`, when the file was written in the boot `booted`. The
/// script records the boot counter of Windows in the file (`boot`): the same counter is the same
/// boot, another one means that Windows has restarted since, and no clock is compared, so no change of
/// the clock hides a restart that is due or keeps one that Windows has done. A file without the
/// counter (an older script), or a counter that Windows does not give now, falls back to the time:
/// the file counts while its write time is not before the start of this boot.
fn restart_marker(path: &Path, booted: Boot) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let value: Value = serde_json::from_str(text.trim_start_matches('\u{feff}')).ok()?;
    let version = value.get("version")?.as_str()?.to_owned();
    let recorded = value
        .get("boot")
        .and_then(Value::as_u64)
        .and_then(|id| u32::try_from(id).ok());
    if let (Some(recorded), Some(now)) = (recorded, booted.id) {
        return (recorded == now).then_some(version);
    }
    let written = std::fs::metadata(path)
        .and_then(|data| data.modified())
        .ok();
    match (written, booted.time) {
        (Some(written), Some(started)) if started > written => None,
        _ => Some(version),
    }
}

/// `restart_pending`, with whether our restart file holds it: `false` is a restart that only
/// Windows asks for.
pub fn restart_pending_recorded() -> Option<(String, bool)> {
    let path = restart_pending_path();
    let booted = system_boot();
    match restart_file_at(path.as_deref(), booted) {
        Some(version) => Some((version, true)),
        None => RebootSignals::read()
            .any()
            .then(|| (CURRENT.to_owned(), false)),
    }
}

/// The version of the restart of Windows that is still due, for this app.
pub fn restart_pending() -> Option<String> {
    restart_pending_at(
        restart_pending_path().as_deref(),
        system_boot(),
        RebootSignals::read(),
        CURRENT,
    )
}

/// The place of the boot counter of Windows: `BootId` of the prefetcher, a number that rises by one at
/// each boot (Microsoft's OEM guidance for memory integrity names this value as the counter of the
/// successful boots: learn.microsoft.com/windows-hardware/design/device-experiences/oem-hvci-enablement). The app and the install script read it in the same place (see `Write-RestartPending`)
/// without a prompt: the app runs as a standard user, and a value that it cannot read is the same as
/// no value (the time decides then, see [`restart_marker`]).
pub const BOOT_ID_KEY: &str =
    r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters";

/// The boot counter of Windows, or `None` when Windows does not give it (the value or the key is
/// missing or unreadable), and off Windows.
pub fn boot_id() -> Option<u32> {
    #[cfg(windows)]
    {
        use winreg::RegKey;
        use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};
        RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(BOOT_ID_KEY, KEY_READ | KEY_WOW64_64KEY)
            .and_then(|key| key.get_value::<u32, _>("BootId"))
            .ok()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// The boot that runs now. Off Windows nothing is known.
pub fn system_boot() -> Boot {
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetTickCount64() -> u64;
        }
        // SAFETY: the call takes no argument and only reads the tick count.
        let ticks = unsafe { GetTickCount64() };
        Boot {
            id: boot_id(),
            time: SystemTime::now().checked_sub(Duration::from_millis(ticks)),
        }
    }
    #[cfg(not(windows))]
    {
        Boot::default()
    }
}

/// What the banner says at the start of the app about the update that ran before. An update that
/// is in place already (the running version is the one in the file, or newer) says nothing.
/// `machine` is the MSI for the whole computer: it installs the version of the running app, so
/// its outcome counts for the same version.
pub fn outcome_state(outcome: Outcome, machine: bool, current: &str) -> UpdateState {
    let open = |version: &str| machine || newer(version, current);
    match outcome {
        Outcome::Updated(_) => UpdateState::None,
        Outcome::Failed(version, error) if open(&version) => UpdateState::Failed(version, error),
        Outcome::Failed(..) => UpdateState::None,
    }
}

/// The state of an install that the app waited for, from the outcome that its script wrote after the
/// app stopped waiting (see [`UpdateState::StillRunning`]). An update that is in place shows as
/// installed, and waits for a reopen like any finished update. The install for the whole computer
/// leaves no banner when it worked: its own row of the task shows what is next.
fn ended_state(outcome: Outcome, machine: bool) -> UpdateState {
    match outcome {
        Outcome::Updated(_) if machine => UpdateState::None,
        Outcome::Updated(version) => UpdateState::Done(version),
        Outcome::Failed(version, error) => UpdateState::Failed(version, error),
    }
}

/// The state of the orphaned outcome files and the restart of Windows (see [`pending_state_at`]).
/// A failure of an install for a global Scoop app is the text of its command (see
/// [`UpdateState::for_scoop_global`]), never a retry.
pub fn pending_state() -> UpdateState {
    let state = match outcome_dir() {
        Some(dir) => pending_state_at(
            &dir,
            restart_pending_path().as_deref(),
            this_app(),
            CURRENT,
            system_boot(),
            &process_running,
        ),
        None => UpdateState::None,
    };
    state.for_scoop_global(scoop_global_here())
}

/// `pending_state` for the files in `dir`. The orphaned outcomes are taken, oldest first, and
/// the last one that says something is the state. A restart of Windows that our script recorded
/// (the restart file at `restart`) is the state whatever the outcomes say. What Windows says by
/// itself is no state: it blocks the SYSTEM step (see [`restart_pending_at`]) and leaves the offer of
/// an update of the app alone.
pub fn pending_state_at(
    dir: &Path,
    restart: Option<&Path>,
    app: App,
    current: &str,
    booted: Boot,
    alive: &dyn Fn(ProcessId) -> bool,
) -> UpdateState {
    let from_outcomes = take_orphans(dir, app, alive)
        .into_iter()
        .map(|(outcome, machine)| outcome_state(outcome, machine, current))
        .rfind(|state| *state != UpdateState::None)
        .unwrap_or(UpdateState::None);
    match restart_file_at(restart, booted) {
        Some(version) => UpdateState::RestartWindows(version),
        None => from_outcomes,
    }
}

/// The row for a newer command line tool. The second part is the command that updates it, or
/// `None` when the app update brings the tool.
pub fn cli_notice<'a>(
    w: &Words,
    latest: &str,
    command: Option<&'a str>,
) -> (String, Option<&'a str>) {
    let command = command.filter(|c| !c.trim().is_empty());
    let mut text = (w.update.cli_available)(latest);
    if command.is_none() {
        text.push_str(w.update.app_update_brings_cli);
    }
    (text, command)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::words::{CS, EN};

    #[cfg(unix)]
    fn logged_answer(latest: Option<&str>, answer: &str) -> String {
        let runner = Runner::default();
        let call = Invocation::new("/bin/echo", &["a long answer"]);
        let log = runner
            .run(std::path::Path::new(&call.program), &call.args)
            .unwrap();
        log_answer(&runner, log.index, latest, answer);
        let logs = runner.logs();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].exit, Some(0));
        logs[0].stdout.clone()
    }

    #[cfg(unix)]
    #[test]
    fn the_log_of_the_update_check_holds_the_version_and_not_the_release_url() {
        let redirect_url = "https://github.com/gaboe/open-pact/releases/tag/v0.10.4";
        let version = latest_version(redirect_url);
        assert_eq!(version.as_deref(), Ok("0.10.4"));
        assert_eq!(
            logged_answer(version.as_ref().ok().map(String::as_str), redirect_url),
            "latest release: 0.10.4"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_redirect_without_a_tag_keeps_the_translated_error_and_the_url_in_the_log() {
        let runner = Runner::default();
        let url = "https://github.com/gaboe/homebrew-tap/releases";
        let call = Invocation::new("/bin/echo", &[url]);
        let result = check_call(&runner, &call, CheckSource::Release);
        assert_eq!(result, Err(CheckError::NoUsableVersion));
        let logs = runner.logs();
        assert_eq!(logs.len(), 1);
        assert!(logs[0].stdout.contains(url), "{:?}", logs[0].stdout);
        assert!(
            logs[0].stdout.contains("no version found"),
            "{:?}",
            logs[0].stdout
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_check_logs_the_start_of_its_answer_cut() {
        let runner = Runner::default();
        let release = format!(
            r#"{{"tag_name":"v999.0.0","assets":[{}]}}"#,
            vec![r#"{"name":"a-very-long-file-name.zip"}"#; 200].join(",")
        );
        let script = format!("printf '%s' '{release}'; exit 18");
        let call = Invocation::new("/bin/sh", &["-c", script.as_str()]);
        let result = check_call(&runner, &call, CheckSource::Release);
        assert!(matches!(result, Err(CheckError::Run(_))), "{result:?}");
        let logs = runner.logs();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].exit, Some(18));
        assert!(logs[0].stdout.contains("cut to"), "{:?}", logs[0].stdout);
        assert!(logs[0].stdout.len() < 500, "{}", logs[0].stdout.len());
    }

    #[cfg(unix)]
    #[test]
    fn two_overlapping_checks_each_replace_their_own_log_entry() {
        let runner = Runner::default();
        let call = Invocation::new("/bin/echo", &["same call"]);
        let path = std::path::Path::new(&call.program);
        // Both checks have started; the first one ends after the second one made its entry.
        let first = runner.run(path, &call.args).unwrap().index;
        let second = runner.run(path, &call.args).unwrap().index;
        assert_ne!(first, second);
        log_answer(&runner, first, Some("1"), "{}");
        log_answer(&runner, second, Some("2"), "{}");
        let logs = runner.logs();
        assert_eq!(logs[first].stdout, "latest release: 1");
        assert_eq!(logs[second].stdout, "latest release: 2");
    }

    #[cfg(unix)]
    #[test]
    fn an_answer_with_no_version_is_logged_cut() {
        let answer = "é".repeat(1000);
        let logged = logged_answer(None, &answer);
        assert!(logged.starts_with("éééé"));
        assert!(logged.len() < ANSWER_KEPT + 100, "{}", logged.len());
        assert!(logged.contains("no version found"));
    }

    const SCOOP: &str = r"C:\Users\fictional\scoop\apps\open-pact-desktop\current\open-pact.exe";

    #[test]
    fn newer_compares_numbers_not_text() {
        assert!(newer("0.1.1", "0.1.0"));
        assert!(newer("v0.10.0", "0.9.0"));
        assert!(!newer("0.1.0", "0.1.0"));
        assert!(!newer("0.1.0", "0.2.0"));
        assert!(newer("0.2.0", "0.2.0-rc.1"));
        assert!(!newer("0.2.0-rc.1", "0.2.0"));
        assert!(!newer("latest", "0.1.0"));
    }

    #[test]
    fn newer_orders_prereleases_by_semver_precedence() {
        assert!(newer("0.13.0-rc.2", "0.13.0-rc.1"));
        assert!(!newer("0.13.0-rc.1", "0.13.0-rc.2"));
        assert!(newer("0.13.0-rc.10", "0.13.0-rc.9"));
        assert!(newer("0.13.0-rc.1", "0.13.0-beta.2"));
        assert!(!newer("0.13.0-rc.1", "0.13.0-rc.1"));
        assert!(!newer("0.13.0-rc.1+build.2", "0.13.0-rc.1+build.1"));
    }

    #[test]
    fn a_release_version_has_no_build_part_and_nothing_around_it() {
        for bad in [
            "0.2.0+build",
            "0.2.0 ",
            "vv0.2.0",
            "0.2",
            "0.2.0/../x",
            "0.2.0-",
        ] {
            let url = format!("https://github.com/gaboe/open-pact/releases/tag/{bad}");
            assert!(latest_version(&url).is_err(), "{bad}");
        }
        assert_eq!(manifest_version(r#"{"version":"0.10.3+x"}"#), None);
    }

    #[test]
    fn every_unstarted_offer_has_notes_to_read() {
        let version = || "9.9.9".to_owned();
        assert_eq!(UpdateState::Available(version()).offered(), Some("9.9.9"));
        assert_eq!(UpdateState::Elevated(version()).offered(), Some("9.9.9"));
        assert_eq!(UpdateState::ScoopGlobal(version()).offered(), Some("9.9.9"));
        assert_eq!(
            UpdateState::Failed(version(), "x".into()).offered(),
            Some("9.9.9")
        );
        assert_eq!(
            UpdateState::Failed(CURRENT.into(), "x".into()).offered(),
            None
        );
        assert_eq!(UpdateState::Running(version()).offered(), None);
        assert_eq!(UpdateState::Done(version()).offered(), None);
        assert_eq!(UpdateState::None.offered(), None);
    }

    #[test]
    fn the_release_redirect_gives_its_version_or_a_clear_error() {
        assert_eq!(
            latest_version("https://github.com/gaboe/open-pact/releases/tag/v0.1.1").as_deref(),
            Ok("0.1.1")
        );
        assert_eq!(
            latest_version("https://github.com/gaboe/open-pact/releases/tag/0.2.0").as_deref(),
            Ok("0.2.0")
        );
        assert_eq!(
            latest_version("https://github.com/gaboe/open-pact/releases/tag/v0.2.0-rc.1")
                .as_deref(),
            Ok("0.2.0-rc.1")
        );
        assert_eq!(
            latest_version("https://github.com/gaboe/open-pact/releases/latest"),
            Err("latest release URL is missing /releases/tag/")
        );
        assert!(latest_version("https://github.com/gaboe/open-pact/releases/tag/nightly").is_err());
    }

    #[test]
    fn the_check_can_be_switched_off() {
        assert!(checks_enabled(None));
        assert!(checks_enabled(Some("")));
        assert!(checks_enabled(Some("0")));
        assert!(!checks_enabled(Some("1")));
    }

    /// Only a build without `OPEN_PACT_REPOSITORY` is the upstream build, so only it must name
    /// the upstream repository.
    #[test]
    fn the_default_build_updates_from_this_repository() {
        if option_env!("OPEN_PACT_REPOSITORY").is_none() {
            assert_eq!(REPOSITORY, "gaboe/open-pact");
        }
    }

    #[test]
    fn a_scoop_install_checks_the_bucket_and_every_other_install_checks_the_release() {
        assert_eq!(
            check_source(Platform::Windows, SCOOP),
            CheckSource::ScoopBucket
        );
        assert_eq!(
            check_source(
                Platform::Windows,
                r"C:\Users\fictional\AppData\Local\open-pact-desktop\open-pact.exe"
            ),
            CheckSource::Release
        );
        assert_eq!(check_source(Platform::Mac, SCOOP), CheckSource::Release);
        let call = source_invocation(Platform::Windows, CheckSource::ScoopBucket);
        assert_eq!(call.program, windows_curl());
        assert!(
            call.args
                .last()
                .unwrap()
                .ends_with("/scoop-bucket/HEAD/bucket/open-pact-desktop.json")
        );
        assert_eq!(
            source_invocation(Platform::Windows, CheckSource::Release),
            check_invocation(Platform::Windows)
        );
        assert_eq!(
            manifest_version(r#"{"version":"0.10.3","url":"x"}"#).as_deref(),
            Some("0.10.3")
        );
        assert_eq!(
            manifest_version(r#"{"version":"v0.10.3"}"#).as_deref(),
            Some("0.10.3")
        );
        assert_eq!(manifest_version(r#"{"version":"nightly"}"#), None);
        assert_eq!(manifest_version(r#"{"url":"x"}"#), None);
        assert_eq!(manifest_version("not json"), None);
    }

    /// Only an installed update that waits for a reopen offers the restart of the app.
    #[test]
    fn only_the_installed_state_offers_the_restart_of_the_app() {
        for words in [&EN, &CS] {
            let done = UpdateState::Done("0.10.3".into());
            assert!(done.restartable());
            assert_eq!(done.button(words), Some(words.update.restart_button));
            assert!(!(words.update.done)("0.10.3").contains("Quit"));
            for other in [
                UpdateState::None,
                UpdateState::Available("0.10.3".into()),
                UpdateState::Running("0.10.3".into()),
                UpdateState::StillRunning("0.10.3".into(), Attempt::NONE),
                UpdateState::Failed("0.10.3".into(), "No".into()),
                UpdateState::RestartWindows("0.10.3".into()),
                UpdateState::Elevated("0.10.3".into()),
                UpdateState::ScoopGlobal("0.10.3".into()),
            ] {
                assert!(!other.restartable(), "{other:?}");
                assert_ne!(
                    other.button(words),
                    Some(words.update.restart_button),
                    "{other:?}"
                );
            }
        }
        assert_eq!(EN.update.restart_button, "Restart open-pact");
        assert_eq!(CS.update.restart_button, "Restartovat open-pact");
    }

    /// The relaunch waits for the process to end, then opens the bundle: no command runs here.
    #[test]
    fn the_relaunch_command_waits_for_the_app_and_opens_the_same_install() {
        let mac = relaunch_invocation(
            Platform::Mac,
            "/Applications/Fictional Pact.app/Contents/MacOS/open-pact-desktop",
            4242,
        )
        .expect("a bundle");
        assert_eq!(mac.program, "/bin/sh");
        assert_eq!(
            mac.args,
            [
                "-c",
                r#"while kill -0 "$1" 2>/dev/null; do sleep 0.2; done; /usr/bin/open -n "$2""#,
                "open-pact",
                "4242",
                "/Applications/Fictional Pact.app",
            ]
        );
        assert!(mac.detached);
        assert_eq!(
            relaunch_invocation(Platform::Mac, "/fictional/bin/open-pact", 1),
            None
        );

        let windows =
            relaunch_invocation(Platform::Windows, r"C:\Fictional\open-pact-desktop.exe", 77)
                .expect("an exe");
        assert_eq!(windows.program, r"C:\Fictional\open-pact-desktop.exe");
        assert_eq!(windows.args, ["--after-pid", "77"]);
        assert!(windows.detached);
        assert_eq!(
            relaunch_invocation(Platform::Other, "/fictional/open-pact", 1),
            None
        );
    }

    #[test]
    fn a_finished_update_names_a_restart_of_windows() {
        assert_eq!(
            Finished::default().state("0.10.3".into()),
            UpdateState::Done("0.10.3".into())
        );
        let restart = Finished {
            restart_windows: true,
            ..Finished::default()
        }
        .state("0.10.3".into());
        assert_eq!(restart, UpdateState::RestartWindows("0.10.3".into()));
        assert!(!restart.may_start());
        assert_eq!(restart.installed(), Some("0.10.3"));
        assert_eq!(
            restart.clone().after_check_as(Some("0.11.0".into()), false),
            restart
        );
        assert!(restart.text(&EN).unwrap().contains("Restart Windows"));
        assert!(restart.text(&CS).unwrap().contains("Restartujte Windows"));
    }

    #[test]
    fn an_app_that_runs_as_administrator_is_told_to_reopen_instead_of_updating() {
        let found = || Some("99.0.0".to_owned());
        let elevated = UpdateState::None.after_check_as(found(), true);
        assert_eq!(elevated, UpdateState::Elevated("99.0.0".into()));
        assert_eq!(elevated.startable(), None);
        assert_eq!(elevated.button(&EN), None);
        assert!(elevated.text(&EN).unwrap().contains("99.0.0"));
        assert!(elevated.text(&CS).unwrap().contains("99.0.0"));
        assert_eq!(
            UpdateState::None.after_check_as(found(), false),
            UpdateState::Available("99.0.0".into())
        );
        // Nothing newer: the offer goes away, and a running update keeps its state.
        assert_eq!(elevated.after_check_as(None, true), UpdateState::None);
        let running = UpdateState::Running("99.0.0".into());
        assert_eq!(running.clone().after_check_as(found(), true), running);
    }

    fn locations(folders: &[&str]) -> Vec<String> {
        folders.iter().map(|folder| (*folder).to_owned()).collect()
    }

    /// Only an MSI product that Windows Installer has registered makes an app the MSI app: the
    /// folder name alone proves nothing.
    #[test]
    fn the_install_kind_follows_the_registered_msi_location() {
        let msi = locations(&[r"C:\Program Files\open-pact-client"]);
        assert_eq!(
            windows_install(r"C:\Program Files\open-pact-client\open-pact.exe", &msi),
            WindowsInstall::Msi
        );
        assert_eq!(
            windows_install(r"c:\program files\Open-Pact-Client\open-pact.exe", &msi),
            WindowsInstall::Msi
        );
        assert_eq!(
            windows_install("C:/Program Files/open-pact-client/open-pact.exe", &msi),
            WindowsInstall::Msi
        );
        // A zip that somebody unpacked under Program Files is a zip, with or without an MSI.
        assert_eq!(
            windows_install(r"C:\Program Files\open-pact-zip\open-pact.exe", &msi),
            WindowsInstall::Zip
        );
        assert_eq!(
            windows_install(r"C:\Program Files\open-pact-client\open-pact.exe", &[]),
            WindowsInstall::Zip
        );
        assert_eq!(windows_install(SCOOP, &msi), WindowsInstall::Scoop);
        assert_eq!(
            windows_install(
                r"C:\Users\fictional\AppData\Local\open-pact-desktop\open-pact.exe",
                &msi
            ),
            WindowsInstall::Zip
        );
        // A folder that only starts with the same letters is another folder.
        assert_eq!(
            windows_install(
                r"C:\Program Files\open-pact-client-tools\open-pact.exe",
                &msi
            ),
            WindowsInstall::Zip
        );
        // The install folder itself holds no app, and an empty location matches nothing.
        assert_eq!(
            windows_install(r"C:\Program Files\open-pact-client", &msi),
            WindowsInstall::Zip
        );
        assert_eq!(
            windows_install(r"C:\Program Files\open-pact.exe", &locations(&[""])),
            WindowsInstall::Zip
        );
        // Another install folder counts when the computer names it.
        assert_eq!(
            windows_install(
                r"D:\Apps\open-pact-client\open-pact.exe",
                &locations(&[r"D:\Apps\open-pact-client\"])
            ),
            WindowsInstall::Msi
        );
    }

    fn env_of<'a>(call: &'a Invocation, name: &str) -> Option<&'a str> {
        call.env
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    /// The MSI and the zip app run the script of the tag and say which they are, so the script
    /// never guesses from the folder.
    #[test]
    fn an_msi_or_zip_app_updates_through_the_script_and_names_its_kind() {
        let exe = r"C:\Program Files\open-pact-client\open-pact.exe";
        let msi = windows_update(exe, "0.10.3", WindowsInstall::Msi, None);
        let zip = windows_update(exe, "0.10.3", WindowsInstall::Zip, None);
        for call in [&msi, &zip] {
            assert_eq!(call.program, windows_powershell());
            assert!(!call.detached);
            assert!(call.args[2].contains("/v0.10.3/desktop/scripts/install-desktop.ps1"));
            assert_eq!(
                env_of(call, "OPEN_PACT_INSTALL_DIR"),
                Some(r"C:\Program Files\open-pact-client")
            );
            assert_eq!(env_of(call, "OPEN_PACT_REPOSITORY"), Some(REPOSITORY));
            assert_eq!(env_of(call, "OPEN_PACT_DESKTOP_VERSION"), Some("0.10.3"));
        }
        assert_eq!(env_of(&msi, "OPEN_PACT_INSTALL_KIND"), Some("msi"));
        assert_eq!(env_of(&zip, "OPEN_PACT_INSTALL_KIND"), Some("zip"));
    }

    #[test]
    fn a_scoop_app_hands_the_update_to_a_hidden_process_that_outlives_it() {
        let scoop = windows_update(SCOOP, "0.10.3", WindowsInstall::Scoop, None);
        assert!(scoop.detached);
        assert_eq!(scoop.program, windows_powershell());
        assert!(scoop.args.contains(&"Hidden".to_owned()));
        let script = scoop.args.last().unwrap();
        assert!(script.contains("scoop update open-pact-desktop"));
        assert!(script.contains(&format!("$appId = {};", std::process::id())));
        assert!(script.contains("'0.10.3'"));
        assert!(script.contains("Start-Process -FilePath $exe"));
    }

    #[test]
    fn the_scoop_script_waits_for_the_app_checks_the_version_and_writes_the_outcome() {
        let script = scoop_update_script(
            SCOOP,
            "0.10.3",
            4242,
            Some(Path::new(
                r"C:\Users\Fictional\AppData\Local\open-pact\update-outcome.json",
            )),
        );
        let wait = script.find("WaitForExit").unwrap();
        let update = script.find("scoop update").unwrap();
        let manifest = script.find("manifest.json").unwrap();
        let save = script.rfind("Save $kind").unwrap();
        let open = script.find("Start-Process").unwrap();
        assert!(wait < update && update < manifest && manifest < save && save < open);
        // Scoop 0.6.0 writes the manifest as scoop-manifest.json: the script reads that name when
        // manifest.json is missing, before it reads the version.
        let fallback = script.find("scoop-manifest.json").unwrap();
        let read = script.rfind("Get-Content").unwrap();
        assert!(manifest < fallback && fallback < read, "{script}");
        assert!(script.contains("$appId = 4242;"));
        assert!(script.contains("update-outcome.json"));
        assert!(script.contains("'updated'") && script.contains("'failed'"));
        // A path with a quote is a literal, not code.
        let tricky = scoop_update_script(r"C:\it's\open-pact.exe", "0.10.3", 1, None);
        assert!(tricky.contains("'C:\\it''s\\open-pact.exe'"));
        assert!(tricky.contains("$outcome = $null;"));
    }

    /// The bucket lists a release before its package is published, so `scoop update` can end with the
    /// version that ran before. The script records a cause that the app words ("not published yet"),
    /// not the log of Scoop, and keeps the old text for any other version that Scoop installed.
    #[test]
    fn a_scoop_update_that_ends_with_the_old_version_says_the_package_is_not_published() {
        let script = scoop_update_script(SCOOP, "99.0.0", 4242, None);
        assert!(script.contains(&format!("$was = '{CURRENT}';")), "{script}");
        let same = script.find("$have -eq $want").unwrap();
        let was = script.find("$have -eq $was").unwrap();
        let other = script.find("'Scoop installed ' + $have").unwrap();
        assert!(same < was && was < other, "{script}");
        assert!(
            script.contains(&format!("$text = '{CAUSE_NOT_PUBLISHED}'")),
            "{script}"
        );
        // The Scoop source of the check asks the bucket: no offer before the manifest has the version.
        assert_eq!(
            check_source(Platform::Windows, SCOOP),
            CheckSource::ScoopBucket
        );
        let state = UpdateState::Failed("99.0.0".into(), CAUSE_NOT_PUBLISHED.into());
        for words in [&EN, &CS] {
            assert_eq!(
                crate::words::library_text(words, CAUSE_NOT_PUBLISHED),
                words.update.not_published
            );
            let text = state.text(words).unwrap();
            assert!(text.contains(words.update.not_published), "{text}");
            assert!(!text.contains(CAUSE_NOT_PUBLISHED), "{text}");
        }
        assert_ne!(EN.update.not_published, CS.update.not_published);
        // It is a retry of a newer version: the button stays, so the owner tries again later.
        assert_eq!(state.startable(), Some("99.0.0"));
    }

    /// A restart file holds the boot counter of Windows: the same counter is the same boot, another
    /// one means that Windows has restarted since, whatever the clocks say (a clock that was moved
    /// before the write, or after the boot, hides nothing and keeps nothing). A file without the
    /// counter (an older script), or a counter that Windows does not give now, falls back to the
    /// times: the file counts while it was not written before the start of this boot.
    #[test]
    fn a_restart_file_counts_by_the_boot_counter_and_not_by_the_clock() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("restart-pending-client.json");
        let write = |text: &str| {
            std::fs::write(&path, text).unwrap();
            std::fs::metadata(&path).unwrap().modified().unwrap()
        };
        let hours = |count: u64| Duration::from_secs(count * 3600);
        let version = Some("0.10.3".to_owned());
        let boot = |id, time| Boot { id, time };

        let written = write(r#"{"version":"0.10.3","boot":41,"time":"t"}"#);
        // The same boot, and a clock that now says Windows started after the write (it jumped forward
        // by hours, or was set back before the write): the counter decides, the file counts.
        assert_eq!(
            restart_marker(&path, boot(Some(41), Some(written + hours(3)))),
            version
        );
        assert_eq!(
            restart_marker(&path, boot(Some(41), Some(written - hours(3)))),
            version
        );
        // Another boot, with a clock that makes the file look newer than the boot: it is stale.
        assert_eq!(
            restart_marker(&path, boot(Some(42), Some(written - hours(3)))),
            None
        );
        assert_eq!(restart_marker(&path, boot(Some(42), None)), None);

        // No counter in the file: the time rule, as before.
        let written = write(r#"{"version":"0.10.3","time":"t"}"#);
        assert_eq!(
            restart_marker(&path, boot(Some(42), Some(written - hours(1)))),
            version
        );
        assert_eq!(
            restart_marker(&path, boot(Some(42), Some(written + hours(1)))),
            None,
            "Windows started after the file was written"
        );
        // A counter in the file, none from Windows now: the time rule too, and with no time the file counts.
        let written = write(r#"{"version":"0.10.3","boot":41,"time":"t"}"#);
        assert_eq!(
            restart_marker(&path, Boot::at(Some(written - hours(1)))),
            version
        );
        assert_eq!(
            restart_marker(&path, Boot::at(Some(written + hours(1)))),
            None
        );
        assert_eq!(restart_marker(&path, Boot::default()), version);
        // A counter that is no number gives no boot: it is read as none.
        write(r#"{"version":"0.10.3","boot":"x"}"#);
        assert_eq!(restart_marker(&path, boot(Some(41), None)), version);
        // The registry place is the one that the script reads, and off Windows nothing is known.
        assert!(BOOT_ID_KEY.ends_with(r"Memory Management\PrefetchParameters"));
        if !cfg!(windows) {
            assert_eq!(system_boot(), Boot::default());
        }
    }

    /// The kind of the install decides how long the app waits, not a file or a variable: the MSI update
    /// and the install for the whole computer are long installs (waited for 30 minutes, then left
    /// running), also when the app has no outcome file, and the zip update is a command like any other
    /// (stopped after ten minutes, as it was).
    #[test]
    fn only_an_msi_install_is_a_long_wait() {
        let exe = r"C:\Users\fictional\open-pact\open-pact.exe";
        let outcome = Path::new(r"C:\Users\fictional\open-pact\update-outcome-client.1-2.json");
        for outcome in [Some(outcome), None] {
            let msi = windows_update(exe, "0.10.3", WindowsInstall::Msi, outcome);
            assert!(msi.long_wait && !msi.detached);
            let zip = windows_update(exe, "0.10.3", WindowsInstall::Zip, outcome);
            assert!(!zip.long_wait && !zip.detached);
            let machine = machine_msi_invocation_at("0.10.3", outcome);
            assert!(machine.long_wait);
            assert!(is_machine_install(&machine.env));
            assert!(!is_machine_install(&msi.env));
        }
        assert!(!shell_invocation(Platform::Windows, "scoop update").long_wait);
        assert!(INSTALL_WAIT > COMMAND_WAIT);
    }

    #[test]
    fn the_computer_wide_msi_call_names_the_kind_and_changes_no_folder() {
        let call = machine_msi_invocation_at("0.10.3", None);
        assert_eq!(call.program, windows_powershell());
        assert!(!call.detached);
        assert_eq!(env_of(&call, "OPEN_PACT_INSTALL_KIND"), Some("msi-machine"));
        assert_eq!(env_of(&call, "OPEN_PACT_DESKTOP_VERSION"), Some("0.10.3"));
        assert_eq!(env_of(&call, "OPEN_PACT_REPOSITORY"), Some(REPOSITORY));
        assert_eq!(env_of(&call, "OPEN_PACT_INSTALL_DIR"), None);
        assert!(call.args[2].contains("/v0.10.3/desktop/scripts/install-desktop.ps1"));
    }

    #[test]
    fn the_outcome_file_names_each_kind_and_only_the_restart_file_names_a_restart() {
        assert_eq!(
            parse_outcome(r#"{"outcome":"updated","version":"0.10.3"}"#),
            Some(Outcome::Updated("0.10.3".into()))
        );
        // The restart of Windows is no outcome: a file that says so is no result.
        assert_eq!(
            parse_outcome("\u{feff}{\"outcome\":\"restart-windows\",\"version\":\"0.10.3\"}"),
            None
        );
        assert_eq!(
            parse_outcome(r#"{"outcome":"failed","version":"0.10.3","error":"No"}"#),
            Some(Outcome::Failed("0.10.3".into(), "No".into()))
        );
        assert_eq!(
            parse_outcome(r#"{"outcome":"failed","version":"0.10.3"}"#),
            Some(Outcome::Failed("0.10.3".into(), String::new()))
        );
        assert_eq!(parse_outcome(r#"{"outcome":"other","version":"1"}"#), None);
        assert_eq!(parse_outcome(r#"{"outcome":"updated"}"#), None);
        assert_eq!(parse_outcome("not json"), None);

        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("update-outcome-client.4242-7.json");
        std::fs::write(&path, r#"{"outcome":"updated","version":"0.10.3"}"#).unwrap();
        assert_eq!(
            take_own(&path, None),
            Some((Outcome::Updated("0.10.3".into()), false))
        );
        assert!(!path.exists(), "the read removes the file");
        assert_eq!(take_own(&path, None), None);
        std::fs::write(&path, "garbage").unwrap();
        assert_eq!(take_own(&path, None), None);
        assert!(
            !path.exists(),
            "a file that holds nothing usable is removed too"
        );
    }

    #[test]
    fn the_banner_at_start_says_only_what_is_still_open() {
        let current = "0.10.0";
        assert_eq!(
            outcome_state(Outcome::Updated("0.10.3".into()), false, current),
            UpdateState::None
        );
        assert_eq!(
            outcome_state(
                Outcome::Failed("0.10.3".into(), "No".into()),
                false,
                current
            ),
            UpdateState::Failed("0.10.3".into(), "No".into())
        );
        assert_eq!(
            outcome_state(
                Outcome::Failed("0.10.3".into(), "No".into()),
                false,
                "0.10.3"
            ),
            UpdateState::None
        );
    }

    /// The MSI for the whole computer installs the version of the running app, so its outcome counts
    /// for the same version; the outcome of an update to a newer version needs a higher one. A failed
    /// install shows as the plain failure with its cause (verify8 A-P2-3, A-P2-4, B-P2-2, C-P2-1).
    #[test]
    fn the_failed_msi_for_the_whole_computer_is_a_plain_failure_with_its_cause() {
        let current = CURRENT;
        let failed = outcome_state(Outcome::Failed(current.into(), "No".into()), true, current);
        assert_eq!(failed, UpdateState::Failed(current.into(), "No".into()));
        // Nothing newer is on offer, so the bar has no retry button, and no update can start from it.
        assert_eq!(failed.button(&crate::words::EN), None);
        assert_eq!(failed.startable(), None);
        // A failed update to a newer version keeps its retry.
        let newer_failed = UpdateState::Failed("99.0.0".into(), "No".into());
        assert_eq!(
            newer_failed.button(&crate::words::EN),
            Some(crate::words::EN.update.retry_button)
        );
        assert_eq!(newer_failed.startable(), Some("99.0.0"));
        assert_eq!(
            outcome_state(Outcome::Updated("0.10.3".into()), true, current),
            UpdateState::None
        );
        let text = r#"{"outcome":"failed","version":"0.10.3","error":"No","kind":"msi-machine"}"#;
        assert_eq!(
            parse_recorded(text),
            Some((Outcome::Failed("0.10.3".into(), "No".into()), true))
        );
    }

    /// A restart of Windows is a state in its own file: it counts while the file was written after
    /// the last boot, no reader removes it before, and any reader removes it after (verify8 A-P2-1,
    /// A-P3-4 and the others of the shared outcome file).
    #[test]
    fn a_restart_of_windows_is_a_state_that_only_a_boot_ends() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("restart-pending-client.json");
        let written = SystemTime::now() - Duration::from_secs(60);
        let write = || {
            std::fs::write(
                &path,
                r#"{"version":"0.10.3","time":"2026-12-04T07:00:00Z"}"#,
            )
            .unwrap();
            std::fs::File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(written)
                .unwrap();
        };
        write();
        let before = written - Duration::from_secs(3600);
        let after = written + Duration::from_secs(30);
        let quiet = RebootSignals::default();
        let at = |booted| restart_pending_at(Some(&path), booted, quiet, "0.10.0");
        for _ in 0..3 {
            assert_eq!(at(Boot::at(Some(before))), Some("0.10.3".to_owned()));
            assert!(path.exists(), "no read removes a restart that counts");
        }
        // With no boot time the restart counts.
        assert_eq!(at(Boot::default()), Some("0.10.3".to_owned()));
        assert!(path.exists());
        // A boot after the write: the file is stale and says nothing, and no reader deletes it
        // (verify9 A-P2-3): the script replaces it at the next 3010.
        assert_eq!(at(Boot::at(Some(after))), None);
        assert!(path.exists(), "a stale marker is ignored, never deleted");
        assert_eq!(at(Boot::at(Some(after))), None);
        // The banner state comes from this file alone, whatever version runs, with no outcome file.
        let none = |_: ProcessId| false;
        for current in ["0.10.0", "0.10.3"] {
            assert_eq!(
                pending_state_at(
                    folder.path(),
                    Some(&path),
                    App::Client,
                    current,
                    Boot::at(Some(before)),
                    &none
                ),
                UpdateState::RestartWindows("0.10.3".into())
            );
        }
        assert!(path.exists());
        // An outcome that is not a restart never makes the banner say one.
        let failed = folder.path().join("update-outcome-client.json");
        std::fs::write(
            &failed,
            r#"{"outcome":"restart-windows","version":"0.10.3","kind":"msi"}"#,
        )
        .unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(
            pending_state_at(
                folder.path(),
                Some(&path),
                App::Client,
                "0.10.0",
                Boot::default(),
                &none
            ),
            UpdateState::None
        );
    }

    /// Windows says a restart is due in three places of its own registry, for every account and
    /// whatever became of our marker: each one alone blocks the step for the SYSTEM task, and a lost
    /// or stale marker does not hide it (verify9 A-P2-2, A-P3-8). It is no state of the app: the
    /// banner takes our marker alone, so an update of the app stays on offer (verify10 B-P3-4). The
    /// registry reader is injected: no test reads the real registry.
    #[test]
    fn a_restart_that_windows_itself_asks_for_is_a_restart_without_our_marker() {
        let folder = tempfile::tempdir().unwrap();
        let missing = folder.path().join("restart-pending-client.json");
        let none = |_: ProcessId| false;
        let signals = [
            RebootSignals {
                file_renames: true,
                ..RebootSignals::default()
            },
            RebootSignals {
                servicing: true,
                ..RebootSignals::default()
            },
            RebootSignals {
                windows_update: true,
                ..RebootSignals::default()
            },
        ];
        for windows in signals {
            assert!(windows.any());
            assert_eq!(
                restart_pending_at(Some(&missing), Boot::default(), windows, "0.10.3"),
                Some("0.10.3".to_owned()),
                "{windows:?}"
            );
            assert_eq!(
                pending_state_at(
                    folder.path(),
                    Some(&missing),
                    App::Client,
                    "0.10.3",
                    Boot::default(),
                    &none
                ),
                UpdateState::None,
                "a restart that only Windows asks for is no banner state"
            );
        }
        assert!(!RebootSignals::default().any());
        assert_eq!(
            restart_pending_at(
                Some(&missing),
                Boot::default(),
                RebootSignals::default(),
                "0.10.3"
            ),
            None
        );
        // With no folder for the marker the signals of Windows still count.
        assert_eq!(
            restart_pending_at(None, Boot::default(), signals[0], "0.10.3"),
            Some("0.10.3".to_owned())
        );
        // A stale marker with no signal says nothing; with a signal, the signal says it.
        std::fs::write(&missing, r#"{"version":"0.9.0","time":"t"}"#).unwrap();
        let future = SystemTime::now() + Duration::from_secs(3600);
        assert_eq!(
            restart_pending_at(
                Some(&missing),
                Boot::at(Some(future)),
                RebootSignals::default(),
                "0.10.3"
            ),
            None
        );
        assert_eq!(
            restart_pending_at(Some(&missing), Boot::at(Some(future)), signals[1], "0.10.3"),
            Some("0.10.3".to_owned())
        );
        assert!(missing.exists());
    }

    /// A late writer of an outcome never costs the restart: the restart file is another file than the
    /// outcome, so a script that writes an outcome after a read leaves it alone (verify8 A-P2-1).
    #[test]
    fn a_later_outcome_never_replaces_or_removes_the_restart() {
        let folder = tempfile::tempdir().unwrap();
        let restart = folder.path().join("restart-pending-client.json");
        std::fs::write(&restart, r#"{"version":"0.10.3","time":"t"}"#).unwrap();
        let outcome = folder.path().join("update-outcome-client.77-7.json");
        std::fs::write(&outcome, r#"{"outcome":"updated","version":"0.10.3"}"#).unwrap();
        let state = pending_state_at(
            folder.path(),
            Some(&restart),
            App::Client,
            "0.10.0",
            Boot::default(),
            &|_| false,
        );
        assert_eq!(state, UpdateState::RestartWindows("0.10.3".into()));
        assert!(restart.exists());
        assert!(!outcome.exists(), "the orphan outcome was taken");
    }

    /// Each app reads its own file, and the admin app reads its outcome at start as the client does.
    #[test]
    fn each_app_has_its_own_outcome_file() {
        assert_eq!(
            App::of_exe(Path::new(
                r"C:\Users\fictional\scoop\apps\open-pact-desktop\current\open-pact.exe"
            )),
            App::Client
        );
        assert_eq!(
            App::of_exe(Path::new(r"C:\Users\fictional\open-pact-admin.exe")),
            App::Admin
        );
        let client = outcome_path_for(App::Client);
        let admin = outcome_path_for(App::Admin);
        if let (Some(client), Some(admin)) = (client, admin) {
            assert_ne!(client, admin);
            // The name holds the process id and its start time, so a number that Windows gives to
            // another process later is no match (verify9 A-P3-3).
            let me = ProcessId::this().tag();
            assert!(client.ends_with(format!("update-outcome-client.{me}.json")));
            assert!(admin.ends_with(format!("update-outcome-admin.{me}.json")));
            assert_eq!(client.parent(), admin.parent());
        }
        // The scripts get the path of the app that starts them.
        let path = Path::new(
            r"C:\Users\fictional\AppData\Local\open-pact\update-outcome-client.4242.json",
        );
        let call = machine_msi_invocation_at("0.10.3", Some(path));
        assert_eq!(
            env_of(&call, "OPEN_PACT_UPDATE_OUTCOME"),
            Some(r"C:\Users\fictional\AppData\Local\open-pact\update-outcome-client.4242.json")
        );
        // The restart file is the file of the app, next to the outcome file.
        let posix = outcome_env(Some(Path::new(
            "/fictional/open-pact/update-outcome-admin.9.json",
        )));
        // The folder separator is the one of the system that runs the test.
        let restart_file = Path::new("/fictional/open-pact").join("restart-pending-admin.json");
        assert_eq!(
            posix
                .last()
                .map(|(name, path)| (name.as_str(), path.as_str())),
            Some((
                "OPEN_PACT_RESTART_PENDING",
                restart_file.to_str().expect("a plain path")
            ))
        );
    }

    /// The extended form of a path names the same folder as the plain one.
    #[test]
    fn an_extended_path_matches_the_registered_location() {
        let location = r"C:\Program Files\open-pact-client";
        assert!(under_folder(
            r"\\?\C:\Program Files\open-pact-client\open-pact.exe",
            location
        ));
        assert!(under_folder(
            r"C:\Program Files\open-pact-client\open-pact.exe",
            r"\\?\C:\Program Files\open-pact-client\"
        ));
        assert_eq!(
            windows_install(
                r"\\?\C:\Program Files\open-pact-client\open-pact.exe",
                &[location.to_owned()]
            ),
            WindowsInstall::Msi
        );
        assert!(!under_folder(
            r"\\?\C:\Program Files\open-pact-client-tools\open-pact.exe",
            location
        ));
    }

    /// The update runs after Scoop moved the `current` folder, so both the manifest and the reopened
    /// app are found there, not in the version folder of the exe that ran.
    #[test]
    fn the_scoop_script_uses_the_current_folder_not_the_version_folder() {
        let running = r"C:\Users\fictional\scoop\apps\open-pact-desktop\0.10.2\open-pact.exe";
        let current = r"C:\Users\fictional\scoop\apps\open-pact-desktop\current\open-pact.exe";
        assert_eq!(scoop_current_exe(running), current);
        assert_eq!(scoop_current_exe(current), current);
        assert_eq!(
            scoop_current_exe(r"D:\Tools\Scoop\APPS\open-pact-desktop\1.0\open-pact-admin.exe"),
            r"D:\Tools\Scoop\APPS\open-pact-desktop\current\open-pact-admin.exe"
        );
        assert_eq!(
            scoop_current_exe(r"C:\Apps\open-pact.exe"),
            r"C:\Apps\open-pact.exe"
        );
        let script = scoop_update_script(running, "0.10.3", 7, None);
        assert!(script.contains(&format!("$exe = '{current}';")), "{script}");
        assert!(!script.contains("0.10.2"), "{script}");
        assert!(script.contains("Join-Path (Split-Path -Parent $exe) 'manifest.json'"));
        assert!(script.contains("Start-Process -FilePath $exe"));
        // With `no_junction` there is no `current` folder: the script asks Scoop which folder it
        // reports as installed (`scoop prefix`), and uses it for the manifest and for the start. Only
        // when Scoop reports none, the folder of the wanted version is next, and the folder of the
        // version that ran before is the last one, so the old-version check below it is reached (the
        // package is not published yet) and the app opens again. No folder is picked by sorting the
        // names of the version folders: a leftover newer or older folder is not Scoop's choice.
        let fallback = script
            .find("if (-not (Test-Path -LiteralPath $exe))")
            .expect(&script);
        let reported = script
            .find("(& scoop prefix open-pact-desktop 2>$null | Out-String).Trim()")
            .expect(&script);
        let used = script
            .find("if ($reported -and (Test-Path -LiteralPath $reported)) { $exe = $reported }")
            .expect(&script);
        let wanted = script
            .find("$exe = Join-Path (Join-Path $apps $want) $leaf")
            .expect(&script);
        let before = script
            .find("$exe = Join-Path (Join-Path $apps $was) $leaf")
            .expect(&script);
        assert!(
            fallback < reported && reported < used && used < wanted && wanted < before,
            "{script}"
        );
        assert!(reported > script.find("scoop update").unwrap(), "{script}");
        for sorted in ["Sort-Object", "Get-ChildItem", "$installed[-1]"] {
            assert!(!script.contains(sorted), "{sorted}: {script}");
        }
        // The version that Scoop installed counts when it is not older than the wanted one (Scoop
        // may install a newer one than the one the window offered).
        let success = script
            .find("if ($have -eq $want -or $atLeast) { $kind = 'updated' }")
            .expect(&script);
        assert!(script.contains("$haveCore -gt $wantCore"), "{script}");
        assert!(
            script.find("$atLeast = ").unwrap() < success
                && success < script.find("elseif ($have -eq $was)").unwrap(),
            "{script}"
        );
        assert!(script.contains("$apps = Split-Path -Parent (Split-Path -Parent $exe)"));
        assert!(fallback < script.find("$manifest = ").unwrap(), "{script}");
        assert!(fallback > script.find("scoop update").unwrap(), "{script}");
    }

    #[test]
    fn the_scripts_come_from_the_compiled_repository() {
        assert_eq!(
            scripts_url("0.8.1"),
            format!("https://raw.githubusercontent.com/{REPOSITORY}/v0.8.1/desktop/scripts")
        );
    }

    /// The installer reads the repository from its environment, so a direct update always names
    /// the repository that this build was compiled for, in a default build too.
    #[test]
    fn a_direct_update_always_names_the_compiled_repository() {
        let mac = update_invocation_at(
            Platform::Mac,
            "/Applications/Open Pact.app/Contents/MacOS/open-pact-desktop",
            "0.9.0",
            InstallKind::Direct,
            None,
        )
        .unwrap();
        let windows = update_invocation_at(
            Platform::Windows,
            r"C:\Users\Contoso\AppData\Local\open-pact-desktop\open-pact-desktop.exe",
            "0.9.0",
            InstallKind::Direct,
            None,
        )
        .unwrap();
        for invocation in [mac, windows] {
            assert!(
                invocation
                    .env
                    .contains(&("OPEN_PACT_REPOSITORY".to_owned(), REPOSITORY.to_owned()))
            );
        }
    }

    #[test]
    fn the_check_uses_curl_with_a_twenty_second_limit_and_reads_only_the_redirect() {
        let mac = check_invocation(Platform::Mac);
        let url = format!("https://github.com/{REPOSITORY}/releases/latest");
        assert_eq!(mac.program, "curl");
        assert_eq!(
            mac.args,
            [
                "-fsS",
                "-o",
                "/dev/null",
                "-w",
                "%{redirect_url}",
                "--connect-timeout",
                "5",
                "-m",
                "20",
                url.as_str()
            ]
        );
        assert!(!mac.args.iter().any(|arg| arg.contains("api.github.com")));
        assert_eq!(check_invocation(Platform::Windows).program, windows_curl());
        assert_eq!(check_invocation(Platform::Windows).args[2], "NUL");
    }

    #[test]
    fn each_platform_updates_in_its_own_way() {
        let mac = update_invocation_at(
            Platform::Mac,
            "/Users/fictional/Applications/open-pact.app/Contents/MacOS/open-pact",
            "0.8.1",
            InstallKind::Direct,
            None,
        )
        .unwrap();
        let script = |name: &str| format!("{REPOSITORY}/v0.8.1/desktop/scripts/{name}");
        assert_eq!(mac.program, "sh");
        assert_eq!(mac.args[0], "-c");
        assert!(mac.args[1].contains(&script("install-desktop.sh")));
        assert!(!mac.args[1].contains("/main/"));
        let scoop =
            update_invocation_at(Platform::Windows, SCOOP, "0.8.1", InstallKind::Direct, None)
                .unwrap();
        assert!(scoop.detached);
        assert_eq!(scoop.program, windows_powershell());
        assert!(
            scoop
                .args
                .last()
                .unwrap()
                .contains("scoop update open-pact-desktop")
        );
        let custom = update_invocation_at(
            Platform::Windows,
            r"D:\Tools\Scoop\APPS\open-pact-desktop\1.0\open-pact-admin.exe",
            "0.8.1",
            InstallKind::Direct,
            None,
        )
        .unwrap();
        assert!(custom.detached);
        assert!(
            custom
                .args
                .last()
                .unwrap()
                .contains("scoop update open-pact-desktop")
        );
        let plain = update_invocation_at(
            Platform::Windows,
            r"C:\Users\fictional\AppData\Local\open-pact-desktop\open-pact.exe",
            "0.8.1",
            InstallKind::Direct,
            None,
        )
        .unwrap();
        assert!(plain.args[2].contains(&script("install-desktop.ps1")));
        let other_package = update_invocation_at(
            Platform::Windows,
            r"C:\scoop\apps\another\current\open-pact.exe",
            "0.8.1",
            InstallKind::Direct,
            None,
        )
        .unwrap();
        assert!(other_package.args[2].contains(&script("install-desktop.ps1")));
        assert_eq!(
            update_invocation_at(
                Platform::Other,
                "/usr/bin/open-pact",
                "0.8.1",
                InstallKind::Direct,
                None
            ),
            None
        );
    }

    #[test]
    fn a_failed_background_check_keeps_the_offer_and_the_dialog_version_may_start() {
        let offered = UpdateState::Available("0.1.1".into());
        assert_eq!(
            offered
                .clone()
                .after_background_check_as(Err(CheckError::Run("no network".into())), false),
            offered
        );
        assert_eq!(
            offered
                .clone()
                .after_background_check_as(Err(CheckError::NoUsableVersion), false),
            offered
        );
        // A check that finds another version moves the banner, but the dialog still starts its own.
        let moved = offered.after_background_check_as(Ok(Some("0.1.2".into())), false);
        assert_eq!(moved, UpdateState::Available("0.1.2".into()));
        assert!(moved.may_start());
        assert!(UpdateState::None.may_start());
        assert!(!UpdateState::Running("0.1.1".into()).may_start());
        assert!(!UpdateState::Done("0.1.1".into()).may_start());
    }

    /// A failure that the outcome file brought stays when the first check finds the same version,
    /// and a newer version replaces it.
    #[test]
    fn a_failure_from_the_outcome_file_stays_when_the_check_finds_the_same_version() {
        let failed = UpdateState::Failed("99.0.0".into(), "Scoop said no".into());
        assert_eq!(
            failed
                .clone()
                .after_background_check_as(Ok(Some("99.0.0".into())), false),
            failed
        );
        assert_eq!(
            failed.after_background_check_as(Ok(Some("99.0.1".into())), false),
            UpdateState::Available("99.0.1".into())
        );
    }

    #[test]
    fn a_command_line_runs_in_the_platform_shell() {
        assert_eq!(
            shell_invocation(Platform::Mac, "brew upgrade x").args,
            ["-c", "brew upgrade x"]
        );
        let windows = shell_invocation(Platform::Windows, "winget upgrade x");
        assert_eq!(windows.program, windows_powershell());
        assert_eq!(windows.args[2], "winget upgrade x");
    }

    #[test]
    fn the_banner_follows_the_update_through_its_states() {
        let available = UpdateState::None.after_check_as(Some("0.1.1".into()), false);
        assert_eq!(
            available.text(&EN).as_deref(),
            Some("A new version of open-pact (0.1.1) is available")
        );
        assert_eq!(available.button(&EN), Some("Update"));
        assert_eq!(available.startable(), Some("0.1.1"));
        assert_eq!(
            UpdateState::Available("0.1.1".into()).after_check_as(None, false),
            UpdateState::None
        );
        assert_eq!(UpdateState::None.text(&EN), None);
        let running = UpdateState::Running("0.1.1".into());
        assert!(running.running());
        assert_eq!(running.button(&EN), None);
        assert_eq!(
            running.clone().after_check_as(Some("0.1.2".into()), false),
            running
        );
        let failed = UpdateState::Failed("99.0.1".into(), "no network".into());
        assert_eq!(
            failed.text(&EN).as_deref(),
            Some("The update to 99.0.1 did not work: no network")
        );
        assert_eq!(failed.button(&EN), Some("Try again"));
        let done = UpdateState::Done("0.1.1".into());
        assert_eq!(
            done.clone().after_check_as(Some("0.1.1".into()), false),
            done
        );
        // No result leaves Done: newer, older, current or failed.
        assert_eq!(
            done.clone().after_check_as(Some("0.1.2".into()), false),
            done
        );
        assert_eq!(
            done.clone().after_check_as(Some("0.1.0".into()), false),
            done
        );
        assert_eq!(done.clone().after_check_as(None, false), done);
        assert_eq!(
            done.clone()
                .after_background_check_as(Err(CheckError::Run("no network".into())), false),
            done
        );
    }

    #[test]
    fn the_banner_and_the_tool_row_read_in_czech() {
        let available = UpdateState::Available("0.1.1".into());
        assert_eq!(
            available.text(&CS).as_deref(),
            Some("Je k dispozici nová verze open-pact (0.1.1)")
        );
        assert_eq!(available.button(&CS), Some("Aktualizovat"));
        assert_eq!(
            cli_notice(&CS, "0.6.1", None).0,
            "Je k dispozici nová verze pomocného programu (0.6.1). Získáte ji aktualizací aplikace."
        );
    }

    #[test]
    fn the_command_line_tool_row_names_its_command_or_the_app_update() {
        assert_eq!(
            cli_notice(&EN, "0.6.1", Some("brew upgrade open-pact-client")),
            (
                "A new version of the helper program (0.6.1) is available".to_owned(),
                Some("brew upgrade open-pact-client")
            )
        );
        assert_eq!(
            cli_notice(&EN, "0.6.1", None),
            (
                "A new version of the helper program (0.6.1) is available. Update the app to get it.".to_owned(),
                None
            )
        );
        assert_eq!(cli_notice(&EN, "0.6.1", Some("  ")).1, None);
    }

    #[test]
    fn the_update_installs_into_the_folder_the_app_runs_from() {
        let mac = update_invocation_at(
            Platform::Mac,
            "/Users/fictional/Tools/op/open-pact.app/Contents/MacOS/open-pact",
            "0.8.1",
            InstallKind::Direct,
            None,
        )
        .unwrap();
        assert_eq!(
            mac.env,
            [
                (
                    "OPEN_PACT_INSTALL_DIR".to_owned(),
                    "/Users/fictional/Tools/op".to_owned()
                ),
                ("OPEN_PACT_REPOSITORY".to_owned(), REPOSITORY.to_owned()),
                ("OPEN_PACT_DESKTOP_VERSION".to_owned(), "0.8.1".to_owned()),
                ("OPEN_PACT_PACKAGE".to_owned(), String::new()),
            ]
        );
        let plain = update_invocation_at(
            Platform::Windows,
            r"C:\Users\fictional\AppData\Local\open-pact-desktop\open-pact.exe",
            "0.8.1",
            InstallKind::Direct,
            None,
        )
        .unwrap();
        assert_eq!(
            plain.env,
            [
                (
                    "OPEN_PACT_INSTALL_DIR".to_owned(),
                    r"C:\Users\fictional\AppData\Local\open-pact-desktop".to_owned()
                ),
                ("OPEN_PACT_REPOSITORY".to_owned(), REPOSITORY.to_owned()),
                ("OPEN_PACT_DESKTOP_VERSION".to_owned(), "0.8.1".to_owned()),
                ("OPEN_PACT_INSTALL_KIND".to_owned(), "zip".to_owned()),
                ("OPEN_PACT_FROM_APP".to_owned(), "1".to_owned()),
            ]
        );
        assert!(
            update_invocation_at(Platform::Windows, SCOOP, "0.8.1", InstallKind::Direct, None)
                .unwrap()
                .env
                .is_empty()
        );
        let bare = update_invocation_at(
            Platform::Mac,
            "/Users/fictional/dev/open-pact",
            "0.8.1",
            InstallKind::Direct,
            None,
        )
        .unwrap();
        assert_eq!(
            bare.env,
            [
                ("OPEN_PACT_REPOSITORY".to_owned(), REPOSITORY.to_owned()),
                ("OPEN_PACT_DESKTOP_VERSION".to_owned(), "0.8.1".to_owned()),
                ("OPEN_PACT_PACKAGE".to_owned(), String::new()),
            ]
        );
    }

    #[test]
    fn a_package_update_names_the_package_and_no_install_folder() {
        use crate::client::Package;
        for package in [Package::Client, Package::Admin] {
            let call = update_invocation_at(
                Platform::Mac,
                &format!("{}/Contents/MacOS/open-pact", package.app()),
                "0.8.1",
                InstallKind::MacPackage(package),
                None,
            )
            .unwrap();
            assert_eq!(
                call.env,
                [
                    ("OPEN_PACT_PACKAGE".to_owned(), package.name().to_owned()),
                    ("OPEN_PACT_REPOSITORY".to_owned(), REPOSITORY.to_owned()),
                    ("OPEN_PACT_DESKTOP_VERSION".to_owned(), "0.8.1".to_owned()),
                ]
            );
            assert!(
                call.env
                    .iter()
                    .all(|(name, _)| name != "OPEN_PACT_INSTALL_DIR")
            );
            assert!(call.args[1].contains("install-desktop.sh"));
        }
    }

    /// The script of the tag installs the release the button shows, whatever GitHub lists as latest
    /// by then.
    #[test]
    fn every_installing_update_names_the_version_on_the_button() {
        let direct_mac = update_invocation_at(
            Platform::Mac,
            "/Users/fictional/Applications/open-pact.app/Contents/MacOS/open-pact",
            "0.9.2",
            InstallKind::Direct,
            None,
        )
        .unwrap();
        let package_mac = update_invocation_at(
            Platform::Mac,
            "/Applications/open-pact.app/Contents/MacOS/open-pact",
            "0.9.2",
            InstallKind::MacPackage(crate::client::Package::Client),
            None,
        )
        .unwrap();
        let windows = update_invocation_at(
            Platform::Windows,
            r"C:\Users\fictional\AppData\Local\open-pact-desktop\open-pact.exe",
            "0.9.2",
            InstallKind::Direct,
            None,
        )
        .unwrap();
        for call in [direct_mac, package_mac, windows] {
            let wanted = ("OPEN_PACT_DESKTOP_VERSION".to_owned(), "0.9.2".to_owned());
            assert_eq!(call.env.iter().filter(|pair| **pair == wanted).count(), 1);
        }
    }

    #[test]
    fn a_direct_mac_update_clears_an_inherited_package_name() {
        let call = update_invocation_at(
            Platform::Mac,
            "/Users/fictional/Applications/open-pact.app/Contents/MacOS/open-pact",
            "0.9.2",
            InstallKind::Direct,
            None,
        )
        .unwrap();
        assert!(
            call.env
                .contains(&("OPEN_PACT_PACKAGE".to_owned(), String::new()))
        );
    }

    #[cfg(unix)]
    const FAKE_CURL_DOWNLOADS: &str = r#"out=; while [ $# -gt 0 ]; do if [ "$1" = -o ]; then out=$2; fi; shift; done; printf '%s\n' 'touch "$OPEN_PACT_TEST_MARKER"' > "$out""#;

    #[cfg(unix)]
    fn mac_update_with_fake_curl(name: &str, curl: &str) -> (bool, bool) {
        use std::os::unix::fs::PermissionsExt;
        let dir =
            std::env::temp_dir().join(format!("open-pact-update-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let fake = dir.join("curl");
        std::fs::write(&fake, format!("#!/bin/sh\n{curl}\n")).unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let marker = dir.join("ran");
        let path = format!(
            "{}:{}",
            dir.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let call = update_invocation_at(
            Platform::Mac,
            "/Users/fictional/Applications/open-pact.app/Contents/MacOS/open-pact",
            "0.8.1",
            InstallKind::Direct,
            None,
        )
        .unwrap();
        let status = std::process::Command::new(&call.program)
            .args(&call.args)
            .env("PATH", path)
            .env("OPEN_PACT_TEST_MARKER", &marker)
            .status()
            .unwrap();
        let ran = marker.exists();
        std::fs::remove_dir_all(&dir).unwrap();
        (status.success(), ran)
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_installer_download_fails_the_update() {
        let (succeeded, ran) = mac_update_with_fake_curl("failed-download", "exit 22");
        assert!(!succeeded);
        assert!(!ran);
    }

    #[cfg(unix)]
    #[test]
    fn the_update_runs_the_downloaded_installer() {
        let (succeeded, ran) = mac_update_with_fake_curl("downloaded", FAKE_CURL_DOWNLOADS);
        assert!(succeeded);
        assert!(ran);
    }

    /// An admin app that does not link the client library names the system folder from what
    /// Windows says, then from `SystemRoot`, and only then from a fixed `C:` path.
    #[test]
    fn the_system_folder_is_not_a_fixed_drive() {
        assert_eq!(
            system_folder_from(
                Some(r"D:\Windows\System32".into()),
                Some(r"C:\Windows".into())
            ),
            r"D:\Windows\System32"
        );
        assert_eq!(
            system_folder_from(None, Some(r"D:\Windows\".into())),
            r"D:\Windows\System32"
        );
        assert_eq!(
            system_folder_from(Some(" ".into()), Some(String::new())),
            r"C:\Windows\System32"
        );
        assert_eq!(system_folder_from(None, None), r"C:\Windows\System32");
    }

    /// The registry holds the long path of the MSI folder, and Windows can give the exe in its 8.3
    /// short form: the install is still the MSI.
    #[test]
    fn a_short_form_path_of_the_msi_folder_is_still_the_msi() {
        let msi = vec![r"C:\Program Files\open-pact-client".to_owned()];
        let long = |path: &str| {
            path.replace("PROGRA~1", "Program Files")
                .replace("OPEN-P~1", "open-pact-client")
        };
        let short = r"C:\PROGRA~1\OPEN-P~1\open-pact.exe";
        assert_eq!(
            windows_install_with(short, &msi, &|path| path.to_owned()),
            WindowsInstall::Zip,
            "without the long form the short path is not recognised"
        );
        assert_eq!(
            windows_install_with(short, &msi, &long),
            WindowsInstall::Msi
        );
        // A short registered location counts as well.
        let short_location = vec![r"C:\PROGRA~1\OPEN-P~1".to_owned()];
        assert_eq!(
            windows_install_with(
                r"C:\Program Files\open-pact-client\open-pact.exe",
                &short_location,
                &long
            ),
            WindowsInstall::Msi
        );
        // A zip stays a zip, and the real expansion leaves a path off Windows as it is.
        assert_eq!(
            windows_install_with(r"C:\PROGRA~1\other\open-pact.exe", &msi, &long),
            WindowsInstall::Zip
        );
        if !cfg!(windows) {
            assert_eq!(long_form(short), short);
        }
    }

    /// The Scoop script never reads or keeps a restart notice: the restart is the state of its own
    /// file, which this script never touches (S2).
    #[test]
    fn the_scoop_script_leaves_the_restart_to_its_own_file() {
        let script = scoop_update_script(
            SCOOP,
            "0.10.3",
            1,
            Some(Path::new(
                r"C:\Users\fictional\AppData\Local\open-pact\update-outcome-client.4242.json",
            )),
        );
        assert!(!script.contains("restart-windows"), "{script}");
        assert!(!script.contains("LastBootUpTime"), "{script}");
        assert!(!script.contains("restart-pending"), "{script}");
    }

    /// A global Scoop install is never updated from the app: the script has no `--global` branch,
    /// and the app shows the command for the administrator instead of a button.
    /// The script writes the outcome whole to a temp file in the same folder, then renames it onto
    /// the outcome file (`File.Replace` onto a file that is there, `File.Move` onto none, never a
    /// delete first), up to five times with 200 ms between them, so the app never reads half of it
    /// and a short lock does not lose it (S7).
    #[test]
    fn the_scoop_script_writes_the_outcome_through_a_temp_file_and_a_retried_rename() {
        let script = scoop_update_script(
            SCOOP,
            "0.10.3",
            1,
            Some(Path::new(
                r"C:\Users\fictional\AppData\Local\open-pact\update-outcome-client.4242.json",
            )),
        );
        let temp = script
            .find("$outcome + '.' + [Guid]::NewGuid().ToString('N') + '.tmp'")
            .unwrap();
        let write = script.find("WriteAllText($temp").unwrap();
        let rename = script
            .find("[IO.File]::Replace($temp, $outcome, [NullString]::Value)")
            .unwrap();
        // A plain $null becomes an empty string in Windows PowerShell 5.1, and .NET rejects that as
        // the path of a backup file: the Replace would fail on every try (verify9 A-P3-1, C-P3-2).
        assert!(!script.contains("$outcome, $null)"), "{script}");
        assert!(temp < write && write < rename, "{script}");
        assert!(
            script.contains("[IO.File]::Move($temp, $outcome)"),
            "{script}"
        );
        assert!(script.contains("$try -lt 5"), "{script}");
        assert!(script.contains("Start-Sleep -Milliseconds 200"), "{script}");
        assert!(!script.contains("WriteAllText($outcome"), "{script}");
        assert!(
            !script.contains("Remove-Item -LiteralPath $outcome"),
            "{script}"
        );
        assert!(!script.contains("Move-Item"), "{script}");
    }

    #[test]
    fn a_global_scoop_install_shows_the_command_and_no_button() {
        let script = scoop_update_script(
            r"C:\ProgramData\scoop\apps\open-pact-desktop\0.10.0\open-pact.exe",
            "0.10.3",
            1,
            None,
        );
        assert!(!script.contains("--global"), "{script}");
        assert!(!script.contains("SCOOP_GLOBAL"), "{script}");
        assert!(
            script.contains("scoop update open-pact-desktop 2>&1"),
            "{script}"
        );
        let state = UpdateState::ScoopGlobal("0.10.3".into());
        assert_eq!(state.button(&EN), None);
        assert_eq!(state.startable(), None);
        for words in [&EN, &CS] {
            let text = state.text(words).unwrap();
            assert!(
                text.contains("scoop update open-pact-desktop --global"),
                "{text}"
            );
            assert!(text.contains("0.10.3"), "{text}");
        }
        assert_ne!(state.text(&EN), state.text(&CS));
        // A check that finds a version turns the offer of a global install into this state, and
        // another install keeps its button.
        let offer = UpdateState::None.after_check_as(Some("0.10.3".into()), false);
        assert_eq!(offer.clone().for_scoop_global(true), state);
        assert_eq!(offer.clone().for_scoop_global(false), offer);
        // A failure of the same version still replaces the offer.
        let failed = UpdateState::Failed("0.10.3".into(), "No".into());
        assert_eq!(state.after_outcome(failed.clone()), (failed.clone(), None));
        // A failure that offers a retry of a newer version has no button for a global app: the
        // text of the command takes its place, also when the failure came from another install of
        // the same app (verify9 B-P3-5).
        let retry = UpdateState::Failed("99.0.0".into(), "No".into());
        assert_eq!(
            retry.clone().for_scoop_global(true),
            UpdateState::ScoopGlobal("99.0.0".into())
        );
        assert_eq!(retry.clone().for_scoop_global(false), retry);
        assert_eq!(
            retry
                .after_background_check_as(Ok(Some("99.0.0".into())), false)
                .for_scoop_global(true)
                .button(&EN),
            None
        );
        // A failure of the running version (the computer-wide install) is no retry: it stays.
        let machine = UpdateState::Failed(CURRENT.into(), "No".into());
        assert_eq!(machine.clone().for_scoop_global(true), machine);
    }

    #[test]
    fn the_scoop_global_root_comes_from_the_variable_then_the_config_then_program_data() {
        let some = |text: &str| Some(text.to_owned());
        let config = vec![r#"{"global_path":"D:\\ScoopGlobal","other":1}"#.to_owned()];
        assert_eq!(
            scoop_global_root_from(some(r"E:\Env"), &config, some(r"C:\ProgramData")),
            some(r"E:\Env")
        );
        assert_eq!(
            scoop_global_root_from(None, &config, some(r"C:\ProgramData")),
            some(r"D:\ScoopGlobal")
        );
        assert_eq!(
            scoop_global_root_from(some(" "), &["{}".to_owned()], some(r"C:\ProgramData\")),
            some(r"C:\ProgramData\scoop")
        );
        assert_eq!(
            scoop_global_root_from(None, &["not json".to_owned()], some(r"C:\ProgramData")),
            some(r"C:\ProgramData\scoop")
        );
        assert_eq!(scoop_global_root_from(None, &[], None), None);
    }

    #[test]
    fn a_scoop_app_is_global_by_the_normalized_path_under_the_root() {
        let same = |path: &str| path.to_owned();
        let exe = r"C:\ProgramData\scoop\apps\open-pact-desktop\0.10.0\open-pact.exe";
        assert!(scoop_global_install(exe, r"C:\ProgramData\scoop", &same));
        assert!(scoop_global_install(exe, r"C:\ProgramData\scoop\", &same));
        // The long form with its prefix, and a root with another case or slashes.
        assert!(scoop_global_install(
            r"\\?\C:\ProgramData\scoop\apps\open-pact-desktop\0.10.0\open-pact.exe",
            "c:/programdata/scoop",
            &same
        ));
        // A short path counts through the long form.
        let long = |path: &str| {
            path.replace("SCOOP~1", "scoop")
                .replace("OPEN-P~1", "open-pact-desktop")
        };
        assert!(scoop_global_install(
            r"C:\ProgramData\SCOOP~1\apps\OPEN-P~1\0.10.0\open-pact.exe",
            r"C:\ProgramData\scoop",
            &long
        ));
        // A user install, a root of another folder, and an app that Scoop does not hold.
        assert!(!scoop_global_install(SCOOP, r"C:\ProgramData\scoop", &same));
        assert!(!scoop_global_install(exe, r"D:\ScoopGlobal", &same));
        assert!(!scoop_global_install(
            r"C:\ProgramData\scoop\other\open-pact.exe",
            r"C:\ProgramData\scoop",
            &same
        ));
    }

    #[test]
    fn the_long_form_of_a_unc_path_and_of_a_drive_path_name_the_same_folder() {
        assert_eq!(plain_path(r"\\?\C:\x"), r"C:\x");
        assert_eq!(plain_path(r"\\?\UNC\server\share\x"), r"\\server\share\x");
        assert_eq!(plain_path(r"\\?\unc\server\share"), r"\\server\share");
        assert_eq!(plain_path(r"\\server\share\x"), r"\\server\share\x");
        assert_eq!(plain_path(r"C:\x"), r"C:\x");
        assert!(under_folder(
            r"\\?\UNC\server\share\open-pact\open-pact.exe",
            r"\\server\share\open-pact"
        ));
        assert!(under_folder(
            r"\\server\share\open-pact\open-pact.exe",
            r"\\?\UNC\server\share\open-pact"
        ));
        assert!(!under_folder(
            r"\\?\UNC\server\other\open-pact.exe",
            r"\\server\share"
        ));
        assert!(under_folder(
            r"\\?\C:\Program Files\a\b.exe",
            r"C:\Program Files\a"
        ));
    }

    /// The Scoop update opens the package by its `current` folder, found from the long path of the
    /// exe: a short name (8.3) and the prefix of the long form do not hide the package folder.
    #[test]
    fn the_scoop_update_starts_the_app_by_its_long_path() {
        let long = |path: &str| {
            format!(
                r"\\?\{}",
                path.replace("SCOOP~1", "scoop")
                    .replace("OPEN-P~1", "open-pact-desktop")
            )
        };
        let short = r"C:\Users\fictional\SCOOP~1\apps\OPEN-P~1\0.10.0\open-pact.exe";
        assert_eq!(
            scoop_current_exe_with(short, &long),
            r"C:\Users\fictional\scoop\apps\open-pact-desktop\current\open-pact.exe"
        );
        // Without a short name the path is as before, and another path stays as it is.
        assert_eq!(
            scoop_current_exe_with(SCOOP, &|path| path.to_owned()),
            SCOOP
        );
        assert_eq!(
            scoop_current_exe_with(r"C:\Apps\open-pact.exe", &|path| path.to_owned()),
            r"C:\Apps\open-pact.exe"
        );
    }

    /// Every check keeps one rule for a failure: a check that finds the same version keeps it, any
    /// other result replaces it. There is no failure of the computer-wide install that outlives it.
    #[test]
    fn a_failure_follows_the_release_checks() {
        let failed = UpdateState::Failed("99.0.0".into(), "No".into());
        assert_eq!(
            failed
                .clone()
                .after_background_check_as(Ok(Some("99.0.0".into())), false),
            failed
        );
        assert_eq!(
            failed.clone().after_check_as(Some("99.0.1".into()), false),
            UpdateState::Available("99.0.1".into())
        );
        assert_eq!(
            failed
                .clone()
                .after_background_check_as(Err(CheckError::NoUsableVersion), false),
            failed
        );
    }

    fn orphan(dir: &Path, name: &str, text: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, text).unwrap();
        path
    }

    const FAILED_OUTCOME: &str =
        r#"{"outcome":"failed","version":"0.10.3","error":"No","kind":"msi"}"#;

    #[test]
    fn an_outcome_written_after_the_start_shows_after_the_next_read() {
        let folder = tempfile::tempdir().unwrap();
        let restart = folder.path().join("restart-pending-client.json");
        let read = |offer: &UpdateState| {
            offer.clone().after_outcome(pending_state_at(
                folder.path(),
                Some(&restart),
                App::Client,
                "0.10.0",
                Boot::default(),
                &|_| false,
            ))
        };
        // The app started with an offer of 0.10.3 and no file.
        let offer = UpdateState::Available("0.10.3".into());
        assert_eq!(read(&offer), (offer.clone(), None));
        // The script writes a failure of the same version: it replaces the offer.
        orphan(
            folder.path(),
            "update-outcome-client.501-7.json",
            FAILED_OUTCOME,
        );
        let (failed, unseen) = read(&offer);
        assert_eq!(failed, UpdateState::Failed("0.10.3".into(), "No".into()));
        assert_eq!(unseen, None);
        // A failure of another version leaves the offer, and it is not dropped: it comes back for
        // the app to show its cause as a notice (verify9 A-P3-6).
        let other = UpdateState::Failed("0.10.2".into(), "No".into());
        assert_eq!(
            offer.clone().after_outcome(other.clone()),
            (offer.clone(), Some(other.clone()))
        );
        let elevated = UpdateState::Elevated("0.10.3".into());
        assert_eq!(
            elevated.clone().after_outcome(other.clone()),
            (elevated, Some(other.clone()))
        );
        // A restart replaces the offer, and a running update keeps its state and its own text.
        let restart_state = UpdateState::RestartWindows("0.10.3".into());
        assert_eq!(
            offer.clone().after_outcome(restart_state.clone()),
            (restart_state.clone(), None)
        );
        let running = UpdateState::Running("0.10.3".into());
        assert_eq!(
            running.clone().after_outcome(failed.clone()),
            (running, None)
        );
        assert_eq!(
            restart_state.clone().after_outcome(failed.clone()),
            (restart_state, None)
        );
        // A newer failure replaces an older one, and no file leaves every state as it is.
        assert_eq!(other.after_outcome(failed.clone()), (failed.clone(), None));
        assert_eq!(
            failed.clone().after_outcome(UpdateState::None),
            (failed, None)
        );
    }

    /// A window never takes the outcome of a window that runs (verify8 A-P2-2): the file of a live
    /// process is left alone, and the file of a process that is gone is taken once, oldest first.
    /// The older name without a process id is taken too.
    #[test]
    fn a_second_window_takes_only_the_outcomes_of_windows_that_are_gone() {
        let folder = tempfile::tempdir().unwrap();
        let dir = folder.path();
        let live = orphan(dir, "update-outcome-client.100-7.json", FAILED_OUTCOME);
        let gone_new = orphan(
            dir,
            "update-outcome-client.200-7.json",
            r#"{"outcome":"failed","version":"0.10.5","error":"Newer"}"#,
        );
        let gone_old = orphan(
            dir,
            "update-outcome-client.300-7.json",
            r#"{"outcome":"failed","version":"0.10.4","error":"Older"}"#,
        );
        let legacy = orphan(dir, "update-outcome-client.json", FAILED_OUTCOME);
        let other_app = orphan(dir, "update-outcome-admin.400-7.json", FAILED_OUTCOME);
        let now = SystemTime::now();
        let age = |path: &Path, seconds: u64| {
            std::fs::File::options()
                .write(true)
                .open(path)
                .unwrap()
                .set_modified(now - Duration::from_secs(seconds))
                .unwrap();
        };
        age(&gone_old, 300);
        age(&legacy, 200);
        age(&gone_new, 100);
        let alive = |who: ProcessId| who.pid == 100 && who.start == 7;
        let taken = take_orphans(dir, App::Client, &alive);
        assert_eq!(
            taken,
            vec![
                (Outcome::Failed("0.10.4".into(), "Older".into()), false),
                (Outcome::Failed("0.10.3".into(), "No".into()), false),
                (Outcome::Failed("0.10.5".into(), "Newer".into()), false),
            ],
            "oldest first"
        );
        assert!(live.exists(), "the window that runs keeps its file");
        assert!(other_app.exists(), "the other app keeps its file");
        assert!(!gone_new.exists() && !gone_old.exists() && !legacy.exists());
        assert!(take_orphans(dir, App::Client, &alive).is_empty());
        // The window that ran is gone later: its file is an orphan then.
        assert_eq!(take_orphans(dir, App::Client, &|_| false).len(), 1);
        assert!(!live.exists());
    }

    /// A process number that Windows gave to another process later does not keep the file of the
    /// first one hidden: the name holds the start time, and a process with that number and another
    /// start is not the writer (verify9 A-P3-3).
    #[test]
    fn a_reused_process_number_does_not_hide_the_outcome_of_the_first_process() {
        let folder = tempfile::tempdir().unwrap();
        let dir = folder.path();
        let file = orphan(dir, "update-outcome-client.100-7.json", FAILED_OUTCOME);
        // The process 100 that runs now started at 9: another process than the writer (start 7).
        let reused = |who: ProcessId| who.pid == 100 && who.start == 9;
        assert_eq!(take_orphans(dir, App::Client, &reused).len(), 1);
        assert!(!file.exists());
        // The same number and the same start is the writer: it runs, and its file stays.
        let file = orphan(dir, "update-outcome-client.100-7.json", FAILED_OUTCOME);
        let same = |who: ProcessId| who.pid == 100 && who.start == 7;
        assert!(take_orphans(dir, App::Client, &same).is_empty());
        assert!(file.exists());
        // The name parses back to the process id, and a name with only a number is no outcome.
        assert_eq!(
            ProcessId::parse("100-7"),
            Some(ProcessId { pid: 100, start: 7 })
        );
        assert_eq!(ProcessId::parse("100"), None);
        let name = App::Client.outcome_file(ProcessId { pid: 100, start: 7 });
        assert_eq!(name, "update-outcome-client.100-7.json");
        assert!(matches!(
            classify(App::Client, &name),
            Some(Found::Outcome(Some(ProcessId { pid: 100, start: 7 })))
        ));
        assert!(classify(App::Client, "update-outcome-client.100.json").is_none());
    }

    /// A reader that died after the rename leaves a `.taking` file. It holds the only copy of an
    /// outcome, so it is never deleted unread: the one of a reader that is gone is read (and shows),
    /// the one of a reader that runs stays (verify9 A-P3-4).
    #[test]
    fn a_taking_file_of_a_reader_that_is_gone_is_read_and_never_lost() {
        let folder = tempfile::tempdir().unwrap();
        let dir = folder.path();
        let stale = orphan(
            dir,
            "update-outcome-client.200-7.json.900-1.0.taking",
            FAILED_OUTCOME,
        );
        let busy = orphan(
            dir,
            "update-outcome-client.201-7.json.901-1.1.taking",
            FAILED_OUTCOME,
        );
        let state = pending_state_at(
            dir,
            Some(&dir.join("restart-pending-client.json")),
            App::Client,
            "0.10.0",
            Boot::default(),
            &|who| who.pid == 901,
        );
        assert_eq!(
            state,
            UpdateState::Failed("0.10.3".into(), "No".into()),
            "the outcome of the reader that died is shown, not deleted unread"
        );
        assert!(!stale.exists(), "it is gone after a successful read");
        assert!(busy.exists(), "a reader that runs is not disturbed");
    }

    /// A read that fails puts the file back under its own name, so a later read finds it: a failed
    /// read deletes nothing (verify9 A-P3-4). A process that is killed right after the rename leaves
    /// the file for the next reader, which the test above reads.
    #[cfg(unix)]
    #[test]
    fn a_read_that_fails_gives_the_file_back_its_name() {
        use std::os::unix::fs::PermissionsExt;
        let folder = tempfile::tempdir().unwrap();
        let original = folder.path().join("update-outcome-client.200-7.json");
        let claimed = folder
            .path()
            .join("update-outcome-client.200-7.json.900-1.0.taking");
        std::fs::write(&claimed, FAILED_OUTCOME).unwrap();
        std::fs::set_permissions(&claimed, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read(&claimed).is_ok() {
            // A superuser reads any file: this check cannot make the read fail.
            return;
        }
        assert_eq!(take_own(&claimed, Some(&original)), None);
        assert!(original.exists(), "the file is back under its own name");
        assert!(!claimed.exists());
        // The file of this very operation stays where it is.
        std::fs::set_permissions(&original, std::fs::Permissions::from_mode(0o000)).unwrap();
        assert_eq!(take_own(&original, None), None);
        assert!(original.exists());
        std::fs::set_permissions(&original, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(take_own(&original, None).is_some());
        assert!(!original.exists());
    }

    fn script_call(script: &str, outcome: &Path) -> Invocation {
        Invocation {
            program: "sh".into(),
            args: args(&["-c", script]),
            env: vec![(
                OUTCOME_ENV.to_owned(),
                outcome.to_string_lossy().into_owned(),
            )],
            detached: false,
            long_wait: true,
        }
    }

    /// An operation reads only the file that it named: a file that another window owns stays, and
    /// the result of this one is its own (verify8 A-P2-2, A-P3-2).
    #[test]
    fn an_operation_reads_only_its_own_outcome_file() {
        let folder = tempfile::tempdir().unwrap();
        let mine = folder.path().join("update-outcome-client.7001-7.json");
        let theirs = orphan(
            folder.path(),
            "update-outcome-client.7002-7.json",
            FAILED_OUTCOME,
        );
        let call = script_call(
            r#"printf '%s' '{"outcome":"failed","version":"0.10.3","cause":"uac-cancelled","error":"x"}' > "$OPEN_PACT_UPDATE_OUTCOME"; exit 1"#,
            &mine,
        );
        let error = run(&Runner::default(), &call).unwrap_err();
        assert_eq!(error, CAUSE_UAC_CANCELLED, "the code reaches the window");
        assert!(!mine.exists(), "the operation removed its own file");
        assert!(theirs.exists(), "the file of another window is not read");
        // A success reads its own file too and leaves the other alone.
        let call = script_call(
            r#"printf '%s' '{"outcome":"updated","version":"0.10.3"}' > "$OPEN_PACT_UPDATE_OUTCOME""#,
            &mine,
        );
        assert_eq!(run(&Runner::default(), &call).unwrap(), Finished::default());
        assert!(!mine.exists() && theirs.exists());
    }

    /// A script that records an outcome and runs longer than the wait is no failure: the app says it
    /// still runs, does not stop it, and reads its outcome file when the script writes it. A command
    /// with no outcome file is stopped at its wait, as before.
    #[test]
    fn an_install_script_that_outlives_the_wait_is_still_running_and_not_a_failure() {
        let folder = tempfile::tempdir().unwrap();
        let dir = folder.path();
        let restart = dir.join("restart-pending-client.json");
        let mine = dir.join(App::Client.outcome_file(ProcessId::this()));
        let theirs = orphan(dir, "update-outcome-client.7002-7.json", FAILED_OUTCOME);
        let runner = Runner::default();
        let call = script_call(
            r#"sleep 1; printf '%s' '{"outcome":"updated","version":"0.10.3"}' > "$OPEN_PACT_UPDATE_OUTCOME""#,
            &mine,
        );
        let wait = Duration::from_millis(200);
        let finished = run_waiting(&runner, &call, wait, wait).unwrap();
        assert!(finished.still_running && !finished.restart_windows && !finished.quit);
        assert_eq!(
            runner.logs()[0].end,
            crate::End::Running,
            "nobody stopped it"
        );
        let state = finished.state("0.10.3".into());
        assert!(
            matches!(&state, UpdateState::StillRunning(version, attempt)
                if version == "0.10.3" && *attempt != Attempt::NONE),
            "{state:?}"
        );
        assert!(state.running() && !state.may_start() && state.startable().is_none());
        for words in [&EN, &CS] {
            let text = state.text(words).unwrap();
            assert!(text.contains("0.10.3") && !text.contains(words.update.not_recorded));
        }
        // A check keeps the state, and so does a tick before the script ends.
        assert_eq!(
            state.clone().after_check_as(Some("0.11.0".into()), false),
            state
        );
        let tick = |state: UpdateState| {
            state
                .after_poll_at(
                    dir,
                    Some(&restart),
                    App::Client,
                    "0.10.0",
                    Boot::default(),
                    &|_| false,
                )
                .0
        };
        let mut seen = tick(state.clone());
        // The script writes its outcome a moment later: the poll shows it, once.
        for _ in 0..100 {
            if seen != state {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
            seen = tick(state.clone());
        }
        assert_eq!(seen, UpdateState::Done("0.10.3".into()));
        assert!(!mine.exists(), "the outcome was read once");
        assert!(theirs.exists(), "the file of another window is not read");
        // A command that is no long install is stopped at its wait, whether or not it names an outcome
        // file (the zip update does): the kind of the call decides, not the variable.
        for env in [Vec::new(), script_call("", &mine).env] {
            let plain = Invocation {
                env,
                long_wait: false,
                ..script_call("sleep 5", &mine)
            };
            let error = run_waiting(&Runner::default(), &plain, wait, wait).unwrap_err();
            assert!(error.contains("did not finish within"), "{error}");
        }
        // A long install with no outcome file (no folder for it) is kept running, not stopped.
        let no_file = Invocation {
            env: Vec::new(),
            ..script_call("sleep 1", &mine)
        };
        let finished = run_waiting(&Runner::default(), &no_file, wait, wait).unwrap();
        assert!(finished.still_running);
        // Nobody polls this attempt: its slot goes now, not at the end of the process.
        drop_attempt(finished.attempt.expect("a long install has an attempt"));
    }

    /// The slots of ended attempts that nobody polls do not pile up: an ended slot goes after an
    /// hour, only a few stay, and the slot of a running process always stays.
    #[test]
    fn the_slots_of_unpolled_attempts_are_bounded() {
        let now = std::time::Instant::now();
        let ended = |at: std::time::Instant| Slot {
            attempt: Attempt::start(),
            machine: false,
            ended: Some(crate::CommandLog::default()),
            ended_at: Some(at),
        };
        let live = || Slot {
            attempt: Attempt::start(),
            machine: false,
            ended: None,
            ended_at: None,
        };
        let old = now
            .checked_sub(ENDED_KEEP + Duration::from_secs(1))
            .expect("the clock has run for an hour");
        let mut slots = vec![live(), ended(old), ended(now), live()];
        let (first, kept, last) = (slots[0].attempt, slots[2].attempt, slots[3].attempt);
        prune_attempts(&mut slots, now);
        let left: Vec<Attempt> = slots.iter().map(|slot| slot.attempt).collect();
        assert_eq!(
            left,
            vec![first, kept, last],
            "only the old ended slot goes"
        );
        let mut many: Vec<Slot> = (0..ATTEMPTS_KEPT + 3).map(|_| ended(now)).collect();
        let newest = many.last().unwrap().attempt;
        many.push(live());
        let running = many.last().unwrap().attempt;
        prune_attempts(&mut many, now);
        assert_eq!(many.len(), ATTEMPTS_KEPT);
        assert!(many.iter().any(|slot| slot.attempt == newest));
        assert!(many.iter().any(|slot| slot.attempt == running));
        // Only running slots: none is dropped, however many.
        let mut running: Vec<Slot> = (0..ATTEMPTS_KEPT + 2).map(|_| live()).collect();
        prune_attempts(&mut running, now);
        assert_eq!(running.len(), ATTEMPTS_KEPT + 2);
    }

    /// The state of a script that still ran takes the outcome of its own file, and a restart of
    /// Windows that its restart file holds. A failure shows its cause. With neither file the state
    /// stays, and no file of another window is read.
    #[test]
    fn a_still_running_update_takes_its_own_outcome_or_the_restart() {
        let folder = tempfile::tempdir().unwrap();
        let dir = folder.path();
        let restart = dir.join("restart-pending-client.json");
        let mine = dir.join(App::Client.outcome_file(ProcessId::this()));
        // No process holds the state: the files alone end it.
        let state = UpdateState::StillRunning("0.10.3".into(), Attempt::NONE);
        let tick = || {
            state.clone().after_poll_at(
                dir,
                Some(&restart),
                App::Client,
                "0.10.0",
                Boot::default(),
                &|_| false,
            )
        };
        let theirs = orphan(dir, "update-outcome-client.7002-7.json", FAILED_OUTCOME);
        assert_eq!(tick(), (state.clone(), None));
        assert!(theirs.exists());
        std::fs::write(
            &mine,
            r#"{"outcome":"failed","version":"0.10.3","error":"No"}"#,
        )
        .unwrap();
        assert_eq!(
            tick(),
            (UpdateState::Failed("0.10.3".into(), "No".into()), None)
        );
        assert!(!mine.exists());
        std::fs::write(&restart, r#"{"version":"0.10.3","time":"t"}"#).unwrap();
        assert_eq!(tick(), (UpdateState::RestartWindows("0.10.3".into()), None));
        // An outcome beats a restart file: it is the newer word of the script of this app.
        std::fs::write(&mine, r#"{"outcome":"updated","version":"0.10.3"}"#).unwrap();
        assert_eq!(tick(), (UpdateState::Done("0.10.3".into()), None));
        // The pending state of another window never replaces it, but a restart does.
        assert_eq!(
            state
                .clone()
                .after_outcome(UpdateState::Failed("0.10.3".into(), "No".into())),
            (state.clone(), None)
        );
        assert_eq!(
            state
                .clone()
                .after_outcome(UpdateState::RestartWindows("0.10.3".into())),
            (UpdateState::RestartWindows("0.10.3".into()), None)
        );
        // The file of the script that this very app started is read although its writer lives: this
        // process is the writer, and the poll waits for exactly that file. The install for the whole
        // computer leaves no banner when it worked.
        let alive = |state: UpdateState| {
            state.after_poll_at(
                dir,
                Some(&restart),
                App::Client,
                "0.10.0",
                Boot::default(),
                &|_| true,
            )
        };
        std::fs::remove_file(&restart).unwrap();
        std::fs::write(
            &mine,
            r#"{"outcome":"updated","version":"0.10.3","kind":"msi-machine"}"#,
        )
        .unwrap();
        assert_eq!(alive(state.clone()), (UpdateState::None, None));
        std::fs::write(
            &mine,
            r#"{"outcome":"failed","version":"0.10.3","kind":"msi-machine","error":"No"}"#,
        )
        .unwrap();
        assert_eq!(
            alive(state),
            (UpdateState::Failed("0.10.3".into(), "No".into()), None)
        );
    }

    /// The tick of the poll for a state that still runs, until its script has ended it (the exit
    /// code arrives from the thread that reaps the process).
    fn poll_until_ended(dir: &Path, state: &UpdateState) -> UpdateState {
        let tick = || {
            state
                .clone()
                .after_poll_at(dir, None, App::Client, "0.10.0", Boot::default(), &|_| true)
                .0
        };
        for _ in 0..100 {
            let seen = tick();
            if seen != *state {
                return seen;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        state.clone()
    }

    /// A script that outlives the wait ends the state by its exit code, as it did before the limit:
    /// 3010 is a restart of Windows, 4002 a result that could not be recorded, any other code a
    /// failure, and 0 an install that is in place. The install for the whole computer leaves no banner
    /// when it worked. A shell cannot end with 3010 or 4002 off Windows, so those two codes are handed
    /// over as the runner hands them over; the others run for real, through the callback of the runner.
    #[test]
    fn a_script_that_ends_after_the_wait_ends_the_state_by_its_exit_code() {
        let wait = Duration::from_millis(200);
        let version = || "0.10.3".to_owned();
        for (code, machine, expected) in [
            (0, false, UpdateState::Done(version())),
            (0, true, UpdateState::None),
            (EXIT_RESTART, false, UpdateState::RestartWindows(version())),
            (EXIT_RESTART, true, UpdateState::RestartWindows(version())),
            (
                EXIT_NOT_RECORDED,
                false,
                UpdateState::Failed(version(), CAUSE_NOT_RECORDED.into()),
            ),
        ] {
            let folder = tempfile::tempdir().unwrap();
            let dir = folder.path();
            let mine = dir.join(App::Client.outcome_file(ProcessId::this()));
            let state = if code == 0 {
                let mut call = script_call("sleep 1; exit 0", &mine);
                if machine {
                    call.env
                        .push((INSTALL_KIND_ENV.to_owned(), "msi-machine".to_owned()));
                }
                let finished = run_waiting(&Runner::default(), &call, wait, wait).unwrap();
                assert!(finished.still_running);
                finished.state(version())
            } else {
                let attempt = begin_attempt(machine);
                end_attempt(
                    attempt,
                    &crate::CommandLog {
                        exit: Some(code),
                        end: crate::End::Ended,
                        ..Default::default()
                    },
                );
                UpdateState::StillRunning(version(), attempt)
            };
            assert_eq!(poll_until_ended(dir, &state), expected, "{code} {machine}");
        }
        // Any other code is a failure with the cause that the command gives.
        let folder = tempfile::tempdir().unwrap();
        let mine = folder
            .path()
            .join(App::Client.outcome_file(ProcessId::this()));
        let call = script_call("sleep 1; exit 1", &mine);
        let finished = run_waiting(&Runner::default(), &call, wait, wait).unwrap();
        let state = finished.state(version());
        assert!(matches!(
            poll_until_ended(folder.path(), &state),
            UpdateState::Failed(found, _) if found == "0.10.3"
        ));
    }

    /// The app names itself to the install script in `OPEN_PACT_FROM_APP`, whether or not it has a
    /// place for the outcome file (no `LOCALAPPDATA`): the script then ends with the real exit code,
    /// 3010 included, and a hand-run of the script (no variable) never ends the window of its user.
    #[test]
    fn every_install_call_of_the_app_names_the_app_with_or_without_an_outcome_file() {
        let from_app = (FROM_APP_ENV.to_owned(), "1".to_owned());
        let outcome = Path::new(r"C:\Users\Fictional\AppData\Local\open-pact\update-outcome.json");
        for outcome in [None, Some(outcome)] {
            for kind in [WindowsInstall::Msi, WindowsInstall::Zip] {
                let call = windows_update(SCOOP, "0.10.3", kind, outcome);
                assert!(
                    call.env.contains(&from_app),
                    "{kind:?} {outcome:?}: {:?}",
                    call.env
                );
            }
            let machine = machine_msi_invocation_at("0.10.3", outcome);
            assert!(
                machine.env.contains(&from_app),
                "{outcome:?}: {:?}",
                machine.env
            );
        }
        assert!(
            install_dir_env(Platform::Windows, SCOOP, "0.10.3")
                .iter()
                .all(|(name, _)| name != FROM_APP_ENV),
            "the flag is set by the update call, not by the folder variables"
        );
    }

    /// A script that ended late and wrote a failure to the file of its own attempt: the cause of the
    /// file is the cause that the window shows, not the output that the runner had read at the limit
    /// (a prompt that was still open). The explicit codes 3010 and 4002 come before it.
    #[test]
    fn a_late_failure_keeps_the_cause_that_the_script_wrote() {
        let failure = |code: i32, stderr: &str, file: Option<(Outcome, bool)>| {
            let log = crate::CommandLog {
                exit: Some(code),
                end: crate::End::Ended,
                stderr: stderr.into(),
                ..Default::default()
            };
            after_exit(&log, file)
        };
        let written = || {
            Some((
                Outcome::Failed(
                    "0.10.3".into(),
                    "the installer stopped with code 1603.".into(),
                ),
                false,
            ))
        };
        assert_eq!(
            failure(1, "Windows asks for confirmation once.", written()).unwrap_err(),
            "the installer stopped with code 1603."
        );
        // No file: the output of the command is all there is.
        assert_eq!(failure(1, "boom", None).unwrap_err(), "boom");
        // A file with no text says nothing.
        let empty = Some((Outcome::Failed("0.10.3".into(), "  ".into()), false));
        assert_eq!(failure(1, "boom", empty).unwrap_err(), "boom");
        // The explicit codes win over the file.
        assert!(
            failure(EXIT_RESTART, "", written())
                .unwrap()
                .restart_windows
        );
        assert_eq!(
            failure(EXIT_NOT_RECORDED, "", written()).unwrap_err(),
            CAUSE_NOT_RECORDED
        );
    }

    /// The outcome file of a script can be there while its process still runs (the script writes
    /// it, then cleans up). That ends nothing: the state keeps its busy lock until the process has
    /// ended, so no second attempt starts beside the first. The file is read after the end, and
    /// its cause is the cause shown.
    #[test]
    fn a_failure_file_does_not_free_the_window_while_the_process_runs() {
        let folder = tempfile::tempdir().unwrap();
        let dir = folder.path();
        let mine = dir.join(App::Client.outcome_file(ProcessId::this()));
        let call = script_call(
            r#"printf '%s' '{"outcome":"failed","version":"0.10.3","error":"The installer stopped with code 1603."}' > "$OPEN_PACT_UPDATE_OUTCOME"; sleep 5; exit 1"#,
            &mine,
        );
        let wait = Duration::from_millis(200);
        let finished = run_waiting(&Runner::default(), &call, wait, wait).unwrap();
        let state = finished.state("0.10.3".into());
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !mine.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(mine.exists(), "the script wrote its failure before the end");
        let tick = |state: &UpdateState| {
            state
                .clone()
                .after_poll_at(dir, None, App::Client, "0.10.0", Boot::default(), &|_| true)
                .0
        };
        assert_eq!(tick(&state), state, "the process runs, so the state stays");
        assert!(mine.exists(), "and the file stays unread");
        assert!(tick(&state).running() && !tick(&state).may_start());
        // A restart that is due does not free it either.
        assert_eq!(
            state
                .clone()
                .after_outcome(UpdateState::RestartWindows("0.10.3".into())),
            (state.clone(), None)
        );
        assert_eq!(
            poll_until_ended(dir, &state),
            UpdateState::Failed(
                "0.10.3".into(),
                "The installer stopped with code 1603.".into()
            )
        );
        assert!(!mine.exists(), "the file was read once, after the end");
    }

    /// Two attempts that share one outcome file never end each other: each holds its own slot, so
    /// the late exit of the first is not taken by the poll of the second (and the other way round),
    /// and a slot goes when its attempt has ended.
    #[test]
    fn the_late_exit_of_one_attempt_never_ends_another() {
        let folder = tempfile::tempdir().unwrap();
        let dir = folder.path();
        let mine = dir.join(App::Client.outcome_file(ProcessId::this()));
        let wait = Duration::from_millis(200);
        let first = run_waiting(
            &Runner::default(),
            &script_call("sleep 1; exit 1", &mine),
            wait,
            wait,
        )
        .unwrap();
        let second = run_waiting(
            &Runner::default(),
            &script_call("sleep 4; exit 0", &mine),
            wait,
            wait,
        )
        .unwrap();
        let (first, second) = (first.state("0.10.3".into()), second.state("0.10.3".into()));
        let (UpdateState::StillRunning(_, one), UpdateState::StillRunning(_, two)) =
            (&first, &second)
        else {
            panic!("{first:?} {second:?}");
        };
        assert_ne!(one, two, "every attempt has its own identity");
        // The first ends with its code 1: a failure, and the second is not touched.
        assert!(matches!(
            poll_until_ended(dir, &first),
            UpdateState::Failed(version, _) if version == "0.10.3"
        ));
        let tick = |state: &UpdateState| {
            state
                .clone()
                .after_poll_at(dir, None, App::Client, "0.10.0", Boot::default(), &|_| true)
                .0
        };
        assert_eq!(tick(&second), second, "the second still runs");
        assert!(attempt_is_live(*two));
        // The second ends with its own code 0: it is in place, not a failure of the first.
        assert_eq!(
            poll_until_ended(dir, &second),
            UpdateState::Done("0.10.3".into())
        );
        for attempt in [*one, *two] {
            assert!(!attempt_is_live(attempt));
            assert!(
                matches!(settle_attempt(attempt), Progress::Unknown),
                "the slot of an ended attempt is gone"
            );
        }
    }

    /// What an ended attempt keeps is its exit code and a bounded tail of its output, not the
    /// capture of the runner (16 MiB per stream), and not the command that ran.
    #[test]
    fn an_ended_attempt_keeps_only_its_exit_code_and_a_bounded_tail() {
        let attempt = begin_attempt(true);
        let big = format!("{}END\n", "x".repeat(10 * crate::LATE_TAIL));
        end_attempt(
            attempt,
            &crate::CommandLog {
                program: "powershell.exe".into(),
                args: vec!["a long script".into()],
                stdout: big.clone(),
                stderr: big,
                exit: Some(1),
                end: crate::End::Killed,
                stdin: Some("input".into()),
                index: 0,
            },
        );
        assert!(!attempt_is_live(attempt));
        let Progress::Ended(late) = settle_attempt(attempt) else {
            panic!("the attempt ended");
        };
        assert!(late.machine);
        assert_eq!(late.log.exit, Some(1));
        assert_eq!(late.log.end, crate::End::Ended);
        assert!(late.log.stdout.len() <= crate::LATE_TAIL && late.log.stdout.ends_with("END\n"));
        assert!(late.log.stderr.len() <= crate::LATE_TAIL && late.log.stderr.ends_with("END\n"));
        assert!(
            late.log.program.is_empty() && late.log.args.is_empty() && late.log.stdin.is_none()
        );
        // The slot went with that read, and a second end of the same attempt keeps nothing.
        end_attempt(attempt, &crate::CommandLog::default());
        assert!(matches!(settle_attempt(attempt), Progress::Unknown));
    }

    /// A late failure that the script also wrote to the file of its attempt shows the cause of the
    /// file, not the output that was read at the limit.
    #[test]
    fn a_late_failure_with_a_file_shows_the_cause_of_the_file() {
        let folder = tempfile::tempdir().unwrap();
        let dir = folder.path();
        let mine = dir.join(App::Client.outcome_file(ProcessId::this()));
        std::fs::write(
            &mine,
            r#"{"outcome":"failed","version":"0.10.3","error":"the installer stopped with code 1603."}"#,
        )
        .unwrap();
        let attempt = begin_attempt(false);
        end_attempt(
            attempt,
            &crate::CommandLog {
                stdout: "Windows asks for confirmation once.\n".into(),
                exit: Some(1),
                ..Default::default()
            },
        );
        assert_eq!(
            poll_until_ended(dir, &UpdateState::StillRunning("0.10.3".into(), attempt)),
            UpdateState::Failed(
                "0.10.3".into(),
                "the installer stopped with code 1603.".into()
            )
        );
    }

    /// The exit code 3010 is a restart of Windows even when no file could be written (S2), and the
    /// code of a write that failed is a result that could not be recorded (S7).
    #[test]
    fn the_exit_codes_say_a_restart_and_an_unrecorded_result() {
        let folder = tempfile::tempdir().unwrap();
        let mine = folder.path().join("update-outcome-client.7001-7.json");
        // A shell cannot end with these codes off Windows, so the log of the command is built.
        let ended = |code: i32| crate::CommandLog {
            exit: Some(code),
            end: crate::End::Ended,
            stderr: "boom".into(),
            ..Default::default()
        };
        let restart = after_exit(&ended(EXIT_RESTART), None).unwrap();
        assert!(restart.restart_windows, "no file is needed");
        assert_eq!(
            restart.state("0.10.3".into()),
            UpdateState::RestartWindows("0.10.3".into())
        );
        let error = after_exit(&ended(EXIT_NOT_RECORDED), None).unwrap_err();
        assert_eq!(error, CAUSE_NOT_RECORDED);
        assert_eq!(after_exit(&ended(1), None).unwrap_err(), "boom");
        assert!(!after_exit(&ended(0), None).unwrap().restart_windows);
        assert_eq!(EXIT_RESTART, 3010);
        // The command of a shell runs for real too.
        let other = run(
            &Runner::default(),
            &script_call("echo boom >&2; exit 1", &mine),
        );
        assert_eq!(other.unwrap_err(), "boom");
        for words in [&EN, &CS] {
            assert_eq!(
                crate::words::library_text(words, CAUSE_NOT_RECORDED),
                words.update.not_recorded
            );
            let state = UpdateState::Failed("0.10.3".into(), CAUSE_NOT_RECORDED.into());
            assert!(
                state
                    .text(words)
                    .unwrap()
                    .contains(words.update.not_recorded)
            );
        }
        assert_ne!(EN.update.not_recorded, CS.update.not_recorded);
    }

    /// A running app polls: an outcome of a window that is gone shows at the next tick (the test
    /// drives the tick, with no sleep). A tick with no file reads nothing, and a running update
    /// leaves the files alone.
    #[test]
    fn an_outcome_written_after_the_start_shows_at_the_next_poll_tick() {
        let folder = tempfile::tempdir().unwrap();
        let dir = folder.path();
        let restart = dir.join("restart-pending-client.json");
        let tick = |state: UpdateState| {
            state
                .after_poll_at(
                    dir,
                    Some(&restart),
                    App::Client,
                    "0.10.0",
                    Boot::default(),
                    &|_| false,
                )
                .0
        };
        let offer = UpdateState::Available("0.10.3".into());
        assert_eq!(tick(offer.clone()), offer);
        let file = orphan(dir, "update-outcome-client.600-7.json", FAILED_OUTCOME);
        let running = UpdateState::Running("0.10.3".into());
        assert_eq!(tick(running.clone()), running);
        assert!(file.exists(), "a running update does not lose a file");
        let failed = tick(offer);
        assert_eq!(failed, UpdateState::Failed("0.10.3".into(), "No".into()));
        assert!(!file.exists());
        // A restart stays on disk and is the state at every tick, until a boot.
        std::fs::write(&restart, r#"{"version":"0.10.3","time":"t"}"#).unwrap();
        let state = tick(failed);
        assert_eq!(state, UpdateState::RestartWindows("0.10.3".into()));
        assert!(restart.exists());
        assert_eq!(tick(state.clone()), state);
    }

    #[test]
    fn a_cancelled_prompt_is_worded_in_both_languages_in_the_library_table_path() {
        for words in [&EN, &CS] {
            assert_eq!(
                crate::words::library_text(words, CAUSE_UAC_CANCELLED),
                words.update.uac_cancelled
            );
        }
        assert_ne!(EN.update.uac_cancelled, CS.update.uac_cancelled);
    }

    #[test]
    fn the_scoop_config_is_read_from_the_portable_file_then_xdg_then_the_profile() {
        let shown = |paths: Vec<PathBuf>| -> Vec<String> {
            paths
                .iter()
                .map(|path| path.to_string_lossy().replace('/', "\\"))
                .collect()
        };
        // The portable file sits in the program root of the user (SCOOP), and it comes first: Scoop
        // 0.6 prefers it to the file of XDG (verify9 C-P3-4, B-P3-4).
        assert_eq!(
            shown(scoop_config_paths(
                Some(r"E:\Tools\scoop".to_owned()),
                Some(r"D:\Xdg".to_owned()),
                Some(r"C:\Users\fictional".to_owned()),
            )),
            vec![
                r"E:\Tools\scoop\config.json".to_owned(),
                r"D:\Xdg\scoop\config.json".to_owned(),
                r"C:\Users\fictional\.config\scoop\config.json".to_owned(),
            ]
        );
        // Without SCOOP the program root is `scoop` in the profile, never the global root that an
        // app runs from.
        assert_eq!(
            shown(scoop_config_paths(
                None,
                None,
                Some(r"C:\Users\fictional".to_owned())
            )),
            vec![
                r"C:\Users\fictional\scoop\config.json".to_owned(),
                r"C:\Users\fictional\.config\scoop\config.json".to_owned(),
            ]
        );
        assert!(scoop_config_paths(None, Some(" ".into()), None).is_empty());
        // The first file is the one Scoop reads, and its `global_path` counts.
        let some = |text: &str| Some(text.to_owned());
        let configs = vec![
            r#"{"global_path":"F:\\Portable"}"#.to_owned(),
            r#"{"global_path":"G:\\Later"}"#.to_owned(),
        ];
        assert_eq!(
            scoop_global_root_from(None, &configs, some(r"C:\ProgramData")),
            some(r"F:\Portable")
        );
    }

    /// An app that runs elevated from a global Scoop folder shows the command for the administrator
    /// too (verify8 C-P3-4).
    #[test]
    fn an_elevated_global_scoop_app_shows_the_global_command() {
        let elevated = UpdateState::Elevated("0.10.4".into());
        assert_eq!(
            elevated.clone().for_scoop_global(true),
            UpdateState::ScoopGlobal("0.10.4".into())
        );
        assert_eq!(elevated.clone().for_scoop_global(false), elevated);
    }

    /// The owner cancelled the administrator prompt: the script names the cause by a code, and
    /// every language words it, so no English sentence stands inside the Czech text.
    #[test]
    fn a_cancelled_administrator_prompt_is_worded_in_the_language_of_the_app() {
        let text = r#"{"outcome":"failed","version":"0.10.3","kind":"msi","cause":"uac-cancelled","error":"open-pact: the update was cancelled: the administrator confirmation did not go through."}"#;
        let Some(Outcome::Failed(version, cause)) = parse_outcome(text) else {
            panic!("a failed outcome");
        };
        assert_eq!(cause, CAUSE_UAC_CANCELLED);
        let state = UpdateState::Failed(version, cause);
        let cs = state.text(&CS).unwrap();
        assert!(cs.contains(CS.update.uac_cancelled), "{cs}");
        assert!(!cs.contains("administrator confirmation"), "{cs}");
        assert!(state.text(&EN).unwrap().contains(EN.update.uac_cancelled));
        // A failure without the code keeps its own text.
        let plain = r#"{"outcome":"failed","version":"0.10.3","error":"the installer stopped with code 1603."}"#;
        assert_eq!(
            parse_outcome(plain),
            Some(Outcome::Failed(
                "0.10.3".into(),
                "the installer stopped with code 1603.".into()
            ))
        );
    }
    /// A restart that only Windows asks for blocks the step for the SYSTEM task and leaves the offer
    /// of an update of the app alone: the banner state comes from our restart file (verify10 B-P3-4).
    #[test]
    fn a_restart_that_only_windows_asks_for_does_not_hide_an_update() {
        let folder = tempfile::tempdir().unwrap();
        let none = |_: ProcessId| false;
        let windows_update = RebootSignals {
            windows_update: true,
            ..RebootSignals::default()
        };
        // The step for the SYSTEM task still sees it.
        assert_eq!(
            restart_pending_at(None, Boot::default(), windows_update, "0.10.3"),
            Some("0.10.3".to_owned())
        );
        // The state of the app does not: an offer stays on offer, and the update may start.
        let state = pending_state_at(
            folder.path(),
            None,
            App::Client,
            "0.10.3",
            Boot::default(),
            &none,
        );
        assert_eq!(state, UpdateState::None);
        let offer = state.after_check_as(Some("0.10.4".into()), false);
        assert_eq!(offer, UpdateState::Available("0.10.4".into()));
        assert_eq!(offer.startable(), Some("0.10.4"));
        let (after, unseen) = offer.clone().after_poll_at(
            folder.path(),
            None,
            App::Client,
            "0.10.3",
            Boot::default(),
            &none,
        );
        assert_eq!((after, unseen), (offer, None));
    }

    /// A click that the restart of Windows refuses leaves the update offer alone when only Windows
    /// asks for the restart, and takes the restart state when our file holds it (verify11 P3-6).
    #[test]
    fn a_windows_restart_beside_the_click_keeps_the_update_menu() {
        let offer = UpdateState::Available("0.10.4".into());
        let kept = offer.clone().after_restart_click("0.10.3", false);
        assert_eq!(kept, offer);
        assert_eq!(kept.button(&EN), Some("Update"));
        assert_eq!(kept.text(&EN), offer.text(&EN));
        let failed = UpdateState::Failed("0.10.4".into(), "x".into());
        assert_eq!(failed.clone().after_restart_click("0.10.3", false), failed);
        assert_eq!(
            offer.after_restart_click("0.10.3", true),
            UpdateState::RestartWindows("0.10.3".into())
        );
        let running = UpdateState::Running("0.10.4".into());
        assert_eq!(running.clone().after_restart_click("0.10.3", true), running);
    }

    /// A registry that cannot be read is a restart that may be due; a key or a value that is not there
    /// is none (verify10 A-P2-2). The reader is injected: no test reads the real registry.
    #[test]
    fn a_registry_read_that_fails_counts_as_a_restart_that_may_be_due() {
        use std::io::{Error, ErrorKind};
        let denied = || Err(Error::from(ErrorKind::PermissionDenied));
        let missing = || Err(Error::from(ErrorKind::NotFound));
        for signal in [
            RebootSignal::FileRenames,
            RebootSignal::Servicing,
            RebootSignal::WindowsUpdate,
        ] {
            let only = |answer: fn() -> std::io::Result<bool>| {
                RebootSignals::from_reader(
                    move |asked| {
                        if asked == signal { answer() } else { Ok(false) }
                    },
                )
            };
            assert!(only(denied).any(), "{signal:?}: access denied is due");
            assert!(!only(missing).any(), "{signal:?}: not found is not due");
            assert!(only(|| Ok(true)).any(), "{signal:?}");
            assert!(!only(|| Ok(false)).any(), "{signal:?}");
        }
        assert!(
            !RebootSignals::from_reader(|_| Err(Error::from(ErrorKind::NotFound))).any(),
            "no key at all is no restart"
        );
        assert!(
            RebootSignals::from_reader(|_| Err(Error::from(ErrorKind::PermissionDenied)))
                .file_renames
        );
    }

    /// A process that this account may not ask about is not the owner of a file (verify10 A-P3-7).
    #[test]
    fn a_number_that_windows_denies_is_not_the_process_of_the_file() {
        assert!(!is_process(Probe::Denied, 77));
        assert!(!is_process(Probe::Denied, 0));
        assert!(!is_process(Probe::Gone, 77));
        assert!(is_process(Probe::Running(Some(77)), 77));
        assert!(
            !is_process(Probe::Running(Some(78)), 77),
            "another process, the same number"
        );
        assert!(
            is_process(Probe::Running(None), 77),
            "no start time to compare"
        );
        assert!(
            is_process(Probe::Running(Some(5)), 0),
            "the file has no start time"
        );
    }

    /// A read that fails and a rename back that fails leave the file under the name of its reader:
    /// the same process takes it again at the next look (verify10 A-P3-5).
    #[test]
    fn a_file_that_this_process_could_not_return_is_taken_again() {
        let folder = tempfile::tempdir().unwrap();
        let me = ProcessId::this();
        let stuck = folder.path().join(format!(
            "update-outcome-client.77-7.json.{}.0.taking",
            me.tag()
        ));
        std::fs::write(&stuck, FAILED_OUTCOME).unwrap();
        // The reader is this process, which runs: before the fix the file waited for the next start.
        let taken = take_orphans(folder.path(), App::Client, &|_| true);
        assert_eq!(taken.len(), 1);
        assert!(!stuck.exists());
        // The file of a reader that runs, and is not this process, is left alone.
        let other = folder
            .path()
            .join("update-outcome-client.77-7.json.99999-1.0.taking");
        std::fs::write(&other, FAILED_OUTCOME).unwrap();
        assert!(take_orphans(folder.path(), App::Client, &|_| true).is_empty());
        assert!(other.exists());
    }

    /// An outcome that was used but cannot be removed is emptied, so it is not shown again
    /// (verify10 A-P3-5).
    #[cfg(unix)]
    #[test]
    fn an_outcome_that_cannot_be_removed_is_emptied_after_its_read() {
        use std::os::unix::fs::PermissionsExt;
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("update-outcome-client.77-7.json");
        std::fs::write(&path, FAILED_OUTCOME).unwrap();
        // A folder that cannot be written: the file reads and does not go.
        std::fs::set_permissions(folder.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
        let blocked = std::fs::remove_file(&path).is_err();
        let first = take_own(&path, None);
        std::fs::set_permissions(folder.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        if !blocked {
            return; // a user that ignores file modes (root): the case cannot be made here
        }
        assert!(first.is_some());
        assert_eq!(std::fs::read(&path).unwrap(), b"", "the file is emptied");
        assert_eq!(take_own(&path, None), None);
        assert!(!path.exists(), "the next read removes it");
    }

    /// The script could not record its result, so a file that an earlier operation left is no
    /// result of this one (verify10 A-P3-6).
    #[test]
    fn a_stale_cancel_never_becomes_the_cause_of_a_later_failure() {
        let ended = |code: i32| crate::CommandLog {
            exit: Some(code),
            end: crate::End::Ended,
            stderr: "boom".into(),
            ..Default::default()
        };
        let cancelled = Some((
            Outcome::Failed("0.10.3".into(), CAUSE_UAC_CANCELLED.into()),
            false,
        ));
        assert_eq!(
            after_exit(&ended(EXIT_NOT_RECORDED), cancelled.clone()).unwrap_err(),
            CAUSE_NOT_RECORDED
        );
        assert_eq!(
            after_exit(&ended(1), cancelled).unwrap_err(),
            CAUSE_UAC_CANCELLED,
            "a cancel that this operation wrote still counts"
        );
        // A real run: the file of the earlier attempt is there when the command starts and goes first.
        let folder = tempfile::tempdir().unwrap();
        let mine = folder.path().join("update-outcome-client.7001-7.json");
        std::fs::write(
            &mine,
            r#"{"outcome":"failed","version":"0.10.3","cause":"uac-cancelled","error":"x"}"#,
        )
        .unwrap();
        let error = run(
            &Runner::default(),
            &script_call("echo boom >&2; exit 1", &mine),
        )
        .unwrap_err();
        assert_eq!(error, "boom", "the stale cancel is not this failure");
        assert!(!mine.exists());
    }

    /// Scoop reads one config file as a whole, so a `global_path` in a file that it does not read is
    /// no setting (verify10 C-P3-2).
    #[test]
    fn scoop_reads_one_config_file_and_no_other() {
        let some = |text: &str| Some(text.to_owned());
        let portable = "{}".to_owned();
        let profile = r#"{"global_path":"C:\\Fictional\\OldGlobal"}"#.to_owned();
        // Only the first file counts: the portable file has no `global_path`, so the default holds.
        assert_eq!(
            scoop_global_root_from(
                None,
                &[portable.clone(), profile.clone()],
                some(r"C:\ProgramData")
            ),
            some(r"C:\ProgramData\scoop")
        );
        // The files on disk: the first that exists is read, whatever the later ones say.
        let folder = tempfile::tempdir().unwrap();
        let first = folder.path().join("first.json");
        let second = folder.path().join("second.json");
        std::fs::write(&first, &portable).unwrap();
        std::fs::write(&second, &profile).unwrap();
        let missing = folder.path().join("none.json");
        assert_eq!(
            first_config_text(vec![missing.clone(), first.clone(), second.clone()]),
            vec![portable]
        );
        assert_eq!(
            first_config_text(vec![missing.clone(), second]),
            vec![profile]
        );
        assert!(first_config_text(vec![missing]).is_empty());
    }

    /// The Scoop update stops both apps of the package before `scoop update`: a second app that still
    /// runs from the package folder makes Scoop skip the update (verify10 C-P2-1).
    #[test]
    fn the_scoop_update_stops_both_apps_of_the_package_before_scoop_update() {
        let script = scoop_update_script(SCOOP, "0.10.4", 4242, None);
        let stop = script.find("Stop-Process").expect("the apps are stopped");
        let update = script
            .find("scoop update open-pact-desktop")
            .expect("scoop update");
        assert!(stop < update, "both apps are stopped before scoop update");
        assert!(
            script.contains("@('open-pact', 'open-pact-admin')"),
            "{script}"
        );
        // Only a process of this package folder, and every version folder of it.
        assert!(
            script.contains(r"$package = 'C:\Users\fictional\scoop\apps\open-pact-desktop'"),
            "{script}"
        );
        assert!(
            script.contains("$_.Path.StartsWith($package + '\\'"),
            "{script}"
        );
        // The process that started the update is waited for first, and only it is opened again.
        assert!(script.find("WaitForExit(120000)").unwrap() < stop);
        assert_eq!(script.matches("Start-Process -FilePath $exe").count(), 1);
        // An exe that is no Scoop app gives no folder, and nothing is stopped by a guess.
        let other = scoop_update_script(r"C:\Elsewhere\open-pact.exe", "0.10.4", 1, None);
        assert!(other.contains("$package = $null"), "{other}");
    }

    /// The script holds the mutex that keeps a new start from opening an app, from before it stops
    /// the package until just before it opens the app again (verify11 P3-5).
    #[test]
    fn the_scoop_update_holds_the_start_lock_while_scoop_updates() {
        let script = scoop_update_script(SCOOP, "0.10.4", 4242, None);
        let name = format!("'{SCOOP_UPDATE_LOCK}'");
        let take = script
            .find(&format!("System.Threading.Mutex($false, {name})"))
            .expect("the lock is taken");
        let stop = script.find("Stop-Process").unwrap();
        let update = script.find("scoop update open-pact-desktop").unwrap();
        let release = script
            .find("$lock.Dispose()")
            .expect("the lock is released");
        let open = script.find("Start-Process -FilePath $exe").unwrap();
        assert!(take < stop && stop < update && update < release && release < open);
        // The same name that the app looks for.
        assert!(SCOOP_UPDATE_LOCK.starts_with("Local\\"));
    }
}
