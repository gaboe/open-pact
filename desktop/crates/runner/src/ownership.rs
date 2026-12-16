//! The client app owns the device: the OS job runs the one command line tool copy that the app
//! installed. These rules find every other copy and name the command that removes it. Nothing
//! here removes a file or runs a package manager; the app runs the command when its user clicks.
#![cfg_attr(
    dylint_lib = "gmac_lints",
    allow(large_file, reason = "split pending; tracked by the 800-line cap")
)]

use crate::update::{Invocation, Platform, shell_invocation};
use crate::{shell_line, shell_quote};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// The package that Homebrew and Scoop install the command line tool as.
const PACKAGE: &str = "open-pact";

/// How an other copy came onto this computer, which decides how it goes away.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Homebrew,
    Scoop,
    /// A file that no package manager owns.
    Other,
    /// The machine client in Program Files, installed for all users by an administrator. The app
    /// never removes it.
    MachineClient,
}

/// A command line tool on PATH that is not the installed copy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OtherCopy {
    pub path: PathBuf,
    pub source: Source,
    /// Homebrew: the `brew` program of the prefix that owns this copy. `None` when no prefix
    /// was found, and the removal then uses the first `brew` on PATH.
    pub brew: Option<PathBuf>,
    /// Scoop: the package that owns this copy. `None` means the standalone package.
    pub package: Option<String>,
    /// Scoop: the file that the shim at `path` names. The package uninstall removes it together
    /// with the shim, so it counts as the same copy.
    pub target: Option<PathBuf>,
}

impl OtherCopy {
    pub fn new(path: PathBuf, source: Source) -> Self {
        Self {
            path,
            source,
            brew: None,
            package: None,
            target: None,
        }
    }
}

/// The command that removes an other copy: the line to show, and the process to run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Removal {
    pub shown: String,
    pub call: Invocation,
}

fn words(path: &Path) -> Vec<String> {
    path.to_string_lossy()
        .split(['/', '\\'])
        .filter(|part| !part.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

fn contains_run(parts: &[String], run: &[&str]) -> bool {
    parts.windows(run.len()).any(|window| window == run)
}

/// Where a copy at `path` came from. `resolved` is the path after symlinks, because Homebrew
/// links its tools into a `bin` folder from its `Cellar`. `brew_roots` are the folders that
/// `brew --prefix open-pact` names, also after symlinks.
pub fn classify(path: &Path, resolved: &Path, brew_roots: &[PathBuf]) -> Source {
    let seen = [words(path), words(resolved)];
    let scoop = seen.iter().any(|parts| {
        contains_run(parts, &["scoop", "apps", PACKAGE]) || contains_run(parts, &["scoop", "shims"])
    });
    if scoop {
        return Source::Scoop;
    }
    let brew = seen
        .iter()
        .any(|parts| contains_run(parts, &["cellar", PACKAGE]))
        || brew_roots
            .iter()
            .any(|root| path.starts_with(root) || resolved.starts_with(root));
    if brew {
        Source::Homebrew
    } else {
        Source::Other
    }
}

/// The `brew` program of the Homebrew prefix that owns the copy at `path` (`resolved` is the
/// same file after symlinks, inside the Cellar). Every folder above the copy that holds
/// `bin/brew` is a prefix; the nearest one wins. Two Homebrew installations on one computer
/// each remove their own package this way, whichever `brew` comes first on PATH.
pub fn brew_owner(path: &Path, resolved: &Path) -> Option<PathBuf> {
    [resolved, path].into_iter().find_map(|file| {
        file.ancestors()
            .skip(1)
            .map(|folder| folder.join("bin").join("brew"))
            .find(|brew| brew.is_file())
    })
}

/// The Scoop package that owns a file below `scoop/apps/<package>`.
pub fn scoop_package(path: &Path) -> Option<String> {
    let parts = words(path);
    let at = parts
        .windows(2)
        .position(|pair| pair == ["scoop", "apps"])?;
    parts
        .get(at + 2)
        .filter(|name| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
        })
        .cloned()
}

/// The target of a Scoop shim. Scoop copies a shim program next to a `.shim` text file that names
/// the real executable, so the shim itself is a file that no link points through.
pub fn shim_target(contents: &str) -> Option<PathBuf> {
    contents.lines().find_map(|line| {
        let (key, value) = line.split_once('=')?;
        (key.trim() == "path").then(|| PathBuf::from(value.trim().trim_matches('"')))
    })
}

/// The command that removes `copy`. A package manager removes its own package, so the app never
/// deletes a file that a package manager owns. The machine client has no removal: `None`.
pub fn removal(copy: &OtherCopy, platform: Platform) -> Option<Removal> {
    let removal = match copy.source {
        Source::MachineClient => return None,
        Source::Homebrew => {
            let program = copy.brew.as_ref().map_or_else(
                || "brew".to_owned(),
                |brew| brew.to_string_lossy().into_owned(),
            );
            Removal {
                shown: shell_line(&[program.as_str(), "uninstall", PACKAGE]),
                call: Invocation {
                    program,
                    args: vec!["uninstall".into(), PACKAGE.into()],
                    env: Vec::new(),
                    detached: false,
                    long_wait: false,
                },
            }
        }
        Source::Scoop => {
            let package = copy.package.as_deref().unwrap_or(PACKAGE);
            let line = format!("scoop uninstall {package}");
            Removal {
                call: shell_invocation(platform, &line),
                shown: line,
            }
        }
        Source::Other => {
            let file = copy.path.to_string_lossy();
            let line = if platform == Platform::Windows {
                format!("Remove-Item -LiteralPath {}", powershell_literal(&file))
            } else {
                format!("rm {}", shell_quote(&file))
            };
            Removal {
                call: shell_invocation(platform, &line),
                shown: line,
            }
        }
    };
    Some(removal)
}

/// Every `name` on `path_var` except the files in `own` (the installed copy and the copy
/// bundled with the app). A file that two PATH entries reach counts once. A Scoop shim counts as
/// the file it names, so the shim of the bundled copy is not another copy.
///
/// A file that is `machine`, the machine client, or a Scoop shim that names it, is the one entry
/// of source `MachineClient`, at the machine client's own path. The app shows it and never removes it.
pub fn other_copies(
    path_var: &OsStr,
    name: &str,
    own: &[PathBuf],
    brew_roots: &[PathBuf],
    machine: Option<&Path>,
) -> Vec<OtherCopy> {
    let resolve = |path: &Path| std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let is_own = |path: &Path| own.iter().any(|own| same_path(own, path));
    let mut seen: Vec<PathBuf> = Vec::new();
    let mut found = Vec::new();
    for directory in std::env::split_paths(path_var) {
        let path = directory.join(name);
        if !path.is_file() {
            continue;
        }
        let shim = read_shim_target(&path);
        let has_shim = shim.is_some();
        let target = shim.unwrap_or_else(|| path.clone());
        let resolved = resolve(&target);
        if is_own(&path) || is_own(&target) || seen.contains(&resolved) {
            continue;
        }
        seen.push(resolved.clone());
        if let Some(machine) =
            machine.filter(|machine| same_path(machine, &path) || same_path(machine, &target))
        {
            found.push(OtherCopy::new(machine.to_path_buf(), Source::MachineClient));
            continue;
        }
        let source = classify(&path, &resolved, brew_roots);
        found.push(OtherCopy {
            brew: (source == Source::Homebrew)
                .then(|| brew_owner(&path, &resolved))
                .flatten(),
            package: (source == Source::Scoop)
                .then(|| scoop_package(&resolved).or_else(|| scoop_package(&target)))
                .flatten(),
            source,
            target: has_shim.then_some(target),
            path,
        });
    }
    found
}

/// The copy that the app offers to remove: the first one with a removal command, in PATH order.
/// The machine client can come first, and it never hides a copy behind it.
/// The copy that the active user job runs is never offered: removing it stops the job.
pub fn first_removable<'a>(
    copies: &'a [OtherCopy],
    platform: Platform,
    active: Option<&Path>,
) -> Option<(&'a OtherCopy, Removal)> {
    copies
        .iter()
        .filter(|copy| !is_active(copy, active))
        .find_map(|copy| removal(copy, platform).map(|removal| (copy, removal)))
}

fn read_shim_target(path: &Path) -> Option<PathBuf> {
    std::fs::read_to_string(path.with_extension("shim"))
        .ok()
        .and_then(|contents| shim_target(&contents))
}

/// The words of the Scoop app folder that holds `path`: everything through `scoop/apps/<name>`.
/// The folder covers `current` and each version folder of the package.
fn scoop_app_folder(path: &Path) -> Option<Vec<String>> {
    let parts = words(path);
    let at = parts
        .windows(2)
        .position(|pair| pair == ["scoop", "apps"])?;
    parts.get(at + 2)?;
    Some(parts[..=at + 2].to_vec())
}

/// Whether `copy` is the executable that the active user job records. The job's file is the
/// copy's PATH entry, the file a shim of that entry names, or any file in the same Scoop app
/// folder as that target: the package uninstall removes them all. The recorded file can also be a
/// shim whose target is the copy.
pub fn is_active(copy: &OtherCopy, active: Option<&Path>) -> bool {
    let Some(active) = active else {
        return false;
    };
    let active_files: Vec<PathBuf> = [Some(active.to_path_buf()), read_shim_target(active)]
        .into_iter()
        .flatten()
        .collect();
    let copy_files: Vec<&Path> = [Some(copy.path.as_path()), copy.target.as_deref()]
        .into_iter()
        .flatten()
        .collect();
    if copy_files
        .iter()
        .any(|file| active_files.iter().any(|active| same_path(file, active)))
    {
        return true;
    }
    copy.source == Source::Scoop
        && copy_files
            .iter()
            .filter_map(|file| scoop_app_folder(file))
            .any(|folder| {
                active_files
                    .iter()
                    .any(|active| words(active).starts_with(&folder))
            })
}

/// The copy that the active user job runs, when it is among the copies.
pub fn active_copy<'a>(copies: &'a [OtherCopy], active: Option<&Path>) -> Option<&'a OtherCopy> {
    copies.iter().find(|copy| is_active(copy, active))
}

/// The machine client among the copies, which the app names but never removes.
pub fn machine_copy(copies: &[OtherCopy]) -> Option<&OtherCopy> {
    copies
        .iter()
        .find(|copy| copy.source == Source::MachineClient)
}

/// How many other copies the owner can act on. The machine client is no other copy.
pub fn other_count(copies: &[OtherCopy]) -> usize {
    copies
        .iter()
        .filter(|copy| copy.source != Source::MachineClient)
        .count()
}

fn same_path(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    let canonical =
        |path: &Path| std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if canonical(a) == canonical(b) {
        return true;
    }
    cfg!(windows)
        && a.to_string_lossy()
            .eq_ignore_ascii_case(&b.to_string_lossy())
}

/// Whose account the OS job of this device runs in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobScope {
    /// The task of the user who runs the app.
    User,
    /// The computer-wide task that runs as SYSTEM.
    System,
}

/// `System` when the flag says the device has a SYSTEM job.
impl From<bool> for JobScope {
    fn from(system: bool) -> Self {
        if system { Self::System } else { Self::User }
    }
}

/// Whether the owner already agreed to automatic sending.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Consent {
    Given,
    NotGiven,
}

/// True when the recorded OS job runs another executable than the installed copy, and the owner
/// already agreed to automatic sending. Rewriting the job then only changes its executable. A
/// SYSTEM job is never rewritten here: it needs an elevated process.
pub fn job_needs_rewrite(
    job_executable: Option<&Path>,
    installed: &Path,
    consent: Consent,
    scope: JobScope,
) -> bool {
    consent == Consent::Given
        && scope == JobScope::User
        && job_executable.is_some_and(|job| !same_path(job, installed))
}

/// A PowerShell single-quoted string. PowerShell reads the typographic single quotes as quotes
/// too, so each of them doubles like the plain one.
pub(crate) fn powershell_literal(text: &str) -> String {
    let mut quoted = String::from("'");
    for letter in text.chars() {
        quoted.push(letter);
        if matches!(
            letter,
            '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}'
        ) {
            quoted.push(letter);
        }
    }
    quoted.push('\'');
    quoted
}

/// One argument of a command line for `CommandLineToArgvW`: the value in double quotes, with each
/// backslash before a quote, and the backslashes at its end, doubled, as Rust's own spawn does.
fn windows_arg(raw: &str) -> String {
    let mut out = String::from("\"");
    let mut slashes = 0;
    for c in raw.chars() {
        if c == '\\' {
            slashes += 1;
            continue;
        }
        out.push_str(&"\\".repeat(if c == '"' { slashes * 2 + 1 } else { slashes }));
        out.push(c);
        slashes = 0;
    }
    out.push_str(&"\\".repeat(slashes * 2));
    out.push('"');
    out
}

/// `schedule on --system` in an elevated process, which the user's UAC prompt allows. The machine
/// client at `machine` runs with the `runas` verb and the job's arguments: the device home, and the
/// profile that the job uses. The client checks each argument and its own protection
/// when it registers the job. The wrapper ends with the client's exit code. A cancelled prompt, a
/// launch that fails and a child without an exit code all end it with a nonzero exit code. A
/// cancelled prompt (Win32 error 1223) says the code `uac-cancelled-task` on stderr, which the app
/// words: this is the second step of the install for the whole computer, and the MSI may be in place.
pub fn elevated_system_schedule(machine: &Path, home: &Path, profile: &Path) -> Invocation {
    let arguments = format!(
        "--home {} schedule on --system --user-home {}",
        windows_arg(&home.to_string_lossy()),
        windows_arg(&profile.to_string_lossy()),
    );
    elevated_machine_client(machine, &arguments)
}

/// `schedule off` in an elevated process, the mirror of `elevated_system_schedule`. It removes the
/// SYSTEM job of this home only, through the same UAC prompt and the same wrapper.
pub fn elevated_system_off(machine: &Path, home: &Path) -> Invocation {
    let arguments = format!(
        "--home {} schedule off --system",
        windows_arg(&home.to_string_lossy())
    );
    elevated_machine_client(machine, &arguments)
}

/// The command of `elevated_system_off`, as the owner types it in an elevated PowerShell prompt.
pub fn system_off_command_text(machine: &Path, home: &Path) -> String {
    format!(
        "& {} --home {} schedule off --system",
        powershell_literal(&machine.to_string_lossy()),
        powershell_literal(&home.to_string_lossy()),
    )
}

/// Runs the machine client with `arguments` through the `runas` verb. The wrapper ends with the
/// client's exit code. A cancelled prompt, a launch that fails and a child without an exit code all
/// end it with a nonzero exit code.
fn elevated_machine_client(machine: &Path, arguments: &str) -> Invocation {
    let line = elevated_wait_line(
        &powershell_literal(&machine.to_string_lossy()),
        &powershell_literal(arguments),
    );
    shell_invocation(Platform::Windows, &line)
}

/// The start of the stderr line of a wrapper whose elevated process did not start. The text after it
/// is the reason.
pub(crate) const ELEVATED_NOT_STARTED: &str = "The administrator process did not start: ";
/// The stderr line of a wrapper whose elevated process ended without an exit code.
pub(crate) const ELEVATED_NO_EXIT_CODE: &str = "The administrator process gave no exit code.";

/// The PowerShell line that starts `file` through the `runas` verb and waits for it. `file` and
/// `arguments` are PowerShell expressions, each of them a quoted literal or an expression that
/// builds one. The line ends with the exit code of the elevated process; a cancelled prompt (stderr
/// says `uac-cancelled-task`), a launch that fails and a process without an exit code end it with 1.
pub(crate) fn elevated_wait_line(file: &str, arguments: &str) -> String {
    format!(
        "$ErrorActionPreference = 'Stop'; \
         $info = New-Object System.Diagnostics.ProcessStartInfo; \
         $info.FileName = {file}; $info.Arguments = {arguments}; $info.Verb = 'runas'; $info.UseShellExecute = $true; \
         try {{ $run = [System.Diagnostics.Process]::Start($info); $null = $run.Handle; $run.WaitForExit() }} \
         catch {{ $e = $_.Exception; while ($e -and $e -isnot [System.ComponentModel.Win32Exception]) {{ $e = $e.InnerException }}; \
         if ($e -and $e.NativeErrorCode -eq 1223) {{ [Console]::Error.WriteLine('{cancelled}'); exit 1 }}; \
         [Console]::Error.WriteLine('{not_started}' + $_.Exception.Message); exit 1 }}; \
         if ($null -eq $run -or $null -eq $run.ExitCode) {{ [Console]::Error.WriteLine('{no_code}'); exit 1 }}; \
         exit $run.ExitCode",
        cancelled = crate::update::CAUSE_UAC_CANCELLED_TASK,
        not_started = ELEVATED_NOT_STARTED,
        no_code = ELEVATED_NO_EXIT_CODE,
    )
}

/// The UpgradeCode of the release MSI (`packaging/windows/open-pact-client.wxs`), in the form that
/// Windows Installer keeps it in under `HKLM\SOFTWARE\Classes\Installer\UpgradeCodes`: the first three
/// groups of the GUID read backwards, and the two last groups with the two characters of each byte
/// swapped. The key exists while a product with this UpgradeCode is installed.
pub const MSI_UPGRADE_CODE: &str = "{E1B7C572-13D3-4628-AFF3-453C870603F6}";

/// `MSI_UPGRADE_CODE` as the name of its key under `Installer\UpgradeCodes`.
pub fn packed_upgrade_code(guid: &str) -> Option<String> {
    let digits: Vec<char> = guid
        .trim_matches(|c| c == '{' || c == '}')
        .chars()
        .filter(|c| *c != '-')
        .collect();
    if digits.len() != 32 || !digits.iter().all(char::is_ascii_hexdigit) {
        return None;
    }
    let reversed = |from: usize, to: usize| digits[from..to].iter().rev().collect::<String>();
    let swapped = |from: usize, to: usize| {
        digits[from..to]
            .chunks(2)
            .map(|pair| pair.iter().rev().collect::<String>())
            .collect::<String>()
    };
    Some(
        [
            reversed(0, 8),
            reversed(8, 12),
            reversed(12, 16),
            swapped(16, 20),
            swapped(20, 32),
        ]
        .concat()
        .to_ascii_uppercase(),
    )
}

/// Where the open-pact MSI of this computer is installed: the folder that the MSI records under
/// [`INSTALL_RECORD_KEY`]. The record is read only when the product of our UpgradeCode is installed.
/// A package of a release before the record installs to the fixed folder `%ProgramFiles%\open-pact-client`.
/// Empty off Windows, and when the registry says nothing.
pub fn msi_install_locations() -> Vec<String> {
    #[cfg(windows)]
    {
        use winreg::RegKey;
        use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY};
        let Some(packed) = packed_upgrade_code(MSI_UPGRADE_CODE) else {
            return Vec::new();
        };
        let machine = RegKey::predef(HKEY_LOCAL_MACHINE);
        let installed = machine
            .open_subkey_with_flags(
                format!(r"SOFTWARE\Classes\Installer\UpgradeCodes\{packed}"),
                KEY_READ | KEY_WOW64_64KEY,
            )
            .is_ok_and(|products| products.enum_values().flatten().next().is_some());
        if !installed {
            return Vec::new();
        }
        let recorded = [KEY_WOW64_64KEY, KEY_WOW64_32KEY]
            .into_iter()
            .find_map(|view| {
                machine
                    .open_subkey_with_flags(INSTALL_RECORD_KEY, KEY_READ | view)
                    .ok()?
                    .get_value::<String, _>("InstallLocation")
                    .ok()
                    .filter(|location| !location.trim().is_empty())
            });
        let default_folder = std::env::var("ProgramW6432")
            .or_else(|_| std::env::var("ProgramFiles"))
            .map(|folder| format!(r"{}\{MSI_FOLDER}", folder.trim_end_matches('\\')))
            .ok();
        recorded.or(default_folder).into_iter().collect()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

/// True when one of `locations` (see [`msi_install_locations`]) holds `open-pact-client.exe`: the
/// registry alone does not make the helper program of the computer usable. `exists` says whether a
/// file is there, so a test sets it.
pub fn msi_client_present_in(locations: &[String], exists: &dyn Fn(&Path) -> bool) -> bool {
    locations
        .iter()
        .any(|folder| exists(&Path::new(folder).join(MSI_CLIENT_FILE)))
}

/// True when the registered MSI folder of this computer holds the client program.
pub fn msi_client_present() -> bool {
    msi_client_present_in(&msi_install_locations(), &|path| path.is_file())
}

/// The program of the client that the MSI installs.
const MSI_CLIENT_FILE: &str = "open-pact-client.exe";

/// The GUID of a packed ProductCode, as Windows Installer writes it: the packing is its own inverse,
/// so `packed_upgrade_code` unpacks too. Braces, dashes and upper case, as the registry names it.
pub fn product_code_of_packed(packed: &str) -> Option<String> {
    let digits = packed_upgrade_code(packed)?;
    Some(format!(
        "{{{}-{}-{}-{}-{}}}",
        &digits[0..8],
        &digits[8..12],
        &digits[12..16],
        &digits[16..20],
        &digits[20..32]
    ))
}

/// The ProductCode of the open-pact MSI product. Windows Installer names each installed product as a
/// value under `UpgradeCodes\<packed UpgradeCode>`, packed like the code. `None` when no such product
/// is installed, and off Windows.
pub fn msi_product_code() -> Option<String> {
    #[cfg(windows)]
    {
        use winreg::RegKey;
        use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};
        let packed = packed_upgrade_code(MSI_UPGRADE_CODE)?;
        RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(
                format!(r"SOFTWARE\Classes\Installer\UpgradeCodes\{packed}"),
                KEY_READ | KEY_WOW64_64KEY,
            )
            .ok()?
            .enum_values()
            .flatten()
            .find_map(|(name, _)| product_code_of_packed(&name))
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// The PowerShell text that the elevated process runs to remove the MSI program. It runs `schedule
/// off` for this home when a SYSTEM job exists, waits until the app (`pid`) has exited, then runs
/// `msiexec /x` for the product. The app has already quit when this runs, so a failed step cannot be
/// shown by the app: the script shows one message box with the step, its exit code and the commands
/// for IT, then ends with that exit code. A failed `schedule off` ends the script before the program
/// goes, so a SYSTEM job never stays without its program. Nothing is shown on success.
pub fn msi_removal_script(
    machine: &Path,
    home: &Path,
    scope: JobScope,
    pid: u32,
    product_code: &str,
) -> String {
    let commands = msi_removal_commands_text(machine, home, scope, product_code);
    let mut lines = vec![
        "$ErrorActionPreference = 'Stop'".to_owned(),
        format!(
            "function Stop-WithFailure([string]$step, [int]$code) {{ Add-Type -AssemblyName System.Windows.Forms; [void][System.Windows.Forms.MessageBox]::Show('open-pact could not remove the MSI program. It stopped at ' + $step + ', exit code ' + $code + '. Run these exact commands from an elevated PowerShell prompt: ' + {}, 'open-pact', [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error); exit $code }}",
            powershell_literal(&commands),
        ),
    ];
    if scope == JobScope::System {
        // A client that cannot start throws, so the call sits in a try that reaches Stop-WithFailure.
        // The reset keeps a value left by an earlier command from passing the check after a client that did not start.
        lines.push("$LASTEXITCODE = 1".to_owned());
        lines.push(format!(
            "try {{ & {} --home {} schedule off --system }} catch {{ Stop-WithFailure 'schedule off' 1 }}",
            powershell_literal(&machine.to_string_lossy()),
            powershell_literal(&home.to_string_lossy()),
        ));
        lines.push(
            "if (-not $? -or $LASTEXITCODE -ne 0) { Stop-WithFailure 'schedule off' $LASTEXITCODE }".to_owned(),
        );
    }
    lines.push(format!(
        "Wait-Process -Id {pid} -Timeout 120 -ErrorAction SilentlyContinue"
    ));
    lines.push(format!(
        "try {{ $msi = Start-Process -FilePath (Join-Path ([Environment]::SystemDirectory) 'msiexec.exe') -ArgumentList '/x', {}, '/passive', '/norestart' -Wait -PassThru }} catch {{ Stop-WithFailure 'msiexec' 1 }}",
        powershell_literal(product_code),
    ));
    // 1641 and 3010 mean that the removal succeeded and Windows asks for a restart.
    lines.push("if (@(0, 1641, 3010) -notcontains $msi.ExitCode) { Stop-WithFailure 'msiexec' $msi.ExitCode }".to_owned());
    lines.push("exit 0".to_owned());
    lines.join("\n")
}

/// The commands that IT runs from an elevated PowerShell prompt when the MSI program stays: the steps
/// of `msi_removal_script`, without the wait.
pub fn msi_removal_commands_text(
    machine: &Path,
    home: &Path,
    scope: JobScope,
    product_code: &str,
) -> String {
    let msi = format!(
        "msiexec.exe /x {} /passive /norestart",
        powershell_literal(product_code)
    );
    if scope == JobScope::User {
        return msi;
    }
    // The MSI goes only after the schedule off step succeeded: a failed step leaves the SYSTEM job registered.
    // The reset and the $? check cover a client that does not start, which leaves $LASTEXITCODE unchanged.
    format!(
        "$LASTEXITCODE = 1; {}; if ($? -and $LASTEXITCODE -eq 0) {{ {msi} }}",
        system_off_command_text(machine, home)
    )
}

/// Starts the MSI removal `script` in an elevated PowerShell through the `runas` verb, which shows the
/// UAC prompt. The script travels as a base64 argument, so no quoting of its own reaches the command
/// line. The wrapper does not wait: the app quits, and the script waits for the app. It ends with 0
/// once the process started, and with 1 when the prompt was cancelled or the launch failed.
pub fn elevated_msi_removal(script: &str) -> Invocation {
    let line = format!(
        "$ErrorActionPreference = 'Stop'; \
         $info = New-Object System.Diagnostics.ProcessStartInfo; \
         $info.FileName = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\\v1.0\\powershell.exe'; \
         $info.Arguments = '-NoProfile -ExecutionPolicy Bypass -EncodedCommand ' + [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes({script})); \
         $info.Verb = 'runas'; $info.UseShellExecute = $true; \
         try {{ $run = [System.Diagnostics.Process]::Start($info); $null = $run.Handle }} \
         catch {{ $e = $_.Exception; while ($e -and $e -isnot [System.ComponentModel.Win32Exception]) {{ $e = $e.InnerException }}; \
         if ($e -and $e.NativeErrorCode -eq 1223) {{ [Console]::Error.WriteLine('{cancelled}'); exit 1 }}; \
         [Console]::Error.WriteLine('The administrator process did not start: ' + $_.Exception.Message); exit 1 }}; \
         exit 0",
        script = powershell_literal(script),
        cancelled = crate::update::CAUSE_UAC_CANCELLED_TASK,
    );
    shell_invocation(Platform::Windows, &line)
}

/// The folder that the MSI installs to, under Program Files.
#[cfg(windows)]
const MSI_FOLDER: &str = "open-pact-client";

/// The registry key where the MSI records the folder it installs to, for both registry views. The
/// wxs file of the package writes it, and the app reads it.
#[cfg(any(windows, test))]
const INSTALL_RECORD_KEY: &str = r"SOFTWARE\open-pact\open-pact-client";

/// Starts `exe` again with the `runas` verb, which shows the UAC prompt. The wrapper ends with 0
/// once the process started, and with 1 when the user cancelled the prompt or the launch failed.
/// It does not wait for the new process. The new process gets `--after-pid` with the id of this one
/// and waits for it to end before it claims the window of its install, so it never meets the mutex
/// of the process that is still closing. `link` is a join link that the app accepted: the new
/// process gets it as its next argument, so the join goes on where it stopped.
pub fn elevated_restart(exe: &Path, link: Option<&str>) -> Invocation {
    let mut words = vec![
        powershell_literal(crate::single_window::AFTER_PID),
        powershell_literal(&std::process::id().to_string()),
    ];
    words.extend(link.map(powershell_literal));
    let arguments = format!(" -ArgumentList {}", words.join(","));
    let line = format!(
        "$ErrorActionPreference = 'Stop'; \
         try {{ Start-Process -FilePath {exe}{arguments} -Verb RunAs }} \
         catch {{ [Console]::Error.WriteLine('The administrator process did not start: ' + $_.Exception.Message); exit 1 }}; \
         exit 0",
        exe = powershell_literal(&exe.to_string_lossy()),
    );
    shell_invocation(Platform::Windows, &line)
}

/// The same command as `elevated_restart`, with the join link replaced by `link::HIDDEN_LINK`:
/// what the app records and shows. The invitation in the link works once and is a secret.
pub fn elevated_restart_shown(exe: &Path, link: Option<&str>) -> Invocation {
    elevated_restart(exe, link.map(|_| crate::link::HIDDEN_LINK))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn copy(path: &str, source: Source) -> OtherCopy {
        OtherCopy::new(PathBuf::from(path), source)
    }

    #[test]
    fn the_msi_product_is_found_by_the_upgrade_code_of_the_package() {
        assert_eq!(
            packed_upgrade_code(MSI_UPGRADE_CODE).as_deref(),
            Some("275C7B1E3D318264FA3F54C37860306F")
        );
        assert_eq!(packed_upgrade_code("not a guid"), None);
        let wxs = include_str!("../../../../packaging/windows/open-pact-client.wxs");
        assert!(wxs.contains(&format!("UpgradeCode=\"{MSI_UPGRADE_CODE}\"")));
        // The folder of the package is recorded in the registry, and this code reads it.
        assert!(wxs.contains(&format!("Key=\"{INSTALL_RECORD_KEY}\"")));
        assert!(wxs.contains("Name=\"InstallLocation\""));
        assert!(wxs.contains("Value=\"[InstallFolder]\""));
        assert!(wxs.contains("Name=\"open-pact-client\""));
        // Off Windows no product is registered.
        if !cfg!(windows) {
            assert!(msi_install_locations().is_empty());
        }
    }

    /// The helper program of the computer counts as present only when the registered MSI folder
    /// holds the client program (verify8 C-P2-4): a registry entry of a removed install is not enough.
    #[test]
    fn the_computer_client_is_present_only_when_its_registered_folder_holds_the_program() {
        let folder = vec![r"C:\Program Files\open-pact-client".to_owned()];
        let wanted = Path::new(&folder[0]).join("open-pact-client.exe");
        assert!(!msi_client_present_in(&[], &|_| true), "no registry entry");
        assert!(
            !msi_client_present_in(&folder, &|_| false),
            "no program in the folder"
        );
        assert!(msi_client_present_in(&folder, &|path| path == wanted));
        assert!(!msi_client_present_in(&folder, &|path| path == Path::new("elsewhere.exe")));
    }

    #[test]
    fn a_homebrew_link_is_known_by_its_cellar_or_by_the_brew_prefix() {
        let link = Path::new("/opt/fictional/bin/open-pact-client");
        let cellar = Path::new("/opt/fictional/Cellar/open-pact/0.7.1/bin/open-pact-client");
        assert_eq!(classify(link, cellar, &[]), Source::Homebrew);
        let root = PathBuf::from("/srv/fictional-brew/opt/open-pact");
        let inside = Path::new("/srv/fictional-brew/opt/open-pact/bin/open-pact-client");
        assert_eq!(classify(inside, inside, &[root]), Source::Homebrew);
        assert_eq!(classify(link, link, &[]), Source::Other);
    }

    #[test]
    fn a_scoop_app_or_shim_is_scoop() {
        let app =
            Path::new(r"C:\Users\Fictional\Scoop\apps\open-pact\current\open-pact-client.exe");
        assert_eq!(classify(app, app, &[]), Source::Scoop);
        let shim = Path::new(r"C:\Users\Fictional\scoop\shims\open-pact-client.exe");
        assert_eq!(classify(shim, shim, &[]), Source::Scoop);
        let loose = Path::new(r"C:\Tools\open-pact-client.exe");
        assert_eq!(classify(loose, loose, &[]), Source::Other);
    }

    #[test]
    fn each_source_has_its_own_removal_command() {
        let brew = removal(
            &copy("/opt/fictional/bin/open-pact-client", Source::Homebrew),
            Platform::Mac,
        )
        .unwrap();
        assert_eq!(brew.shown, "brew uninstall open-pact");
        assert_eq!(
            (brew.call.program.as_str(), brew.call.args.as_slice()),
            (
                "brew",
                ["uninstall".to_owned(), "open-pact".to_owned()].as_slice()
            )
        );

        let scoop = removal(
            &copy(
                r"C:\fictional\scoop\shims\open-pact-client.exe",
                Source::Scoop,
            ),
            Platform::Windows,
        )
        .unwrap();
        assert_eq!(scoop.shown, "scoop uninstall open-pact");
        assert_eq!(scoop.call.program, crate::update::windows_powershell());
        assert_eq!(
            scoop.call.args.last().map(String::as_str),
            Some("scoop uninstall open-pact")
        );

        let file = removal(
            &copy("/home/fictional/my tools/open-pact-client", Source::Other),
            Platform::Mac,
        )
        .unwrap();
        assert_eq!(file.shown, "rm '/home/fictional/my tools/open-pact-client'");
        assert_eq!(
            file.call.args,
            ["-c", "rm '/home/fictional/my tools/open-pact-client'"]
        );

        let windows = removal(
            &copy(r"C:\Fictional's\open-pact-client.exe", Source::Other),
            Platform::Windows,
        )
        .unwrap();
        assert_eq!(
            windows.shown,
            r"Remove-Item -LiteralPath 'C:\Fictional''s\open-pact-client.exe'"
        );
        // A typographic quote in the file name cannot end the literal early either.
        let typographic = removal(
            &copy(
                "C:\\Fictional\u{2019}s\\open-pact-client.exe",
                Source::Other,
            ),
            Platform::Windows,
        )
        .unwrap();
        assert_eq!(
            typographic.shown,
            "Remove-Item -LiteralPath 'C:\\Fictional\u{2019}\u{2019}s\\open-pact-client.exe'"
        );
    }

    #[test]
    fn the_job_is_rewritten_only_when_it_names_another_executable_with_consent() {
        let installed = Path::new("/home/fictional/.local/bin/open-pact-client");
        let brew = Path::new("/opt/fictional/bin/open-pact-client");
        use {Consent::*, JobScope::*};
        assert!(job_needs_rewrite(Some(brew), installed, Given, User));
        assert!(!job_needs_rewrite(Some(installed), installed, Given, User));
        // No job recorded, no consent, or a SYSTEM job: nothing to rewrite.
        assert!(!job_needs_rewrite(None, installed, Given, User));
        assert!(!job_needs_rewrite(Some(brew), installed, NotGiven, User));
        assert!(!job_needs_rewrite(Some(brew), installed, Given, System));
    }

    const HOME: &str = r"C:\Users\Fictional\.config\open-pact";
    const PROFILE: &str = r"C:\Users\Fictional";

    #[test]
    fn the_elevated_child_gets_the_device_home_and_the_profile_as_plain_arguments() {
        let call = elevated_system_schedule(
            Path::new(r"C:\Program Files\open-pact-client\open-pact-client.exe"),
            Path::new(HOME),
            Path::new(PROFILE),
        );
        let line = call.args.last().unwrap();
        assert!(line.contains(
            r"$info.FileName = 'C:\Program Files\open-pact-client\open-pact-client.exe'; $info.Arguments = '--home "
        ));
        assert!(line.contains(&powershell_literal(&format!(
            r#"--home "{HOME}" schedule on --system --user-home "{PROFILE}""#
        ))));
        // A typographic quote in a path cannot end the literal early.
        assert_eq!(powershell_literal("a\u{2019}b"), "'a\u{2019}\u{2019}b'");
    }

    #[test]
    fn a_value_with_a_space_or_a_trailing_slash_stays_one_argument() {
        assert_eq!(
            windows_arg(r"C:\Users\Fictional Name\"),
            r#""C:\Users\Fictional Name\\""#
        );
        assert_eq!(windows_arg(r#"a"b"#), r#""a\"b""#);
    }

    #[test]
    fn the_removal_of_the_system_job_runs_schedule_off_for_this_home_only() {
        let home = Path::new(r"C:\Users\O'Fictional Name\.config\open-pact");
        let call = elevated_system_off(
            Path::new(r"C:\Program Files\open-pact-client\open-pact-client.exe"),
            home,
        );
        let line = call.args.last().unwrap();
        assert!(line.contains(&powershell_literal(
            r#"--home "C:\Users\O'Fictional Name\.config\open-pact" schedule off --system"#
        )));
        assert!(line.contains("$info.Verb = 'runas'"));
        assert!(line.contains("uac-cancelled-task"));
    }

    #[test]
    fn the_command_for_it_quotes_a_path_with_a_space_and_an_apostrophe() {
        let text = system_off_command_text(
            Path::new(r"C:\Program Files\O'Fictional\open-pact-client.exe"),
            Path::new(r"C:\Users\Fictional Name\.config\open-pact"),
        );
        assert_eq!(
            text,
            r"& 'C:\Program Files\O''Fictional\open-pact-client.exe' --home 'C:\Users\Fictional Name\.config\open-pact' schedule off --system"
        );
    }

    #[test]
    fn a_cancelled_or_failed_elevation_ends_the_wrapper_with_a_failure() {
        let call = elevated_system_schedule(
            Path::new(r"C:\Users\Fictional\open-pact-client.exe"),
            Path::new(HOME),
            Path::new(PROFILE),
        );
        let line = call.args.last().unwrap();
        assert!(line.starts_with("$ErrorActionPreference = 'Stop'"));
        // Process.Start keeps the Win32Exception of a cancelled prompt; Start-Process wraps it in
        // Windows PowerShell 5.1 and loses the code (verify9 C-P3-1).
        assert!(line.contains("[System.Diagnostics.Process]::Start($info)"));
        assert!(line.contains("$info.Verb = 'runas'; $info.UseShellExecute = $true"));
        assert!(!line.contains("Start-Process"));
        // A cancelled UAC prompt throws: the wrapper reports it and exits with 1, not 0.
        assert!(
            line.contains("[Console]::Error.WriteLine('The administrator process did not start: '")
        );
        assert!(line.contains("exit 1 }"));
        // The cancelled prompt (Win32 error 1223) says the code that the app words (verify8 C-P3-2),
        // and any other launch failure keeps its own sentence.
        assert!(line.contains("$e -and $e.NativeErrorCode -eq 1223) { [Console]::Error.WriteLine('uac-cancelled-task'); exit 1 }"));
        assert!(line.contains("$e -isnot [System.ComponentModel.Win32Exception]"));
        assert_eq!(
            crate::update::CAUSE_UAC_CANCELLED_TASK,
            "uac-cancelled-task"
        );
        // No process or no exit code is a failure too, never a silent `exit $null`.
        assert!(line.contains("if ($null -eq $run -or $null -eq $run.ExitCode)"));
        assert!(line.ends_with("exit $run.ExitCode"));
    }

    #[test]
    fn the_machine_client_has_no_removal_command_and_never_hides_another_copy() {
        let machine = r"C:\Program Files\open-pact-client\open-pact-client.exe";
        let scoop = r"C:\Users\Fictional\scoop\shims\open-pact-client.exe";
        assert_eq!(
            removal(&copy(machine, Source::MachineClient), Platform::Windows),
            None
        );
        // The machine client's directory comes first on PATH, as the MSI puts it there.
        let copies = vec![
            copy(machine, Source::MachineClient),
            copy(scoop, Source::Scoop),
        ];
        let (first, removal) = first_removable(&copies, Platform::Windows, None).unwrap();
        assert_eq!(first.path, Path::new(scoop));
        assert_eq!(removal.shown, "scoop uninstall open-pact");
        assert_eq!(machine_copy(&copies).unwrap().path, Path::new(machine));
        // The machine client is no other copy in the count.
        assert_eq!(other_count(&copies), 1);
        assert!(first_removable(&copies[..1], Platform::Windows, None).is_none());
        assert_eq!(other_count(&copies[..1]), 0);
    }

    #[test]
    fn the_copy_that_the_active_user_job_runs_is_never_offered_for_removal() {
        let active = "/opt/fictional/bin/open-pact-client";
        let unrelated = "/usr/local/fictional/open-pact-client";
        let copies = vec![copy(active, Source::Other), copy(unrelated, Source::Other)];
        let active_path = Some(Path::new(active));
        // The first copy on PATH is the active one: the offer moves to the unrelated copy.
        let (offered, _) = first_removable(&copies, Platform::Mac, active_path).unwrap();
        assert_eq!(offered.path, Path::new(unrelated));
        assert_eq!(
            active_copy(&copies, active_path).unwrap().path,
            Path::new(active)
        );
        assert!(is_active(&copies[0], active_path));
        assert!(!is_active(&copies[1], active_path));
        // With only the active copy there is nothing to offer.
        assert!(first_removable(&copies[..1], Platform::Mac, active_path).is_none());
        // Without an active job executable nothing changes.
        assert_eq!(
            first_removable(&copies, Platform::Mac, None)
                .unwrap()
                .0
                .path,
            Path::new(active)
        );
    }

    /// A Scoop package with a real shim: the shim folder, the package folder and the shim file.
    struct ScoopFixture {
        _temp: tempfile::TempDir,
        shims: PathBuf,
        app: PathBuf,
        shim: PathBuf,
        target: PathBuf,
        other_app: PathBuf,
        version: PathBuf,
    }

    fn scoop_fixture() -> ScoopFixture {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().to_path_buf();
        let make = |relative: &str, text: &str| {
            let path = root.join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, text).unwrap();
            path
        };
        let target = make("scoop/apps/open-pact/current/open-pact-client", "fictional");
        let version = make("scoop/apps/open-pact/0.7.1/open-pact-client", "fictional");
        let other_app = make(
            "scoop/apps/open-pact-other/current/open-pact-client",
            "fictional",
        );
        let shim = make("scoop/shims/open-pact-client", "shim program");
        make(
            "scoop/shims/open-pact-client.shim",
            &format!("path = \"{}\"\n", target.display()),
        );
        ScoopFixture {
            shims: root.join("scoop/shims"),
            app: root.join("scoop/apps/open-pact/current"),
            shim,
            target,
            other_app,
            version,
            _temp: temp,
        }
    }

    fn scoop_copies(path: &[&Path], own: &[PathBuf]) -> Vec<OtherCopy> {
        let path = std::env::join_paths(path).unwrap();
        other_copies(&path, "open-pact-client", own, &[], None)
    }

    #[test]
    fn a_scoop_copy_is_active_through_its_shim_target_or_its_app_folder() {
        let fixture = scoop_fixture();
        let unrelated = tempfile::tempdir().unwrap();
        let loose = unrelated.path().join("tools/open-pact-client");
        std::fs::create_dir_all(loose.parent().unwrap()).unwrap();
        std::fs::write(&loose, "fictional").unwrap();
        let loose_dir = loose.parent().unwrap();

        // The shim comes first on PATH: the copy keeps the shim, and names its target.
        let shim_first = scoop_copies(&[&fixture.shims, &fixture.app, loose_dir], &[]);
        assert_eq!(shim_first.len(), 2);
        assert_eq!(shim_first[0].path, fixture.shim);
        assert_eq!(shim_first[0].target.as_ref(), Some(&fixture.target));
        // The target folder comes first: the later shim is the same copy.
        let target_first = scoop_copies(&[&fixture.app, &fixture.shims, loose_dir], &[]);
        assert_eq!(target_first.len(), 2);
        assert_eq!(target_first[0].path, fixture.target);

        let shim_file = fixture.shim.clone();
        let receipts = [
            // The receipt names the shim, the target, or a version folder of the package.
            shim_file.as_path(),
            fixture.target.as_path(),
            fixture.version.as_path(),
        ];
        for found in [&shim_first, &target_first] {
            for receipt in receipts {
                let active = Some(receipt);
                assert!(is_active(&found[0], active), "{receipt:?}");
                assert!(!is_active(&found[1], active));
                let (offered, _) = first_removable(found, Platform::Windows, active).unwrap();
                assert_eq!(offered.path, loose);
                assert!(first_removable(&found[..1], Platform::Windows, active).is_none());
                assert_eq!(active_copy(found, active).unwrap().path, found[0].path);
            }
            // Another package's folder and an unrelated file leave the copy removable.
            for receipt in [fixture.other_app.as_path(), loose.as_path()] {
                assert!(!is_active(&found[0], Some(receipt)), "{receipt:?}");
            }
            assert!(!is_active(&found[0], None));
        }
    }

    #[cfg(feature = "client")]
    #[test]
    fn removing_a_scoop_copy_that_the_active_job_runs_through_its_shim_is_refused() {
        use crate::engine::remove_copy;
        let fixture = scoop_fixture();
        let found = scoop_copies(&[&fixture.shims], &[]);
        assert_eq!(found.len(), 1);
        // The runner would fail on a missing program: only the refusal gives this text.
        let runner = crate::Runner::default();
        for active in [&fixture.shim, &fixture.target, &fixture.version] {
            let error = remove_copy(&runner, &found[0], || Some(active.clone())).unwrap_err();
            assert!(error.contains("scheduled job runs"), "{error}");
        }
    }

    #[test]
    fn the_machine_client_is_marked_by_its_path_or_by_a_shim_that_names_it() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let make = |relative: &str, text: &str| {
            let path = root.join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, text).unwrap();
            path
        };
        let machine = make(
            "Program Files/open-pact-client/open-pact-client",
            "fictional",
        );
        let loose = make("tools/open-pact-client", "fictional");
        let installed = make("home/open-pact-client", "fictional");
        let own = [installed];
        // PATH order: the machine client, then another copy.
        let path = std::env::join_paths([
            root.join("Program Files/open-pact-client"),
            root.join("tools"),
        ])
        .unwrap();
        let found = other_copies(&path, "open-pact-client", &own, &[], Some(&machine));
        assert_eq!(
            found,
            vec![
                OtherCopy::new(machine.clone(), Source::MachineClient),
                OtherCopy::new(loose.clone(), Source::Other),
            ]
        );
        assert_eq!(
            first_removable(&found, Platform::Mac, None).unwrap().0.path,
            loose
        );
        // A shim that names the machine client comes first, then its own folder: one entry, and
        // it is the machine client.
        make("scoop/shims/open-pact-client", "shim program");
        make(
            "scoop/shims/open-pact-client.shim",
            &format!("path = \"{}\"\n", machine.display()),
        );
        let path = std::env::join_paths([
            root.join("scoop/shims"),
            root.join("Program Files/open-pact-client"),
        ])
        .unwrap();
        let found = other_copies(&path, "open-pact-client", &own, &[], Some(&machine));
        assert_eq!(
            found,
            vec![OtherCopy::new(machine.clone(), Source::MachineClient)]
        );
    }

    #[test]
    fn the_restart_starts_the_app_with_the_runas_verb_and_fails_when_it_does_not_start() {
        let pid = std::process::id();
        let call = elevated_restart(Path::new(r"C:\Users\O'Fictional\open-pact.exe"), None);
        assert_eq!(call.program, crate::update::windows_powershell());
        assert_eq!(&call.args[..2], ["-NoProfile", "-Command"]);
        let expected = format!(
            "$ErrorActionPreference = 'Stop'; \
             try {{ Start-Process -FilePath 'C:\\Users\\O''Fictional\\open-pact.exe' -ArgumentList '--after-pid','{pid}' -Verb RunAs }} \
             catch {{ [Console]::Error.WriteLine('The administrator process did not start: ' + $_.Exception.Message); exit 1 }}; \
             exit 0"
        );
        assert_eq!(call.args.last().unwrap(), &expected);
    }

    #[test]
    fn a_restart_with_a_join_link_passes_it_as_the_argument() {
        let link = "open-pact://join?invitation=opi1%3AeyJ";
        let call = elevated_restart(Path::new(r"C:\Users\Fictional\open-pact.exe"), Some(link));
        let line = call.args.last().unwrap();
        let pid = std::process::id();
        assert!(line.contains(&format!(
            r"Start-Process -FilePath 'C:\Users\Fictional\open-pact.exe' -ArgumentList '--after-pid','{pid}','open-pact://join?invitation=opi1%3AeyJ' -Verb RunAs"
        )));
    }

    #[test]
    fn the_shown_restart_holds_no_invitation() {
        let exe = Path::new(r"C:\Users\Fictional\open-pact.exe");
        let link = "open-pact://join?invitation=opi1%3AeyJfictional";
        let real = elevated_restart(exe, Some(link));
        let shown = elevated_restart_shown(exe, Some(link));
        assert!(real.args.last().unwrap().contains("opi1%3AeyJfictional"));
        let line = shown.args.last().unwrap();
        assert!(!line.contains("opi1") && !line.contains("eyJ"), "{line}");
        assert!(line.contains(&format!(",'{}' -Verb", crate::link::HIDDEN_LINK)));
        assert_eq!(shown.program, real.program);
        assert_eq!(shown.args[..2], real.args[..2]);
        // Without a link the two are the same command.
        assert_eq!(
            elevated_restart_shown(exe, None),
            elevated_restart(exe, None)
        );
    }

    #[test]
    fn a_shim_names_its_target_and_a_package_owns_its_apps_folder() {
        let contents = "path = \"C:\\Users\\Fictional\\scoop\\apps\\open-pact-desktop\\current\\open-pact-client.exe\"\r\nargs = --x\r\n";
        assert_eq!(
            shim_target(contents),
            Some(PathBuf::from(
                r"C:\Users\Fictional\scoop\apps\open-pact-desktop\current\open-pact-client.exe"
            ))
        );
        assert_eq!(shim_target("args = nothing"), None);
        assert_eq!(
            scoop_package(Path::new(
                r"C:\Users\Fictional\Scoop\apps\open-pact\current\x.exe"
            )),
            Some("open-pact".to_owned())
        );
        assert_eq!(
            scoop_package(Path::new(r"C:\Users\Fictional\scoop\shims\x.exe")),
            None
        );
    }

    #[test]
    fn a_scoop_copy_is_removed_by_the_package_that_owns_it() {
        let mut copy = copy(
            r"C:\fictional\scoop\shims\open-pact-client.exe",
            Source::Scoop,
        );
        copy.package = Some("open-pact-other".into());
        assert_eq!(
            removal(&copy, Platform::Windows).unwrap().shown,
            "scoop uninstall open-pact-other"
        );
    }

    #[test]
    fn the_scoop_shim_of_the_bundled_copy_is_not_another_copy() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let make = |relative: &str, text: &str| {
            let path = root.join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, text).unwrap();
            path
        };
        let bundled = make(
            "scoop/apps/open-pact-desktop/current/open-pact-client",
            "fictional",
        );
        make("scoop/shims/open-pact-client", "shim program");
        make(
            "scoop/shims/open-pact-client.shim",
            &format!("path = \"{}\"\n", bundled.display()),
        );
        let path = std::env::join_paths([root.join("scoop/shims")]).unwrap();
        assert_eq!(
            other_copies(
                &path,
                "open-pact-client",
                std::slice::from_ref(&bundled),
                &[],
                None
            ),
            vec![]
        );

        // A shim of the standalone package is another copy, owned by that package.
        let standalone = make("scoop/apps/open-pact/current/open-pact-client", "fictional");
        make(
            "scoop/shims/open-pact-client.shim",
            &format!("path = \"{}\"\n", standalone.display()),
        );
        let found = other_copies(&path, "open-pact-client", &[bundled], &[], None);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].source, Source::Scoop);
        assert_eq!(found[0].package.as_deref(), Some("open-pact"));
    }

    #[cfg(unix)]
    #[test]
    fn each_homebrew_copy_is_removed_by_the_brew_of_its_own_prefix() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let canonical_root = std::fs::canonicalize(temp.path()).unwrap();
        let root = canonical_root.as_path();
        let make = |relative: &str| {
            let path = root.join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, "fictional").unwrap();
            path
        };
        for prefix in ["brew-a", "brew-b"] {
            make(&format!("{prefix}/bin/brew"));
            let cellar = make(&format!(
                "{prefix}/Cellar/open-pact/0.7.1/bin/open-pact-client"
            ));
            symlink(&cellar, root.join(prefix).join("bin/open-pact-client")).unwrap();
        }
        let installed = make("home/.local/bin/open-pact-client");
        let path =
            std::env::join_paths([root.join("brew-a/bin"), root.join("brew-b/bin")]).unwrap();
        // The first brew on PATH owns only prefix A; `brew --prefix` names that one root.
        let roots = [std::fs::canonicalize(root.join("brew-a/Cellar/open-pact")).unwrap()];
        let found = other_copies(
            &path,
            "open-pact-client",
            std::slice::from_ref(&installed),
            &roots,
            None,
        );
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].brew, Some(root.join("brew-a/bin/brew")));
        assert_eq!(found[1].brew, Some(root.join("brew-b/bin/brew")));
        let second = removal(&found[1], Platform::Mac).unwrap();
        assert_eq!(
            second.call.program,
            root.join("brew-b/bin/brew").to_string_lossy()
        );
        assert_eq!(second.call.args, ["uninstall", "open-pact"]);
        assert!(
            second
                .shown
                .ends_with("brew-b/bin/brew uninstall open-pact")
        );
        // After prefix A lost its package, the rescan reports B, and the command names B's brew.
        std::fs::remove_file(root.join("brew-a/bin/open-pact-client")).unwrap();
        let rescan = other_copies(&path, "open-pact-client", &[installed], &[], None);
        assert_eq!(rescan.len(), 1);
        assert_eq!(rescan[0].brew, Some(root.join("brew-b/bin/brew")));
    }

    #[cfg(unix)]
    #[test]
    fn other_copies_skip_the_installed_one_and_count_a_linked_file_once() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let make = |relative: &str| {
            let path = root.join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, "fictional").unwrap();
            path
        };
        let installed = make("home/.local/bin/open-pact-client");
        let cellar = make("brew/Cellar/open-pact/0.7.1/bin/open-pact-client");
        std::fs::create_dir_all(root.join("brew/bin")).unwrap();
        symlink(&cellar, root.join("brew/bin/open-pact-client")).unwrap();
        let loose = make("tools/open-pact-client");
        let path = std::env::join_paths([
            root.join("home/.local/bin"),
            root.join("brew/bin"),
            root.join("brew/Cellar/open-pact/0.7.1/bin"),
            root.join("tools"),
            root.join("missing"),
        ])
        .unwrap();
        let found = other_copies(&path, "open-pact-client", &[installed], &[], None);
        assert_eq!(
            found,
            vec![
                OtherCopy::new(root.join("brew/bin/open-pact-client"), Source::Homebrew),
                OtherCopy::new(loose, Source::Other),
            ]
        );
    }

    #[test]
    fn a_packed_product_code_unpacks_to_the_guid_of_the_registry() {
        assert_eq!(
            product_code_of_packed("275C7B1E3D318264FA3F54C37860306F").as_deref(),
            Some("{E1B7C572-13D3-4628-AFF3-453C870603F6}")
        );
        assert_eq!(product_code_of_packed("not packed"), None);
    }

    #[test]
    fn the_msi_script_runs_schedule_off_only_with_a_system_job_then_waits_then_msiexec() {
        let machine = Path::new(r"C:\Program Files\open-pact-client\open-pact-client.exe");
        let home = Path::new(r"C:\Users\O'Fictional Name\.config\open-pact");
        let code = "{E1B7C572-13D3-4628-AFF3-453C870603F6}";
        let with_job = msi_removal_script(machine, home, JobScope::System, 4242, code);
        let off = with_job
            .find("schedule off --system }")
            .expect("schedule off call");
        let wait = with_job
            .find("Wait-Process -Id 4242")
            .expect("wait for the app");
        let msi = with_job.find("$msi = Start-Process").expect("msiexec call");
        assert!(off < wait && wait < msi, "{with_job}");
        assert!(with_job.contains(&powershell_literal(
            r"C:\Users\O'Fictional Name\.config\open-pact"
        )));
        assert!(with_job.contains(&format!("'/x', {}", powershell_literal(code))));
        assert!(with_job.contains("'/passive', '/norestart'"));
        let without = msi_removal_script(machine, home, JobScope::User, 4242, code);
        assert!(!without.contains("schedule off"), "{without}");
        assert!(without.contains("Wait-Process -Id 4242"));
    }

    #[test]
    fn the_msi_script_reports_a_failed_step_once_with_the_commands_and_accepts_the_success_codes() {
        let machine = Path::new(r"C:\Program Files\open-pact-client\open-pact-client.exe");
        let home = Path::new(r"C:\Users\O'Fictional Name\.config\open-pact");
        let code = "{E1B7C572-13D3-4628-AFF3-453C870603F6}";
        let script = msi_removal_script(machine, home, JobScope::System, 4242, code);
        assert!(script.contains(
            "if (-not $? -or $LASTEXITCODE -ne 0) { Stop-WithFailure 'schedule off' $LASTEXITCODE }"
        ));
        assert!(script.contains("\n$LASTEXITCODE = 1\ntry { & "), "{script}");
        assert!(script.contains(
            "if (@(0, 1641, 3010) -notcontains $msi.ExitCode) { Stop-WithFailure 'msiexec' $msi.ExitCode }"
        ));
        let commands = msi_removal_commands_text(machine, home, JobScope::System, code);
        assert!(script.contains(&powershell_literal(&commands)), "{script}");
        assert!(script.contains("Run these exact commands from an elevated PowerShell prompt: "));
        assert_eq!(script.matches("MessageBox]::Show").count(), 1);
        assert!(script.trim_end().ends_with("exit 0"), "{script}");
    }

    #[test]
    fn the_msi_wrapper_passes_the_script_encoded_and_does_not_wait_for_it() {
        let call = elevated_msi_removal("exit 0");
        let line = call.args.last().unwrap();
        assert!(line.contains("-EncodedCommand "));
        assert!(line.contains("$info.Verb = 'runas'"));
        assert!(line.contains("uac-cancelled-task"));
        assert!(line.contains("1223"));
        assert!(!line.contains("WaitForExit"));
    }

    #[test]
    fn the_commands_for_it_name_the_schedule_step_only_with_a_system_job() {
        let machine = Path::new(r"C:\Program Files\open-pact-client\open-pact-client.exe");
        let home = Path::new(r"C:\Users\Fictional\.config\open-pact");
        let code = "{E1B7C572-13D3-4628-AFF3-453C870603F6}";
        let text = msi_removal_commands_text(machine, home, JobScope::System, code);
        assert!(text.contains("schedule off --system"), "{text}");
        assert!(text.starts_with("$LASTEXITCODE = 1; & '"), "{text}");
        assert!(text.ends_with(
            "; if ($? -and $LASTEXITCODE -eq 0) { msiexec.exe /x '{E1B7C572-13D3-4628-AFF3-453C870603F6}' /passive /norestart }"
        ));
        assert!(
            !msi_removal_commands_text(machine, home, JobScope::User, code)
                .contains("schedule off")
        );
    }

    #[test]
    fn the_commands_for_it_run_msiexec_only_when_the_schedule_step_succeeded() {
        let machine = Path::new(r"C:Program Filesopen-pact-clientopen-pact-client.exe");
        let home = Path::new(r"C:UsersFictional.configopen-pact");
        let code = "{E1B7C572-13D3-4628-AFF3-453C870603F6}";
        let text = msi_removal_commands_text(machine, home, JobScope::System, code);
        let off = text.find("schedule off --system").unwrap();
        let gate = text
            .find("if ($? -and $LASTEXITCODE -eq 0) { msiexec.exe")
            .unwrap();
        assert!(off < gate, "{text}");
        assert_eq!(text.matches("msiexec.exe").count(), 1);
        assert!(!text.contains("\n"));
    }

    #[test]
    fn the_msi_script_turns_a_thrown_step_into_the_failure_message() {
        let machine = Path::new(r"C:Program Filesopen-pact-clientopen-pact-client.exe");
        let home = Path::new(r"C:UsersFictional.configopen-pact");
        let script = msi_removal_script(machine, home, JobScope::System, 4242, "{CODE}");
        assert!(
            script.contains("schedule off --system } catch { Stop-WithFailure 'schedule off' 1 }"),
            "{script}"
        );
        assert!(script.contains("try { & '"), "{script}");
        assert!(script.contains(
            "try { $msi = Start-Process -FilePath (Join-Path ([Environment]::SystemDirectory) 'msiexec.exe')"
        ), "{script}");
        assert!(
            script.contains("-Wait -PassThru } catch { Stop-WithFailure 'msiexec' 1 }"),
            "{script}"
        );
    }
}
