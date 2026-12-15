//! Where the command line tool lives on this computer: the copy bundled with an app, the copy the
//! client app installs for the OS job, and the PATH entry that makes it work in a terminal.
#![cfg_attr(
    dylint_lib = "gmac_lints",
    allow(large_file, reason = "split pending; tracked by the 800-line cap")
)]

use crate::update::Platform;
use crate::words::{Words, library_text};
use crate::{Runner, args, find_on_path};
use std::path::{Path, PathBuf};

pub fn cli_name() -> &'static str {
    if cfg!(windows) {
        "open-pact-client.exe"
    } else {
        "open-pact-client"
    }
}

/// The two macOS packages. Each installs one app and has its own receipt, so a removal can forget
/// one and keep the other. desktop/scripts/build-macos-pkg.sh writes the same paths and receipts,
/// and crates/runner/tests/macos_pkg.rs checks that both agree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Package {
    /// open-pact.app, the command line tool inside it, and `PATHS_FILE`.
    Client,
    /// open-pact-admin.app and nothing else.
    Admin,
}

/// The one line of the file that puts the folder of the client app's command line tool on PATH in
/// login shells (`/usr/libexec/path_helper` reads `/etc/paths.d`).
pub const PATHS_FILE: &str = "/etc/paths.d/open-pact";

impl Package {
    /// The receipt that `pkgutil --pkg-info` finds once the package installed its app.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Client => "org.open-pact.pkg.open-pact",
            Self::Admin => "org.open-pact.pkg.open-pact-admin",
        }
    }

    pub const fn app(self) -> &'static str {
        match self {
            Self::Client => "/Applications/open-pact.app",
            Self::Admin => "/Applications/open-pact-admin.app",
        }
    }

    /// The command line tool inside the app. The OS job of the client app runs it.
    pub const fn cli(self) -> &'static str {
        match self {
            Self::Client => "/Applications/open-pact.app/Contents/Helpers/open-pact-client",
            Self::Admin => "/Applications/open-pact-admin.app/Contents/Helpers/open-pact-client",
        }
    }

    /// The value of `OPEN_PACT_PACKAGE` that tells install-desktop.sh which package to install.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Admin => "admin",
        }
    }
}

/// How an app came to this computer. It decides which copy of the command line tool the OS job
/// runs and how the app updates itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallKind {
    /// The zip or install-desktop.sh: the client app copies its tool to `~/.local/bin` and every
    /// app updates by replacing itself in its own folder.
    Direct,
    /// A macOS package: the OS job runs the tool inside the bundle, and a new package updates it.
    MacPackage(Package),
}

/// The system tool that reads the receipts. The full path keeps a copy earlier on PATH from
/// deciding which apps count as package installs.
const PKGUTIL: &str = "/usr/sbin/pkgutil";

/// MacPackage only when `platform` is Mac, only for an app that `same` finds to be the folder its package
/// installs to (device and inode, as install-desktop.sh compares them with -ef), only when
/// `receipt` finds the package, and only when `root_owns` says root owns that app on disk and it
/// is no link. A zip copy that a person dragged to /Applications is owned by that person, so it
/// stays Direct even beside the receipt of a package that an earlier app left behind. The shell of
/// install-desktop.sh (`package_owns`) applies the same rule to the zip update.
pub(crate) fn kind_from(
    platform: Platform,
    bundle: Option<&Path>,
    same: impl Fn(&Path, &Path) -> Option<bool>,
    receipt: impl FnOnce(Package) -> bool,
    root_owns: impl FnOnce(Package) -> bool,
) -> InstallKind {
    let package = bundle
        .filter(|_| platform == Platform::Mac)
        .and_then(|bundle| {
            [Package::Client, Package::Admin]
                .into_iter()
                .find(|package| same(bundle, Path::new(package.app())) == Some(true))
        });
    match package {
        Some(package) if receipt(package) && root_owns(package) => InstallKind::MacPackage(package),
        _ => InstallKind::Direct,
    }
}

/// The install kind of the app that runs from `exe`, with the folder comparison and the two system
/// reads passed in. `install_kind` passes the real ones, and the tests pass fakes through this same
/// path.
fn install_kind_with(
    platform: Platform,
    exe: &Path,
    same: impl Fn(&Path, &Path) -> Option<bool>,
    receipt: impl FnOnce(Package) -> bool,
    root_owns: impl FnOnce(Package) -> bool,
) -> InstallKind {
    let bundle = exe
        .ancestors()
        .find(|path| path.extension().is_some_and(|extension| extension == "app"));
    kind_from(platform, bundle, same, receipt, root_owns)
}

/// The install kind of the app that runs from `exe`. A failed receipt lookup, a link, or an app that
/// root does not own, means Direct.
pub fn install_kind(runner: &Runner, exe: &Path) -> InstallKind {
    install_kind_with(
        Platform::current(),
        exe,
        same_folder,
        |package| {
            runner
                .with_timeout(std::time::Duration::from_secs(30))
                .run(Path::new(PKGUTIL), &args(&["--pkg-info", package.id()]))
                .is_ok()
        },
        |package| owned_by_root(Path::new(package.app())),
    )
}

/// Whether `path` is a folder that root owns and no link (a link is not followed). The system
/// installer makes the app owned by root. A copy that a person made with the Finder or `unzip` is
/// owned by that person, and a link there is no app that the package made.
#[cfg(unix)]
fn owned_by_root(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir() && meta.uid() == 0)
}

#[cfg(not(unix))]
fn owned_by_root(_path: &Path) -> bool {
    false
}

/// The zip copy of the client app that an earlier install left in `~/Applications`, when the
/// client app now runs from its package. That copy still opens, and it moves the scheduled job
/// back to the command line tool in `~/.local/bin`, so the app tells the person to remove it.
/// `same_folder` says whether two paths are one folder (`None` when either cannot be read). When
/// `~/Applications` links to `/Applications`, both names reach the package app itself, which is no
/// old copy. A folder that cannot be read gives no note.
pub fn old_zip_copy(
    kind: InstallKind,
    home: Option<&Path>,
    same_folder: impl Fn(&Path, &Path) -> Option<bool>,
) -> Option<PathBuf> {
    if kind != InstallKind::MacPackage(Package::Client) {
        return None;
    }
    let copy = home?.join("Applications/open-pact.app");
    let same = same_folder(&copy, Path::new(Package::Client.app()))?;
    (!same).then_some(copy)
}

/// `old_zip_copy` for this computer.
pub fn old_zip_copy_here(kind: InstallKind) -> Option<PathBuf> {
    old_zip_copy(kind, dirs::home_dir().as_deref(), same_folder)
}

/// Whether `a` and `b` are one folder, by device and inode, the way `-ef` compares. The same
/// folder has several names: a link, or `/System/Volumes/Data/Applications` for `/Applications`,
/// and `canonicalize` gives different text for them. `None` when either is not a readable folder.
#[cfg(unix)]
pub(crate) fn same_folder(a: &Path, b: &Path) -> Option<bool> {
    use std::os::unix::fs::MetadataExt;
    let identity = |path: &Path| {
        let meta = std::fs::metadata(path).ok()?;
        meta.is_dir().then(|| (meta.dev(), meta.ino()))
    };
    Some(identity(a)? == identity(b)?)
}

#[cfg(not(unix))]
pub(crate) fn same_folder(_a: &Path, _b: &Path) -> Option<bool> {
    None
}

pub fn installed_path() -> Result<PathBuf, String> {
    let base = if cfg!(windows) {
        dirs::data_local_dir().map(|p| p.join("open-pact"))
    } else {
        dirs::home_dir().map(|p| p.join(".local/bin"))
    };
    Ok(base
        .ok_or("Cannot find the user home directory")?
        .join(cli_name()))
}

/// The CLIs a desktop app may run, best first: the one bundled with this app, the one the client
/// app installs, and the one on PATH. The bundled one matches this app's version, so an older CLI
/// elsewhere never wins. Only files that exist.
pub fn cli_candidates(app: Option<&Path>) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = Vec::new();
    let listed = [
        app.and_then(|app| bundled_path(app).ok()),
        installed_path().ok(),
        find_on_path(cli_name()),
    ];
    for path in listed.into_iter().flatten() {
        if path.is_file() && !found.contains(&path) {
            found.push(path);
        }
    }
    found
}

pub fn bundled_path(app: &Path) -> Result<PathBuf, String> {
    let parent = app.parent().ok_or("Cannot find the app folder")?;
    let adjacent = parent.join(cli_name());
    if adjacent.is_file() {
        return Ok(adjacent);
    }
    Ok(parent
        .parent()
        .ok_or("Cannot find Contents folder")?
        .join("Helpers")
        .join(cli_name()))
}

pub fn version(runner: &Runner, path: &Path) -> Result<String, String> {
    Ok(runner
        .run(path, &args(&["--version"]))?
        .stdout
        .trim()
        .into())
}

/// Orders `open-pact-client 0.6.0` style version lines by semver precedence: a prerelease sorts
/// before its release, and `rc.1` before `rc.2`. A core with fewer than three numbers is padded with
/// zeros, and a build part (`+...`) does not count.
pub(crate) fn version_key(text: &str) -> Option<semver::Version> {
    let token = text.split_whitespace().last()?;
    let token = token.strip_prefix('v').unwrap_or(token);
    let token = token.split('+').next()?;
    let (core, prerelease) = match token.split_once('-') {
        Some((core, prerelease)) => (core, Some(prerelease)),
        None => (token, None),
    };
    let numbers = core
        .split('.')
        .map(|part| part.parse::<u64>().ok())
        .collect::<Option<Vec<_>>>()?;
    let [major, minor, patch] = match numbers[..] {
        [major] => [major, 0, 0],
        [major, minor] => [major, minor, 0],
        [major, minor, patch] => [major, minor, patch],
        _ => return None,
    };
    let mut version = semver::Version::new(major, minor, patch);
    if let Some(prerelease) = prerelease {
        version.pre = semver::Prerelease::new(prerelease).ok()?;
    }
    Some(version)
}

/// The program that the per-user Windows job runs: the same `schedule run` as the command line
/// tool, with no console window. The tool and this program are installed together.
pub const JOB_PROGRAM: &str = "open-pact-client-job.exe";

/// Whether the job program belongs to the install of the command line tool. It does on Windows,
/// where the scheduled task runs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum JobProgram {
    Included,
    Excluded,
}

impl JobProgram {
    /// What this system does.
    pub(crate) const fn of_this_system() -> Self {
        if cfg!(windows) {
            Self::Included
        } else {
            Self::Excluded
        }
    }
}

/// Installs the bundled command line tool at `destination`. On Windows it installs the job program
/// beside it too, when the bundle has one.
pub fn install(runner: &Runner, bundled: &Path, destination: &Path) -> Result<(), String> {
    install_with(runner, bundled, destination, JobProgram::of_this_system())
}

/// `install`, with `job_program` saying whether the job program belongs to the install (Windows).
pub(crate) fn install_with(
    runner: &Runner,
    bundled: &Path,
    destination: &Path,
    job_program: JobProgram,
) -> Result<(), String> {
    // One lock for the whole replacement of client files, the same lock that the PowerShell
    // installer takes: two installs never replace files of one folder at once.
    let _lock = InstallLock::take()?;
    let mut asides = Vec::new();
    let result = install_files(runner, bundled, destination, job_program, &mut asides);
    // The cleanup deletes only the old copies that this run moved aside. A copy that still runs
    // stays, and a failed delete is no error.
    for aside in &asides {
        std::fs::remove_file(aside).ok();
    }
    result
}

fn install_files(
    runner: &Runner,
    bundled: &Path,
    destination: &Path,
    job_program: JobProgram,
    asides: &mut Vec<PathBuf>,
) -> Result<(), String> {
    install_file(runner, bundled, destination, asides)?;
    if let Some((job, installed)) = job_pair(bundled, destination, job_program) {
        install_file(runner, &job, &installed, asides)?;
    }
    Ok(())
}

/// The bundled job program and the place of its installed copy, when the job program belongs to the
/// install and the bundle has one. A bundle of an older release has none.
fn job_pair(
    bundled: &Path,
    destination: &Path,
    job_program: JobProgram,
) -> Option<(PathBuf, PathBuf)> {
    let job = bundled.with_file_name(JOB_PROGRAM);
    (job_program == JobProgram::Included && job.is_file())
        .then(|| (job, destination.with_file_name(JOB_PROGRAM)))
}

/// Whether the installed job program is the bundled one: it exists and prints the bundled version.
/// An install that stopped between the two files leaves a new tool and an old or missing job
/// program, and the task would keep running that one. `true` when no job program belongs to the
/// install. The next start repairs a pair for which this is `false`.
pub(crate) fn job_current(
    runner: &Runner,
    bundled: &Path,
    installed: &Path,
    job_program: JobProgram,
) -> bool {
    let Some((job, copy)) = job_pair(bundled, installed, job_program) else {
        return true;
    };
    copy.is_file()
        && match (version(runner, &job), version(runner, &copy)) {
            (Ok(wanted), Ok(found)) => wanted == found,
            _ => false,
        }
}

/// Installs one file. The caller holds the install lock. The old copy that moved aside is added to
/// `asides`, for the caller to delete.
fn install_file(
    runner: &Runner,
    bundled: &Path,
    destination: &Path,
    asides: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let wanted = version(runner, bundled)?;
    let parent = destination.parent().ok_or("Invalid install destination")?;
    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let temporary = temporary_path(destination);
    if let Err(error) = copy_exclusive(bundled, &temporary) {
        // Best effort: the error below is the one to report.
        std::fs::remove_file(&temporary).ok();
        return Err(error.to_string());
    }
    // A check that fails leaves no staging file behind.
    match version(runner, &temporary) {
        Ok(found) if found == wanted => {}
        Ok(_) => {
            // Best effort: the error below is the one to report.
            std::fs::remove_file(&temporary).ok();
            return Err("Installed CLI version does not match the bundled CLI".into());
        }
        Err(error) => {
            // Best effort: the error below is the one to report.
            std::fs::remove_file(&temporary).ok();
            return Err(error);
        }
    }
    if cfg!(windows) && destination.exists() {
        asides.push(replace_aside(&temporary, destination)?);
        return Ok(());
    }
    std::fs::rename(temporary, destination).map_err(|e| e.to_string())
}

/// The name of the one lock for every replacement of client files. The PowerShell installer holds
/// the same name. It is a Local name: a Global one is made with the security of its creator, and the
/// install of another session could not open it.
#[cfg(any(windows, test))]
const INSTALL_LOCK_NAME: &str = "Local\\open-pact-install";

/// Holds the named mutex `INSTALL_LOCK_NAME` until it is dropped. Only Windows swaps a running
/// file, so every other OS holds nothing.
struct InstallLock {
    #[cfg(windows)]
    handle: isize,
}

#[cfg(not(windows))]
impl InstallLock {
    fn take() -> Result<Self, String> {
        Ok(Self {})
    }
}

#[cfg(windows)]
#[allow(unsafe_code, reason = "Win32 named mutex FFI")]
impl InstallLock {
    fn take() -> Result<Self, String> {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn CreateMutexW(attributes: *const u8, owner: i32, name: *const u16) -> isize;
            fn WaitForSingleObject(handle: isize, milliseconds: u32) -> u32;
            fn CloseHandle(handle: isize) -> i32;
        }
        const WAIT_OBJECT_0: u32 = 0;
        const WAIT_ABANDONED: u32 = 0x80;
        let name: Vec<u16> = INSTALL_LOCK_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: `name` is a NUL-terminated UTF-16 string that outlives the call; the null
        // attributes mean the default security.
        let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
        if handle == 0 {
            return Err(format!(
                "Cannot lock the install: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: `handle` is the valid mutex handle that was just created.
        match unsafe { WaitForSingleObject(handle, 60_000) } {
            // An abandoned mutex belongs to this thread now: its owner ended without a release.
            WAIT_OBJECT_0 | WAIT_ABANDONED => Ok(Self { handle }),
            _ => {
                // SAFETY: `handle` is valid and not used again.
                unsafe { CloseHandle(handle) };
                Err("Another install of open-pact is still running. Try again in a minute.".into())
            }
        }
    }
}

#[cfg(windows)]
#[allow(unsafe_code, reason = "Win32 named mutex FFI")]
impl Drop for InstallLock {
    fn drop(&mut self) {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn ReleaseMutex(handle: isize) -> i32;
            fn CloseHandle(handle: isize) -> i32;
        }
        // SAFETY: `handle` is the mutex this value owns, released on the thread that took it.
        unsafe {
            ReleaseMutex(self.handle);
            CloseHandle(self.handle);
        }
    }
}

/// Puts `temporary` in place of `destination`, which may be running. Windows refuses to delete or
/// overwrite a running exe (os error 5: the OS job runs this file every minute), but it renames
/// one. So the old file moves aside to a name of its own first. The path of that old copy comes
/// back, and the caller deletes it when the install ends.
fn replace_aside(temporary: &Path, destination: &Path) -> Result<PathBuf, String> {
    replace_aside_with(temporary, destination, &|from, to| {
        std::fs::rename(from, to)
    })
}

/// `replace_aside` with the rename as an argument, so a test can make one step fail.
fn replace_aside_with(
    temporary: &Path,
    destination: &Path,
    rename: &dyn Fn(&Path, &Path) -> std::io::Result<()>,
) -> Result<PathBuf, String> {
    let aside = old_copy_path(destination);
    if let Err(error) = rename(destination, &aside) {
        // Nothing moved, and the staged copy has no other use.
        std::fs::remove_file(temporary).ok();
        return Err(error.to_string());
    }
    if let Err(error) = rename(temporary, destination) {
        // The old copy goes back. When that fails too, the person must see where it is: the tool is
        // missing from its place until they move it.
        return Err(match rename(&aside, destination) {
            Ok(()) => {
                // Best effort: the staged copy has no other use.
                std::fs::remove_file(temporary).ok();
                error.to_string()
            }
            Err(restore) => format!(
                "{error}; the old copy could not be put back ({restore}). It is at {}, and the new copy is at {}.",
                aside.display(),
                temporary.display()
            ),
        });
    }
    Ok(aside)
}

/// Copies `from` to `to`, which must not exist: two installs at once never write one file. The
/// copy keeps the permissions of `from`.
fn copy_exclusive(from: &Path, to: &Path) -> std::io::Result<()> {
    let mut source = std::fs::File::open(from)?;
    let mut target = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(to)?;
    std::io::copy(&mut source, &mut target)?;
    target.sync_all()?;
    drop(target);
    std::fs::set_permissions(to, source.metadata()?.permissions())
}

/// A name for the old copy of `destination`, unique for each install, beside it. A fixed name
/// would fail while the copy of an earlier install still runs. It must not contain "install".
fn old_copy_path(destination: &Path) -> PathBuf {
    destination.with_extension(format!("{}.old", now_nanos()))
}

fn now_nanos() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos())
}

/// The staging name for a copy that will replace `destination`. It must not contain "install":
/// Windows Installer Detection treats such an unmanifested exe as a setup program and asks for elevation.
/// The name is unique for each call, so two installs at once (two apps, two clicks) never share it.
fn temporary_path(destination: &Path) -> PathBuf {
    static COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let count = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    destination.with_extension(format!("{}.{nanos}.{count}.new", std::process::id()))
}

/// The line that puts `directory` first on the PATH of a login shell.
#[cfg(unix)]
fn path_line(directory: &Path) -> String {
    let quoted = directory.to_string_lossy().replace('\'', "'\\''");
    format!("export PATH='{quoted}':\"$PATH\"")
}

#[cfg(unix)]
pub fn terminal_path(profile: &Path, directory: &Path) -> Result<(), String> {
    use std::io::Write;
    let existing = match std::fs::read_to_string(profile) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(error.to_string()),
    };
    // The owner may have this line already, or an earlier version wrote it without the comment.
    // Either way it stays as it is, and the removal never takes it.
    let line = path_line(directory);
    if existing
        .lines()
        .any(|row| row == line || row == marked_path_line(directory))
    {
        return Ok(());
    }
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(profile)
        .map_err(|e| e.to_string())?;
    if !existing.is_empty() && !existing.ends_with('\n') {
        writeln!(file).map_err(|e| e.to_string())?;
    }
    writeln!(file, "{}", marked_path_line(directory)).map_err(|e| e.to_string())
}

/// zsh reads ~/.zprofile. A login bash reads ~/.bash_profile when it exists and skips ~/.profile.
pub fn profile_name(shell: &str, home: &Path) -> &'static str {
    if shell.ends_with("zsh") {
        ".zprofile"
    } else if home.join(".bash_profile").exists() {
        ".bash_profile"
    } else {
        ".profile"
    }
}

pub fn enable_terminal(destination: &Path) -> Result<(), String> {
    let directory = destination.parent().ok_or("Invalid CLI location")?;
    #[cfg(unix)]
    {
        let home = dirs::home_dir().ok_or("Cannot locate the home directory")?;
        let shell = std::env::var("SHELL").unwrap_or_default();
        terminal_path(&home.join(profile_name(&shell, &home)), directory)
    }
    #[cfg(windows)]
    {
        use winreg::{HKCU, RegValue, enums::REG_EXPAND_SZ, types::ToRegValue};
        let (environment, _) = HKCU
            .create_subkey("Environment")
            .map_err(|e| e.to_string())?;
        let original: String = match environment.get_value("Path") {
            Ok(path) => path,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(error) => return Err(error.to_string()),
        };
        let directory = directory.to_string_lossy();
        if original
            .split(';')
            .any(|part| part.eq_ignore_ascii_case(&directory))
        {
            return Ok(());
        }
        let kind = environment
            .get_raw_value("Path")
            .map(|value| value.vtype)
            .unwrap_or(REG_EXPAND_SZ);
        let path_value = format!("{directory};{original}");
        let value = path_value.to_reg_value();
        environment
            .set_raw_value(
                "Path",
                &RegValue {
                    bytes: value.bytes,
                    vtype: kind,
                },
            )
            .map_err(|e| e.to_string())?;
        // Record that this app added the entry, so that the removal takes only this one.
        let (record, _) = HKCU.create_subkey(RECORD_KEY).map_err(|e| e.to_string())?;
        record
            .set_value(RECORD_VALUE, &directory.to_string())
            .map_err(|e| e.to_string())?;
        broadcast_environment_change();
        Ok(())
    }
}

/// Tells Explorer and new terminals to reread the user environment.
#[cfg(windows)]
#[allow(unsafe_code, reason = "Win32 SendMessageTimeout FFI")]
fn broadcast_environment_change() {
    #[link(name = "user32")]
    unsafe extern "system" {
        fn SendMessageTimeoutW(
            window: isize,
            message: u32,
            wparam: usize,
            lparam: isize,
            flags: u32,
            timeout: u32,
            result: *mut usize,
        ) -> isize;
    }
    const HWND_BROADCAST: isize = 0xffff;
    const WM_SETTINGCHANGE: u32 = 0x001a;
    const SMTO_ABORTIFHUNG: u32 = 0x0002;
    let name: Vec<u16> = "Environment\0".encode_utf16().collect();
    let mut result = 0usize;
    // SAFETY: `name` is a NUL-terminated UTF-16 string that outlives the call, and `result` is a
    // valid pointer for the duration of the call.
    unsafe {
        SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            name.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            5000,
            &mut result,
        );
    }
}

/// The comment that ends the PATH line this app writes. The owner can find the line by it.
pub const PATH_COMMENT: &str = "# added by open-pact";

/// Where this app records the PATH entry it added.
#[cfg(windows)]
const RECORD_KEY: &str = "Software\\open-pact";
#[cfg(windows)]
const RECORD_VALUE: &str = "PathEntry";

/// The PATH line this app writes: the line, then its comment.
#[cfg(unix)]
fn marked_path_line(directory: &Path) -> String {
    format!("{} {PATH_COMMENT}", path_line(directory))
}

/// How the client app came onto this computer, from where it runs. The uninstall never removes the
/// app: each kind has its own way, which the plan names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppInstall {
    /// The Scoop package `open-pact-desktop`, which holds both apps.
    Scoop,
    /// The Windows MSI: the app sits in Program Files beside the machine client, and the MSI
    /// uninstall removes both.
    WindowsInstaller,
    /// The Windows zip: a folder that the owner unpacked.
    WindowsFolder(PathBuf),
    /// A macOS app bundle that a person put there.
    MacosBundle(PathBuf),
    /// The client app that the macOS package installed to /Applications.
    MacosPackage,
    /// Anything else, such as a build that runs from its source folder.
    Other(PathBuf),
}

/// The kind of install of the app at `app`. `kind` says whether a macOS package installed it.
pub fn app_install(app: &Path, windows: bool, kind: InstallKind) -> AppInstall {
    let locations = if windows {
        crate::ownership::msi_install_locations()
    } else {
        Vec::new()
    };
    app_install_in(app, windows, kind, &locations)
}

/// `app_install` with the install folders of the MSI products that Windows Installer has registered.
fn app_install_in(
    app: &Path,
    windows: bool,
    kind: InstallKind,
    msi_locations: &[String],
) -> AppInstall {
    if windows {
        // The same recognition as the update uses: one function says how the app was installed.
        match crate::update::windows_install(&app.to_string_lossy(), msi_locations) {
            crate::update::WindowsInstall::Scoop => AppInstall::Scoop,
            crate::update::WindowsInstall::Msi => AppInstall::WindowsInstaller,
            crate::update::WindowsInstall::Zip => match app.parent() {
                Some(folder) => AppInstall::WindowsFolder(folder.to_path_buf()),
                None => AppInstall::Other(app.to_path_buf()),
            },
        }
    } else if kind == InstallKind::MacPackage(Package::Client) {
        AppInstall::MacosPackage
    } else if let Some(bundle) = app
        .ancestors()
        .find(|path| path.extension().is_some_and(|extension| extension == "app"))
    {
        AppInstall::MacosBundle(bundle.to_path_buf())
    } else {
        AppInstall::Other(app.to_path_buf())
    }
}

/// One note of the removal screens: what stays after the run, or what the owner removes by hand.
/// A note keeps its kind and its data, and the words are picked when the screen is drawn, so that
/// a language switch changes a note that is on screen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RemovalNote {
    /// How the app itself is removed.
    App(AppInstall),
    /// The command line tool copy that the app installed.
    CliCopy(PathBuf),
    /// The folder that the app added to PATH on Windows.
    PathWindows(PathBuf),
    /// A shell profile that holds the PATH line this app wrote.
    PathLine(PathBuf),
    /// A folder that the run kept because it is not the folder of the approved list.
    Kept(PathBuf),
    /// The computer could not be read again after the run. The reason is the error of the library.
    ReadAgainFailed(String),
    /// A line that the client library wrote. It stays in English.
    Library(String),
}

impl RemovalNote {
    pub fn text(&self, w: &Words) -> String {
        let shown = |path: &Path| path.display().to_string();
        match self {
            Self::App(AppInstall::Scoop) => w.notes.scoop.to_owned(),
            Self::App(AppInstall::WindowsInstaller) => w.notes.windows_installer.to_owned(),
            Self::App(AppInstall::WindowsFolder(folder)) => {
                (w.notes.windows_folder)(&shown(folder))
            }
            Self::App(AppInstall::MacosBundle(bundle)) => (w.notes.mac_bundle)(&shown(bundle)),
            Self::App(AppInstall::MacosPackage) => {
                (w.notes.mac_package)(Package::Client.app(), PATHS_FILE, Package::Client.id())
            }
            Self::App(AppInstall::Other(path)) => (w.notes.other)(&shown(path)),
            Self::CliCopy(path) => (w.notes.cli_copy)(&shown(path)),
            Self::PathWindows(folder) => (w.notes.path_windows)(&shown(folder)),
            Self::PathLine(profile) => (w.notes.path_line)(PATH_COMMENT, &shown(profile)),
            Self::Kept(path) => (w.remove.kept)(&shown(path)),
            Self::ReadAgainFailed(error) => (w.remove.read_again_failed)(&library_text(w, error)),
            Self::Library(line) => library_text(w, line),
        }
    }
}

/// What the owner removes by hand after the uninstall, because the client uninstall takes only what
/// this user's client owns: the app, and the command line tool copy that the app installed with its
/// PATH line. `profiles` are the shell profiles that hold the PATH line this app wrote.
pub fn removal_notes(
    app: &Path,
    kind: InstallKind,
    installed: Option<&Path>,
    profiles: &[PathBuf],
    windows: bool,
) -> Vec<RemovalNote> {
    let mut notes = vec![RemovalNote::App(app_install(app, windows, kind))];
    if let Some(installed) = installed.filter(|path| path.is_file()) {
        notes.extend(cli_copy_notes(installed, profiles, windows));
    }
    notes
}

/// The notes of the command line tool copy that the app installed, and of its PATH line.
pub fn cli_copy_notes(installed: &Path, profiles: &[PathBuf], windows: bool) -> Vec<RemovalNote> {
    let mut notes = vec![RemovalNote::CliCopy(installed.to_path_buf())];
    if windows {
        // The job program that the install put beside the tool stays too.
        let job = installed.with_file_name(JOB_PROGRAM);
        if job.is_file() {
            notes.push(RemovalNote::CliCopy(job));
        }
        if let Some(directory) = installed.parent() {
            notes.push(RemovalNote::PathWindows(directory.to_path_buf()));
        }
    } else {
        notes.extend(profiles.iter().cloned().map(RemovalNote::PathLine));
    }
    notes
}

/// The shell profiles of `home` that hold the PATH line this app wrote for `directory`.
#[cfg(unix)]
pub fn path_line_profiles(home: &Path, directory: &Path) -> Vec<PathBuf> {
    let line = marked_path_line(directory);
    [".zprofile", ".bash_profile", ".profile"]
        .into_iter()
        .map(|name| home.join(name))
        .filter(|profile| {
            std::fs::read_to_string(profile).is_ok_and(|text| text.lines().any(|row| row == line))
        })
        .collect()
}

#[cfg(not(unix))]
pub fn path_line_profiles(_home: &Path, _directory: &Path) -> Vec<PathBuf> {
    Vec::new()
}

/// The notes for the app that runs now. Read-only: it lists what is there and removes nothing.
pub fn app_removal_notes(runner: &Runner, app: &Path) -> Vec<RemovalNote> {
    let installed = installed_path().ok();
    let profiles = match (
        dirs::home_dir(),
        installed.as_deref().and_then(Path::parent),
    ) {
        (Some(home), Some(directory)) => path_line_profiles(&home, directory),
        _ => Vec::new(),
    };
    removal_notes(
        app,
        install_kind(runner, app),
        installed.as_deref(),
        &profiles,
        cfg!(windows),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::words::{CS, EN};

    /// The comparison that kind_from made before it took `same`: two paths are one folder only
    /// when their text is equal.
    fn by_text(a: &Path, b: &Path) -> Option<bool> {
        Some(a == b)
    }

    /// Knows the data-volume name of /Applications, as macOS gives it, and nothing else.
    fn same_folder_by_name(a: &Path, b: &Path) -> Option<bool> {
        let applications = |path: &Path| {
            path.to_str()
                .map(|text| text.replacen("/System/Volumes/Data/Applications", "/Applications", 1))
        };
        Some(applications(a)? == applications(b)?)
    }

    #[test]
    fn a_package_install_needs_the_package_path_its_receipt_and_root_as_owner_on_a_mac() {
        let client = Path::new("/Applications/open-pact.app");
        let admin = Path::new("/Applications/open-pact-admin.app");
        let root = |_| true;
        assert_eq!(
            kind_from(
                Platform::Mac,
                Some(client),
                by_text,
                |package| package == Package::Client,
                root
            ),
            InstallKind::MacPackage(Package::Client)
        );
        assert_eq!(
            kind_from(
                Platform::Mac,
                Some(admin),
                by_text,
                |package| package == Package::Admin,
                root
            ),
            InstallKind::MacPackage(Package::Admin)
        );
        // A receipt for the other package does not make this app a package install.
        assert_eq!(
            kind_from(
                Platform::Mac,
                Some(admin),
                by_text,
                |package| package == Package::Client,
                root
            ),
            InstallKind::Direct
        );
    }

    /// A zip copy that a person dragged to /Applications is theirs, whatever receipt an earlier
    /// package left behind. Only an app that root owns belongs to the package.
    #[test]
    fn a_zip_copy_owned_by_the_user_is_direct_beside_a_package_receipt() {
        let client = Path::new("/Applications/open-pact.app");
        assert_eq!(
            kind_from(Platform::Mac, Some(client), by_text, |_| true, |_| false),
            InstallKind::Direct
        );
        assert_eq!(
            kind_from(
                Platform::Mac,
                Some(client),
                by_text,
                |_| true,
                |package| package == Package::Client
            ),
            InstallKind::MacPackage(Package::Client)
        );
    }

    #[cfg(unix)]
    #[test]
    fn root_ownership_is_read_from_the_app_itself() {
        let work = tempfile::tempdir().unwrap();
        let app = work.path().join("open-pact.app");
        std::fs::create_dir(&app).unwrap();
        // The test runs as the user that made the folder, and tests do not run as root.
        let uid = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&app).unwrap().uid()
        };
        assert_eq!(owned_by_root(&app), uid == 0);
        // A link is no app of the package, even when root owns the folder behind it.
        let link = work.path().join("link.app");
        std::os::unix::fs::symlink("/Applications", &link).unwrap();
        assert!(!owned_by_root(&link));
        // A file is no app folder.
        let file = work.path().join("file.app");
        std::fs::write(&file, "").unwrap();
        assert!(!owned_by_root(&file));
        assert!(!owned_by_root(&work.path().join("missing.app")));
        // The system folder is owned by root.
        #[cfg(target_os = "macos")]
        assert!(owned_by_root(Path::new("/Applications")));
    }

    #[test]
    fn a_zip_install_stays_direct_wherever_it_sits() {
        let receipt = |_| true;
        let root = |_| true;
        // The zip app moved to /Applications has no receipt.
        assert_eq!(
            kind_from(
                Platform::Mac,
                Some(Path::new("/Applications/open-pact.app")),
                by_text,
                |_| false,
                root
            ),
            InstallKind::Direct
        );
        // A receipt without the package path: the app was copied into the user's folder.
        assert_eq!(
            kind_from(
                Platform::Mac,
                Some(Path::new("/Users/ana/Applications/open-pact.app")),
                by_text,
                receipt,
                root
            ),
            InstallKind::Direct
        );
        assert_eq!(
            kind_from(Platform::Mac, None, by_text, receipt, root),
            InstallKind::Direct
        );
        assert_eq!(
            kind_from(
                Platform::Windows,
                Some(Path::new("/Applications/open-pact.app")),
                by_text,
                receipt,
                root
            ),
            InstallKind::Direct
        );
    }

    #[test]
    fn the_receipt_is_not_asked_for_a_path_that_no_package_installs() {
        let asked = std::cell::Cell::new(false);
        kind_from(
            Platform::Mac,
            Some(Path::new("/Users/ana/Applications/open-pact.app")),
            by_text,
            |_| {
                asked.set(true);
                true
            },
            |_| {
                asked.set(true);
                true
            },
        );
        assert!(!asked.get());
    }

    #[test]
    fn the_receipt_is_read_with_the_system_tool() {
        assert_eq!(PKGUTIL, "/usr/sbin/pkgutil");
        #[cfg(target_os = "macos")]
        assert!(Path::new(PKGUTIL).is_file());
    }

    /// install-desktop.sh decides with -ef, so a second name of the package folder is a package
    /// install, and the receipt and the root owner still decide. The test runs the wiring that
    /// install_kind uses, so a text comparison passed there fails it.
    #[test]
    fn a_second_name_of_the_package_folder_is_a_package_install() {
        let second = Path::new(
            "/System/Volumes/Data/Applications/open-pact.app/Contents/Helpers/open-pact-client",
        );
        assert_eq!(
            install_kind_with(
                Platform::Mac,
                second,
                same_folder_by_name,
                |_| true,
                |_| true
            ),
            InstallKind::MacPackage(Package::Client)
        );
        assert_eq!(
            install_kind_with(
                Platform::Mac,
                second,
                same_folder_by_name,
                |_| false,
                |_| true
            ),
            InstallKind::Direct
        );
        assert_eq!(
            install_kind_with(
                Platform::Mac,
                second,
                same_folder_by_name,
                |_| true,
                |_| false
            ),
            InstallKind::Direct
        );
    }

    /// A folder reached through a link to its parent is the same app, by device and inode. The temp
    /// folder stands in for the package app, so the real comparison decides and the test asserts on
    /// every Unix host without a skip.
    #[cfg(unix)]
    #[test]
    fn the_real_comparison_makes_a_link_to_the_package_folder_a_package_install() {
        let work = tempfile::tempdir().unwrap();
        let real = work.path().join("real");
        let installed = real.join("open-pact.app");
        std::fs::create_dir_all(&installed).unwrap();
        std::os::unix::fs::symlink(&real, work.path().join("link")).unwrap();
        let through_link = work
            .path()
            .join("link/open-pact.app/Contents/Helpers/open-pact-client");
        let same = |bundle: &Path, _package_app: &Path| same_folder(bundle, &installed);
        assert_eq!(
            install_kind_with(Platform::Mac, &through_link, same, |_| true, |_| true),
            InstallKind::MacPackage(Package::Client)
        );
    }

    /// A fake file system for `old_zip_copy`: `folders` lists the readable folders, and `same`
    /// the pairs of them that are one folder.
    #[cfg(target_os = "macos")]
    fn folders<'a>(
        readable: &'a [&'a str],
        same: &'a [(&'a str, &'a str)],
    ) -> impl Fn(&Path, &Path) -> Option<bool> + 'a {
        move |a: &Path, b: &Path| {
            let (a, b) = (a.to_str()?, b.to_str()?);
            if !readable.contains(&a) || !readable.contains(&b) {
                return None;
            }
            Some(a == b || same.contains(&(a, b)) || same.contains(&(b, a)))
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn an_old_zip_copy_is_named_only_beside_the_client_package() {
        let home = Path::new("/Users/ana");
        let copy = Path::new("/Users/ana/Applications/open-pact.app");
        let present = folders(
            &[
                "/Applications/open-pact.app",
                "/Users/ana/Applications/open-pact.app",
            ],
            &[],
        );
        assert_eq!(
            old_zip_copy(
                InstallKind::MacPackage(Package::Client),
                Some(home),
                &present
            ),
            Some(copy.to_path_buf())
        );
        // No copy: nothing to name.
        assert_eq!(
            old_zip_copy(
                InstallKind::MacPackage(Package::Client),
                Some(home),
                folders(&["/Applications/open-pact.app"], &[])
            ),
            None
        );
        for kind in [InstallKind::Direct, InstallKind::MacPackage(Package::Admin)] {
            assert_eq!(old_zip_copy(kind, Some(home), &present), None);
        }
        assert_eq!(
            old_zip_copy(InstallKind::MacPackage(Package::Client), None, &present),
            None
        );
    }

    /// `~/Applications` that links to `/Applications` holds the package app, not an old copy.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_second_name_of_the_package_app_is_no_old_copy() {
        let kind = InstallKind::MacPackage(Package::Client);
        let same = folders(
            &[
                "/Applications/open-pact.app",
                "/Users/ana/Applications/open-pact.app",
            ],
            &[(
                "/Users/ana/Applications/open-pact.app",
                "/Applications/open-pact.app",
            )],
        );
        assert_eq!(
            old_zip_copy(kind, Some(Path::new("/Users/ana")), same),
            None
        );
    }

    /// Any read error hides the note: it must never send a person to trash the running app.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_folder_that_cannot_be_read_hides_the_note() {
        let kind = InstallKind::MacPackage(Package::Client);
        let home = Path::new("/Users/ana");
        // The package app cannot be read.
        let no_package = folders(&["/Users/ana/Applications/open-pact.app"], &[]);
        assert_eq!(old_zip_copy(kind, Some(home), no_package), None);
        // The copy cannot be read.
        let no_copy = folders(&["/Applications/open-pact.app"], &[]);
        assert_eq!(old_zip_copy(kind, Some(home), no_copy), None);
        assert_eq!(
            old_zip_copy(kind, Some(home), |_: &Path, _: &Path| None),
            None
        );
    }

    /// The real comparison uses device and inode, so two names of one folder match although their
    /// canonical paths differ (`/Applications` and `/System/Volumes/Data/Applications` on macOS).
    #[cfg(unix)]
    #[test]
    fn the_real_comparison_matches_one_folder_reached_through_two_paths() {
        let work = tempfile::tempdir().unwrap();
        let package_app = work.path().join("Applications/open-pact.app");
        std::fs::create_dir_all(&package_app).unwrap();
        let home = work.path().join("home");
        let separate = home.join("Applications/open-pact.app");
        std::fs::create_dir_all(&separate).unwrap();
        // Two folders are two folders.
        assert_eq!(same_folder(&separate, &package_app), Some(false));
        // The home folder links to the package folder: both names are one folder.
        let linked = work.path().join("linked");
        std::fs::create_dir_all(&linked).unwrap();
        std::os::unix::fs::symlink(
            work.path().join("Applications"),
            linked.join("Applications"),
        )
        .unwrap();
        let second_name = linked.join("Applications/open-pact.app");
        assert_eq!(same_folder(&second_name, &package_app), Some(true));
        // A folder reached through a second name that is not a link: a trailing dot.
        assert_eq!(
            same_folder(&package_app.join("."), &package_app),
            Some(true)
        );
        // A missing path and a file are no readable folder.
        assert_eq!(
            same_folder(&work.path().join("missing"), &package_app),
            None
        );
        let file = work.path().join("file");
        std::fs::write(&file, "x").unwrap();
        assert_eq!(same_folder(&file, &package_app), None);
        // The note logic over the real comparison, with a package app at a path of its own.
        let note = |copy: &Path| {
            same_folder(copy, &package_app)
                .map(|same| !same)
                .unwrap_or(false)
        };
        assert!(note(&separate));
        assert!(!note(&second_name));
    }

    /// On macOS the same `/Applications` has a second name through the data volume. When this
    /// machine has it, both names must compare equal even though `canonicalize` tells them apart.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_data_volume_name_of_applications_is_the_same_folder() {
        let first = Path::new("/Applications");
        let second = Path::new("/System/Volumes/Data/Applications");
        if second.is_dir() {
            assert_eq!(same_folder(first, second), Some(true));
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_bundled_tool_of_a_package_app_is_the_path_the_package_names() {
        for package in [Package::Client, Package::Admin] {
            let app = Path::new(package.app());
            let exe = app.join("Contents/MacOS/open-pact");
            assert_eq!(bundled_path(&exe).unwrap(), Path::new(package.cli()));
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_path_line_carries_its_comment_and_an_owner_line_is_not_doubled() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join(".zprofile");
        let folder = Path::new("/home/example/.local/bin");
        std::fs::write(
            &profile,
            "export A=1
",
        )
        .unwrap();
        terminal_path(&profile, folder).unwrap();
        let written = std::fs::read_to_string(&profile).unwrap();
        assert!(
            written.ends_with(&format!(
                "{PATH_COMMENT}
"
            )),
            "{written}"
        );
        terminal_path(&profile, folder).unwrap();
        assert_eq!(std::fs::read_to_string(&profile).unwrap(), written);
        let owner = dir.path().join(".profile");
        std::fs::write(
            &owner,
            format!(
                "{}
",
                path_line(folder)
            ),
        )
        .unwrap();
        terminal_path(&owner, folder).unwrap();
        assert_eq!(
            std::fs::read_to_string(&owner).unwrap(),
            format!(
                "{}
",
                path_line(folder)
            ),
            "the owner's own line stays as it is"
        );
        assert_eq!(path_line_profiles(dir.path(), folder), [profile]);
    }

    /// The install folder that Windows Installer has registered, as the tests see it.
    const MSI_FOLDER: &[&str] = &["C:/Program Files/open-pact-client"];

    fn app_text(app: &str, windows: bool, kind: InstallKind, w: &Words) -> String {
        let locations: Vec<String> = MSI_FOLDER.iter().map(|f| (*f).to_owned()).collect();
        RemovalNote::App(app_install_in(Path::new(app), windows, kind, &locations)).text(w)
    }

    /// The uninstall and the update tell the installs apart with one function: a Scoop root with
    /// another name, and a folder next to Program Files, are the same install for both.
    #[test]
    fn the_uninstall_knows_a_scoop_root_with_any_name_like_the_update_does() {
        let custom = r"D:\Tools\Packages\apps\open-pact-desktop\current\open-pact.exe";
        assert_eq!(
            app_install(Path::new(custom), true, InstallKind::Direct),
            AppInstall::Scoop
        );
        assert_eq!(
            crate::update::windows_install_here(custom),
            crate::update::WindowsInstall::Scoop
        );
        let beside = "C:/Program Files Tools/open-pact/open-pact.exe";
        assert_eq!(
            app_install(Path::new(beside), true, InstallKind::Direct),
            AppInstall::WindowsFolder(PathBuf::from("C:/Program Files Tools/open-pact"))
        );
    }

    #[test]
    fn every_install_kind_gets_its_own_note() {
        let kinds = [
            (
                "C:/Users/Ana/scoop/apps/open-pact-desktop/current/open-pact.exe",
                true,
                InstallKind::Direct,
                "scoop uninstall open-pact-desktop",
            ),
            (
                "C:/Program Files/open-pact-client/open-pact.exe",
                true,
                InstallKind::Direct,
                "Installed apps",
            ),
            (
                "D:/tools/open-pact/open-pact.exe",
                true,
                InstallKind::Direct,
                "delete these files from D:/tools/open-pact: open-pact.exe, open-pact-admin.exe, open-pact-client.exe and open-pact-client-job.exe",
            ),
            (
                "/Users/ana/Applications/open-pact.app/Contents/MacOS/open-pact",
                false,
                InstallKind::Direct,
                "move /Users/ana/Applications/open-pact.app to the Trash",
            ),
            (
                "/Applications/open-pact.app/Contents/MacOS/open-pact",
                false,
                InstallKind::MacPackage(Package::Client),
                "sudo pkgutil --forget org.open-pact.pkg.open-pact",
            ),
            (
                "/home/ana/build/open-pact",
                false,
                InstallKind::Direct,
                "runs from /home/ana/build/open-pact",
            ),
        ];
        for (app, windows, kind, expected) in kinds {
            let note = app_text(app, windows, kind, &EN);
            assert!(note.contains(expected), "{app}: {note}");
            // The same note in Czech names the same path and the same commands.
            let czech = app_text(app, windows, kind, &CS);
            assert_ne!(note, czech, "{app}");
        }
    }

    #[test]
    fn a_package_app_is_removed_with_the_two_commands_of_the_install_guide() {
        let note = app_text(
            "/Applications/open-pact.app/Contents/MacOS/open-pact",
            false,
            InstallKind::MacPackage(Package::Client),
            &EN,
        );
        assert!(
            note.contains(
                "sudo rm -rf /Applications/open-pact.app /etc/paths.d/open-pact and sudo pkgutil --forget org.open-pact.pkg.open-pact"
            ),
            "{note}"
        );
        assert!(!note.contains("Trash"), "{note}");
        // The package app is root's: a copy that the user owns is a plain bundle.
        let direct = app_text(
            "/Applications/open-pact.app/Contents/MacOS/open-pact",
            false,
            InstallKind::Direct,
            &EN,
        );
        assert!(direct.contains("Trash"), "{direct}");
    }

    #[test]
    fn the_windows_installer_note_points_to_the_machine_install_guide() {
        for w in [&EN, &CS] {
            let note = app_text(
                "C:/Program Files/open-pact-client/open-pact.exe",
                true,
                InstallKind::Direct,
                w,
            );
            assert!(note.contains("docs/windows-machine-install.md"), "{note}");
            assert!(note.contains("open-pact client"), "{note}");
        }
    }

    #[test]
    fn the_notes_name_the_cli_copy_and_the_path_line_and_remove_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let installed = dir.path().join("bin").join("open-pact-client");
        std::fs::create_dir_all(installed.parent().unwrap()).unwrap();
        std::fs::write(&installed, b"tool").unwrap();
        let profile = dir.path().join(".zprofile");
        let notes = removal_notes(
            Path::new("/Users/ana/Applications/open-pact.app/Contents/MacOS/open-pact"),
            InstallKind::Direct,
            Some(&installed),
            std::slice::from_ref(&profile),
            false,
        );
        assert_eq!(notes.len(), 3, "{notes:?}");
        for w in [&EN, &CS] {
            assert!(notes[1].text(w).contains(&installed.display().to_string()));
            assert!(
                notes[2].text(w).contains(PATH_COMMENT) && notes[2].text(w).contains(".zprofile")
            );
        }
        assert!(installed.is_file(), "a note removes nothing");
        let none = removal_notes(
            Path::new("/x/open-pact"),
            InstallKind::Direct,
            None,
            &[],
            false,
        );
        assert_eq!(none.len(), 1, "no copy, no note about it");
    }

    #[test]
    fn the_windows_notes_name_the_job_program_that_the_install_left_beside_the_tool() {
        let dir = tempfile::tempdir().unwrap();
        let installed = dir.path().join("open-pact-client.exe");
        std::fs::write(&installed, b"tool").unwrap();
        let alone = cli_copy_notes(&installed, &[], true);
        assert_eq!(alone.len(), 2, "the tool and its PATH entry: {alone:?}");
        let job = dir.path().join(JOB_PROGRAM);
        std::fs::write(&job, b"job").unwrap();
        let notes = cli_copy_notes(&installed, &[], true);
        assert_eq!(notes.len(), 3, "{notes:?}");
        for w in [&EN, &CS] {
            assert!(
                notes[1].text(w).contains(JOB_PROGRAM),
                "{}",
                notes[1].text(w)
            );
        }
        for w in [&EN, &CS] {
            assert!(
                (w.notes.windows_folder)("D:/fictional").contains(JOB_PROGRAM),
                "the folder note lists the job program"
            );
        }
        assert_eq!(
            cli_copy_notes(&installed, &[], false).len(),
            1,
            "no job program off Windows"
        );
    }

    #[test]
    fn a_kept_folder_is_worded_in_each_language() {
        let kept = RemovalNote::Kept(PathBuf::from("/fictional/home"));
        assert_eq!(
            kept.text(&EN),
            "Kept /fictional/home: it is not the folder from the list you approved."
        );
        assert!(kept.text(&CS).starts_with("Ponecháno /fictional/home"));
    }

    #[test]
    fn staging_name_has_no_install_word() {
        for destination in [
            Path::new(cli_name()),
            Path::new("C:/Users/Ana/AppData/Local/open-pact/open-pact-client.exe"),
            Path::new("/home/ana/.local/bin/open-pact-client"),
        ] {
            let staged = temporary_path(destination);
            let name = staged.file_name().unwrap().to_string_lossy().to_lowercase();
            assert!(
                !name.contains("install"),
                "staging name {name} contains install"
            );
        }
    }

    #[test]
    fn a_new_copy_replaces_the_old_one_and_the_cleanup_deletes_only_its_own_old_copy() {
        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("open-pact-client.exe");
        let job = dir.path().join("open-pact-client-job.exe");
        std::fs::write(&destination, "old").unwrap();
        std::fs::write(&job, "job").unwrap();
        // The old copies of other installs: one of the same file and one of the job program. They
        // may belong to an install that runs now, so none of them is ours to delete.
        let earlier = dir.path().join("open-pact-client.1.old");
        let guid = dir.path().join("open-pact-client.exe.0123456789abcdef.old");
        let other = dir.path().join("open-pact-client-job.2.old");
        for path in [&earlier, &guid, &other] {
            std::fs::write(path, "x").unwrap();
        }
        let temporary = temporary_path(&destination);
        std::fs::write(&temporary, "new").unwrap();
        let aside = replace_aside(&temporary, &destination).unwrap();
        assert_eq!(std::fs::read_to_string(&destination).unwrap(), "new");
        assert!(!temporary.exists());
        assert_eq!(std::fs::read_to_string(&aside).unwrap(), "old");
        assert!(aside.extension().is_some_and(|ext| ext == "old"));
        assert_eq!(std::fs::read_to_string(&job).unwrap(), "job");
        // What the install does at its end, with the names it recorded.
        std::fs::remove_file(&aside).unwrap();
        for path in [&earlier, &guid, &other] {
            assert!(path.exists(), "{} is not ours", path.display());
        }
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 5);
    }

    #[test]
    fn the_install_lock_is_one_name_for_every_replacement_of_client_files() {
        // The PowerShell installer holds the same name (the packaging test reads both files).
        assert_eq!(INSTALL_LOCK_NAME, "Local\\open-pact-install");
        let _first = InstallLock::take().unwrap();
    }

    #[test]
    fn two_installs_never_share_a_staging_file() {
        let destination = Path::new("/fictional/bin/open-pact-client.exe");
        assert_ne!(temporary_path(destination), temporary_path(destination));
        let dir = tempfile::tempdir().unwrap();
        let from = dir.path().join("from");
        let to = dir.path().join("to");
        std::fs::write(&from, "new").unwrap();
        copy_exclusive(&from, &to).unwrap();
        assert_eq!(std::fs::read_to_string(&to).unwrap(), "new");
        let taken = copy_exclusive(&from, &to).unwrap_err();
        assert_eq!(taken.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read_to_string(&to).unwrap(), "new");
    }

    #[test]
    fn a_swap_that_cannot_put_the_old_copy_back_says_where_it_is() {
        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("open-pact-client.exe");
        let temporary = temporary_path(&destination);
        std::fs::write(&destination, "old").unwrap();
        std::fs::write(&temporary, "new").unwrap();
        // The first rename moves the old copy aside. Then the new copy does not go in, and a
        // parallel action took the place of the old one, so it cannot go back either.
        let step = std::cell::Cell::new(0);
        let error = replace_aside_with(&temporary, &destination, &|from, to| {
            step.set(step.get() + 1);
            match step.get() {
                1 => std::fs::rename(from, to),
                2 => Err(std::io::Error::other("the new copy is locked")),
                _ => Err(std::io::Error::other("the place is taken")),
            }
        })
        .unwrap_err();
        assert!(error.contains("the new copy is locked"), "{error}");
        assert!(error.contains("the place is taken"), "{error}");
        assert!(error.contains(".old"), "{error}");
        assert!(error.contains(&temporary.display().to_string()), "{error}");
        assert!(temporary.is_file(), "the new copy stays for the person");
        // Put back: the plain error comes back and the old copy is in place.
        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("open-pact-client.exe");
        let temporary = temporary_path(&destination);
        std::fs::write(&destination, "old").unwrap();
        std::fs::write(&temporary, "new").unwrap();
        let step = std::cell::Cell::new(0);
        let error = replace_aside_with(&temporary, &destination, &|from, to| {
            step.set(step.get() + 1);
            if step.get() == 2 {
                Err(std::io::Error::other("the new copy is locked"))
            } else {
                std::fs::rename(from, to)
            }
        })
        .unwrap_err();
        assert_eq!(error, "the new copy is locked");
        assert_eq!(std::fs::read_to_string(&destination).unwrap(), "old");
        assert!(!temporary.exists());
    }

    #[test]
    fn a_swap_whose_first_rename_fails_removes_the_staged_copy() {
        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("open-pact-client.exe");
        let temporary = temporary_path(&destination);
        std::fs::write(&destination, "old").unwrap();
        std::fs::write(&temporary, "new").unwrap();
        let error = replace_aside_with(&temporary, &destination, &|_, _| {
            Err(std::io::Error::other("the old copy is locked"))
        })
        .unwrap_err();
        assert_eq!(error, "the old copy is locked");
        assert_eq!(std::fs::read_to_string(&destination).unwrap(), "old");
        assert!(!temporary.exists(), "no .new file stays behind");
    }

    #[cfg(unix)]
    #[test]
    fn the_job_program_is_current_only_when_it_prints_the_bundled_version() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let script = |name: &str, version: &str| {
            let path = dir.path().join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(
                &path,
                format!("#!/bin/sh\necho 'open-pact-client {version}'\n"),
            )
            .unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            path
        };
        let bundled = script("bundle/open-pact-client", "2.0.0");
        let runner = Runner::default();
        let installed = dir.path().join("bin/open-pact-client");
        assert!(
            job_current(&runner, &bundled, &installed, JobProgram::Included),
            "an older bundle has no job program"
        );
        script("bundle/open-pact-client-job.exe", "2.0.0");
        assert!(
            !job_current(&runner, &bundled, &installed, JobProgram::Included),
            "missing"
        );
        assert!(
            job_current(&runner, &bundled, &installed, JobProgram::Excluded),
            "not this OS"
        );
        script("bin/open-pact-client-job.exe", "1.0.0");
        assert!(
            !job_current(&runner, &bundled, &installed, JobProgram::Included),
            "old"
        );
        script("bin/open-pact-client-job.exe", "2.0.0");
        assert!(job_current(
            &runner,
            &bundled,
            &installed,
            JobProgram::Included
        ));
    }

    #[test]
    fn a_failed_swap_puts_the_old_copy_back() {
        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("open-pact-client.exe");
        std::fs::write(&destination, "old").unwrap();
        let missing = dir.path().join("open-pact-client.new");
        assert!(replace_aside(&missing, &destination).is_err());
        assert_eq!(std::fs::read_to_string(&destination).unwrap(), "old");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    /// The cause of "os error 5": Windows refuses to delete or overwrite an exe that runs, and the
    /// OS job runs the installed copy every minute. Only a Windows runner can show it.
    #[cfg(windows)]
    #[test]
    fn a_running_copy_is_replaced_without_os_error_5() {
        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("open-pact-client.exe");
        let system = std::env::var_os("SystemRoot")
            .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
        std::fs::copy(system.join("System32").join("PING.EXE"), &destination).unwrap();
        let mut running = std::process::Command::new(&destination)
            .args(["-n", "30", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        assert!(
            std::fs::remove_file(&destination).is_err(),
            "Windows refuses to delete a running exe"
        );
        let temporary = temporary_path(&destination);
        std::fs::write(&temporary, "new").unwrap();
        let swapped = replace_aside(&temporary, &destination);
        let still_running = running.try_wait().unwrap().is_none();
        // The old copy cannot be deleted while it runs: the install keeps its name.
        let aside = swapped.unwrap();
        assert!(std::fs::remove_file(&aside).is_err());
        let _ = running.kill();
        let _ = running.wait();
        assert!(still_running, "the old copy kept running");
        assert_eq!(std::fs::read_to_string(&destination).unwrap(), "new");
        // The cleanup of that install deletes it once the process ends.
        std::fs::remove_file(&aside).unwrap();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
