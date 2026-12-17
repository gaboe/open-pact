//! The sections that read the registry: secure boot, the screen lock, auto logon, the Windows
//! version and PowerShell logging.

use windows_sys::Win32::System::SystemInformation::GetTickCount64;

use super::super::logic::policy;
use super::super::logic::screensaver::{self, Probe};
use super::error::ReadError;
use super::eventlog;
use super::registry::{self, Read, Root};
use super::{Ctx, Output, user_file, user_hives};

pub(super) const CURRENT_VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const DESKTOP: &str = r"Control Panel\Desktop";
const SYSTEM_POLICY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
const DESKTOP_POLICY: &str = r"Software\Policies\Microsoft\Windows\Control Panel\Desktop";
const SCRIPT_BLOCK_LOGGING: &str =
    r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging";
const FVE_POLICY: &str = r"SOFTWARE\Policies\Microsoft\FVE";
/// The values of the policy "Require additional authentication at startup", in the order of the
/// `fve_startup` read.
const FVE_STARTUP_VALUES: [&str; 5] = [
    "UseAdvancedStartup",
    "UseTPM",
    "UseTPMPIN",
    "UseTPMKey",
    "UseTPMKeyPIN",
];

/// `secure_boot`, `lock_policy`, `screen_savers` and `autologin`.
pub(super) fn desktop(ctx: &Ctx) -> Output {
    let mut out = Output::default();
    out.emit(
        "secure_boot",
        registry::reg_value(
            &Root::Machine,
            r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
            "UEFISecureBootEnabled",
        ),
    );
    out.emit(
        "lock_policy",
        registry::reg_value(&Root::Machine, SYSTEM_POLICY, "InactivityTimeoutSecs"),
    );
    // Windows reads the inactivity limit at its start: a key written after the newest full start
    // holds a value that does not count yet. Two records of that start must both put it before the
    // write: the System event that Windows wrote at the start, and the boot time that the uptime
    // gives, read right after the event. The limit counts only when both agree.
    let started_event = eventlog::windows_started().unwrap_or_else(|error| {
        out.note("Windows start event", &error);
        None
    });
    let started_kernel = kernel_boot_unix();
    out.emit(
        "lock_policy_new",
        policy::lock_policy_new(
            registry::last_write(&Root::Machine, SYSTEM_POLICY),
            started_event,
            started_kernel,
        ),
    );
    match screen_savers(ctx) {
        Ok(records) => out.emit("screen_savers", records),
        Err(error) => {
            out.note("screen savers", &error);
            out.emit("screen_savers", "unknown");
        }
    }
    out.emit(
        "autologin",
        registry::reg_value(
            &Root::Machine,
            &format!(r"{CURRENT_VERSION}\Winlogon"),
            "AutoAdminLogon",
        ),
    );
    out
}

/// The Unix time, in seconds, of the boot that the uptime counts: the wall clock less the
/// milliseconds since the boot. The clock is sampled first and the uptime right after it. `None`
/// when the clock is before 1970.
fn kernel_boot_unix() -> Option<i64> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    // SAFETY: GetTickCount64 takes no argument and reads no memory.
    let uptime_ms = unsafe { GetTickCount64() };
    let now_ms = i64::try_from(now.as_millis()).ok()?;
    let uptime_ms = i64::try_from(uptime_ms).ok()?;
    Some((now_ms - uptime_ms).div_euclid(1000))
}

fn screen_savers(ctx: &Ctx) -> Result<String, ReadError> {
    let mut records = Vec::new();
    for root in user_hives::roots(ctx.system)? {
        records.push(screen_saver(&root, &ctx.windir, ctx.system)?);
    }
    Ok(records.join(";"))
}

/// `UserScreenSaver` of windows.ps1 for the user of `root`.
fn screen_saver(root: &Root, windir: &str, system: bool) -> Result<String, ReadError> {
    // The letters of the settings that a policy set: Active, Secure, Timeout, Executable. A policy
    // value wins over the key of the user, and the check keeps which one decided.
    let mut policy = String::new();
    let mut setting = |name: &str, letter: char| {
        let (value, by_policy) =
            screensaver::effective(registry::policy_value(root, DESKTOP_POLICY, name), || {
                registry::reg_value(root, DESKTOP, name)
            });
        if by_policy {
            policy.push(letter);
        }
        value
    };
    let active = setting("ScreenSaveActive", 'a');
    let secure = setting("ScreenSaverIsSecure", 's');
    let timeout = setting("ScreenSaveTimeOut", 't');
    let executable = setting("SCRNSAVE.EXE", 'e');
    let mut record = screensaver::record(&active, &secure, &timeout, &executable, windir, |path| {
        probe_file(path, system)
    })
    .map_err(ReadError::Invalid)?;
    // The fifth field: the letters of the settings that a policy set, empty when none. The sixth:
    // "If you've been away, when should Windows require you to sign in again?" of this user.
    record.push('|');
    record.push_str(&policy);
    record.push('|');
    record.push_str(&registry::reg_value(root, DESKTOP, "DelayLockInterval"));
    Ok(record)
}

/// `Test-Path -PathType Leaf`. The user chooses the path, so the probe goes through
/// `user_file::is_file`. Like `Test-Path`, it answers "not a file" for a path that it cannot reach
/// (not found, access denied, an offline share), for a symbolic link whose target is not a file,
/// and for one that a SYSTEM run refuses to touch (a share, a pipe or a device), and never fails.
fn probe_file(path: &str, system: bool) -> Probe {
    if user_file::is_file(path, system) {
        Probe::File
    } else {
        Probe::NotFile
    }
}

/// `os`: `build|version|edition|installation type`.
pub(super) fn os(_ctx: &Ctx) -> Output {
    let mut out = Output::default();
    match os_record() {
        Ok(record) => out.emit("os", record),
        // The script stopped here, and left the key out.
        Err(error) => out.note("os", &error),
    }
    out
}

fn os_record() -> Result<String, ReadError> {
    let value = |name: &str| match registry::read(&Root::Machine, CURRENT_VERSION, name) {
        Read::Value(text) => Ok(text),
        Read::MissingValue => Ok(String::new()),
        Read::MissingKey | Read::Denied => Err(ReadError::Missing("Windows version key")),
    };
    Ok(super::super::logic::os::record(
        &value("CurrentBuild")?,
        &value("DisplayVersion")?,
        &value("ReleaseId")?,
        &value("EditionID")?,
        &value("InstallationType")?,
    ))
}

/// `fve_startup`: the five values of the policy "Require additional authentication at startup", joined by
/// `|`. A missing key or value is an empty field, and a key that cannot be read is `!`.
pub(super) fn fve_startup(_ctx: &Ctx) -> Output {
    let mut out = Output::default();
    let fields: Vec<String> = FVE_STARTUP_VALUES
        .iter()
        .map(|name| registry::policy_value(&Root::Machine, FVE_POLICY, name))
        .collect();
    out.emit("fve_startup", fields.join("|"));
    out
}

/// `powershell_logging`: `machine|user;user`.
pub(super) fn powershell_logging(ctx: &Ctx) -> Output {
    let mut out = Output::default();
    let name = "EnableScriptBlockLogging";
    let machine = registry::policy_value(&Root::Machine, SCRIPT_BLOCK_LOGGING, name);
    match user_hives::roots(ctx.system) {
        Ok(roots) => {
            let users: Vec<String> = roots
                .iter()
                .map(|root| registry::policy_value(root, SCRIPT_BLOCK_LOGGING, name))
                .collect();
            out.emit(
                "powershell_logging",
                format!("{machine}|{}", users.join(";")),
            );
        }
        Err(error) => {
            out.note("powershell logging users", &error);
            out.emit("powershell_logging", format!("{machine}|!"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_that_cannot_be_reached_is_not_a_file_as_test_path_answers() {
        let dir = tempfile::tempdir().expect("temporary folder");
        let file = dir.path().join("fictional.scr");
        std::fs::write(&file, b"MZ").expect("file");
        let file = file.to_str().expect("text");
        assert!(matches!(probe_file(file, true), Probe::File));
        assert!(matches!(probe_file(file, false), Probe::File));
        // A folder, a missing name, and a drive that does not exist.
        let folder = dir.path().to_str().expect("text");
        assert!(matches!(probe_file(folder, true), Probe::NotFile));
        let missing = format!("{folder}\\missing.scr");
        assert!(matches!(probe_file(&missing, true), Probe::NotFile));
        assert!(matches!(
            probe_file(r"Q:\fictional\missing.scr", true),
            Probe::NotFile
        ));
        // A SYSTEM run refuses a share, a device and a pipe, and the answer is the one for a
        // path that cannot be reached, not an unknown value.
        for refused in [
            r"\\fictional-host\share\a.scr",
            r"\\.\pipe\fictional.scr",
            r"\\?\C:\Windows\System32\scrnsave.scr",
            r"//./pipe/fictional.scr",
            r"\??\C:\Windows\System32\scrnsave.scr",
        ] {
            assert!(
                matches!(probe_file(refused, true), Probe::NotFile),
                "{refused}"
            );
        }
    }
}
