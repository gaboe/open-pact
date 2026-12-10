//! The sections that read the registry: secure boot, the screen lock, auto logon, the Windows
//! version and PowerShell logging.

use std::path::Path;

use super::super::logic::screensaver::{self, Probe};
use super::error::ReadError;
use super::registry::{self, Read, Root};
use super::{Ctx, Output, user_hives};

pub(super) const CURRENT_VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const DESKTOP: &str = r"Control Panel\Desktop";
const DESKTOP_POLICY: &str = r"Software\Policies\Microsoft\Windows\Control Panel\Desktop";
const SCRIPT_BLOCK_LOGGING: &str =
    r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging";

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
        registry::reg_value(
            &Root::Machine,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "InactivityTimeoutSecs",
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

fn screen_savers(ctx: &Ctx) -> Result<String, ReadError> {
    let mut records = Vec::new();
    for root in user_hives::roots(ctx.system)? {
        records.push(screen_saver(&root, &ctx.windir)?);
    }
    Ok(records.join(";"))
}

/// `UserScreenSaver` of windows.ps1 for the user of `root`.
fn screen_saver(root: &Root, windir: &str) -> Result<String, ReadError> {
    let setting = |name: &str| {
        screensaver::effective(registry::policy_value(root, DESKTOP_POLICY, name), || {
            registry::reg_value(root, DESKTOP, name)
        })
    };
    screensaver::record(
        &setting("ScreenSaveActive"),
        &setting("ScreenSaverIsSecure"),
        &setting("ScreenSaveTimeOut"),
        &setting("SCRNSAVE.EXE"),
        windir,
        probe_file,
    )
    .map_err(ReadError::Invalid)
}

/// `Test-Path -PathType Leaf`.
fn probe_file(path: &str) -> Probe {
    match std::fs::metadata(Path::new(path)) {
        Ok(meta) if meta.is_file() => Probe::File,
        Ok(_) => Probe::NotFile,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Probe::NotFile,
        Err(_) => Probe::Unreadable,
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
