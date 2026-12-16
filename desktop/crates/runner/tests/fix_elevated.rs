#![allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test: a failed check panics with its message"
)]

//! The Run button of a Windows fix card, on a real Windows. It runs script block logging and both
//! process audit commands through the elevated path of the app, then reads the registry and the
//! audit policy back. It changes the machine policy, so it runs only in a virtual machine, as an
//! administrator whose UAC elevates without a prompt. Before the run it exports the two registry
//! keys with `reg.exe export` (exact bytes, nothing parsed) and reads the success setting of the
//! audit; it stops before the first change when one of them fails. At the end it puts them back
//! with `reg.exe import`, runs every put-back even when one fails or a tool does not start, and
//! then fails when any of them failed:
//! `cargo test -p runner --features client --test fix_elevated -- --ignored`.
#![cfg(all(windows, feature = "client"))]

use open_pact_client::FixCommand;
use runner::fix_run::{Ran, run_fix};
use runner::{Runner, update::windows_system_program};
use std::io::ErrorKind;
use std::path::PathBuf;
use std::process::Command;
use winreg::RegKey;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};

const AUDIT: &str = "{0CCE922B-69AE-11D9-BED3-505054503030}";

/// A registry value of the machine: its key below `HKEY_LOCAL_MACHINE`, and its name.
#[derive(Clone, Copy)]
struct Value {
    key: &'static str,
    name: &'static str,
}

const LOGGING: Value = Value {
    key: r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging",
    name: "EnableScriptBlockLogging",
};
const COMMAND_LINE: Value = Value {
    key: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit",
    name: "ProcessCreationIncludeCmdLine_Enabled",
};

/// Runs a system tool. A tool that cannot start is a failed run with the reason as its text, so
/// the caller records it like any other failure and goes on.
fn system(program: &str, args: &[&str]) -> (bool, String) {
    match Command::new(windows_system_program(program))
        .args(args)
        .output()
    {
        Ok(out) => (
            out.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        ),
        Err(error) => (false, format!("{program} did not start: {error}")),
    }
}

fn machine() -> RegKey {
    RegKey::predef(HKEY_LOCAL_MACHINE)
}

/// Whether the key is there. An error is any failure to open it other than that it is absent.
fn key_exists(key: &str) -> Result<bool, String> {
    match machine().open_subkey_with_flags(key, KEY_READ | KEY_WOW64_64KEY) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!("the key {key} could not be opened: {error}")),
    }
}

/// Removes the value. A value or key that is not there is done.
fn delete_value(value: Value) -> Result<(), String> {
    let key = match machine()
        .open_subkey_with_flags(value.key, winreg::enums::KEY_SET_VALUE | KEY_WOW64_64KEY)
    {
        Ok(key) => key,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(format!(
                "the key {} could not be opened: {error}",
                value.key
            ));
        }
    };
    match key.delete_value(value.name) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("{} could not be removed: {error}", value.name)),
    }
}

/// Whether the value is the number 1. An absent value is off.
fn registry_is_on(value: Value) -> Result<bool, String> {
    let key = match machine().open_subkey_with_flags(value.key, KEY_READ | KEY_WOW64_64KEY) {
        Ok(key) => key,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(format!(
                "the key {} could not be opened: {error}",
                value.key
            ));
        }
    };
    match key.get_value::<u32, _>(value.name) {
        Ok(number) => Ok(number == 1),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!("{} could not be read: {error}", value.name)),
    }
}

/// The audit policy of the creation of processes, as `auditpol /r` prints it.
fn audit_text() -> Result<String, String> {
    let (ok, text) = system(
        "auditpol.exe",
        &["/get", &format!("/subcategory:{AUDIT}"), "/r"],
    );
    if ok {
        Ok(text)
    } else {
        Err(format!("the read of the audit failed: {text}"))
    }
}

fn set_audit_success(on: bool) -> bool {
    let setting = if on { "enable" } else { "disable" };
    system(
        "auditpol.exe",
        &[
            "/set",
            &format!("/subcategory:{AUDIT}"),
            &format!("/success:{setting}"),
        ],
    )
    .0
}

/// One key as it was before the run: the file that `reg export` made of it, or none when the key
/// was absent.
struct SavedKey {
    value: Value,
    export: Option<PathBuf>,
}

/// The state of the settings that the test changes.
struct Saved {
    /// Holds the export files until the test ends.
    _folder: tempfile::TempDir,
    keys: Vec<SavedKey>,
    audit_success: bool,
}

impl Saved {
    /// Saves the two keys and reads the audit. An error means that nothing was changed yet and
    /// nothing can be put back, so the test stops before its first write.
    fn read() -> Result<Self, String> {
        let folder =
            tempfile::tempdir().map_err(|error| format!("no folder for the export: {error}"))?;
        let mut keys = Vec::new();
        for (number, value) in [LOGGING, COMMAND_LINE].into_iter().enumerate() {
            let export = if key_exists(value.key)? {
                let file = folder.path().join(format!("key{number}.reg"));
                let (ok, text) = system(
                    "reg.exe",
                    &[
                        "export",
                        &format!(r"HKLM\{}", value.key),
                        &file.to_string_lossy(),
                        "/y",
                    ],
                );
                if !ok {
                    return Err(format!("the export of {} failed: {text}", value.key));
                }
                Some(file)
            } else {
                None
            };
            keys.push(SavedKey { value, export });
        }
        Ok(Self {
            _folder: folder,
            keys,
            audit_success: audit_text()?.contains("Success"),
        })
    }

    /// Puts the settings back as they were. Every put-back runs, and the result holds one line for
    /// each that failed. A key that was there is imported again after its value is removed, so a
    /// value that the run made and the key did not hold goes too. A key that was absent is removed.
    fn restore(&self) -> Vec<String> {
        let mut failed = Vec::new();
        for saved in &self.keys {
            let key = saved.value.key;
            let result = match &saved.export {
                Some(file) => delete_value(saved.value).and_then(|()| {
                    let (ok, text) = system("reg.exe", &["import", &file.to_string_lossy()]);
                    if ok {
                        Ok(())
                    } else {
                        Err(format!("the import of {key} failed: {text}"))
                    }
                }),
                None => match machine().delete_subkey_all(key) {
                    Ok(()) => Ok(()),
                    Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
                    Err(error) => Err(format!("the key {key} could not be removed: {error}")),
                },
            };
            if let Err(error) = result {
                failed.push(format!("the restore of {key} failed: {error}"));
            }
        }
        if !set_audit_success(self.audit_success) {
            failed.push("the restore of the audit failed".to_owned());
        }
        failed
    }
}

#[test]
#[ignore = "changes the machine policy: run only in the Windows VM"]
fn the_three_commands_of_a_card_run_with_one_elevation_and_set_what_the_check_reads() {
    let saved = Saved::read().expect("the settings could not be saved: nothing was changed");
    // The run must be the cause of what it reads, so the three settings start off.
    let cleared = delete_value(LOGGING)
        .and(delete_value(COMMAND_LINE))
        .is_ok()
        && set_audit_success(false)
        && matches!(registry_is_on(LOGGING), Ok(false))
        && matches!(registry_is_on(COMMAND_LINE), Ok(false));
    let ran = cleared.then(|| {
        run_fix(
            &Runner::default(),
            &[
                FixCommand::ScriptBlockLogging,
                FixCommand::AuditProcessCreation,
                FixCommand::AuditCommandLine,
            ],
        )
    });
    let read = (
        registry_is_on(LOGGING),
        registry_is_on(COMMAND_LINE),
        audit_text(),
    );
    let failed = saved.restore();
    assert!(failed.is_empty(), "{}", failed.join("; "));
    assert!(cleared, "the three settings could not be turned off first");
    assert_eq!(ran, Some(Ran::Done));
    assert_eq!(read.0, Ok(true), "script block logging is on");
    assert_eq!(read.1, Ok(true), "the command line is in the audit");
    let audit = read.2.expect("the audit read back");
    assert!(audit.contains("Success"), "{audit}");
}
