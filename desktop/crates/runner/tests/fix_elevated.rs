#![allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test: a failed check panics with its message"
)]

//! The Run button of a Windows fix card, on a real Windows. It runs script block logging and both
//! process audit commands through the elevated path of the app, then reads the registry and the
//! check of the audit back. It changes the machine policy, so it runs only in a disposable clean
//! virtual machine, as an administrator whose UAC elevates without a prompt. It saves nothing and
//! restores nothing: before its first write it stops unless the two registry values are absent and
//! the audit of process creation is off (read by the check of open-pact, not from a tool's text).
//! At the end it removes the two values it wrote and turns the audit off. Every step of that runs
//! even when an earlier one fails, and the test then fails with all the errors:
//! `cargo test -p runner --features client --test fix_elevated -- --ignored`.
#![cfg(all(windows, feature = "client"))]

use open_pact_client::{Cause, FixCommand, read_process_audit};
use open_pact_core::ControlValue;
use runner::fix_run::{Ran, run_fix};
use runner::{Runner, update::windows_system_program};
use std::io::ErrorKind;
use std::process::Command;
use winreg::RegKey;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, KEY_WOW64_64KEY};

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

fn open(value: Value, access: u32) -> Result<Option<RegKey>, String> {
    match RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(value.key, access | KEY_WOW64_64KEY)
    {
        Ok(key) => Ok(Some(key)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!(
            "the key {} could not be opened: {error}",
            value.key
        )),
    }
}

/// Whether the value is there, of any type. A key that is not there holds no value.
fn value_exists(value: Value) -> Result<bool, String> {
    let Some(key) = open(value, KEY_READ)? else {
        return Ok(false);
    };
    match key.get_raw_value(value.name) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!("{} could not be read: {error}", value.name)),
    }
}

/// Removes the value. A value or key that is not there is done.
fn delete_value(value: Value) -> Result<(), String> {
    let Some(key) = open(value, KEY_SET_VALUE)? else {
        return Ok(());
    };
    match key.delete_value(value.name) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("{} could not be removed: {error}", value.name)),
    }
}

/// Whether the value is the number 1. An absent value is off.
fn registry_is_on(value: Value) -> Result<bool, String> {
    let Some(key) = open(value, KEY_READ)? else {
        return Ok(false);
    };
    match key.get_value::<u32, _>(value.name) {
        Ok(number) => Ok(number == 1),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!("{} could not be read: {error}", value.name)),
    }
}

/// Turns the audit of successful process creation off. The subcategory is named by its GUID, so
/// the tool needs no localized text.
fn turn_audit_off() -> Result<(), String> {
    let output = Command::new(windows_system_program("auditpol.exe"))
        .args(["/set", &format!("/subcategory:{AUDIT}"), "/success:disable"])
        .output()
        .map_err(|error| format!("auditpol.exe did not start: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "the audit could not be turned off: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ))
    }
}

/// Stops the test unless the machine is clean: both values absent, and the audit of successful
/// process creation off, as the check of open-pact reads it.
fn require_clean_machine() -> Result<(), String> {
    for value in [LOGGING, COMMAND_LINE] {
        if value_exists(value)? {
            return Err(format!(
                "{} is already set in {}: use a disposable clean VM",
                value.name, value.key
            ));
        }
    }
    let (value, causes) = read_process_audit();
    if !causes.contains(&Cause::AuditProcessCreationOff) {
        return Err(format!(
            "the audit of process creation is not off, or it cannot be read (the check says \
             {value:?}): use a disposable clean VM and run as an administrator"
        ));
    }
    Ok(())
}

/// Removes the two values and turns the audit off. Every step runs; the result holds one line for
/// each that failed.
fn clean_up() -> Vec<String> {
    let mut failed = Vec::new();
    for value in [LOGGING, COMMAND_LINE] {
        if let Err(error) = delete_value(value) {
            failed.push(error);
        }
    }
    if let Err(error) = turn_audit_off() {
        failed.push(error);
    }
    failed
}

#[test]
#[ignore = "changes the machine policy: run only in a disposable clean Windows VM"]
fn the_three_commands_of_a_card_run_with_one_elevation_and_set_what_the_check_reads() {
    require_clean_machine().expect("the VM is not clean: nothing was changed");
    let ran = run_fix(
        &Runner::default(),
        &[
            FixCommand::ScriptBlockLogging,
            FixCommand::AuditProcessCreation,
            FixCommand::AuditCommandLine,
        ],
    );
    let read = (
        registry_is_on(LOGGING),
        registry_is_on(COMMAND_LINE),
        read_process_audit(),
    );
    let failed = clean_up();
    assert!(failed.is_empty(), "{}", failed.join("; "));
    assert_eq!(ran, Ran::Done);
    assert_eq!(read.0, Ok(true), "script block logging is on");
    assert_eq!(read.1, Ok(true), "the command line is in the audit");
    assert_eq!(
        read.2.0,
        ControlValue::Text("on".to_owned()),
        "the check of the audit reads on after the run: {:?}",
        read.2.1
    );
}

/// The machine inactivity limit of the lock command. The run writes this value, and the cleanup removes it.
const INACTIVITY: Value = Value {
    key: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
    name: "InactivityTimeoutSecs",
};

/// The number of a value, or none when the value or its key is absent.
fn number_of(value: Value) -> Result<Option<u32>, String> {
    let key = match machine().open_subkey_with_flags(value.key, KEY_READ | KEY_WOW64_64KEY) {
        Ok(key) => key,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(format!(
                "the key {} could not be opened: {error}",
                value.key
            ));
        }
    };
    match key.get_value::<u32, _>(value.name) {
        Ok(number) => Ok(Some(number)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("{} could not be read: {error}", value.name)),
    }
}

/// The minimum length of local passwords, as `net accounts` prints it in English.
fn minimum_password_length() -> Result<u32, String> {
    let (ok, text) = system("net.exe", &["accounts"]);
    if !ok {
        return Err(format!("net accounts failed: {text}"));
    }
    text.lines()
        .find(|line| line.contains("Minimum password length"))
        .and_then(|line| line.rsplit(':').next())
        .and_then(|number| number.trim().parse().ok())
        .ok_or_else(|| format!("the minimum length is not in: {text}"))
}

/// Sets the minimum length of local passwords. The result is the tool's own success.
fn set_minimum_password_length(chars: u32) -> bool {
    system("net.exe", &["accounts", &format!("/minpwlen:{chars}")]).0
}

#[test]
#[ignore = "changes the machine policy: run only in a clean Windows VM"]
fn the_lock_command_sets_the_inactivity_limit_and_the_cleanup_removes_it() {
    // A clean VM only. The test stops before its first write when the value is already there.
    let before =
        number_of(INACTIVITY).expect("the inactivity limit could not be read: nothing was changed");
    assert_eq!(
        before, None,
        "the inactivity limit is already set: nothing was changed"
    );
    // Every step below runs, even when an earlier one failed.
    let ran = run_fix(&Runner::default(), &[FixCommand::LockPolicy { secs: 300 }]);
    let read = number_of(INACTIVITY);
    let removed = delete_value(INACTIVITY);
    let after_cleanup = number_of(INACTIVITY);
    assert!(removed.is_ok(), "the cleanup failed: {removed:?}");
    assert_eq!(
        after_cleanup,
        Ok(None),
        "the inactivity limit is still set after the cleanup"
    );
    assert_eq!(ran, Ran::Done);
    assert_eq!(read, Ok(Some(300)), "the limit is 300 seconds");
}

/// Writes the inactivity limit by hand, as another tool would.
fn write_inactivity(secs: u32) -> bool {
    system(
        "reg.exe",
        &[
            "add",
            &format!(r"HKLM\{}", INACTIVITY.key),
            "/v",
            INACTIVITY.name,
            "/t",
            "REG_DWORD",
            "/d",
            &secs.to_string(),
            "/f",
        ],
    )
    .0
}

#[test]
#[ignore = "changes the machine policy: run only in a clean Windows VM"]
fn the_lock_command_leaves_a_stricter_limit_and_lowers_a_looser_one() {
    // A clean VM only. The test stops before its first write when the value is already there.
    let before =
        number_of(INACTIVITY).expect("the inactivity limit could not be read: nothing was changed");
    assert_eq!(
        before, None,
        "the inactivity limit is already set: nothing was changed"
    );
    // Every step below runs, even when an earlier one failed.
    let stricter_set = write_inactivity(60);
    let ran_stricter = run_fix(&Runner::default(), &[FixCommand::LockPolicy { secs: 300 }]);
    let after_stricter = number_of(INACTIVITY);
    let looser_set = write_inactivity(1200);
    let ran_looser = run_fix(&Runner::default(), &[FixCommand::LockPolicy { secs: 300 }]);
    let after_looser = number_of(INACTIVITY);
    let zero_set = write_inactivity(0);
    let ran_zero = run_fix(&Runner::default(), &[FixCommand::LockPolicy { secs: 300 }]);
    let after_zero = number_of(INACTIVITY);
    let removed = delete_value(INACTIVITY);
    let after_cleanup = number_of(INACTIVITY);
    assert!(removed.is_ok(), "the cleanup failed: {removed:?}");
    assert_eq!(
        after_cleanup,
        Ok(None),
        "the limit is still set after the cleanup"
    );
    assert!(
        stricter_set && looser_set && zero_set,
        "a value was not written"
    );
    assert_eq!(
        (ran_stricter, ran_looser, ran_zero),
        (Ran::NothingWritten, Ran::Done, Ran::Done)
    );
    assert_eq!(after_stricter, Ok(Some(60)), "a stricter limit stays");
    assert_eq!(
        after_looser,
        Ok(Some(300)),
        "a looser limit is lowered to the rule"
    );
    assert_eq!(
        after_zero,
        Ok(Some(300)),
        "a limit of 0 is no limit and is replaced"
    );
}

#[test]
#[ignore = "changes the password policy: run only in a clean Windows VM"]
fn the_password_length_command_sets_the_minimum_and_the_cleanup_sets_zero_again() {
    // A clean VM only. The test stops before its first write when the minimum is not 0.
    let before = minimum_password_length()
        .expect("the minimum length could not be read: nothing was changed");
    assert_eq!(
        before, 0,
        "the minimum length is not 0: nothing was changed"
    );
    // Every step below runs, even when an earlier one failed.
    let ran = run_fix(
        &Runner::default(),
        &[FixCommand::PasswordLength { chars: 12 }],
    );
    let read = minimum_password_length();
    let restored = set_minimum_password_length(0);
    let after_cleanup = minimum_password_length();
    assert!(restored, "the cleanup could not set the minimum back to 0");
    assert_eq!(
        after_cleanup,
        Ok(0),
        "the minimum is not 0 after the cleanup"
    );
    assert_eq!(ran, Ran::Done);
    assert_eq!(read, Ok(12), "the minimum is 12 characters");
}

#[test]
#[ignore = "changes the password policy: run only in a clean Windows VM"]
fn the_password_length_command_leaves_a_stricter_minimum_and_ends_with_nothing_written() {
    // A clean VM only. The test stops before its first write when the minimum is not 0.
    let before = minimum_password_length()
        .expect("the minimum length could not be read: nothing was changed");
    assert_eq!(
        before, 0,
        "the minimum length is not 0: nothing was changed"
    );
    // Every step below runs, even when an earlier one failed. Another hand has set 14; the card
    // asks for 10. The script reads the minimum itself, so it writes nothing.
    let stricter_set = set_minimum_password_length(14);
    let ran_stricter = run_fix(
        &Runner::default(),
        &[FixCommand::PasswordLength { chars: 10 }],
    );
    let after_stricter = minimum_password_length();
    // A looser minimum is raised to the rule.
    let looser_set = set_minimum_password_length(4);
    let ran_looser = run_fix(
        &Runner::default(),
        &[FixCommand::PasswordLength { chars: 10 }],
    );
    let after_looser = minimum_password_length();
    let restored = set_minimum_password_length(0);
    let after_cleanup = minimum_password_length();
    assert!(restored, "the cleanup could not set the minimum back to 0");
    assert_eq!(
        after_cleanup,
        Ok(0),
        "the minimum is not 0 after the cleanup"
    );
    assert!(stricter_set && looser_set, "a minimum was not set");
    assert_eq!((ran_stricter, ran_looser), (Ran::NothingWritten, Ran::Done));
    assert_eq!(after_stricter, Ok(14), "a stricter minimum stays");
    assert_eq!(
        after_looser,
        Ok(10),
        "a looser minimum is raised to the rule"
    );
}
