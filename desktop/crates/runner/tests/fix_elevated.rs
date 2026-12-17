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

use open_pact_client::{Cause, EventLog, FixCommand, commands_text, read_process_audit};
use open_pact_core::ControlValue;
use runner::fix_run::{Ran, run_fix};
use runner::{
    Runner,
    update::{windows_powershell, windows_system_program},
};
use std::borrow::Cow;
use std::io::ErrorKind;
use std::process::Command;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_NONE};
use winreg::{RegKey, RegValue};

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

/// The default maximum size of the Security and System logs, in bytes.
const DEFAULT_LOG_BYTES: u64 = 20_971_520;

/// The maximum size of an event log, as `wevtutil gl` prints it in English: the line `maxSize`.
fn log_max_size(log: EventLog) -> Result<u64, String> {
    let (ok, text) = system("wevtutil.exe", &["gl", log.name()]);
    if !ok {
        return Err(format!("wevtutil gl {} failed: {text}", log.name()));
    }
    text.lines()
        .find_map(|line| line.trim().strip_prefix("maxSize:"))
        .and_then(|number| number.trim().parse().ok())
        .ok_or_else(|| format!("maxSize is not in: {text}"))
}

/// Sets the maximum size of an event log. The result is the tool's own success.
fn set_log_max_size(log: EventLog, bytes: u64) -> bool {
    system("wevtutil.exe", &["sl", log.name(), &format!("/ms:{bytes}")]).0
}

#[test]
#[ignore = "changes the size of the event logs: run only in a clean Windows VM"]
fn the_log_size_commands_set_both_maximums_with_one_elevation_and_the_cleanup_sets_the_default_again()
 {
    // A clean VM only. The test stops before its first write when a log does not have the default
    // size: a policy or an earlier change would make the result mean nothing.
    for log in [EventLog::Security, EventLog::System] {
        let before =
            log_max_size(log).unwrap_or_else(|error| panic!("{error}: nothing was changed"));
        assert_eq!(
            before,
            DEFAULT_LOG_BYTES,
            "the {} log is not at its default size: nothing was changed",
            log.name()
        );
    }
    // Every step below runs, even when an earlier one failed.
    let ran = run_fix(
        &Runner::default(),
        &[
            FixCommand::LogSize {
                log: EventLog::Security,
                mib: 512,
            },
            FixCommand::LogSize {
                log: EventLog::System,
                mib: 256,
            },
        ],
    );
    let read = (
        log_max_size(EventLog::Security),
        log_max_size(EventLog::System),
    );
    let restored = (
        set_log_max_size(EventLog::Security, DEFAULT_LOG_BYTES),
        set_log_max_size(EventLog::System, DEFAULT_LOG_BYTES),
    );
    let after = (
        log_max_size(EventLog::Security),
        log_max_size(EventLog::System),
    );
    assert_eq!(
        restored,
        (true, true),
        "the cleanup could not set the default size"
    );
    assert_eq!(
        after,
        (Ok(DEFAULT_LOG_BYTES), Ok(DEFAULT_LOG_BYTES)),
        "a log is not at the default size after the cleanup"
    );
    assert_eq!(ran, Ran::Done);
    assert_eq!(read.0, Ok(512 << 20), "the Security maximum is 512 MB");
    assert_eq!(read.1, Ok(256 << 20), "the System maximum is 256 MB");
}

#[test]
#[ignore = "changes the size of the event logs: run only in a clean Windows VM"]
fn the_log_size_command_never_lowers_a_larger_maximum_also_one_above_two_gigabytes() {
    // A clean VM only, as above. The Security log gets 3072 MB and the System log 1024 MB first,
    // like a larger size that another hand set after the card was shown. The command for the
    // smaller sizes must change neither. 3072 MB is above 2 GB, which PowerShell reads as a
    // negative number from the registry.
    let (security, system) = (3072_u64 << 20, 1024_u64 << 20);
    for log in [EventLog::Security, EventLog::System] {
        let before =
            log_max_size(log).unwrap_or_else(|error| panic!("{error}: nothing was changed"));
        assert_eq!(
            before,
            DEFAULT_LOG_BYTES,
            "the {} log is not at its default size: nothing was changed",
            log.name()
        );
    }
    let prepared = (
        set_log_max_size(EventLog::Security, security),
        set_log_max_size(EventLog::System, system),
    );
    let ran = (prepared == (true, true)).then(|| {
        run_fix(
            &Runner::default(),
            &[
                FixCommand::LogSize {
                    log: EventLog::Security,
                    mib: 2816,
                },
                FixCommand::LogSize {
                    log: EventLog::System,
                    mib: 512,
                },
            ],
        )
    });
    let read = (
        log_max_size(EventLog::Security),
        log_max_size(EventLog::System),
    );
    let restored = (
        set_log_max_size(EventLog::Security, DEFAULT_LOG_BYTES),
        set_log_max_size(EventLog::System, DEFAULT_LOG_BYTES),
    );
    assert_eq!(
        restored,
        (true, true),
        "the cleanup could not set the default size"
    );
    assert_eq!(
        prepared,
        (true, true),
        "the setup could not set the larger sizes"
    );
    assert_eq!(ran, Some(Ran::Done));
    assert_eq!(
        read,
        (Ok(security), Ok(system)),
        "a larger maximum was lowered"
    );
}

#[test]
#[ignore = "changes the size of the event logs: run only in a clean Windows VM"]
fn the_copied_log_command_never_lowers_a_larger_maximum_and_raises_a_smaller_one() {
    // A clean VM only, as above. The copy box text of the card is pasted into an administrator
    // PowerShell, here run through its `-Command`. A larger maximum that another hand set stays
    // (also one above 2 GB), and a smaller one is raised: the same condition as the button.
    let (security, system) = (3072_u64 << 20, 1024_u64 << 20);
    for log in [EventLog::Security, EventLog::System] {
        let before =
            log_max_size(log).unwrap_or_else(|error| panic!("{error}: nothing was changed"));
        assert_eq!(
            before,
            DEFAULT_LOG_BYTES,
            "the {} log is not at its default size: nothing was changed",
            log.name()
        );
    }
    let copied = commands_text(&[
        FixCommand::LogSize {
            log: EventLog::Security,
            mib: 2816,
        },
        FixCommand::LogSize {
            log: EventLog::System,
            mib: 512,
        },
    ]);
    let paste = || {
        let (ok, text) = {
            let out = Command::new(windows_powershell())
                .args(["-NoProfile", "-NonInteractive", "-Command", &copied])
                .output();
            match out {
                Ok(out) => (
                    out.status.success(),
                    format!(
                        "{}{}",
                        String::from_utf8_lossy(&out.stdout),
                        String::from_utf8_lossy(&out.stderr)
                    ),
                ),
                Err(error) => (false, format!("powershell did not start: {error}")),
            }
        };
        (
            ok,
            text,
            (
                log_max_size(EventLog::Security),
                log_max_size(EventLog::System),
            ),
        )
    };
    let larger = (
        set_log_max_size(EventLog::Security, security),
        set_log_max_size(EventLog::System, system),
    );
    let on_larger = (larger == (true, true)).then(&paste);
    let smaller = (
        set_log_max_size(EventLog::Security, DEFAULT_LOG_BYTES),
        set_log_max_size(EventLog::System, DEFAULT_LOG_BYTES),
    );
    let on_smaller = (smaller == (true, true)).then(&paste);
    let restored = (
        set_log_max_size(EventLog::Security, DEFAULT_LOG_BYTES),
        set_log_max_size(EventLog::System, DEFAULT_LOG_BYTES),
    );
    assert_eq!(
        restored,
        (true, true),
        "the cleanup could not set the default size"
    );
    assert_eq!(
        larger,
        (true, true),
        "the setup could not set the larger sizes"
    );
    assert_eq!(
        smaller,
        (true, true),
        "the setup could not set the default sizes"
    );
    let (ok, text, read) = on_larger.unwrap();
    assert!(ok, "the pasted command failed on the larger sizes: {text}");
    assert_eq!(
        read,
        (Ok(security), Ok(system)),
        "the pasted command lowered a larger maximum: {text}"
    );
    let (ok, text, read) = on_smaller.unwrap();
    assert!(ok, "the pasted command failed on the default sizes: {text}");
    assert_eq!(
        read,
        (Ok(2816_u64 << 20), Ok(512_u64 << 20)),
        "the pasted command did not raise a smaller maximum: {text}"
    );
}

/// The key of the policy "Require additional authentication at startup", below `HKEY_LOCAL_MACHINE`.
const FVE_KEY: &str = r"SOFTWARE\Policies\Microsoft\FVE";

/// The six values that the startup PIN command writes, in the order of its steps, with their data.
const FVE_WRITTEN: [(&str, u32); 6] = [
    ("EnableBDEWithNoTPM", 0),
    ("UseTPM", 2),
    ("UseTPMPIN", 2),
    ("UseTPMKey", 0),
    ("UseTPMKeyPIN", 0),
    ("UseAdvancedStartup", 1),
];

fn fve_value(name: &'static str) -> Value {
    Value { key: FVE_KEY, name }
}

/// Whether the key of the policy is there, with any value or none.
fn fve_key_exists() -> Result<bool, String> {
    Ok(open(fve_value(""), KEY_READ)?.is_some())
}

/// The number of a value of the policy, or none when the value or the key is absent.
fn fve_number(name: &'static str) -> Result<Option<u32>, String> {
    let Some(key) = open(fve_value(name), KEY_READ)? else {
        return Ok(None);
    };
    match key.get_value::<u32, _>(name) {
        Ok(number) => Ok(Some(number)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("{name} could not be read: {error}")),
    }
}

/// Writes a value of the policy by hand, as another tool or a company policy would.
fn fve_set(name: &'static str, data: u32) -> Result<(), String> {
    let (key, _) = RegKey::predef(HKEY_LOCAL_MACHINE)
        .create_subkey_with_flags(FVE_KEY, KEY_SET_VALUE | KEY_WOW64_64KEY)
        .map_err(|error| format!("the key {FVE_KEY} could not be created: {error}"))?;
    key.set_value(name, &data)
        .map_err(|error| format!("{name} could not be written: {error}"))
}

/// Writes a value of the policy by hand with the type `REG_NONE` and no data: a value that no read
/// of its content tells from a missing one.
fn fve_set_none(name: &'static str) -> Result<(), String> {
    let (key, _) = RegKey::predef(HKEY_LOCAL_MACHINE)
        .create_subkey_with_flags(FVE_KEY, KEY_SET_VALUE | KEY_WOW64_64KEY)
        .map_err(|error| format!("the key {FVE_KEY} could not be created: {error}"))?;
    key.set_raw_value(
        name,
        &RegValue {
            bytes: Cow::Borrowed(&[]),
            vtype: REG_NONE,
        },
    )
    .map_err(|error| format!("{name} could not be written: {error}"))
}

/// Removes the six values and then the key itself. The test starts only where the key is absent,
/// so this removes exactly what the test wrote. Every step runs; the result holds one line for each
/// that failed.
fn clean_up_fve() -> Vec<String> {
    let mut failed = Vec::new();
    for (name, _) in FVE_WRITTEN {
        if let Err(error) = delete_value(fve_value(name)) {
            failed.push(error);
        }
    }
    match RegKey::predef(HKEY_LOCAL_MACHINE).delete_subkey_with_flags(FVE_KEY, KEY_WOW64_64KEY) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => failed.push(format!("the key {FVE_KEY} could not be removed: {error}")),
    }
    failed
}

#[test]
#[ignore = "changes the machine policy: run only in a clean Windows VM with no FVE policy key"]
fn the_startup_pin_command_writes_its_six_values_only_where_no_policy_is_set() {
    // A clean VM only. The test stops before its first write when the key is already there.
    assert_eq!(
        fve_key_exists(),
        Ok(false),
        "the FVE policy key is already there, or cannot be read: nothing was changed"
    );
    // Every step below runs, even when an earlier one failed.
    let ran_clean = run_fix(&Runner::default(), &[FixCommand::AllowStartupPin]);
    let written: Vec<Result<Option<u32>, String>> = FVE_WRITTEN
        .iter()
        .map(|&(name, _)| fve_number(name))
        .collect();
    // A policy that somebody set, also one that forbids the PIN, is never overwritten.
    let by_hand = (fve_set("UseAdvancedStartup", 0), fve_set("UseTPMPIN", 0));
    let ran_policy = run_fix(&Runner::default(), &[FixCommand::AllowStartupPin]);
    let after_policy = (
        fve_number("UseAdvancedStartup"),
        fve_number("UseTPMPIN"),
        fve_number("UseTPM"),
    );
    let failed = clean_up_fve();
    let key_after_cleanup = fve_key_exists();
    assert!(failed.is_empty(), "{}", failed.join("; "));
    assert_eq!(
        key_after_cleanup,
        Ok(false),
        "the FVE key is still there after the cleanup"
    );
    assert_eq!(ran_clean, Ran::Done);
    let expected: Vec<Result<Option<u32>, String>> = FVE_WRITTEN
        .iter()
        .map(|(_, data)| Ok(Some(*data)))
        .collect();
    assert_eq!(written, expected, "the six values of the command");
    assert_eq!(by_hand, (Ok(()), Ok(())), "a value was not written by hand");
    assert_eq!(
        ran_policy,
        Ran::NothingWritten,
        "a policy that is there is not overwritten"
    );
    assert_eq!(
        after_policy,
        (Ok(Some(0)), Ok(Some(0)), Ok(Some(2))),
        "the policy of the hand stays as it was"
    );
}

#[test]
#[ignore = "changes the machine policy: run only in a clean Windows VM with no FVE policy key"]
fn the_startup_pin_command_decides_by_the_name_of_the_switch_and_not_by_its_content() {
    // A clean VM only, as above. The switch is there as `REG_NONE` with no data: a read of its
    // content gives the same `null` as for a missing value, but the name is there, so the run
    // writes nothing.
    assert_eq!(
        fve_key_exists(),
        Ok(false),
        "the FVE policy key is already there, or cannot be read: nothing was changed"
    );
    let by_hand = fve_set_none("UseAdvancedStartup");
    let ran = run_fix(&Runner::default(), &[FixCommand::AllowStartupPin]);
    let after = (fve_number("UseTPM"), fve_number("UseTPMPIN"));
    let failed = clean_up_fve();
    assert!(failed.is_empty(), "{}", failed.join("; "));
    assert_eq!(by_hand, Ok(()), "the value was not written by hand");
    assert_eq!(
        ran,
        Ran::NothingWritten,
        "a switch that is there stops the write"
    );
    assert_eq!(after, (Ok(None), Ok(None)), "a value was written");
}

#[test]
#[ignore = "changes the machine policy: run only in a clean Windows VM with no FVE policy key"]
fn the_copied_startup_pin_command_writes_only_where_the_switch_is_absent() {
    // A clean VM only. The copy box text of the card is pasted into an administrator PowerShell,
    // here run through its `-Command`: no key writes the six values, and a switch that is there as
    // `REG_DWORD` 0 or as `REG_NONE` writes nothing.
    assert_eq!(
        fve_key_exists(),
        Ok(false),
        "the FVE policy key is already there, or cannot be read: nothing was changed"
    );
    let copied = commands_text(&[FixCommand::AllowStartupPin]);
    let paste = || {
        let out = Command::new(windows_powershell())
            .args(["-NoProfile", "-NonInteractive", "-Command", &copied])
            .output();
        let text = match &out {
            Ok(out) => format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
            Err(error) => format!("powershell did not start: {error}"),
        };
        let numbers: Vec<Result<Option<u32>, String>> = FVE_WRITTEN
            .iter()
            .map(|&(name, _)| fve_number(name))
            .collect();
        (out.is_ok_and(|out| out.status.success()), text, numbers)
    };
    let on_clean = paste();
    let cleaned_first = clean_up_fve();
    let dword = fve_set("UseAdvancedStartup", 0);
    let on_dword = paste();
    let cleaned_second = clean_up_fve();
    let none = fve_set_none("UseAdvancedStartup");
    let on_none = paste();
    let cleaned_third = clean_up_fve();
    let key_after_cleanup = fve_key_exists();
    let failed: Vec<String> = [cleaned_first, cleaned_second, cleaned_third].concat();
    assert!(failed.is_empty(), "{}", failed.join("; "));
    assert_eq!(key_after_cleanup, Ok(false), "the FVE key is still there");
    let (ok, text, numbers) = on_clean;
    assert!(ok, "the pasted command failed on a clean machine: {text}");
    let expected: Vec<Result<Option<u32>, String>> = FVE_WRITTEN
        .iter()
        .map(|(_, data)| Ok(Some(*data)))
        .collect();
    assert_eq!(
        numbers, expected,
        "the six values of the pasted command: {text}"
    );
    assert_eq!(dword, Ok(()), "the switch was not written by hand");
    let (ok, text, numbers) = on_dword;
    assert!(ok, "the pasted command failed beside a switch of 0: {text}");
    let mut kept = vec![Ok(None); 6];
    kept[5] = Ok(Some(0));
    assert_eq!(
        numbers, kept,
        "the pasted command wrote beside a switch of 0: {text}"
    );
    assert_eq!(none, Ok(()), "the switch was not written by hand");
    let (ok, text, numbers) = on_none;
    assert!(
        ok,
        "the pasted command failed beside a REG_NONE switch: {text}"
    );
    assert_eq!(
        numbers[..5],
        vec![Ok(None); 5],
        "the pasted command wrote beside a REG_NONE switch: {text}"
    );
}
