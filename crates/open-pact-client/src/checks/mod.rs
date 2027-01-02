#![cfg_attr(
    dylint_lib = "gmac_lints",
    allow(large_file, reason = "split pending; tracked by the 800-line cap")
)]
mod browsers;
mod buckets;
mod cause;
mod common;
#[cfg(any(target_os = "macos", target_os = "linux", test))]
mod exec;
mod fix_command;
mod hints;
#[cfg(any(target_os = "linux", test))]
mod linux;
#[cfg(any(target_os = "linux", test))]
mod linux_luks;
#[cfg(any(target_os = "linux", test))]
mod linux_v3;
mod log_size;
#[cfg(any(target_os = "macos", test))]
mod macos;
#[cfg(any(target_os = "macos", test))]
mod macos_v3;
#[cfg(any(target_os = "macos", test))]
pub mod password_policy;
#[cfg(any(target_os = "macos", test))]
mod plist_xml;
#[cfg(any(target_os = "windows", test))]
mod windows;

use std::collections::BTreeMap;

use open_pact_core::{Control, ControlValue, Os};
use serde::{Deserialize, Serialize};

use crate::device_config::DeviceConfig;

pub(crate) use cause::lenient_causes;
pub use cause::{Cause, LogFile, LogFiles, Pane, PowerSource, StartupPin};
pub use fix_command::{
    EventLog, FixCommand, FixRun, Step, Tool, commands_text, log_guard, startup_pin_guard,
};
pub use hints::{
    Fix, NEEDS_ADMIN_ASK_IT_STEPS, NEEDS_ADMIN_STEPS, fix_for_rule, fix_hint_for_rule_requiring,
};
#[cfg(target_os = "macos")]
pub use {
    buckets::Lock,
    macos::{DisplaySources, IdleTrigger, ScreenLockParts, screen_lock_parts},
};

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct EventMarkers {
    pub(crate) security_log_cleared: Option<i64>,
    pub(crate) antimalware_detection: Option<i64>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[cfg_attr(not(any(target_os = "windows", target_os = "linux")), allow(dead_code))]
pub(crate) enum EventMarkerRead {
    #[default]
    Unknown,
    Read(Option<i64>),
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct EventMarkerReads {
    pub(crate) security_log_cleared: EventMarkerRead,
    pub(crate) antimalware_detection: EventMarkerRead,
}

pub(crate) fn event_markers() -> EventMarkerReads {
    #[cfg(target_os = "windows")]
    {
        windows::event_markers()
    }
    #[cfg(target_os = "linux")]
    {
        linux_v3::event_markers()
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        EventMarkerReads::default()
    }
}

/// The version that the control asks for: 2 for `builtin:<id>@2`, 3 for `@3`, else 1.
/// `screen_lock@2` reports whole minutes, and `screen_lock@1` keeps its buckets.
fn check_version(input: &CheckInput<'_>, id: &str) -> u32 {
    [3, 2]
        .into_iter()
        .find(|version| input.control.check == format!("builtin:{id}@{version}"))
        .unwrap_or(1)
}

/// Whether the signed rule says that the control does not apply to this system: its requirement
/// for `os` is exactly `n/a`. The client then reports `n/a` and reads nothing.
fn requires_only_not_applicable(control: &Control, os: Os) -> bool {
    matches!(
        control.required.get(&os),
        Some(open_pact_core::Accepted::Values(values))
            if values.0.len() == 1 && values.0.contains("n/a")
    )
}

/// Whether the signed output of the control lists `since_install`.
#[cfg(any(target_os = "windows", test))]
fn declares_since_install(input: &CheckInput<'_>) -> bool {
    matches!(
        &input.control.output,
        open_pact_core::Output::Integer(bounds) if bounds.values.iter().any(|v| v == "since_install")
    )
}

#[cfg(test)]
pub(crate) fn can_check(os: Os, id: &str) -> bool {
    let registry = registry(os);
    registry
        .checks
        .iter()
        .any(|(registered_id, _)| *registered_id == id)
        && !registry.not_applicable.contains(&id)
}

/// Where a run of checks happens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Run<'a> {
    /// The app or a command that a person started. macOS may ask that person, so a check may read
    /// the data of other apps.
    Foreground,
    /// The scheduled job. macOS blocks a job that reads the data of other apps and tells the user
    /// so, so the checks leave that data alone.
    Background {
        /// What a foreground run measured last for `web_protection`, when it is recent enough to
        /// report again. `None`: there is no such value.
        web_protection: Option<&'a str>,
    },
}

#[allow(dead_code)]
pub(crate) struct CheckInput<'a> {
    pub(crate) control: &'a Control,
    pub(crate) device_config: Option<&'a DeviceConfig>,
    /// The client home, where a check may keep an answer for the job. `None` for a preview, which
    /// writes nothing.
    pub(crate) home: Option<&'a crate::home::Home>,
    pub(crate) run: Run<'a>,
}

/// What one check read: the value that is signed and the facts behind it. A check with nothing to
/// say beyond its value returns it with `.into()`.
pub(crate) struct Reading {
    pub(crate) value: ControlValue,
    pub(crate) causes: Vec<Cause>,
}

impl From<ControlValue> for Reading {
    fn from(value: ControlValue) -> Self {
        Reading {
            value,
            causes: Vec::new(),
        }
    }
}

/// What one run of the checks found: the values, which are signed, and apart from them the causes,
/// which are not. `causes` holds only the controls that have at least one cause.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Found {
    pub(crate) results: BTreeMap<String, ControlValue>,
    pub(crate) causes: BTreeMap<String, Vec<Cause>>,
}

type CheckFn = for<'a> fn(&CheckInput<'a>) -> Reading;
type Registry = &'static [(&'static str, CheckFn)];

struct OsRegistry {
    checks: Registry,
    #[cfg(test)]
    not_applicable: &'static [&'static str],
}

/// The reading of a value that fails for one reason. `cause` comes with it only when the value is
/// `failing`, so a passing value never carries a cause.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn failing_for(value: impl Into<ControlValue>, failing: &str, cause: Cause) -> Reading {
    let value = value.into();
    let causes = if value == *failing {
        vec![cause]
    } else {
        Vec::new()
    };
    Reading { value, causes }
}

/// The reading of a check that could not run.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn unknown_reading() -> Reading {
    Reading::from(ControlValue::from("unknown"))
}

/// A check that needs nothing from the input and reads only a value.
macro_rules! ignore_input {
    ($check:expr) => {
        |_: &CheckInput<'_>| {
            let value: ControlValue = ($check)();
            Reading::from(value)
        }
    };
}

/// A check that needs nothing from the input and returns its causes too.
#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux", test))]
macro_rules! reading {
    ($check:expr) => {
        |_: &CheckInput<'_>| ($check)()
    };
}

/// A reading with a value and no causes.
#[cfg(any(target_os = "macos", test))]
fn plain(value: impl Into<ControlValue>) -> Reading {
    Reading::from(value.into())
}

#[cfg(any(target_os = "macos", test))]
const MACOS: Registry = &[
    ("os_auto_updates", reading!(macos_v3::os_auto_updates)),
    (
        "antimalware_realtime",
        reading!(macos_v3::antimalware_realtime),
    ),
    ("antimalware_active_threats", |input| {
        plain(match check_version(input, "antimalware_active_threats") {
            // XProtect keeps no inventory of current threats. Version 2 stays registered, so that
            // a manifest that names it stays valid, and never proves a count.
            2 => common::unknown(),
            _ => common::not_applicable(),
        })
    }),
    ("work_account", reading!(macos_v3::work_account)),
    ("uptime_days", reading!(macos_v3::uptime_days)),
    ("disk_encryption", reading!(macos::disk_encryption)),
    ("firewall", reading!(macos::firewall)),
    ("sip_enabled", reading!(macos::sip_enabled)),
    ("gatekeeper", reading!(macos::gatekeeper)),
    ("screen_lock", |input| {
        plain(match check_version(input, "screen_lock") {
            2 => macos::screen_lock_minutes(),
            _ => macos::screen_lock().into(),
        })
    }),
    ("os_supported", reading!(macos::os_supported)),
    ("os_patch_age_days", reading!(macos::os_patch_age_days)),
    ("password_set", ignore_input!(common::unknown)),
    ("auto_login", reading!(macos::auto_login)),
    ("secure_boot", ignore_input!(common::unknown)),
    ("antimalware_active", reading!(macos::antimalware_active)),
    ("preboot_auth", reading!(macos_v3::preboot_auth)),
    (
        "antimalware_signature_age_days",
        |input| match check_version(input, "antimalware_signature_age_days") {
            2 => macos_v3::antimalware_signature_age_days_v2(input),
            _ => macos_v3::antimalware_signature_age_days(),
        },
    ),
    (
        "antimalware_full_scan_age_days",
        |input| match check_version(input, "antimalware_full_scan_age_days") {
            2 => macos_v3::antimalware_full_scan_age_days(),
            _ => plain(common::not_applicable()),
        },
    ),
    ("web_protection", |input| {
        macos_v3::web_protection(input.run)
    }),
    ("log_oldest_record_days", |input| {
        match check_version(input, "log_oldest_record_days") {
            2 | 3 => macos_v3::log_oldest_record_days(),
            _ => plain(common::not_applicable()),
        }
    }),
    ("process_audit", ignore_input!(common::not_applicable)),
    ("remote_wipe", reading!(macos_v3::remote_wipe)),
    ("powershell_logging", ignore_input!(common::not_applicable)),
    ("log_cleared", ignore_input!(common::not_applicable)),
    (
        "password_min_length",
        ignore_input!(macos_v3::password_min_length),
    ),
];

#[cfg(any(target_os = "linux", test))]
const LINUX: Registry = &[
    (
        "os_auto_updates",
        reading!(linux_v3::os_auto_updates_reading),
    ),
    // Linux cannot prove on-access scanning, so the control stays registered and reports unknown.
    ("antimalware_realtime", ignore_input!(common::unknown)),
    ("antimalware_active_threats", ignore_input!(common::unknown)),
    ("work_account", reading!(linux_v3::work_account_reading)),
    ("uptime_days", reading!(linux_v3::uptime_days_reading)),
    ("disk_encryption", reading!(linux::disk_encryption_reading)),
    ("firewall", reading!(linux::firewall_reading)),
    ("sip_enabled", ignore_input!(common::not_applicable)),
    ("gatekeeper", ignore_input!(common::not_applicable)),
    ("screen_lock", |input| {
        match check_version(input, "screen_lock") {
            2 => linux::screen_lock_minutes_reading(),
            _ => linux::screen_lock_reading(),
        }
    }),
    ("os_supported", reading!(linux::os_supported_reading)),
    (
        "os_patch_age_days",
        reading!(linux::os_patch_age_days_reading),
    ),
    ("password_set", ignore_input!(common::unknown)),
    ("auto_login", reading!(linux::auto_login_reading)),
    ("secure_boot", reading!(linux::secure_boot_reading)),
    (
        "antimalware_active",
        reading!(linux::antimalware_active_reading),
    ),
    ("preboot_auth", reading!(linux_luks::preboot_auth_reading)),
    (
        "antimalware_signature_age_days",
        reading!(linux_v3::antimalware_signature_age_days_reading),
    ),
    (
        "antimalware_full_scan_age_days",
        ignore_input!(common::unknown),
    ),
    ("web_protection", reading!(browsers::linux_reading)),
    (
        "log_oldest_record_days",
        reading!(linux_v3::log_oldest_record_days_reading),
    ),
    ("process_audit", ignore_input!(common::not_applicable)),
    ("remote_wipe", ignore_input!(common::not_applicable)),
    ("powershell_logging", ignore_input!(common::not_applicable)),
    ("log_cleared", ignore_input!(common::not_applicable)),
    (
        "password_min_length",
        ignore_input!(linux_v3::password_min_length),
    ),
];

#[cfg(any(target_os = "windows", test))]
const WINDOWS: Registry = &[
    ("os_auto_updates", reading!(windows::os_auto_updates)),
    (
        "antimalware_realtime",
        reading!(windows::antimalware_realtime),
    ),
    (
        "antimalware_active_threats",
        reading!(windows::antimalware_active_threats),
    ),
    ("work_account", reading!(windows::work_account)),
    ("uptime_days", reading!(windows::uptime_days)),
    ("disk_encryption", reading!(windows::disk_encryption)),
    ("firewall", reading!(windows::firewall)),
    ("sip_enabled", ignore_input!(common::not_applicable)),
    ("gatekeeper", ignore_input!(common::not_applicable)),
    ("screen_lock", |input| {
        match check_version(input, "screen_lock") {
            2 => windows::screen_lock_minutes(),
            _ => windows::screen_lock(),
        }
    }),
    ("os_supported", reading!(windows::os_supported)),
    ("os_patch_age_days", reading!(windows::os_patch_age_days)),
    ("password_set", ignore_input!(common::unknown)),
    ("auto_login", reading!(windows::auto_login)),
    ("secure_boot", reading!(windows::secure_boot)),
    ("antimalware_active", reading!(windows::antimalware_active)),
    ("preboot_auth", reading!(windows::preboot_auth)),
    (
        "antimalware_signature_age_days",
        reading!(windows::antimalware_signature_age_days),
    ),
    (
        "antimalware_full_scan_age_days",
        reading!(windows::antimalware_full_scan_age_days),
    ),
    ("web_protection", reading!(windows::web_protection)),
    ("log_oldest_record_days", |input| {
        match check_version(input, "log_oldest_record_days") {
            3 => windows::log_oldest_record_days_v3(declares_since_install(input)),
            _ => windows::log_oldest_record_days(),
        }
    }),
    ("process_audit", reading!(windows::process_audit)),
    ("remote_wipe", ignore_input!(common::not_applicable)),
    ("powershell_logging", reading!(windows::powershell_logging)),
    ("log_cleared", reading!(windows::log_cleared)),
    (
        "password_min_length",
        reading!(windows::password_min_length),
    ),
];

fn registry(os: Os) -> OsRegistry {
    match os {
        #[cfg(any(target_os = "macos", test))]
        Os::Macos => OsRegistry {
            checks: MACOS,
            #[cfg(test)]
            not_applicable: &[
                "antimalware_active_threats",
                "antimalware_full_scan_age_days",
                "log_oldest_record_days",
                "process_audit",
                "powershell_logging",
                "log_cleared",
            ],
        },
        #[cfg(any(target_os = "linux", test))]
        Os::Linux => OsRegistry {
            checks: LINUX,
            #[cfg(test)]
            not_applicable: &[
                "sip_enabled",
                "gatekeeper",
                "process_audit",
                "remote_wipe",
                "powershell_logging",
                "log_cleared",
            ],
        },
        #[cfg(any(target_os = "windows", test))]
        Os::Windows => OsRegistry {
            checks: WINDOWS,
            #[cfg(test)]
            not_applicable: &["remote_wipe", "sip_enabled", "gatekeeper"],
        },
        // A release binary carries only its own OS checks; a foreign OS has none.
        #[cfg(not(test))]
        _ => OsRegistry {
            checks: &[],
            #[cfg(test)]
            not_applicable: &[],
        },
    }
}

#[cfg(test)]
type LegacyRegistry = &'static [(&'static str, fn() -> ControlValue)];

#[cfg(test)]
fn legacy_registry(os: Os) -> LegacyRegistry {
    const MACOS: LegacyRegistry = &[
        ("os_auto_updates", || macos_v3::os_auto_updates().value),
        ("antimalware_realtime", || {
            macos_v3::antimalware_realtime().value
        }),
        ("antimalware_active_threats", common::not_applicable),
        ("work_account", || macos_v3::work_account().value),
        ("uptime_days", || macos_v3::uptime_days().value),
        ("disk_encryption", || macos::disk_encryption().value),
        ("firewall", || macos::firewall().value),
        ("sip_enabled", || macos::sip_enabled().value),
        ("gatekeeper", || macos::gatekeeper().value),
        ("screen_lock", || macos::screen_lock().into()),
        ("os_supported", || macos::os_supported().value),
        ("os_patch_age_days", || macos::os_patch_age_days().value),
        ("password_set", common::unknown),
        ("auto_login", || macos::auto_login().value),
        ("secure_boot", common::unknown),
        ("antimalware_active", || macos::antimalware_active().value),
        ("preboot_auth", || macos_v3::preboot_auth().value),
        ("antimalware_signature_age_days", || {
            macos_v3::antimalware_signature_age_days().value
        }),
        ("antimalware_full_scan_age_days", common::not_applicable),
        ("web_protection", || {
            macos_v3::web_protection(Run::Foreground).value
        }),
        ("log_oldest_record_days", common::not_applicable),
        ("process_audit", common::not_applicable),
        ("remote_wipe", || macos_v3::remote_wipe().value),
        ("powershell_logging", common::not_applicable),
        ("log_cleared", common::not_applicable),
        ("password_min_length", macos_v3::password_min_length),
    ];
    const LINUX: LegacyRegistry = &[
        ("os_auto_updates", || {
            linux_v3::os_auto_updates_reading().value
        }),
        ("antimalware_realtime", common::unknown),
        ("antimalware_active_threats", common::unknown),
        ("work_account", || linux_v3::work_account_reading().value),
        ("uptime_days", || linux_v3::uptime_days_reading().value),
        ("disk_encryption", || linux::disk_encryption_reading().value),
        ("firewall", || linux::firewall_reading().value),
        ("sip_enabled", common::not_applicable),
        ("gatekeeper", common::not_applicable),
        ("screen_lock", || linux::screen_lock_reading().value),
        ("os_supported", || linux::os_supported_reading().value),
        ("os_patch_age_days", || {
            linux::os_patch_age_days_reading().value
        }),
        ("password_set", common::unknown),
        ("auto_login", || linux::auto_login_reading().value),
        ("secure_boot", || linux::secure_boot_reading().value),
        ("antimalware_active", || {
            linux::antimalware_active_reading().value
        }),
        ("preboot_auth", || linux_luks::preboot_auth_reading().value),
        ("antimalware_signature_age_days", || {
            linux_v3::antimalware_signature_age_days_reading().value
        }),
        ("antimalware_full_scan_age_days", common::unknown),
        ("web_protection", || browsers::linux_reading().value),
        ("log_oldest_record_days", || {
            linux_v3::log_oldest_record_days_reading().value
        }),
        ("process_audit", common::not_applicable),
        ("remote_wipe", common::not_applicable),
        ("powershell_logging", common::not_applicable),
        ("log_cleared", common::not_applicable),
        ("password_min_length", linux_v3::password_min_length),
    ];
    const WINDOWS: LegacyRegistry = &[
        ("os_auto_updates", || windows::os_auto_updates().value),
        ("antimalware_realtime", || {
            windows::antimalware_realtime().value
        }),
        ("antimalware_active_threats", || {
            windows::antimalware_active_threats().value
        }),
        ("work_account", || windows::work_account().value),
        ("uptime_days", || windows::uptime_days().value),
        ("disk_encryption", || windows::disk_encryption().value),
        ("firewall", || windows::firewall().value),
        ("sip_enabled", common::not_applicable),
        ("gatekeeper", common::not_applicable),
        ("screen_lock", || windows::screen_lock().value),
        ("os_supported", || windows::os_supported().value),
        ("os_patch_age_days", || windows::os_patch_age_days().value),
        ("password_set", common::unknown),
        ("auto_login", || windows::auto_login().value),
        ("secure_boot", || windows::secure_boot().value),
        ("antimalware_active", || windows::antimalware_active().value),
        ("preboot_auth", || windows::preboot_auth().value),
        ("antimalware_signature_age_days", || {
            windows::antimalware_signature_age_days().value
        }),
        ("antimalware_full_scan_age_days", || {
            windows::antimalware_full_scan_age_days().value
        }),
        ("web_protection", || windows::web_protection().value),
        ("log_oldest_record_days", || {
            windows::log_oldest_record_days().value
        }),
        ("process_audit", || windows::process_audit().value),
        ("remote_wipe", common::not_applicable),
        ("powershell_logging", || windows::powershell_logging().value),
        ("log_cleared", || windows::log_cleared().value),
        ("password_min_length", || {
            windows::password_min_length().value
        }),
    ];
    match os {
        Os::Macos => MACOS,
        Os::Linux => LINUX,
        Os::Windows => WINDOWS,
    }
}

/// The process creation audit as the check reads it now: its value and what is off. The test of the
/// fix button in a Windows VM reads it here, so it needs no text of the audit tool, which is localized.
#[cfg(windows)]
pub fn read_process_audit() -> (ControlValue, Vec<Cause>) {
    windows::forget();
    let reading = windows::process_audit();
    (reading.value, reading.causes)
}

/// The value of control `id` on this computer now, read as the check reads it, and sent nowhere. Only the
/// controls of `FixCommand::limited_control` on Windows have a reading; any other control, any other
/// system and a failed read give `None`.
pub fn read_now(id: &str) -> Option<ControlValue> {
    #[cfg(target_os = "windows")]
    {
        windows::forget();
        match id {
            "screen_lock" => Some(windows::screen_lock_minutes().value),
            "password_min_length" => Some(windows::password_min_length().value),
            _ => None,
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = id;
        None
    }
}

/// A check that waits for a system tool for seconds. It starts first, on a thread of its own.
const SLOW: &[&str] = &["antimalware_signature_age_days"];

/// Runs the registered checks whose id is in `ids`, and no other. A cause stays only for a value
/// that the control does not accept: a passing control has nothing to explain.
pub(crate) fn run(
    os: Os,
    controls: &[Control],
    device_config: Option<&DeviceConfig>,
    run: Run<'_>,
    home: Option<&crate::home::Home>,
) -> Found {
    // The checks do not depend on each other and some wait for a system tool for seconds. A slow
    // one starts first, on a thread of its own, and the others run beside it, so the run takes
    // as long as the slowest tool and not as long as all of them. The rest stay on this thread:
    // a test fixture of a reader is local to the thread that sets it.
    // Every run reads the machine again: a desktop app runs many checks in one process.
    #[cfg(any(target_os = "windows", test))]
    if os == Os::Windows {
        windows::forget();
    }
    std::thread::scope(|scope| {
        let mut slow = Vec::new();
        let mut found = Found {
            results: BTreeMap::new(),
            causes: BTreeMap::new(),
        };
        let mut checked = Vec::new();
        for (id, check) in registry(os).checks {
            let Some(control) = controls.iter().find(|control| control.id == *id) else {
                continue;
            };
            let input = CheckInput {
                control,
                device_config,
                home,
                run,
            };
            let one = move || {
                let reading = if requires_only_not_applicable(control, os) {
                    Reading::from(ControlValue::from("n/a"))
                } else {
                    std::panic::catch_unwind(|| check(&input))
                        .unwrap_or_else(|_| Reading::from(ControlValue::from("unknown")))
                };
                let passes = control
                    .required
                    .get(&os)
                    .is_some_and(|required| required.contains(&reading.value));
                if passes {
                    Reading::from(reading.value)
                } else {
                    reading
                }
            };
            if SLOW.contains(id) {
                slow.push((*id, scope.spawn(one)));
            } else {
                checked.push((*id, one));
            }
        }
        for (id, one) in checked {
            found.keep(id, one());
        }
        for (id, reading) in slow {
            found.keep(
                id,
                reading
                    .join()
                    .unwrap_or_else(|_| Reading::from(ControlValue::from("unknown"))),
            );
        }
        found
    })
}

impl Found {
    fn keep(&mut self, id: &str, reading: Reading) {
        if !reading.causes.is_empty() {
            self.causes.insert(id.to_owned(), reading.causes);
        }
        self.results.insert(id.to_owned(), reading.value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use open_pact_core::{BUILTINS, Manifest, check_supported};

    fn run_all(os: Os) -> BTreeMap<String, ControlValue> {
        let manifest =
            Manifest::parse(include_bytes!("../../../../examples/manifest.toml")).unwrap();
        let mut controls = manifest.body().controls.clone();
        for (id, _) in BUILTINS {
            if !controls.iter().any(|control| control.id == *id) {
                let mut control = controls[0].clone();
                control.id = (*id).to_string();
                controls.push(control);
            }
        }
        run(os, &controls, None, Run::Foreground, None).results
    }

    /// The values of a Windows run are read again by the next run in the same process.
    #[test]
    fn a_windows_run_reads_the_machine_again() {
        let before = windows::batch_address();
        run(Os::Windows, &[], None, Run::Foreground, None);
        assert_ne!(before, windows::batch_address());
    }

    #[test]
    fn every_builtin_has_a_check_on_every_os() {
        for os in Os::ALL {
            let ids: Vec<&str> = registry(os).checks.iter().map(|(id, _)| *id).collect();
            let builtins: Vec<&str> = BUILTINS.iter().map(|(id, _)| *id).collect();
            assert_eq!(ids, builtins, "{os}");
        }
    }

    #[test]
    fn unavailable_controls_are_not_checkable_on_their_os() {
        for (os, unavailable) in [
            (
                Os::Macos,
                &[
                    "antimalware_active_threats",
                    "antimalware_full_scan_age_days",
                    "log_oldest_record_days",
                    "process_audit",
                    "powershell_logging",
                    "log_cleared",
                ][..],
            ),
            (
                Os::Linux,
                &[
                    "sip_enabled",
                    "gatekeeper",
                    "process_audit",
                    "remote_wipe",
                    "powershell_logging",
                    "log_cleared",
                ][..],
            ),
            (
                Os::Windows,
                &["remote_wipe", "sip_enabled", "gatekeeper"][..],
            ),
        ] {
            for id in unavailable {
                assert!(!can_check(os, id), "{id} should be unavailable on {os}");
            }
            for (id, _) in registry(os).checks {
                if !unavailable.contains(id) {
                    assert!(can_check(os, id), "{id} should be checkable on {os}");
                }
            }
        }
    }

    #[test]
    fn runs_only_the_requested_checks() {
        let manifest =
            Manifest::parse(include_bytes!("../../../../examples/manifest.toml")).unwrap();
        let controls = manifest
            .body()
            .controls
            .iter()
            .filter(|control| control.id == "firewall")
            .cloned()
            .collect::<Vec<_>>();
        let ran = run(Os::Windows, &controls, None, Run::Foreground, None).results;
        assert_eq!(ran.into_keys().collect::<Vec<_>>(), ["firewall"]);
    }

    #[test]
    fn the_value_of_a_slow_check_reaches_the_run_output() {
        let manifest =
            Manifest::parse(include_bytes!("../../../../examples/manifest.toml")).unwrap();
        let mut control = manifest.body().controls[0].clone();
        control.id = "antimalware_signature_age_days".to_string();
        let ran = run(Os::Linux, &[control], None, Run::Foreground, None).results;
        assert_eq!(
            ran.into_keys().collect::<Vec<_>>(),
            ["antimalware_signature_age_days"]
        );
    }

    #[test]
    fn registry_values_match_the_pre_refactor_checks_for_every_control() {
        let manifest =
            Manifest::parse(include_bytes!("../../../../examples/manifest.toml")).unwrap();
        let controls = BUILTINS
            .iter()
            .map(|(id, _)| {
                let mut control = manifest.body().controls[0].clone();
                control.id = (*id).into();
                control
            })
            .collect::<Vec<_>>();
        for os in Os::ALL {
            let expected = legacy_registry(os)
                .iter()
                .map(|(id, check)| {
                    (
                        (*id).to_owned(),
                        std::panic::catch_unwind(*check).unwrap_or_else(|_| "unknown".into()),
                    )
                })
                .collect::<BTreeMap<_, _>>();
            assert_eq!(
                run(os, &controls, None, Run::Foreground, None).results,
                expected,
                "{os}"
            );
        }
    }

    #[test]
    fn screen_lock_at_version_two_is_a_supported_builtin_and_reports_its_own_value() {
        let demo = include_str!("../../../../examples/manifest.toml");
        let manifest = Manifest::parse(
            demo.replace("builtin:screen_lock@1", "builtin:screen_lock@2")
                .as_bytes(),
        )
        .unwrap();
        assert_eq!(check_supported(&manifest), Ok(()));
        let control = manifest.body().control("screen_lock").unwrap();
        assert_eq!(control.check, "builtin:screen_lock@2");
        // Off its own OS every check reads unknown; the value is the same for both versions there.
        for os in Os::ALL {
            let value = run(
                os,
                std::slice::from_ref(control),
                None,
                Run::Foreground,
                None,
            )
            .results;
            assert!(value.contains_key("screen_lock"), "{os}");
        }
        assert_eq!(
            check_version(
                &CheckInput {
                    control,
                    device_config: None,
                    home: None,
                    run: Run::Foreground,
                },
                "screen_lock"
            ),
            2
        );
    }

    /// A Remediator event `days` days and an hour before now, as `log show` prints its time.
    fn remediator_event(days: i64) -> String {
        let at =
            time::OffsetDateTime::now_utc() - time::Duration::days(days) - time::Duration::hours(1);
        format!(
            r#"{{"eventType":"logEvent","processImagePath":"/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/MacOS/XProtectRemediatorSnowBeagle","timestamp":"{:04}-{:02}-{:02} {:02}:{:02}:{:02}.000000+0000","eventMessage":"{{\"status_message\":\"NoThreatDetected\"}}"}}"#,
            at.year(),
            u8::from(at.month()),
            at.day(),
            at.hour(),
            at.minute(),
            at.second()
        )
    }

    #[test]
    fn antimalware_later_versions_read_on_macos_and_keep_version_one() {
        let manifest =
            Manifest::parse(include_bytes!("../../../../examples/manifest.toml")).unwrap();
        let complete = format!("{}\n{{\"count\":1,\"finished\":1}}", remediator_event(3));
        let unreadable = format!(
            "{}\nnot json\n{{\"count\":2,\"finished\":1}}",
            remediator_event(3)
        );
        for (id, expected) in [
            // XProtect keeps no inventory of current threats, so version 2 never proves a count.
            ("antimalware_active_threats", ControlValue::from("unknown")),
            ("antimalware_full_scan_age_days", ControlValue::Integer(3)),
        ] {
            let mut later = manifest.body().control(id).unwrap().clone();
            later.check = format!("builtin:{id}@2");
            later.required.remove(&Os::Macos);
            let first = manifest.body().control(id).unwrap().clone();
            // Version 2 runs the reader on the log. An `unknown` or `n/a` in place of the reader
            // cannot read the number from the fixture, and a reader that skips the parse cannot
            // read `unknown` from the unreadable one.
            let v2 = |text: &str| {
                macos_v3::with_log_fixture(text, || {
                    run(
                        Os::Macos,
                        std::slice::from_ref(&later),
                        None,
                        Run::Foreground,
                        None,
                    )
                    .results
                })
            };
            assert_eq!(v2(&complete)[id], expected, "{id}");
            assert_eq!(v2(&unreadable)[id], "unknown", "{id}");
            // Version 1 stays not applicable on macOS, whatever the log holds.
            let v1 = macos_v3::with_log_fixture(&complete, || {
                run(
                    Os::Macos,
                    std::slice::from_ref(&first),
                    None,
                    Run::Foreground,
                    None,
                )
                .results
            });
            assert_eq!(v1[id], "n/a", "{id}");
            // Off macOS both versions run the same check.
            for os in [Os::Linux, Os::Windows] {
                assert_eq!(
                    run(
                        os,
                        std::slice::from_ref(&first),
                        None,
                        Run::Foreground,
                        None
                    )
                    .results,
                    run(
                        os,
                        std::slice::from_ref(&later),
                        None,
                        Run::Foreground,
                        None
                    )
                    .results,
                    "{id} {os}"
                );
            }
        }
    }

    #[test]
    fn log_oldest_record_days_at_version_two_reads_the_unified_log_on_macos_only() {
        let manifest =
            Manifest::parse(include_bytes!("../../../../examples/manifest.toml")).unwrap();
        let id = "log_oldest_record_days";
        let first = manifest.body().control(id).unwrap().clone();
        let mut later = first.clone();
        later.check = format!("builtin:{id}@2");
        // The example manifest says `n/a` for macOS, and then nothing is read. Ask for a number.
        later.required.remove(&Os::Macos);
        let record = |days: i64| {
            let at = time::OffsetDateTime::now_utc()
                - time::Duration::days(days)
                - time::Duration::hours(1);
            format!(
                r#"{{"eventType":"logEvent","timestamp":"{:04}-{:02}-{:02} {:02}:{:02}:{:02}.000000+0000"}}"#,
                at.year(),
                u8::from(at.month()),
                at.day(),
                at.hour(),
                at.minute(),
                at.second()
            )
        };
        let text = format!(
            r#"{{"eventType":"timesyncEvent","timestamp":"2000-01-01 00:00:00.000000+0000"}}
{}
{}
{{"count":3,"finished":1}}"#,
            record(12),
            record(3)
        );
        let on_macos = |control: &Control, text: &str| {
            macos_v3::with_log_fixture(text, || {
                run(
                    Os::Macos,
                    std::slice::from_ref(control),
                    None,
                    Run::Foreground,
                    None,
                )
                .results
            })
        };
        assert_eq!(on_macos(&later, &text)[id], ControlValue::Integer(12));
        assert_eq!(on_macos(&later, "not json")[id], "unknown");
        // A signed requirement of exactly `n/a` reports `n/a` and reads nothing.
        let mut not_here = later.clone();
        not_here.required.insert(
            Os::Macos,
            open_pact_core::Accepted::Values(open_pact_core::AcceptedValues(
                ["n/a".to_string()].into(),
            )),
        );
        assert_eq!(on_macos(&not_here, &text)[id], "n/a");
        assert_eq!(on_macos(&not_here, "not json")[id], "n/a");
        let mut also_text = not_here.clone();
        also_text.required.insert(
            Os::Macos,
            open_pact_core::Accepted::Values(open_pact_core::AcceptedValues(
                ["n/a".to_string(), "unknown".to_string()].into(),
            )),
        );
        assert_eq!(on_macos(&also_text, "not json")[id], "unknown");
        // Version 1 stays not applicable on macOS, whatever the log holds.
        assert_eq!(on_macos(&first, &text)[id], "n/a");
        // Off macOS both versions run the same check.
        for os in [Os::Linux, Os::Windows] {
            assert_eq!(
                run(
                    os,
                    std::slice::from_ref(&first),
                    None,
                    Run::Foreground,
                    None
                )
                .results,
                run(
                    os,
                    std::slice::from_ref(&later),
                    None,
                    Run::Foreground,
                    None
                )
                .results,
                "{os}"
            );
        }
    }

    #[test]
    fn since_install_depends_on_the_declared_output_and_not_on_the_minimum() {
        let manifest =
            Manifest::parse(include_bytes!("../../../../examples/manifest.toml")).unwrap();
        let mut control = manifest
            .body()
            .control("log_oldest_record_days")
            .unwrap()
            .clone();
        let device_config = None;
        let declares = |control: &Control| {
            declares_since_install(&CheckInput {
                control,
                device_config,
                home: None,
                run: Run::Foreground,
            })
        };
        // The demo output lists n/a only.
        assert!(!declares(&control));
        let open_pact_core::Output::Integer(bounds) = &mut control.output else {
            panic!("the demo output is an integer range");
        };
        bounds.values.push("since_install".into());
        assert!(declares(&control));
        // The same output under other minimums, and with none, gives the same answer.
        for minimum in [1, 30, 90, 3650] {
            control.required.insert(
                Os::Windows,
                open_pact_core::Accepted::Min(open_pact_core::Minimum {
                    min: minimum,
                    values: Default::default(),
                }),
            );
            assert!(declares(&control), "{minimum}");
        }
        control.required.remove(&Os::Windows);
        assert!(declares(&control));
    }

    #[test]
    fn every_os_registers_the_same_checks() {
        let ids = |os| -> Vec<&str> { registry(os).checks.iter().map(|(id, _)| *id).collect() };
        assert_eq!(ids(Os::Macos), ids(Os::Linux));
        assert_eq!(ids(Os::Macos), ids(Os::Windows));
        assert_eq!(ids(Os::Macos).len(), BUILTINS.len());
    }

    #[test]
    #[cfg(not(windows))]
    fn windows_checks_report_unknown_off_windows_except_not_applicable_controls() {
        let all = run_all(Os::Windows);
        assert_eq!(all.len(), BUILTINS.len());
        assert_eq!(all["remote_wipe"], "n/a");
        assert_eq!(all["sip_enabled"], "n/a");
        assert_eq!(all["gatekeeper"], "n/a");
        assert!(
            all.iter()
                .filter(|(id, _)| !matches!(
                    id.as_str(),
                    "remote_wipe" | "sip_enabled" | "gatekeeper"
                ))
                .all(|(_, value)| value == "unknown")
        );
    }

    #[test]
    fn values_are_enumerated_outputs() {
        let manifest =
            Manifest::parse(include_bytes!("../../../../examples/manifest.toml")).unwrap();
        for os in Os::ALL {
            for (id, value) in run_all(os) {
                let Some(control) = manifest.body().control(&id) else {
                    continue;
                };
                assert!(
                    value == "unknown" || control.output.contains(&value),
                    "{os:?} {id} = {value}"
                );
            }
        }
    }

    #[test]
    #[ignore]
    fn print_run_all_on_this_machine() {
        let os = match std::env::consts::OS {
            "macos" => Os::Macos,
            "windows" => Os::Windows,
            _ => Os::Linux,
        };
        let started = std::time::Instant::now();
        for (id, value) in run_all(os) {
            println!("{id} = {value}");
        }
        println!("elapsed {:?}", started.elapsed());
    }

    #[test]
    fn a_cause_stays_only_for_a_value_that_the_control_does_not_accept() {
        let manifest =
            Manifest::parse(include_bytes!("../../../../examples/manifest.toml")).unwrap();
        let control = manifest.body().control("screen_lock").unwrap().clone();
        let found = |savers: &str| {
            let batch = format!("lock_policy\t0\nscreen_savers\t{savers}\n");
            windows::contract_adapter::with_values(&batch, || {
                run(
                    Os::Windows,
                    std::slice::from_ref(&control),
                    None,
                    Run::Foreground,
                    None,
                )
            })
        };
        // No saver: the value fails, so its cause is kept, apart from the value.
        let failing = found("||0|none");
        assert_eq!(failing.results["screen_lock"], "none");
        assert_eq!(failing.causes["screen_lock"], vec![Cause::SaverNone]);
        // A saver that locks in 5 minutes passes: nothing to explain.
        let passing = found("1|1|300|valid");
        assert_eq!(passing.results["screen_lock"], "le_5min");
        assert!(passing.causes.is_empty());
        // Unreadable: a value that fails, with no cause to give.
        let unknown = found("!|1|300|valid");
        assert_eq!(unknown.results["screen_lock"], "unknown");
        assert!(unknown.causes.is_empty());
    }
}

#[cfg(test)]
mod contracts;
