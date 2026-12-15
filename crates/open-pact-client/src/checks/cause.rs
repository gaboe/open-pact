//! The facts that explain a failing value. A check returns them beside its value: the facts that it
//! read and that decide the value, never a guess. They are evidence for the owner. They are not
//! signed and never leave the device: the claim, the gateway and `claims.jsonl` do not hold them.

use std::fmt;

use serde::{Deserialize, Serialize};

/// One fact that the client read and that explains a value that may fail.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Cause {
    /// The read needs an elevated token, and the run had none.
    NeedsAdmin,
    /// Windows screen lock: a machine policy locks the computer after `secs`, and it decides the
    /// value whatever the screen saver says.
    LockPolicy { secs: u64 },
    /// Windows screen lock: no screen saver is chosen.
    SaverNone,
    /// Windows screen lock: the screen saver is turned off.
    SaverOff,
    /// Windows screen lock: the screen saver does not ask for a password when it ends.
    SaverNotSecure,
    /// Windows screen lock: the screen saver waits for 0 seconds, so it never starts.
    SaverNeverStarts,
    /// Windows screen lock: the screen saver starts after `secs`.
    SaverWait { secs: u64 },
    /// Windows screen lock: the screen saver program is not on the disk.
    SaverFileMissing,
    /// The Security and System event logs keep this many days of history. The shorter one counts.
    LogDays { security: u32, system: u32 },
    /// A log was cleared on this day.
    LogCleared { at: String },
    /// Process creation auditing: the success audit is off.
    AuditProcessCreationOff,
    /// Process creation auditing: the events do not include the command line.
    AuditCommandLineOff,
    /// PowerShell: script block logging is not set at all.
    ScriptBlockLoggingNotSet,
    /// PowerShell: script block logging is turned off, for the computer or for a user.
    ScriptBlockLoggingOff { machine: bool },
    /// System updates: the last cumulative update of this Windows build was installed on this day.
    CumulativeUpdate { build: String, installed: String },
    /// System updates: the client found no cumulative update of this Windows build.
    NoCumulativeUpdate,
    /// Automatic updates: Windows updates are paused, until this day when it is known.
    UpdatesPaused { until: Option<String> },
    /// Automatic updates: a policy turns them off.
    UpdatesOffByPolicy,
    /// Automatic updates: the Windows Update agent has them turned off.
    UpdateAgentOff,
    /// Supported system: this release of Windows was supported until this day.
    ReleaseEnded {
        version: String,
        edition: String,
        ended: String,
    },
    /// Supported system: the table of this client has no row for this Windows version.
    ReleaseNotListed {
        version: String,
        build: String,
        edition: String,
    },
    /// BitLocker is not turned on for the system drive. `home`: this is Windows Home, which has
    /// Device encryption in the Settings and no BitLocker panel.
    BitLockerOff {
        #[serde(default)]
        home: bool,
    },
    /// BitLocker protection is suspended: the drive is encrypted and its key is stored in the clear.
    /// `home` as in `BitLockerOff`.
    BitLockerSuspended {
        #[serde(default)]
        home: bool,
    },
    /// BitLocker has not finished encrypting (`encrypting`) or decrypting the system drive. It
    /// works, or its work is paused: the code of the drive does not tell which.
    BitLockerConverting { encrypting: bool },
    /// Startup PIN: a protector with the TPM chip alone unlocks the drive. `has_pin`: a PIN protector
    /// exists too, and the TPM-only protector was not deleted.
    TpmOnlyProtector { has_pin: bool },
    /// Firewall: off for the domain network.
    FirewallDomainOff,
    /// Firewall: off for the private network.
    FirewallPrivateOff,
    /// Firewall: off for the public network.
    FirewallPublicOff,
    /// Microsoft Defender: real-time protection is off.
    RealtimeOff,
    /// Microsoft Defender is not the main antivirus, and runs in this mode.
    DefenderNotPrimary { mode: String },
    /// Antivirus: Security Center lists this many products, and none has its protection on.
    AntivirusOff { count: u32 },
    /// Microsoft Defender reports this many active threats.
    ActiveThreats { count: u32 },
    /// The virus definitions of Microsoft Defender are from this day.
    SignaturesFrom { date: String },
    /// The last full scan of Microsoft Defender ended on this day.
    FullScanAt { date: String },
    /// Microsoft Defender has no finished full scan on record.
    NoFullScan,
    /// Web protection: SmartScreen (Check apps and files) is off, by a policy when `policy`.
    SmartScreenOff { policy: bool },
    /// Web protection: this browser has its protection off, by a policy when `policy`. `profile` is
    /// the folder of the profile that has it off; a policy decides for every profile, so it names none.
    BrowserOff {
        browser: String,
        policy: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        profile: Option<String>,
    },
    /// Web protection: the client could not read the protection of this browser.
    BrowserUnreadable { browser: String },
    /// Automatic sign-in: the Windows setting AutoAdminLogon is on.
    AutoAdminLogon,
    /// Secure Boot is turned off in the firmware.
    SecureBootOff,
    /// Secure Boot: Windows has no Secure Boot state, as on a computer in legacy BIOS mode.
    LegacyBoot,
    /// Account type: this account is an administrator.
    AdminAccount,
    /// Uptime: the computer last started on this day.
    BootedAt { date: String },
    /// A kind that a newer client wrote. The card shows no line for it.
    #[serde(other)]
    Other,
}

/// A day as the sentences of a cause write it: `2026-10-14`. The date is the same in every language.
pub(crate) fn iso_date(day: time::Date) -> String {
    format!(
        "{:04}-{:02}-{:02}",
        day.year(),
        u8::from(day.month()),
        day.day()
    )
}

/// A time as the sentences of a cause write it: "5 min", "30 s", "5 min 5 s".
fn span(secs: u64) -> String {
    match (secs / 60, secs % 60) {
        (0, rest) => format!("{rest} s"),
        (minutes, 0) => format!("{minutes} min"),
        (minutes, rest) => format!("{minutes} min {rest} s"),
    }
}

/// The name of a browser as its owner knows it.
pub(crate) fn browser_name(kind: &str) -> &str {
    match kind {
        "chrome" => "Chrome",
        "edge" => "Edge",
        "brave" => "Brave",
        "firefox" => "Firefox",
        other => other,
    }
}

/// The English sentence of the cause. The desktop app words it in the language of the owner with
/// its library table, which fills the `{}` of a row with the time. `Other` has no sentence.
impl fmt::Display for Cause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Cause::NeedsAdmin => f.write_str(
                "Only a check that runs as an administrator can read this value. This check ran without those rights.",
            ),
            Cause::LockPolicy { secs } => write!(
                f,
                "A policy locks this computer after {}. The screen saver does not count.",
                span(*secs)
            ),
            Cause::SaverNone => f.write_str("The screen saver is (None)."),
            Cause::SaverOff => f.write_str("The screen saver is turned off."),
            Cause::SaverNotSecure => f.write_str(
                "The screen saver does not ask for a password. 'On resume, display logon screen' is off.",
            ),
            Cause::SaverNeverStarts => {
                f.write_str("The screen saver never starts. Its wait is 0.")
            }
            Cause::SaverWait { secs } => {
                write!(f, "The screen saver starts after {}.", span(*secs))
            }
            Cause::SaverFileMissing => f.write_str(
                "The screen saver program is missing, so no screen saver starts.",
            ),
            Cause::LogDays { security, system } => write!(f, "The Security log keeps {security} d of history and the System log {system} d. The shorter one counts."),
            Cause::LogCleared { at } => write!(f, "A log was cleared on {at}."),
            Cause::AuditProcessCreationOff => f.write_str("Auditing of successful process creation is off."),
            Cause::AuditCommandLineOff => f.write_str("Process creation events do not include the command line."),
            Cause::ScriptBlockLoggingNotSet => f.write_str("Script block logging is not set. The PowerShell command history (PSReadLine) is a different setting and does not count."),
            Cause::ScriptBlockLoggingOff { machine: true } => f.write_str("Script block logging is turned off for this computer."),
            Cause::ScriptBlockLoggingOff { machine: false } => f.write_str("Script block logging is turned off for a user of this computer."),
            Cause::CumulativeUpdate { build, installed } => write!(f, "The last cumulative update (build {build}) was installed on {installed}."),
            Cause::NoCumulativeUpdate => f.write_str("The client found no cumulative update of this Windows build."),
            Cause::UpdatesPaused { until: Some(until) } => write!(f, "Windows updates are paused until {until}."),
            Cause::UpdatesPaused { until: None } => f.write_str("Windows updates are paused."),
            Cause::UpdatesOffByPolicy => f.write_str("A policy turns off automatic updates."),
            Cause::UpdateAgentOff => f.write_str("The Windows Update agent has automatic updates turned off."),
            Cause::ReleaseEnded { version, edition, ended } => write!(f, "Windows version {version} ({edition}) was supported until {ended}."),
            Cause::ReleaseNotListed { version, build, edition } => write!(f, "Windows version {version} (build {build}, edition {edition}) is not in the table of this client."),
            Cause::BitLockerOff { .. } => f.write_str("BitLocker is not turned on for the system drive."),
            Cause::BitLockerSuspended { .. } => f.write_str("BitLocker protection is suspended: the system drive is encrypted, but its key is stored in the clear."),
            Cause::BitLockerConverting { encrypting: true } => f.write_str("BitLocker has not finished encrypting the system drive. It is working, or its work is paused."),
            Cause::BitLockerConverting { encrypting: false } => f.write_str("BitLocker has not finished decrypting the system drive. It is working, or its work is paused."),
            Cause::TpmOnlyProtector { has_pin: false } => f.write_str("The system drive unlocks with the TPM chip alone, with no PIN before Windows starts."),
            Cause::TpmOnlyProtector { has_pin: true } => f.write_str("A startup PIN is set, but a protector with the TPM chip alone is still there, so Windows starts without the PIN."),
            Cause::FirewallDomainOff => f.write_str("Windows Firewall is off for the domain network."),
            Cause::FirewallPrivateOff => f.write_str("Windows Firewall is off for the private network."),
            Cause::FirewallPublicOff => f.write_str("Windows Firewall is off for the public network."),
            Cause::RealtimeOff => f.write_str("Real-time protection of Microsoft Defender is off."),
            Cause::DefenderNotPrimary { mode } => write!(f, "Microsoft Defender is not the main antivirus. Its mode is {mode}."),
            Cause::AntivirusOff { count } => write!(f, "Windows Security lists antivirus products: {count}. None of them has protection turned on."),
            Cause::ActiveThreats { count } => write!(f, "Microsoft Defender reports active threats: {count}."),
            Cause::SignaturesFrom { date } => write!(f, "The virus definitions of Microsoft Defender are from {date}."),
            Cause::FullScanAt { date } => write!(f, "The last full scan of Microsoft Defender ended on {date}."),
            Cause::NoFullScan => f.write_str("Microsoft Defender has no finished full scan on record."),
            Cause::SmartScreenOff { policy: false } => f.write_str("Check apps and files (SmartScreen) is turned off."),
            Cause::SmartScreenOff { policy: true } => f.write_str("Check apps and files (SmartScreen) is turned off by a policy."),
            Cause::BrowserOff { browser, policy: false, profile: None } => write!(f, "Protection against dangerous websites is off in {}.", browser_name(browser)),
            Cause::BrowserOff { browser, policy: false, profile: Some(profile) } => write!(f, "Protection against dangerous websites is off in {} (profile folder {profile}).", browser_name(browser)),
            Cause::BrowserOff { browser, policy: true, .. } => write!(f, "Protection against dangerous websites is turned off by a policy in {}.", browser_name(browser)),
            Cause::BrowserUnreadable { browser } => write!(f, "The client could not read the protection of {}.", browser_name(browser)),
            Cause::AutoAdminLogon => f.write_str("Windows signs in automatically: the setting AutoAdminLogon is on."),
            Cause::SecureBootOff => f.write_str("Secure Boot is turned off in the firmware."),
            Cause::LegacyBoot => f.write_str("The client found no Secure Boot state. This computer probably starts in legacy BIOS mode."),
            Cause::AdminAccount => f.write_str("This account is an administrator."),
            Cause::BootedAt { date } => write!(f, "The computer last started on {date}."),
            Cause::Other => Ok(()),
        }
    }
}

impl Cause {
    /// One value of every kind, for the tests of an app that words each cause.
    #[doc(hidden)]
    pub fn examples() -> Vec<Cause> {
        vec![
            Cause::NeedsAdmin,
            Cause::LockPolicy { secs: 300 },
            Cause::SaverNone,
            Cause::SaverOff,
            Cause::SaverNotSecure,
            Cause::SaverNeverStarts,
            Cause::SaverWait { secs: 1200 },
            Cause::SaverFileMissing,
            Cause::LogDays {
                security: 31,
                system: 12,
            },
            Cause::LogCleared {
                at: "2026-10-14".into(),
            },
            Cause::AuditProcessCreationOff,
            Cause::AuditCommandLineOff,
            Cause::ScriptBlockLoggingNotSet,
            Cause::ScriptBlockLoggingOff { machine: true },
            Cause::ScriptBlockLoggingOff { machine: false },
            Cause::CumulativeUpdate {
                build: "26100".into(),
                installed: "2026-11-20".into(),
            },
            Cause::NoCumulativeUpdate,
            Cause::UpdatesPaused {
                until: Some("2027-01-03".into()),
            },
            Cause::UpdatesPaused { until: None },
            Cause::UpdatesOffByPolicy,
            Cause::UpdateAgentOff,
            Cause::ReleaseEnded {
                version: "24H2".into(),
                edition: "Professional".into(),
                ended: "2026-10-13".into(),
            },
            Cause::ReleaseNotListed {
                version: "22H2".into(),
                build: "19045".into(),
                edition: "Professional".into(),
            },
            Cause::BitLockerOff { home: false },
            Cause::BitLockerOff { home: true },
            Cause::BitLockerSuspended { home: false },
            Cause::BitLockerSuspended { home: true },
            Cause::BitLockerConverting { encrypting: true },
            Cause::BitLockerConverting { encrypting: false },
            Cause::TpmOnlyProtector { has_pin: false },
            Cause::TpmOnlyProtector { has_pin: true },
            Cause::FirewallDomainOff,
            Cause::FirewallPrivateOff,
            Cause::FirewallPublicOff,
            Cause::RealtimeOff,
            Cause::DefenderNotPrimary {
                mode: "Passive".into(),
            },
            Cause::AntivirusOff { count: 1 },
            Cause::ActiveThreats { count: 2 },
            Cause::SignaturesFrom {
                date: "2026-12-01".into(),
            },
            Cause::FullScanAt {
                date: "2026-10-01".into(),
            },
            Cause::NoFullScan,
            Cause::SmartScreenOff { policy: false },
            Cause::SmartScreenOff { policy: true },
            Cause::BrowserOff {
                browser: "chrome".into(),
                policy: false,
                profile: Some("Profile 1".into()),
            },
            Cause::BrowserOff {
                browser: "firefox".into(),
                policy: false,
                profile: None,
            },
            Cause::BrowserOff {
                browser: "firefox".into(),
                policy: true,
                profile: None,
            },
            Cause::BrowserUnreadable {
                browser: "edge".into(),
            },
            Cause::AutoAdminLogon,
            Cause::SecureBootOff,
            Cause::LegacyBoot,
            Cause::AdminAccount,
            Cause::BootedAt {
                date: "2026-11-30".into(),
            },
            Cause::Other,
        ]
    }
}

/// The command that sets the Windows machine policy for the screen lock, for an administrator
/// terminal. The app shows it and copies it; it never runs it.
pub(crate) fn lock_policy_command(secs: u64) -> String {
    format!(
        r#"reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v InactivityTimeoutSecs /t REG_DWORD /d {secs} /f"#
    )
}

/// The commands of the fixes, for an administrator terminal. A fix shows a command and copies it; no
/// app runs it. They are here and not in `hints.rs`, because a command is no sentence to translate.
pub(crate) const AUDIT_COMMAND: &str =
    r#"auditpol /set /subcategory:"{0CCE922B-69AE-11D9-BED3-505054503030}" /success:enable"#;
pub(crate) const AUDIT_LINE_COMMAND: &str = r#"reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f"#;
pub(crate) const PSLOG_COMMAND: &str = r#"reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f"#;
pub(crate) const POLICY_UPDATES_COMMAND: &str =
    r#"reg delete "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" /v NoAutoUpdate /f"#;
pub(crate) const FIREWALL_COMMAND: &str = "netsh advfirewall set allprofiles state on";
pub(crate) const SIGNATURES_COMMAND: &str = "Update-MpSignature";
pub(crate) const AUTOLOGIN_COMMANDS: &str = r#"reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AutoAdminLogon /t REG_SZ /d 0 /f
reg delete "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultPassword /f"#;
pub(crate) const SECURE_BOOT_COMMAND: &str = "shutdown /r /fw /t 0";

/// The command that sets the minimum password length that `net accounts` takes.
pub(crate) fn net_accounts_command(min: i32) -> String {
    format!("net accounts /minpwlen:{}", min.max(1))
}

/// A page of the system settings that an app can open for the owner. The list is closed: an app
/// maps each page to a launch command of its own, and runs nothing that a result or a file names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pane {
    /// The Windows screen saver settings.
    WindowsScreenSaver,
    /// Windows Update.
    WindowsUpdate,
    /// Windows Security: Virus & threat protection.
    WindowsSecurityVirus,
    /// Windows Security: Firewall & network protection.
    WindowsFirewall,
    /// Windows Security: App & browser control.
    WindowsAppBrowser,
    /// BitLocker Drive Encryption.
    BitLocker,
    /// Settings: Device encryption, the BitLocker page of Windows Home.
    DeviceEncryption,
    /// Event Viewer.
    EventViewer,
    /// Settings: Recovery, with Advanced startup.
    WindowsRecovery,
    /// Settings: Other users.
    WindowsOtherUsers,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The place of each variant. A new variant does not compile until it has one here, and
    /// `every_cause_has_one_example` fails until `examples` shows it.
    fn place(cause: &Cause) -> usize {
        match cause {
            Cause::NeedsAdmin => 0,
            Cause::LockPolicy { .. } => 1,
            Cause::SaverNone => 2,
            Cause::SaverOff => 3,
            Cause::SaverNotSecure => 4,
            Cause::SaverNeverStarts => 5,
            Cause::SaverWait { .. } => 6,
            Cause::SaverFileMissing => 7,
            Cause::LogDays { .. } => 8,
            Cause::LogCleared { .. } => 9,
            Cause::AuditProcessCreationOff => 10,
            Cause::AuditCommandLineOff => 11,
            Cause::ScriptBlockLoggingNotSet => 12,
            Cause::ScriptBlockLoggingOff { .. } => 13,
            Cause::CumulativeUpdate { .. } => 14,
            Cause::NoCumulativeUpdate => 15,
            Cause::UpdatesPaused { .. } => 16,
            Cause::UpdatesOffByPolicy => 17,
            Cause::UpdateAgentOff => 18,
            Cause::ReleaseEnded { .. } => 19,
            Cause::ReleaseNotListed { .. } => 20,
            Cause::BitLockerOff { .. } => 21,
            Cause::BitLockerSuspended { .. } => 22,
            Cause::BitLockerConverting { .. } => 23,
            Cause::TpmOnlyProtector { .. } => 24,
            Cause::FirewallDomainOff => 25,
            Cause::FirewallPrivateOff => 26,
            Cause::FirewallPublicOff => 27,
            Cause::RealtimeOff => 28,
            Cause::DefenderNotPrimary { .. } => 29,
            Cause::AntivirusOff { .. } => 30,
            Cause::ActiveThreats { .. } => 31,
            Cause::SignaturesFrom { .. } => 32,
            Cause::FullScanAt { .. } => 33,
            Cause::NoFullScan => 34,
            Cause::SmartScreenOff { .. } => 35,
            Cause::BrowserOff { .. } => 36,
            Cause::BrowserUnreadable { .. } => 37,
            Cause::AutoAdminLogon => 38,
            Cause::SecureBootOff => 39,
            Cause::LegacyBoot => 40,
            Cause::AdminAccount => 41,
            Cause::BootedAt { .. } => 42,
            Cause::Other => 43,
        }
    }

    #[test]
    fn every_cause_has_one_example() {
        let mut places: Vec<usize> = Cause::examples().iter().map(place).collect();
        // A cause with a flag has one example for each state of it.
        places.dedup();
        assert_eq!(places, (0..places.len()).collect::<Vec<_>>());
        // The last place is the highest that `place` names.
        assert_eq!(places.len(), 44);
    }

    #[test]
    fn a_cause_reads_back_from_its_json() {
        for cause in Cause::examples() {
            let json = serde_json::to_string(&cause).unwrap();
            assert_eq!(
                serde_json::from_str::<Cause>(&json).unwrap(),
                cause,
                "{json}"
            );
        }
    }

    #[test]
    fn every_kind_is_listed_in_the_documents_of_the_client() {
        let document = include_str!("../../../../docs/client.md");
        for cause in Cause::examples() {
            let json = serde_json::to_value(&cause).unwrap();
            let kind = json["kind"].as_str().unwrap();
            if cause != Cause::Other {
                assert!(document.contains(&format!("`{kind}`")), "{kind}");
            }
        }
    }

    #[test]
    fn a_kind_that_a_newer_client_wrote_reads_as_other() {
        let cause: Cause =
            serde_json::from_str(r#"{"kind":"saver_on_the_moon","secs":3}"#).unwrap();
        assert_eq!(cause, Cause::Other);
    }

    #[test]
    fn a_time_reads_in_minutes_and_seconds() {
        assert_eq!(span(0), "0 s");
        assert_eq!(span(30), "30 s");
        assert_eq!(span(300), "5 min");
        assert_eq!(span(305), "5 min 5 s");
    }

    #[test]
    fn every_cause_but_other_has_a_sentence() {
        for cause in Cause::examples() {
            assert_eq!(
                cause.to_string().is_empty(),
                cause == Cause::Other,
                "{cause:?}"
            );
        }
    }
}
