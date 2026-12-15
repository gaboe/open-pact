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
    /// Windows screen lock: Windows cannot open the screen saver program (it is not on the disk, or
    /// the check cannot reach it).
    SaverFileMissing,
    /// Windows screen lock: a policy sets the screen saver setting that decides, so the Screen
    /// saver dialog of the user does not change it.
    SaverByPolicy,
    /// macOS disk encryption: FileVault is off. It does not say that the disk is unencrypted: an
    /// Apple silicon Mac keeps its internal volume encrypted, and FileVault changes who holds the key.
    FileVaultOff,
    /// macOS: the application firewall is turned off.
    FirewallOff,
    /// macOS: System Integrity Protection is turned off.
    SipOff,
    /// macOS: Gatekeeper assessments are turned off, so apps open without a check.
    GatekeeperOff,
    /// macOS: the automatic update switch "Check for updates" is off.
    MacUpdateCheckOff,
    /// macOS: the automatic update switch "Install system data files and security updates" is off.
    /// The check reads two keys of it, and both belong to this one switch.
    MacUpdateSystemFilesOff,
    /// macOS: this Mac runs a release that is no longer supported. `version` is what it reports.
    MacVersion { version: String },
    /// macOS: automatic login is on for the account `user`.
    AutoLoginUser { user: String },
    /// macOS: the XProtect files of the built-in antivirus are not on this Mac.
    XProtectMissing,
    /// macOS: XProtect, the built-in antivirus, is turned off.
    XProtectDisabled,
    /// macOS: Find My Mac is off, so Activation Lock does not hold.
    ActivationLockOff,
    /// The account that the check reads is an administrator account.
    AdminAccount,
    /// macOS: System Integrity Protection is on, but the protection `protection` of its configuration is off.
    SipPartlyOff { protection: String },
    /// macOS: the XProtect scan service is not registered, or its last run did not succeed.
    XProtectUnhealthy,
    /// macOS: the oldest unified log record is from `date`.
    LogOldest { date: String },
    /// macOS: the Mac has not restarted since `date`.
    BootedAt { date: String },
    /// macOS: the newest macOS release in the install history is `name`, installed on `date`.
    MacUpdateAt { name: String, date: String },
    /// macOS: the install history holds no macOS release.
    NoMacUpdateEntry,
    /// macOS: the XProtect data that is installed is `version`, installed on `date`.
    XProtectFrom { version: String, date: String },
    /// macOS: Software Update offers the XProtect update `label`, and it is not installed.
    XProtectPending { label: String },
    /// macOS: the last XProtect scan that ran to its end ran on `date`.
    ScanAt { date: String },
    /// macOS: the unified log holds no XProtect scan that ran to its end in the last 7 days.
    NoScanInLog,
    /// macOS: Safe Browsing is turned off in the browser `browser`, by the settings of the user.
    BrowserOff { browser: String },
    /// macOS: a company policy that the user cannot change turns Safe Browsing off in `browser`.
    BrowserPolicyOff { browser: String },
    /// macOS: the settings of the browser `browser` cannot be read.
    BrowserUnreadable { browser: String },
    /// macOS: the scheduled run does not read the profile of a browser that no policy decides. The
    /// value is the last one that the app measured, or unknown, and only a check that the owner
    /// starts in the app names the browser.
    NeedsForegroundCheck,
    /// A kind that a newer client wrote. The card shows no line for it.
    #[serde(other)]
    Other,
}

/// A time as the sentences of a cause write it: "5 min", "30 s", "5 min 5 s".
fn span(secs: u64) -> String {
    match (secs / 60, secs % 60) {
        (0, rest) => format!("{rest} s"),
        (minutes, 0) => format!("{minutes} min"),
        (minutes, rest) => format!("{minutes} min {rest} s"),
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
                "Windows cannot open the screen saver program, so no screen saver starts.",
            ),
            Cause::SaverByPolicy => f.write_str(
                "A policy sets this screen saver setting, so the Screen saver dialog does not change it.",
            ),
            Cause::FileVaultOff => f.write_str("FileVault is off."),
            Cause::FirewallOff => f.write_str("The firewall is turned off."),
            Cause::SipOff => f.write_str("System Integrity Protection is turned off."),
            Cause::GatekeeperOff => {
                f.write_str("Gatekeeper is turned off, so apps are not checked before they open.")
            }
            Cause::MacUpdateCheckOff => {
                f.write_str("The automatic update switch 'Check for updates' is turned off.")
            }
            Cause::MacUpdateSystemFilesOff => f.write_str(
                "The automatic update switch 'Install system data files and security updates' is turned off.",
            ),
            Cause::MacVersion { version } => write!(
                f,
                "This Mac runs macOS {version}. That version is no longer supported."
            ),
            Cause::AutoLoginUser { user } => {
                write!(f, "Automatic login is on for the account {user}.")
            }
            Cause::XProtectMissing => f.write_str("The XProtect antivirus files are missing."),
            Cause::XProtectDisabled => {
                f.write_str("XProtect, the built-in antivirus, is turned off.")
            }
            Cause::ActivationLockOff => {
                f.write_str("Find My Mac is turned off, so Activation Lock does not hold.")
            }
            Cause::AdminAccount => f.write_str("This account is an administrator."),
            Cause::SipPartlyOff { protection } => write!(
                f,
                "System Integrity Protection is on, but the protection {protection} is turned off."
            ),
            Cause::XProtectUnhealthy => f.write_str(
                "The XProtect scan service is not registered or did not run normally.",
            ),
            Cause::LogOldest { date } => write!(f, "The oldest unified log record is from {date}."),
            Cause::BootedAt { date } => write!(f, "This Mac has not restarted since {date}."),
            Cause::MacUpdateAt { name, date } => write!(
                f,
                "The last macOS update in the install history is {name}, from {date}."
            ),
            Cause::NoMacUpdateEntry => f.write_str("The install history holds no macOS update."),
            Cause::XProtectFrom { version, date } => write!(
                f,
                "The installed XProtect data is version {version}, from {date}."
            ),
            Cause::XProtectPending { label } => write!(
                f,
                "Software Update has an XProtect update that is not installed: {label}."
            ),
            Cause::ScanAt { date } => write!(f, "The last XProtect scan ran on {date}."),
            Cause::NoScanInLog => f.write_str(
                "The unified log holds no XProtect scan that ran to its end in the last 7 days.",
            ),
            Cause::BrowserOff { browser } => {
                write!(f, "Safe Browsing is turned off in {browser}.")
            }
            Cause::BrowserPolicyOff { browser } => write!(
                f,
                "A company policy turns Safe Browsing off in {browser}. The settings of the browser do not change it."
            ),
            Cause::BrowserUnreadable { browser } => {
                write!(f, "The settings of {browser} cannot be read.")
            }
            Cause::NeedsForegroundCheck => f.write_str(
                "The scheduled check does not read the browser settings of your profile. Only a check that you start in this app names the browser.",
            ),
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
            Cause::SaverByPolicy,
            Cause::FileVaultOff,
            Cause::FirewallOff,
            Cause::SipOff,
            Cause::GatekeeperOff,
            Cause::MacUpdateCheckOff,
            Cause::MacUpdateSystemFilesOff,
            Cause::MacVersion {
                version: "13.7".to_owned(),
            },
            Cause::AutoLoginUser {
                user: "alice".to_owned(),
            },
            Cause::XProtectMissing,
            Cause::XProtectDisabled,
            Cause::ActivationLockOff,
            Cause::AdminAccount,
            Cause::SipPartlyOff {
                protection: "Kext Signing".to_owned(),
            },
            Cause::XProtectUnhealthy,
            Cause::LogOldest {
                date: "2026-01-05".to_owned(),
            },
            Cause::BootedAt {
                date: "2026-12-01".to_owned(),
            },
            Cause::MacUpdateAt {
                name: "macOS Sequoia 15.6".to_owned(),
                date: "2026-09-14".to_owned(),
            },
            Cause::NoMacUpdateEntry,
            Cause::XProtectFrom {
                version: "5378".to_owned(),
                date: "2026-10-02".to_owned(),
            },
            Cause::XProtectPending {
                label: "XProtectPlistConfigData_10_15-5400".to_owned(),
            },
            Cause::ScanAt {
                date: "2026-12-10".to_owned(),
            },
            Cause::NoScanInLog,
            Cause::BrowserOff {
                browser: "Google Chrome".to_owned(),
            },
            Cause::BrowserPolicyOff {
                browser: "Firefox".to_owned(),
            },
            Cause::BrowserUnreadable {
                browser: "Firefox".to_owned(),
            },
            Cause::NeedsForegroundCheck,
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

/// The command that turns Gatekeeper back on, for a terminal. The app shows and copies it; it never runs it.
pub(crate) const GATEKEEPER_COMMAND: &str = "sudo spctl --global-enable";

/// The command that turns System Integrity Protection back on, for the Terminal of Recovery.
pub(crate) const SIP_COMMAND: &str = "csrutil enable";

/// A page of the system settings that an app can open for the owner. The list is closed: an app
/// maps each page to a launch command of its own, and runs nothing that a result or a file names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pane {
    /// The Windows screen saver settings.
    WindowsScreenSaver,
    /// The macOS FileVault page of Privacy & Security.
    MacFileVault,
    /// The macOS firewall page of Network.
    MacFirewall,
    /// The macOS Software Update page.
    MacSoftwareUpdate,
    /// The macOS login options page, where automatic login is set.
    MacUsers,
    /// The macOS Lock Screen page, where the password delay and the display sleep are set.
    MacLockScreen,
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
            Cause::SaverByPolicy => 8,
            Cause::FileVaultOff => 9,
            Cause::FirewallOff => 10,
            Cause::SipOff => 11,
            Cause::GatekeeperOff => 12,
            Cause::MacUpdateCheckOff => 13,
            Cause::MacUpdateSystemFilesOff => 14,
            Cause::MacVersion { .. } => 15,
            Cause::AutoLoginUser { .. } => 16,
            Cause::XProtectMissing => 17,
            Cause::XProtectDisabled => 18,
            Cause::ActivationLockOff => 19,
            Cause::AdminAccount => 20,
            Cause::SipPartlyOff { .. } => 21,
            Cause::XProtectUnhealthy => 22,
            Cause::LogOldest { .. } => 23,
            Cause::BootedAt { .. } => 24,
            Cause::MacUpdateAt { .. } => 25,
            Cause::NoMacUpdateEntry => 26,
            Cause::XProtectFrom { .. } => 27,
            Cause::XProtectPending { .. } => 28,
            Cause::ScanAt { .. } => 29,
            Cause::NoScanInLog => 30,
            Cause::BrowserOff { .. } => 31,
            Cause::BrowserPolicyOff { .. } => 32,
            Cause::BrowserUnreadable { .. } => 33,
            Cause::NeedsForegroundCheck => 34,
            Cause::Other => 35,
        }
    }

    #[test]
    fn every_cause_has_one_example() {
        let places: Vec<usize> = Cause::examples().iter().map(place).collect();
        assert_eq!(places, (0..places.len()).collect::<Vec<_>>());
        // The last place is the highest that `place` names.
        assert_eq!(places.len(), 36);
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
