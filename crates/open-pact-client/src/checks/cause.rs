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
    /// Linux screen lock: the automatic lock is off in `desktop`.
    LockOff { desktop: String },
    /// Linux screen lock: the screen locks `secs` after the last input.
    LockAfter { secs: u64 },
    /// GNOME screen lock: the lock is on, and the screen never goes idle (Blank Screen is Never),
    /// so the lock never starts.
    ScreenNeverIdle,
    /// Linux screen lock: the desktop is one that the client does not read.
    DesktopNotChecked { desktop: String },
    /// Linux screen lock: the session names no desktop, so the client cannot tell which lock to read.
    DesktopNotNamed,
    /// Linux disk encryption: these local devices hold data with no encryption layer above them.
    UnencryptedDevices { names: String },
    /// Linux firewall: firewalld and ufw both report that they are not running.
    FirewallOff,
    /// Linux firewall: neither firewalld nor ufw reports a state.
    FirewallNotRead,
    /// Linux Secure Boot: it is turned off in the firmware.
    SecureBootOff,
    /// Linux antimalware: the ClamAV service is not running.
    ClamavInactive,
    /// Linux auto login: a display manager logs a user in without a password.
    AutoLoginOn,
    /// Linux: the release no longer receives security updates. `release` names it, for example
    /// "Ubuntu 22.04".
    DistroEnded { release: String },
    /// Linux: the client has no support-end table for the distribution `id`.
    DistroNotChecked { id: String },
    /// Linux boot unlock: a device with the root or swap has no LUKS layer, so no passphrase is asked.
    NoLuks,
    /// Linux boot unlock: only a hardware key opens the root volume at boot. `source` names it.
    HardwareKeyOnly { source: String },
    /// Linux boot unlock: the kernel command line names a LUKS device, so the unlock is not read.
    LuksInKernelCmdline,
    /// Linux boot unlock: crypttab tries an empty passphrase at boot, so the unlock is not read.
    TryEmptyPassword,
    /// Linux updates: the automatic update unit `unit` is not turned on.
    UpdateTimerOff { unit: String },
    /// Linux updates: the unit `unit` downloads updates and does not install them.
    UpdatesDownloadOnly { unit: String },
    /// Linux antivirus: ClamAV has no virus database.
    ClamavNoDatabase,
    /// Linux antivirus: the newest ClamAV virus database is from `date` (YYYY-MM-DD).
    ClamavDatabaseFrom { date: String },
    /// A browser has Safe Browsing turned off in `profile`. `policy` is true when a policy file sets it.
    BrowserOff {
        browser: String,
        profile: String,
        policy: bool,
    },
    /// The client cannot read the Safe Browsing setting of `browser`.
    BrowserUnreadable { browser: String },
    /// A browser that the client does not read. `browser` names its packaging: "Flatpak" or "Snap".
    SandboxedBrowser { browser: String },
    /// The client finds no browser in the places it reads.
    NoBrowser,
    /// The oldest journal entry that this account can read is from `date` (YYYY-MM-DD).
    JournalOldest { date: String },
    /// The account that works at this computer is in an administrator group.
    AdminAccount,
    /// The computer was last started on `date` (YYYY-MM-DD).
    BootedAt { date: String },
    /// Linux patch age: the package manager lists security updates that are not installed.
    SecurityUpdatesPending,
    /// Linux patch age: the last whole-system upgrade in the package history is from `date`
    /// (YYYY-MM-DD).
    LastUpgradeAt { date: String },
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
                "The screen saver program is missing, so no screen saver starts.",
            ),
            Cause::LockOff { desktop } => write!(
                f,
                "The automatic screen lock is turned off in {desktop}."
            ),
            Cause::LockAfter { secs } => {
                write!(f, "The screen locks {} after the last input.", span(*secs))
            }
            Cause::ScreenNeverIdle => f.write_str(
                "The screen never goes idle, because Blank Screen is set to Never. The automatic lock never starts.",
            ),
            Cause::DesktopNotChecked { desktop } => write!(
                f,
                "The client does not read the screen lock of {desktop}. It reads GNOME and KDE only."
            ),
            Cause::DesktopNotNamed => f.write_str(
                "The session names no desktop, so the client cannot tell which screen lock to read. It reads GNOME and KDE only.",
            ),
            Cause::UnencryptedDevices { names } => write!(
                f,
                "These devices hold data and have no encryption layer: {names}."
            ),
            Cause::FirewallOff => f.write_str("The firewall reports that it is not running."),
            Cause::FirewallNotRead => f.write_str("Neither firewalld nor ufw reports a state."),
            Cause::SecureBootOff => f.write_str("Secure Boot is turned off in the firmware."),
            Cause::ClamavInactive => f.write_str("The ClamAV service is not running."),
            Cause::AutoLoginOn => {
                f.write_str("A display manager logs a user in without a password.")
            }
            Cause::DistroEnded { release } => {
                write!(f, "{release} no longer receives security updates.")
            }
            Cause::DistroNotChecked { id } => {
                write!(f, "The client does not check the support end of {id}.")
            }
            Cause::NoLuks => f.write_str(
                "A device with the root or swap has no LUKS encryption, so no passphrase is asked at boot.",
            ),
            Cause::HardwareKeyOnly { source } => write!(
                f,
                "Only a {source} key unlocks the root volume at boot, so no passphrase is asked."
            ),
            Cause::LuksInKernelCmdline => f.write_str(
                "The kernel command line names a LUKS device, so the client cannot read how it unlocks.",
            ),
            Cause::TryEmptyPassword => f.write_str(
                "The crypttab entry tries an empty passphrase at boot, so the client cannot read how it unlocks.",
            ),
            Cause::UpdateTimerOff { unit } => {
                write!(f, "The automatic update timer {unit} is not turned on.")
            }
            Cause::UpdatesDownloadOnly { unit } => {
                write!(f, "{unit} downloads updates but does not install them.")
            }
            Cause::ClamavNoDatabase => {
                f.write_str("ClamAV has no virus database on this computer.")
            }
            Cause::ClamavDatabaseFrom { date } => {
                write!(f, "The ClamAV virus database is from {date}.")
            }
            Cause::BrowserOff {
                browser,
                profile,
                policy: true,
            } => write!(
                f,
                "A policy turns Safe Browsing off in {browser}, profile {profile}."
            ),
            Cause::BrowserOff {
                browser,
                profile,
                policy: false,
            } => write!(
                f,
                "Safe Browsing is turned off in {browser}, profile {profile}."
            ),
            Cause::BrowserUnreadable { browser } => write!(
                f,
                "The client cannot read the Safe Browsing setting of {browser}."
            ),
            Cause::SandboxedBrowser { browser } => write!(
                f,
                "A browser installed as a {browser} app is not read by the client."
            ),
            Cause::NoBrowser => {
                f.write_str("The client finds no browser in the places it reads.")
            }
            Cause::JournalOldest { date } => write!(
                f,
                "The oldest journal entry that this account can read is from {date}."
            ),
            Cause::AdminAccount => f.write_str(
                "The account that works at this computer is in an administrator group.",
            ),
            Cause::BootedAt { date } => {
                write!(f, "The computer was last started on {date}.")
            }
            Cause::SecurityUpdatesPending => f.write_str(
                "The package manager lists security updates that are not installed.",
            ),
            Cause::LastUpgradeAt { date } => {
                write!(f, "The last full upgrade in the package history is from {date}.")
            }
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
            Cause::LockOff {
                desktop: "GNOME".into(),
            },
            Cause::LockAfter { secs: 1200 },
            Cause::ScreenNeverIdle,
            Cause::DesktopNotChecked {
                desktop: "XFCE".into(),
            },
            Cause::DesktopNotNamed,
            Cause::UnencryptedDevices {
                names: "sda3 (swap), sdb1 (/home)".into(),
            },
            Cause::FirewallOff,
            Cause::FirewallNotRead,
            Cause::SecureBootOff,
            Cause::ClamavInactive,
            Cause::AutoLoginOn,
            Cause::DistroEnded {
                release: "Ubuntu 22.04".into(),
            },
            Cause::DistroNotChecked {
                id: "debian".into(),
            },
            Cause::NoLuks,
            Cause::HardwareKeyOnly {
                source: "TPM2".into(),
            },
            Cause::HardwareKeyOnly {
                source: "FIDO2".into(),
            },
            Cause::HardwareKeyOnly {
                source: "Clevis".into(),
            },
            Cause::LuksInKernelCmdline,
            Cause::TryEmptyPassword,
            Cause::UpdateTimerOff {
                unit: "apt-daily-upgrade.timer".into(),
            },
            Cause::UpdatesDownloadOnly {
                unit: "dnf-automatic-install.timer".into(),
            },
            Cause::UpdatesDownloadOnly {
                unit: "dnf5-automatic.timer".into(),
            },
            Cause::ClamavNoDatabase,
            Cause::ClamavDatabaseFrom {
                date: "2026-12-01".into(),
            },
            Cause::BrowserOff {
                browser: "Google Chrome".into(),
                profile: "Default".into(),
                policy: false,
            },
            Cause::BrowserOff {
                browser: "Google Chrome".into(),
                profile: "Default".into(),
                policy: true,
            },
            Cause::BrowserUnreadable {
                browser: "Chromium".into(),
            },
            Cause::SandboxedBrowser {
                browser: "Flatpak".into(),
            },
            Cause::NoBrowser,
            Cause::JournalOldest {
                date: "2026-11-01".into(),
            },
            Cause::AdminAccount,
            Cause::BootedAt {
                date: "2026-12-01".into(),
            },
            Cause::SecurityUpdatesPending,
            Cause::LastUpgradeAt {
                date: "2026-11-20".into(),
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

/// The command that replaces the TPM2 or FIDO2 key of a LUKS device with one that asks for a PIN,
/// for an administrator terminal. The app shows and copies it; it never runs it. `None` for a
/// key that the command cannot replace.
pub(crate) fn cryptenroll_command(source: &str) -> Option<&'static str> {
    match source {
        "TPM2" => Some(
            "sudo systemd-cryptenroll --wipe-slot=tpm2 --tpm2-device=auto --tpm2-with-pin=yes <device>",
        ),
        "FIDO2" => Some(
            "sudo systemd-cryptenroll --wipe-slot=fido2 --fido2-device=auto --fido2-with-pin=yes <device>",
        ),
        _ => None,
    }
}

/// A page of the system settings that an app can open for the owner. The list is closed: an app
/// maps each page to a launch command of its own, and runs nothing that a result or a file names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pane {
    /// The Windows screen saver settings.
    WindowsScreenSaver,
    /// The GNOME Screen Lock page of the Privacy settings.
    GnomeScreenLock,
    /// The KDE screen locking page.
    KdeScreenLocking,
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
            Cause::LockOff { .. } => 8,
            Cause::LockAfter { .. } => 9,
            Cause::ScreenNeverIdle => 10,
            Cause::DesktopNotChecked { .. } => 11,
            Cause::DesktopNotNamed => 12,
            Cause::UnencryptedDevices { .. } => 13,
            Cause::FirewallOff => 14,
            Cause::FirewallNotRead => 15,
            Cause::SecureBootOff => 16,
            Cause::ClamavInactive => 17,
            Cause::AutoLoginOn => 18,
            Cause::DistroEnded { .. } => 19,
            Cause::DistroNotChecked { .. } => 20,
            Cause::NoLuks => 21,
            Cause::HardwareKeyOnly { .. } => 22,
            Cause::LuksInKernelCmdline => 23,
            Cause::TryEmptyPassword => 24,
            Cause::UpdateTimerOff { .. } => 25,
            Cause::UpdatesDownloadOnly { .. } => 26,
            Cause::ClamavNoDatabase => 27,
            Cause::ClamavDatabaseFrom { .. } => 28,
            Cause::BrowserOff { .. } => 29,
            Cause::BrowserUnreadable { .. } => 30,
            Cause::SandboxedBrowser { .. } => 31,
            Cause::NoBrowser => 32,
            Cause::JournalOldest { .. } => 33,
            Cause::AdminAccount => 34,
            Cause::BootedAt { .. } => 35,
            Cause::SecurityUpdatesPending => 36,
            Cause::LastUpgradeAt { .. } => 37,
            Cause::Other => 38,
        }
    }

    /// The number of variants, `Other` included.
    const VARIANTS: usize = 39;

    #[test]
    fn every_cause_has_one_example() {
        let places: std::collections::BTreeSet<usize> =
            Cause::examples().iter().map(place).collect();
        assert_eq!(places, (0..VARIANTS).collect());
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

    /// A sentence that the app words in Czech holds no English label of its own: a name, a path or a
    /// number is data, and a placeholder such as "(not set)" is not.
    #[test]
    fn no_sentence_holds_an_english_label_of_its_own() {
        for cause in Cause::examples() {
            let sentence = cause.to_string();
            for label in ["(not set)", "not mounted"] {
                assert!(!sentence.contains(label), "{sentence}");
            }
        }
        assert!(Cause::DesktopNotNamed.to_string().contains("no desktop"));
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
