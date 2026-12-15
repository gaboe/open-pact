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
    /// Linux screen lock: the desktop is one that the client does not read.
    DesktopNotChecked { desktop: String },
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
            Cause::DesktopNotChecked { desktop } => write!(
                f,
                "The client does not read the screen lock of {desktop}. It reads GNOME and KDE only."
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
            Cause::DesktopNotChecked {
                desktop: "XFCE".into(),
            },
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

/// The command that starts ClamAV's service, for an administrator terminal. The app shows it and
/// copies it; it never runs it.
pub(crate) fn clamav_enable_command() -> &'static str {
    "sudo systemctl enable --now clamav-daemon"
}

/// A page of the system settings that an app can open for the owner. The list is closed: an app
/// maps each page to a launch command of its own, and runs nothing that a result or a file names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pane {
    /// The Windows screen saver settings.
    WindowsScreenSaver,
    /// The GNOME privacy page, which holds the automatic screen lock.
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
            Cause::DesktopNotChecked { .. } => 10,
            Cause::UnencryptedDevices { .. } => 11,
            Cause::FirewallOff => 12,
            Cause::FirewallNotRead => 13,
            Cause::SecureBootOff => 14,
            Cause::ClamavInactive => 15,
            Cause::AutoLoginOn => 16,
            Cause::DistroEnded { .. } => 17,
            Cause::DistroNotChecked { .. } => 18,
            Cause::Other => 19,
        }
    }

    #[test]
    fn every_cause_has_one_example() {
        let places: Vec<usize> = Cause::examples().iter().map(place).collect();
        assert_eq!(places, (0..places.len()).collect::<Vec<_>>());
        // The last place is the highest that `place` names.
        assert_eq!(places.len(), 20);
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
