use std::borrow::Cow;

use open_pact_core::{Accepted, Os};

use super::cause::{Cause, GATEKEEPER_COMMAND, Pane, SIP_COMMAND, lock_policy_command};

const COMPLIANT: &[(&str, &[&str])] = &[
    ("os_auto_updates", &["on"]),
    ("antimalware_realtime", &["on"]),
    ("antimalware_active_threats", &["0", "n/a"]),
    ("disk_encryption", &["full"]),
    ("firewall", &["on"]),
    ("sip_enabled", &["on", "n/a"]),
    ("gatekeeper", &["on", "n/a"]),
    ("screen_lock", &["le_5min"]),
    ("os_supported", &["yes"]),
    ("os_patch_age_days", &[]),
    ("uptime_days", &[]),
    ("password_set", &["yes"]),
    ("auto_login", &["off"]),
    ("secure_boot", &["on"]),
    ("antimalware_active", &["yes"]),
    ("preboot_auth", &["user_secret"]),
    ("antimalware_signature_age_days", &[]),
    ("antimalware_full_scan_age_days", &["n/a"]),
    ("web_protection", &["on", "n/a"]),
    ("log_oldest_record_days", &["n/a", "since_install"]),
    ("process_audit", &["on", "n/a"]),
    ("remote_wipe", &["on", "n/a"]),
    ("powershell_logging", &["on", "n/a"]),
    ("log_cleared", &["null", "n/a"]),
    ("password_min_length", &[]),
];

/// The one text for a macOS control that this client never measures: the result stays unknown.
const MAC_UNMEASURED_TEXT: &str = "This client cannot measure this on a Mac. Tell IT; running the check again does not change the result.";

/// What an owner does to fix a value that fails: the steps in English, which an app words in its
/// language, and what the app can add to them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fix {
    /// The steps, in English. An app translates them with its library table.
    pub steps: Cow<'static, str>,
    /// A settings page that the app can open. The app maps it to a launch command of its own.
    pub pane: Option<Pane>,
    /// A command to copy into an administrator terminal. An app shows and copies it, and never
    /// runs it.
    pub command: Option<Cow<'static, str>>,
}

impl From<Cow<'static, str>> for Fix {
    fn from(steps: Cow<'static, str>) -> Self {
        Fix {
            steps,
            pane: None,
            command: None,
        }
    }
}

/// The steps for the control whose rule is `rule` (`builtin:<id>@2`), without the causes. The rule
/// version sets what the value measures, so a version-2 text never reaches a version-1 item.
/// `required` is the requirement of the manifest for the control, when the caller has it.
pub fn fix_hint_for_rule_requiring(
    rule: &str,
    check: &str,
    value: &str,
    os: Os,
    required: Option<&Accepted>,
) -> Option<Cow<'static, str>> {
    fix_for_rule(rule, check, value, os, required, &[]).map(|fix| fix.steps)
}

/// The fix for the control whose rule is `rule`, with the `causes` that the check found for `value`.
/// The first cause that has a step of its own decides; without one, the text of the value decides.
pub fn fix_for_rule(
    rule: &str,
    check: &str,
    value: &str,
    os: Os,
    required: Option<&Accepted>,
    causes: &[Cause],
) -> Option<Fix> {
    let version = if rule == format!("builtin:{check}@2") {
        2
    } else {
        1
    };
    if !failing_on(check, value, os) {
        return None;
    }
    causes
        .iter()
        .find_map(|cause| cause_fix(check, os, required, cause))
        .or_else(|| fix_hint_version(check, value, os, version, required).map(Fix::from))
}

/// The steps of a cause, when the cause has steps of its own.
fn cause_fix(check: &str, os: Os, required: Option<&Accepted>, cause: &Cause) -> Option<Fix> {
    match (check, os, cause) {
        (_, Os::Windows, Cause::NeedsAdmin) => Some(Cow::Borrowed(NEEDS_ADMIN_STEPS).into()),
        ("screen_lock", Os::Windows, Cause::LockPolicy { .. }) => {
            let limit = lock_limit_minutes(required);
            Some(Fix {
                steps: match limit {
                    Some(minutes) => Cow::Owned(format!(
                        "A policy locks this computer, so the screen saver does not count. Ask IT to set the policy to {minutes} min or less, or set it as an administrator with the command below."
                    )),
                    None => Cow::Borrowed(
                        "A policy locks this computer, so the screen saver does not count. Ask IT to shorten the time that the policy allows.",
                    ),
                },
                pane: None,
                command: limit
                    .map(|minutes| Cow::Owned(lock_policy_command(u64::from(minutes) * 60))),
            })
        }
        ("screen_lock", Os::Windows, Cause::SaverByPolicy) => Some(Fix {
            steps: match lock_limit_minutes(required) {
                Some(minutes) => Cow::Owned(format!(
                    "A policy sets this screen saver setting, so the Screen saver dialog does not change it. Ask IT to change the policy: a screen saver other than (None), a Wait of {minutes} min or less, and 'On resume, display logon screen' turned on."
                )),
                None => Cow::Borrowed(
                    "A policy sets this screen saver setting, so the Screen saver dialog does not change it. Ask IT to change the policy so that the screen locks after the longest time that IT allows, or less.",
                ),
            },
            pane: None,
            command: None,
        }),
        (
            "screen_lock",
            Os::Windows,
            Cause::SaverNone
            | Cause::SaverOff
            | Cause::SaverNotSecure
            | Cause::SaverNeverStarts
            | Cause::SaverWait { .. }
            | Cause::SaverFileMissing,
        ) => Some(Fix {
            steps: windows_saver_steps(required),
            pane: Some(Pane::WindowsScreenSaver),
            command: None,
        }),
        ("disk_encryption" | "preboot_auth", Os::Macos, Cause::FileVaultOff) => Some(Fix {
            steps: Cow::Borrowed(
                "Turn on FileVault: System Settings > Privacy & Security > FileVault > Turn On.",
            ),
            pane: Some(Pane::MacFileVault),
            command: None,
        }),
        ("firewall", Os::Macos, Cause::FirewallOff) => Some(Fix {
            steps: Cow::Borrowed("Turn on the firewall: System Settings > Network > Firewall > Turn On."),
            pane: Some(Pane::MacFirewall),
            command: None,
        }),
        ("sip_enabled", Os::Macos, Cause::SipOff | Cause::SipPartlyOff { .. }) => Some(Fix {
            steps: Cow::Borrowed(
                "Turn System Integrity Protection back on: start in Recovery, open Terminal and run 'csrutil enable', then restart.",
            ),
            pane: None,
            command: Some(Cow::Borrowed(SIP_COMMAND)),
        }),
        ("gatekeeper", Os::Macos, Cause::GatekeeperOff) => Some(Fix {
            steps: Cow::Borrowed(
                "Turn Gatekeeper back on: run 'sudo spctl --global-enable' in Terminal.",
            ),
            pane: None,
            command: Some(Cow::Borrowed(GATEKEEPER_COMMAND)),
        }),
        ("os_auto_updates", Os::Macos, Cause::MacUpdateCheckOff) => Some(Fix {
            steps: Cow::Borrowed(
                "Turn on 'Check for updates': System Settings > General > Software Update > Automatic Updates (i).",
            ),
            pane: Some(Pane::MacSoftwareUpdate),
            command: None,
        }),
        ("os_auto_updates", Os::Macos, Cause::MacUpdateSystemFilesOff) => Some(Fix {
            steps: Cow::Borrowed(
                "Turn on 'Install system data files and security updates': System Settings > General > Software Update > Automatic Updates (i).",
            ),
            pane: Some(Pane::MacSoftwareUpdate),
            command: None,
        }),
        ("os_supported", Os::Macos, Cause::MacVersion { .. }) => Some(Fix {
            steps: Cow::Borrowed(
                "Install macOS 14 or newer: System Settings > General > Software Update.",
            ),
            pane: Some(Pane::MacSoftwareUpdate),
            command: None,
        }),
        ("remote_wipe", Os::Macos, Cause::ActivationLockOff) => Some(
            Cow::Borrowed("Turn on Find My Mac: System Settings > Apple Account > iCloud > Find My Mac.")
                .into(),
        ),
        ("work_account", Os::Macos, Cause::AdminAccount) => Some(Fix {
            steps: Cow::Borrowed(
                "Make this account a standard user: System Settings > Users & Groups > the (i) next to the account > turn off 'Allow this user to administer this computer'. Keep a second administrator first.",
            ),
            pane: Some(Pane::MacUsers),
            command: None,
        }),
        ("auto_login", Os::Macos, Cause::AutoLoginUser { .. }) => Some(Fix {
            steps: Cow::Borrowed(
                "Turn off automatic login: System Settings > Users & Groups > Automatically log in as > Off.",
            ),
            pane: Some(Pane::MacUsers),
            command: None,
        }),
        ("antimalware_active" | "antimalware_realtime", Os::Macos, Cause::XProtectMissing) => {
            Some(Fix {
                steps: Cow::Borrowed(
                    "Install the macOS updates: System Settings > General > Software Update. They restore the XProtect files.",
                ),
                pane: Some(Pane::MacSoftwareUpdate),
                command: None,
            })
        }
        (
            "antimalware_active" | "antimalware_realtime",
            Os::Macos,
            Cause::XProtectUnhealthy,
        ) => Some(Fix {
            steps: Cow::Borrowed(
                "Install the macOS updates: System Settings > General > Software Update. Then run the check again. If it stays unknown, tell IT.",
            ),
            pane: Some(Pane::MacSoftwareUpdate),
            command: None,
        }),
        ("os_patch_age_days", Os::Macos, Cause::MacUpdateAt { .. }) => Some(Fix {
            steps: Cow::Borrowed("Install updates: System Settings > General > Software Update."),
            pane: Some(Pane::MacSoftwareUpdate),
            command: None,
        }),
        ("os_patch_age_days", Os::Macos, Cause::NoMacUpdateEntry) => Some(Fix {
            steps: Cow::Borrowed(
                "Install the latest macOS update: System Settings > General > Software Update. Then run the check again.",
            ),
            pane: Some(Pane::MacSoftwareUpdate),
            command: None,
        }),
        ("antimalware_signature_age_days", Os::Macos, Cause::XProtectPending { .. }) => Some(Fix {
            steps: Cow::Borrowed(
                "Install the pending XProtect update: System Settings > General > Software Update.",
            ),
            pane: Some(Pane::MacSoftwareUpdate),
            command: None,
        }),
        ("uptime_days", Os::Macos, Cause::BootedAt { .. }) => {
            Some(Cow::Borrowed("Restart this Mac: Apple menu > Restart.").into())
        }
        (
            "antimalware_full_scan_age_days",
            Os::Macos,
            Cause::ScanAt { .. } | Cause::NoScanInLog,
        ) => Some(
            Cow::Borrowed(
                "macOS runs this scan on its own. Leave the Mac on and connected to power. Nothing to set.",
            )
            .into(),
        ),
        ("web_protection", Os::Macos, Cause::BrowserOff { browser }) => {
            browser_steps(browser).map(|steps| Cow::Borrowed(steps).into())
        }
        ("web_protection", Os::Macos, Cause::BrowserPolicyOff { .. }) => Some(
            Cow::Borrowed(
                "Tell IT: a company policy turns this protection off, so the settings of the browser do not change it.",
            )
            .into(),
        ),
        ("web_protection", Os::Macos, Cause::BrowserUnreadable { .. }) => {
            Some(Cow::Borrowed("Open the browser once, then press Check now in this app.").into())
        }
        ("web_protection", Os::Macos, Cause::NeedsForegroundCheck) => {
            Some(Cow::Borrowed("Press Check now in this app.").into())
        }
        ("antimalware_active" | "antimalware_realtime", Os::Macos, Cause::XProtectDisabled) => {
            Some(Cow::Borrowed(
                "Tell IT: macOS turns XProtect off only by a change of an administrator.",
            )
            .into())
        }
        _ => None,
    }
}

/// The steps that turn Safe Browsing on in one browser of a Mac. The page names are not yet checked on
/// every macOS release, so each one names the menu path only.
fn browser_steps(browser: &str) -> Option<&'static str> {
    match browser {
        "Google Chrome" => Some(
            "Turn on Safe Browsing in Google Chrome: Settings > Privacy and security > Security > Standard protection or Enhanced protection.",
        ),
        "Microsoft Edge" => Some(
            "Turn on SmartScreen in Microsoft Edge: Settings > Privacy, search, and services > Microsoft Defender SmartScreen.",
        ),
        "Brave Browser" => {
            Some("Turn on Safe Browsing in Brave: Settings > Privacy and security > Security.")
        }
        "Firefox" => Some(
            "Turn on the warnings against deceptive content in Firefox: Settings > Privacy & Security > Deceptive Content and Dangerous Software Protection. If it is off again after a restart, delete the 'browser.safebrowsing' lines from the file user.js in the Firefox profile folder. about:support shows where it is.",
        ),
        _ => None,
    }
}

/// The steps that set the Windows screen saver: the setting that the check reads.
fn windows_saver_steps(required: Option<&Accepted>) -> Cow<'static, str> {
    match lock_limit_minutes(required) {
        Some(minutes) => Cow::Owned(format!(
            "Open the screen saver settings: Settings > Personalization > Lock screen > Screen saver. Choose a screen saver other than (None). Set Wait to {minutes} min or less. Turn on 'On resume, display logon screen'. Select OK."
        )),
        None => Cow::Borrowed(
            "Open the screen saver settings: Settings > Personalization > Lock screen > Screen saver. Choose a screen saver other than (None). Set Wait to the longest time that IT allows, or less. Turn on 'On resume, display logon screen'. Select OK.",
        ),
    }
}

/// The steps for a value that only an administrator can read. An app that builds the Background
/// task button names it with the same text.
pub const NEEDS_ADMIN_STEPS: &str = "Run the client as a SYSTEM scheduled task or an administrator. Check that the Windows security provider and event logs are available.";

/// The steps for a value that only an administrator can read, where the app has no button that
/// installs the computer-wide task: the owner asks IT.
pub const NEEDS_ADMIN_ASK_IT_STEPS: &str = "Only an administrator can read this value, and this app cannot install the computer-wide task here. Ask IT to run the client as a SYSTEM scheduled task or as an administrator.";

/// The longest screen lock time, in whole minutes, that the requirement accepts: a maximum of
/// `screen_lock@2`, or the largest bucket of `screen_lock@1`. `None` when it names no time.
fn lock_limit_minutes(required: Option<&Accepted>) -> Option<u32> {
    match required? {
        Accepted::Max(limit) => u32::try_from(limit.max).ok().filter(|minutes| *minutes > 0),
        Accepted::Values(values) => ["le_5min", "le_15min"]
            .into_iter()
            .zip([5, 15])
            .filter(|(name, _)| values.0.contains(*name))
            .map(|(_, minutes)| minutes)
            .max(),
        Accepted::Min(_) => None,
    }
}

/// The fix text for the Windows password length, picked by the minimum that the manifest requires:
/// a limit that `net accounts` takes, a limit that only Local Security Policy takes, or one that
/// Windows does not allow. A minimum of zero or less names 1: Windows reads a zero limit as none,
/// and any set minimum passes. Without a required minimum, it gives no steps.
fn windows_length_hint(required: Option<&Accepted>) -> Cow<'static, str> {
    match required {
        Some(Accepted::Min(limit)) if limit.min <= 14 => Cow::Owned(format!(
            "This is a rule of this computer, not your password. Run net accounts /minpwlen:{} in an administrator terminal, or ask whoever manages this computer.",
            limit.min.max(1)
        )),
        Some(Accepted::Min(limit)) if limit.min <= 128 => Cow::Owned(format!(
            "This is a rule of this computer, not your password. Open Local Security Policy (on Windows Pro, Enterprise or Education, not Home) > Account Policies > Password Policy > Minimum password length, set it to {}, with 'Relax minimum password length limits' enabled (needs Windows 10 version 2004 or later), or ask whoever manages this computer.",
            limit.min
        )),
        Some(Accepted::Min(_)) => Cow::Borrowed(
            "Windows allows at most 128 characters for this rule. Ask the company to lower this requirement.",
        ),
        _ => Cow::Borrowed(
            "This is a rule of this computer, not your password. Ask whoever manages this computer.",
        ),
    }
}
/// Whether `value` is one that the control does not accept in general. A control that is not listed
/// has nothing to fix.
fn failing(check: &str, value: &str) -> bool {
    COMPLIANT
        .iter()
        .find(|(id, _)| *id == check)
        .is_some_and(|(_, good)| !good.contains(&value))
}

/// `failing` on `os`. Only the Mac has steps for `work_account`, so it fails only there: a manifest
/// may accept an administrator account, and the other systems have no text for it.
fn failing_on(check: &str, value: &str, os: Os) -> bool {
    failing(check, value) || (check == "work_account" && os == Os::Macos && value != "standard")
}

fn fix_hint_version(
    check: &str,
    value: &str,
    os: Os,
    version: u32,
    required: Option<&Accepted>,
) -> Option<Cow<'static, str>> {
    // The Windows length text names the number that the manifest requires, so it is built, not a constant.
    if check == "password_min_length" && os == Os::Windows && value != "unknown" {
        return Some(windows_length_hint(required));
    }
    if check == "screen_lock" && os == Os::Windows && failing(check, value) && value != "unknown" {
        return Some(windows_saver_steps(required));
    }
    fix_hint_text(check, value, os, version).map(Cow::Borrowed)
}

/// The steps for a control whose read gave no value. Where the missing value has one usual cause, the
/// text of the control says what to do: Linux that waits for security updates, Windows that never
/// finished a full scan. A Windows check that needs an administrator says so. Any other control
/// has the general text.
fn unknown_text(check: &str, os: Os) -> Option<&'static str> {
    match (check, os) {
        // The built-in check of the client reads no password, so running it again changes nothing.
        ("password_set", _) => Some(
            "This client cannot read whether a password is set, so the value stays unknown. Tell IT: a rule that requires it cannot pass.",
        ),
        ("secure_boot" | "antimalware_active_threats", Os::Macos) => Some(MAC_UNMEASURED_TEXT),
        ("web_protection", Os::Macos) => Some("Press Check now in this app."),
        ("os_patch_age_days", Os::Linux) => fix_hint_text(check, "none", os, 1),
        ("antimalware_full_scan_age_days", Os::Windows) => fix_hint_text(check, "none", os, 1),
        (
            "preboot_auth"
            | "log_oldest_record_days"
            | "process_audit"
            | "log_cleared"
            | "os_patch_age_days",
            Os::Windows,
        ) => Some(NEEDS_ADMIN_STEPS),
        _ => Some(
            "This check could not read the setting. Run the check again; if it stays unknown, tell IT.",
        ),
    }
}

fn fix_hint_text(check: &str, value: &str, os: Os, version: u32) -> Option<&'static str> {
    if !failing_on(check, value, os) {
        return None;
    }
    if value == "unknown" {
        return unknown_text(check, os);
    }
    match (check, os) {
        ("work_account", Os::Macos) => Some(
            "Make this account a standard user: System Settings > Users & Groups > the (i) next to the account > turn off 'Allow this user to administer this computer'. Keep a second administrator first.",
        ),
        ("remote_wipe", Os::Macos) => {
            Some("Turn on Find My Mac: System Settings > Apple Account > iCloud > Find My Mac.")
        }
        ("remote_wipe", _) => Some("This platform does not provide a built-in remote erase check."),
        ("os_auto_updates", Os::Macos) => Some(
            "Turn on automatic updates: System Settings > General > Software Update > Automatic Updates (i).",
        ),
        ("os_auto_updates", _) => {
            Some("Enable automatic security updates in the operating system update settings.")
        }
        ("antimalware_realtime", Os::Macos) => Some(
            "This Mac has no antivirus switch. Install the macOS updates: System Settings > General > Software Update.",
        ),
        ("antimalware_realtime", _) => Some(
            "Enable real-time or on-access protection in the operating system antivirus settings.",
        ),
        ("antimalware_active_threats", _) => {
            Some("Review antivirus threats and complete their remediation.")
        }
        ("disk_encryption", Os::Macos) => {
            Some("Enable FileVault: System Settings > Privacy & Security > FileVault.")
        }
        ("disk_encryption", Os::Windows) => {
            Some("Turn on BitLocker: Settings > Privacy & security > Device encryption.")
        }
        ("disk_encryption", Os::Linux) => Some(
            "Encrypt the root volume with LUKS. This usually needs a reinstall or a supported conversion tool.",
        ),
        ("firewall", Os::Macos) => {
            Some("Turn on the firewall: System Settings > Network > Firewall.")
        }
        ("sip_enabled", Os::Macos) => Some(
            "Turn System Integrity Protection back on: start in Recovery, open Terminal and run 'csrutil enable', then restart.",
        ),
        ("gatekeeper", Os::Macos) => {
            Some("Turn Gatekeeper back on: run 'sudo spctl --global-enable' in Terminal.")
        }
        ("sip_enabled" | "gatekeeper", _) => {
            Some("This control applies only to macOS, so it needs no fix on this system.")
        }
        ("firewall", Os::Windows) => Some(
            "Turn on Windows Defender Firewall: Settings > Privacy & security > Windows Security > Firewall & network protection.",
        ),
        ("firewall", Os::Linux) => Some(
            "Enable a firewall: run 'sudo ufw enable' or 'sudo systemctl enable --now firewalld'.",
        ),
        ("screen_lock", Os::Macos) if version >= 2 => Some(
            "The two times add up: the screen locks after the screen saver starts or the display turns off (whichever is first) plus the delay before a password is needed. Set the screen saver in System Settings > Wallpaper > Screen Saver… > Start Screen Saver (on macOS 15 and older: System Settings > Lock Screen > Start Screen Saver when inactive). Set the display in System Settings > Lock Screen: 'Turn display off when inactive' (on a MacBook: 'Turn display off on power adapter when inactive' and 'Turn display off on battery when inactive'). Set the password delay there: 'Require password after screen saver begins or display is turned off'. Setting the password to Immediately is the usual fix. Ask IT for the longest time it allows.",
        ),
        ("screen_lock", Os::Macos) => Some(
            "Shorten the time before the screen locks: in System Settings > Lock Screen, set 'Require password after screen saver begins or display is turned off' to a shorter time. Immediately is the usual fix. Ask IT for the longest time it allows.",
        ),
        ("screen_lock", Os::Linux) => Some(
            "Shorten the automatic screen lock: Settings > Privacy > Screen Lock (GNOME) or System Settings > Screen Locking (KDE). Ask IT for the longest time it allows.",
        ),
        ("os_supported", Os::Macos) => {
            Some("Install macOS 14 or newer: System Settings > General > Software Update.")
        }
        ("os_supported", Os::Windows) => {
            Some("Upgrade to a supported Windows version: Settings > Windows Update.")
        }
        ("os_supported", Os::Linux) => {
            Some("Upgrade to a release that still receives security updates.")
        }
        ("os_patch_age_days", Os::Macos) => {
            Some("Install updates: System Settings > General > Software Update.")
        }
        ("os_patch_age_days", Os::Windows) => Some("Install updates: Settings > Windows Update."),
        ("os_patch_age_days", Os::Linux) => Some(
            "Install updates: run 'sudo apt update && sudo apt upgrade' or 'sudo dnf upgrade'.",
        ),
        ("password_min_length", Os::Macos) => Some(
            "This is a rule of this computer, not your password. The open-pact app can raise it with an admin prompt, or ask whoever manages this computer.",
        ),
        ("password_min_length", Os::Linux) => Some(
            "Set 'minlen' in /etc/security/pwquality.conf and make sure PAM uses pam_pwquality.",
        ),
        ("password_set", Os::Macos) => {
            Some("Set a login password: System Settings > Users & Groups > Change Password.")
        }
        ("password_set", Os::Windows) => {
            Some("Set a sign-in password: Settings > Accounts > Sign-in options > Password.")
        }
        ("password_set", Os::Linux) => Some("Set a login password: run 'passwd'."),
        ("auto_login", Os::Macos) => Some(
            "Turn off automatic login: System Settings > Users & Groups > Automatically log in as > Off.",
        ),
        ("auto_login", Os::Windows) => {
            Some("Turn off automatic sign-in: Settings > Accounts > Sign-in options.")
        }
        ("auto_login", Os::Linux) => Some(
            "Turn off automatic login: Settings > Users > Automatic Login (GNOME) or System Settings > Login Screen (KDE).",
        ),
        ("secure_boot", Os::Macos) => None,
        ("secure_boot", Os::Windows) => Some("Enable Secure Boot in the UEFI firmware settings."),
        ("secure_boot", Os::Linux) => {
            Some("Enable Secure Boot in the UEFI firmware settings and use a signed bootloader.")
        }
        ("antimalware_active", Os::Macos) => Some(
            "Install macOS security updates and restore the XProtect scan service if it was disabled.",
        ),
        ("antimalware_active", Os::Windows) => {
            Some("Turn on real-time protection: Windows Security > Virus & threat protection.")
        }
        ("antimalware_active", Os::Linux) => {
            Some("Install and start an antimalware service such as ClamAV (clamav-daemon).")
        }
        ("preboot_auth", Os::Macos) => {
            Some("Enable FileVault in System Settings > Privacy & Security > FileVault.")
        }
        ("preboot_auth", Os::Linux) => {
            Some("Use a passphrase to unlock the LUKS root volume before boot.")
        }
        ("preboot_auth", Os::Windows) => Some(
            "This is not the Windows Hello PIN or the account password. It is the PIN BitLocker asks for before Windows starts. Set it as an administrator with manage-bde -protectors -add C: -TPMAndPIN.",
        ),
        ("antimalware_signature_age_days", Os::Macos) => Some(
            "Install security data updates in System Settings > General > Software Update > Automatic Updates.",
        ),
        ("antimalware_signature_age_days", Os::Linux) => {
            Some("Update the ClamAV daily database with freshclam.")
        }
        ("web_protection", Os::Macos) => Some(
            "Enable Safe Browsing in every installed Chrome, Edge, Brave, or Firefox browser. Safari is not checked because its settings need Full Disk Access. On macOS the scheduled check reuses the value of the last accepted check run in the foreground, such as Check now in the app. It does so only when no company policy decides and only while that value is younger than the time that results stay valid.",
        ),
        ("antimalware_signature_age_days", Os::Windows) => Some(
            "Update Microsoft Defender security intelligence in Windows Security > Virus & threat protection.",
        ),
        ("antimalware_full_scan_age_days", Os::Windows) => Some(
            "Run a Microsoft Defender full scan in Windows Security > Virus & threat protection > Scan options.",
        ),
        ("log_oldest_record_days", Os::Windows) => Some(
            "Increase the Security and System event log sizes in Event Viewer. Keep enough history for the required number of days.",
        ),
        ("process_audit", Os::Windows) => Some(
            "Enable successful Audit Process Creation and Include command line in process creation events in Group Policy.",
        ),
        ("powershell_logging", Os::Windows) => Some(
            "Enable Turn on PowerShell Script Block Logging in Group Policy > Windows Components > Windows PowerShell.",
        ),
        ("log_cleared", Os::Windows) => Some(
            "Review Security event 1102 and System event 104 in Event Viewer. Investigate why the logs were cleared.",
        ),
        ("web_protection", Os::Windows) => Some(
            "Turn on Check apps and files in Windows Security > App & browser control. Enable SmartScreen or Safe Browsing in Chrome, Edge, Brave, and Firefox. Check managed browser policies too.",
        ),
        ("web_protection", _) => Some(
            "Enable fraudulent website warnings or Safe Browsing in every installed browser. Check managed policies too.",
        ),
        ("log_oldest_record_days", Os::Linux) => {
            Some("Review journald storage limits and access to the system journal.")
        }
        ("antimalware_full_scan_age_days", _) => Some(
            "macOS runs this scan on its own. Leave the Mac on and connected to power. Nothing to set.",
        ),
        ("process_audit" | "powershell_logging" | "log_cleared", _) => {
            Some("Review Windows audit and PowerShell logging policy and event history.")
        }
        ("log_oldest_record_days", _) => {
            Some("macOS keeps its log by size. No setting changes it. Tell IT.")
        }
        ("uptime_days", _) => Some("Restart this computer, then run the check again."),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The hint for the control whose rule is `rule` (`builtin:<id>@2`), without a requirement.
    fn fix_hint_for_rule(
        rule: &str,
        check: &str,
        value: &str,
        os: Os,
    ) -> Option<Cow<'static, str>> {
        fix_hint_for_rule_requiring(rule, check, value, os, None)
    }

    /// The hint of a version-1 rule, with the requirement of the manifest for the control.
    fn fix_hint_for(
        check: &str,
        value: &str,
        os: Os,
        required: Option<&Accepted>,
    ) -> Option<Cow<'static, str>> {
        fix_hint_version(check, value, os, 1, required)
    }

    #[test]
    fn steps_that_point_to_a_command_below_come_with_that_command() {
        let limit = Accepted::Max(open_pact_core::Maximum { max: 5 });
        for required in [Some(&limit), None] {
            for cause in Cause::examples() {
                let fix = fix_for_rule(
                    "builtin:screen_lock@2",
                    "screen_lock",
                    "none",
                    Os::Windows,
                    required,
                    std::slice::from_ref(&cause),
                )
                .unwrap();
                if fix.steps.contains("the command below") {
                    let command = fix.command.unwrap_or_default();
                    assert!(
                        command.contains("InactivityTimeoutSecs"),
                        "{cause:?}: {}",
                        fix.steps
                    );
                }
            }
        }
        // The rule without causes never points to a command.
        let fix = fix_for_rule(
            "builtin:screen_lock@2",
            "screen_lock",
            "none",
            Os::Windows,
            Some(&limit),
            &[],
        )
        .unwrap();
        assert!(!fix.steps.contains("the command below") && fix.command.is_none());
    }

    #[test]
    fn compliant_values_need_no_hint() {
        assert_eq!(fix_hint("disk_encryption", "full", Os::Macos), None);
        assert_eq!(fix_hint("auto_login", "off", Os::Linux), None);
    }

    #[test]
    fn failing_values_get_owner_instructions() {
        let hint = fix_hint("disk_encryption", "none", Os::Macos).unwrap();
        assert!(hint.contains("FileVault"));
        let hint = fix_hint("remote_wipe", "off", Os::Macos).unwrap();
        assert!(hint.contains("Find My Mac"));
    }

    #[test]
    fn the_macos_screen_lock_hint_follows_the_rule_version() {
        let v1 =
            fix_hint_for_rule("builtin:screen_lock@1", "screen_lock", "none", Os::Macos).unwrap();
        let v2 =
            fix_hint_for_rule("builtin:screen_lock@2", "screen_lock", "10", Os::Macos).unwrap();
        assert!(v1.contains("Require password after"), "{v1}");
        assert!(
            !v1.contains("Turn display off") && !v1.contains("add up"),
            "{v1}"
        );
        assert!(
            v2.contains("Turn display off") && v2.contains("Require password after"),
            "{v2}"
        );
        assert!(v2.contains("add up"), "{v2}");
        assert_eq!(fix_hint("screen_lock", "none", Os::Macos), Some(v1));
    }

    #[test]
    fn a_browser_cause_names_the_browser_that_is_off() {
        let fix = fix_for_rule(
            "builtin:web_protection@2",
            "web_protection",
            "off",
            Os::Macos,
            None,
            &[Cause::BrowserOff {
                browser: "Firefox".to_owned(),
            }],
        )
        .unwrap();
        assert!(fix.steps.contains("Firefox"), "{}", fix.steps);
        let waiting = fix_for_rule(
            "builtin:web_protection@2",
            "web_protection",
            "unknown",
            Os::Macos,
            None,
            &[Cause::NeedsForegroundCheck],
        )
        .unwrap();
        assert_eq!(waiting.steps, "Press Check now in this app.");
    }

    #[test]
    fn a_scheduled_unknown_web_protection_on_macos_asks_for_check_now_without_a_cause() {
        // A scheduled check that found no cause for `unknown` leaves the card to the per-control hint.
        let fix = fix_for_rule(
            "builtin:web_protection@2",
            "web_protection",
            "unknown",
            Os::Macos,
            None,
            &[],
        )
        .unwrap();
        assert_eq!(fix.steps, "Press Check now in this app.");
    }

    #[test]
    fn a_booted_mac_gives_its_restart_step_and_the_mac_update_gives_no_cause_step() {
        let restart = fix_for_rule(
            "builtin:uptime_days@1",
            "uptime_days",
            "40",
            Os::Macos,
            None,
            &[Cause::BootedAt {
                date: "2026-11-05".to_owned(),
            }],
        )
        .unwrap();
        assert_eq!(restart.steps, "Restart this Mac: Apple menu > Restart.");
        let no_entry = fix_for_rule(
            "builtin:os_patch_age_days@1",
            "os_patch_age_days",
            "unknown",
            Os::Macos,
            None,
            &[Cause::NoMacUpdateEntry],
        )
        .unwrap();
        assert!(
            no_entry
                .steps
                .starts_with("Install the latest macOS update")
        );
        assert_eq!(no_entry.pane, Some(Pane::MacSoftwareUpdate));
    }

    fn mac_fix(check: &str, value: &str, causes: &[Cause]) -> Fix {
        fix_for_rule(
            &format!("builtin:{check}@1"),
            check,
            value,
            Os::Macos,
            None,
            causes,
        )
        .unwrap()
    }

    #[test]
    fn an_administrator_account_gets_its_steps_on_a_mac_only() {
        let fix = mac_fix("work_account", "admin", &[Cause::AdminAccount]);
        assert!(fix.steps.contains("standard user"), "{}", fix.steps);
        assert_eq!(fix.pane, Some(Pane::MacUsers));
        for os in [Os::Windows, Os::Linux] {
            assert_eq!(
                fix_for_rule(
                    "builtin:work_account@1",
                    "work_account",
                    "admin",
                    os,
                    None,
                    &[Cause::AdminAccount]
                ),
                None
            );
            assert_eq!(fix_hint("work_account", "unknown", os), None);
        }
        assert_eq!(fix_hint("work_account", "standard", Os::Macos), None);
    }

    #[test]
    fn a_policy_that_turns_protection_off_sends_the_user_to_it() {
        let policy = mac_fix(
            "web_protection",
            "off",
            &[Cause::BrowserPolicyOff {
                browser: "Firefox".to_owned(),
            }],
        );
        assert!(policy.steps.starts_with("Tell IT"), "{}", policy.steps);
        assert_eq!(policy.pane, None);
    }

    #[test]
    fn a_browser_that_is_off_decides_the_steps_before_one_that_cannot_be_read() {
        let causes = [
            Cause::BrowserOff {
                browser: "Firefox".to_owned(),
            },
            Cause::BrowserUnreadable {
                browser: "Google Chrome".to_owned(),
            },
        ];
        let fix = mac_fix("web_protection", "off", &causes);
        assert!(fix.steps.contains("Firefox"), "{}", fix.steps);
    }

    #[test]
    fn each_automatic_update_switch_has_its_own_steps() {
        let check = mac_fix("os_auto_updates", "off", &[Cause::MacUpdateCheckOff]);
        let files = mac_fix("os_auto_updates", "off", &[Cause::MacUpdateSystemFilesOff]);
        assert!(
            check.steps.contains("'Check for updates'"),
            "{}",
            check.steps
        );
        assert!(
            files
                .steps
                .contains("'Install system data files and security updates'"),
            "{}",
            files.steps
        );
        assert!(!check.steps.contains("all three"), "{}", check.steps);
        assert_eq!(files.pane, Some(Pane::MacSoftwareUpdate));
    }

    #[test]
    fn the_sip_and_gatekeeper_commands_are_there_to_copy() {
        for cause in [
            Cause::SipOff,
            Cause::SipPartlyOff {
                protection: "Kext Signing".to_owned(),
            },
        ] {
            let sip = mac_fix("sip_enabled", "off", &[cause]);
            assert_eq!(sip.command.as_deref(), Some("csrutil enable"));
        }
        let gatekeeper = mac_fix("gatekeeper", "off", &[Cause::GatekeeperOff]);
        assert_eq!(
            gatekeeper.command.as_deref(),
            Some("sudo spctl --global-enable")
        );
    }

    #[test]
    fn an_old_mac_update_opens_software_update() {
        let fix = mac_fix(
            "os_patch_age_days",
            "92",
            &[Cause::MacUpdateAt {
                name: "macOS Sequoia 15.6".to_owned(),
                date: "2026-09-14".to_owned(),
            }],
        );
        assert_eq!(fix.pane, Some(Pane::MacSoftwareUpdate));
    }

    #[test]
    fn a_control_that_a_mac_never_measures_says_so_and_does_not_ask_for_a_rerun() {
        for check in ["secure_boot", "antimalware_active_threats"] {
            let fix = mac_fix(check, "unknown", &[]);
            assert!(fix.steps.contains("cannot measure"), "{}", fix.steps);
            assert!(!fix.steps.contains("Run the check again"), "{}", fix.steps);
        }
    }

    #[test]
    fn the_filevault_cause_does_not_say_the_disk_is_unencrypted() {
        let text = Cause::FileVaultOff.to_string();
        assert!(!text.contains("not encrypted"), "{text}");
    }

    #[test]
    fn unknown_check_has_no_hint() {
        assert_eq!(fix_hint("nonsense", "none", Os::Macos), None);
    }

    #[test]
    fn generic_unknown_hint_does_not_guess_that_a_tool_is_missing() {
        assert_eq!(
            fix_hint("os_auto_updates", "unknown", Os::Macos),
            Some(
                "This check could not read the setting. Run the check again; if it stays unknown, tell IT.".into()
            )
        );
    }

    #[test]
    fn every_failing_value_has_a_hint_on_every_os() {
        for (check, good) in COMPLIANT {
            for os in Os::ALL {
                for value in ["none", "off", "on", "no", "31", "unknown"] {
                    if good.contains(&value) || (*check == "secure_boot" && os == Os::Macos) {
                        continue;
                    }
                    assert!(
                        fix_hint(check, value, os).is_some(),
                        "{check} {value} {os:?}"
                    );
                }
            }
        }
    }

    /// The hint under the version-1 rule, the one a control without `@2` runs.
    fn fix_hint(check: &str, value: &str, os: Os) -> Option<Cow<'static, str>> {
        fix_hint_for(check, value, os, None)
    }

    #[test]
    fn the_startup_hint_names_bitlocker_only_on_windows() {
        assert_eq!(
            fix_hint("preboot_auth", "none", Os::Windows).as_deref(),
            Some(
                "This is not the Windows Hello PIN or the account password. It is the PIN BitLocker asks for before Windows starts. Set it as an administrator with manage-bde -protectors -add C: -TPMAndPIN."
            ),
        );
        assert_eq!(
            fix_hint("preboot_auth", "none", Os::Macos).as_deref(),
            Some("Enable FileVault in System Settings > Privacy & Security > FileVault."),
        );
        assert_eq!(
            fix_hint("preboot_auth", "none", Os::Linux).as_deref(),
            Some("Use a passphrase to unlock the LUKS root volume before boot."),
        );
    }

    fn minimum(min: i32) -> Accepted {
        Accepted::Min(open_pact_core::Minimum {
            min,
            values: Default::default(),
        })
    }

    #[test]
    fn the_password_length_hints_name_no_control_of_an_app() {
        let mut hints = vec![fix_hint("password_min_length", "4", Os::Macos).unwrap()];
        for min in [None, Some(10), Some(14), Some(15), Some(128), Some(129)] {
            let required = min.map(minimum);
            hints.push(
                fix_hint_for("password_min_length", "4", Os::Windows, required.as_ref()).unwrap(),
            );
        }
        for hint in hints {
            for word in [
                "Press",
                "Check now",
                "Required",
                "Set minimum length",
                "button",
                "row",
            ] {
                assert!(!hint.contains(word), "{hint}");
            }
        }
        let mac = fix_hint("password_min_length", "4", Os::Macos).unwrap();
        assert!(mac.contains("open-pact app can raise it with an admin prompt"));
        assert!(!mac.contains("sudo") && !mac.contains("password-policy"));
    }

    #[test]
    fn a_zero_or_negative_minimum_names_the_one_character_that_passes() {
        for min in [0, -5] {
            let text = fix_hint_for(
                "password_min_length",
                "none",
                Os::Windows,
                Some(&minimum(min)),
            )
            .unwrap();
            assert!(text.contains("net accounts /minpwlen:1 "), "{min}: {text}");
            assert!(
                !text.contains("/minpwlen:0") && !text.contains("/minpwlen:-"),
                "{min}: {text}"
            );
        }
    }

    #[test]
    fn the_windows_length_hint_is_one_instruction_picked_by_the_minimum() {
        let hint = |min: Option<i32>| {
            let required = min.map(minimum);
            fix_hint_for("password_min_length", "4", Os::Windows, required.as_ref()).unwrap()
        };
        for min in [1, 10, 14] {
            assert!(hint(Some(min)).contains("net accounts /minpwlen:"), "{min}");
            assert!(
                hint(Some(min)).contains(&format!("/minpwlen:{min} ")),
                "{min}"
            );
            assert!(!hint(Some(min)).contains("<N>"), "{min}");
            assert!(!hint(Some(min)).contains("Local Security Policy"), "{min}");
            assert!(!hint(Some(min)).contains("2004"), "{min}");
        }
        for min in [15, 16, 128] {
            let text = hint(Some(min));
            assert!(text.contains("Local Security Policy"), "{min}");
            assert!(text.contains(&format!("set it to {min},")), "{min}");
            assert!(
                text.contains("Relax minimum password length limits"),
                "{min}"
            );
            assert!(!text.contains("net accounts"), "{min}");
            assert!(text.contains("Windows 10 version 2004 or later"), "{min}");
        }
        for min in [129, 200, 1000] {
            let text = hint(Some(min));
            assert!(
                text.contains("at most 128") && text.contains("lower this requirement"),
                "{min}"
            );
            assert!(
                !text.contains("net accounts") && !text.contains("Local Security Policy"),
                "{min}"
            );
        }
        // Without a requirement the text names no steps.
        let text = hint(None);
        assert!(!text.contains("net accounts") && !text.contains("Local Security Policy"));
    }

    fn max(max: i32) -> Accepted {
        Accepted::Max(open_pact_core::Maximum { max })
    }

    fn windows_fix(required: Option<&Accepted>, value: &str, causes: &[Cause]) -> Option<Fix> {
        fix_for_rule(
            "builtin:screen_lock@2",
            "screen_lock",
            value,
            Os::Windows,
            required,
            causes,
        )
    }

    #[test]
    fn a_windows_screen_saver_cause_names_the_page_the_check_reads_and_the_limit() {
        let required = max(5);
        let fix = windows_fix(Some(&required), "none", &[Cause::SaverNone]).unwrap();
        assert_eq!(fix.pane, Some(Pane::WindowsScreenSaver));
        assert_eq!(fix.command, None);
        assert!(
            fix.steps
                .contains("Settings > Personalization > Lock screen > Screen saver"),
            "{}",
            fix.steps
        );
        assert!(fix.steps.contains("Wait to 5 min or less"), "{}", fix.steps);
        // The old text sent the owner to a page that the check does not read.
        assert!(!fix.steps.contains("If you've been away"), "{}", fix.steps);
        // The text of the value, without a cause, is the same page.
        let plain = windows_fix(Some(&required), "none", &[]).unwrap();
        assert_eq!(plain.pane, None);
        assert!(
            !plain.steps.contains("If you've been away"),
            "{}",
            plain.steps
        );
    }

    #[test]
    fn a_windows_policy_cause_gives_the_command_in_seconds() {
        let required = max(5);
        let fix = windows_fix(
            Some(&required),
            "gt_15min",
            &[Cause::LockPolicy { secs: 1200 }],
        )
        .unwrap();
        assert_eq!(fix.pane, None);
        assert_eq!(
            fix.command.as_deref(),
            Some(
                r#"reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v InactivityTimeoutSecs /t REG_DWORD /d 300 /f"#
            )
        );
        assert!(fix.steps.contains("5 min or less"), "{}", fix.steps);
        // Without a limit there is no number to put in a command.
        let none = windows_fix(None, "gt_15min", &[Cause::LockPolicy { secs: 1200 }]).unwrap();
        assert_eq!(none.command, None);
    }

    #[test]
    fn a_policy_that_sets_the_saver_sends_the_owner_to_it_and_not_to_the_dialog() {
        let required = max(5);
        // The cause that comes first decides, so the policy cause wins over the setting it names.
        let fix = windows_fix(
            Some(&required),
            "gt_15min",
            &[Cause::SaverByPolicy, Cause::SaverWait { secs: 1200 }],
        )
        .unwrap();
        assert_eq!(fix.pane, None);
        assert_eq!(fix.command, None);
        assert!(fix.steps.contains("Ask IT"), "{}", fix.steps);
        assert!(fix.steps.contains("5 min or less"), "{}", fix.steps);
        let unlimited = windows_fix(None, "gt_15min", &[Cause::SaverByPolicy]).unwrap();
        assert!(unlimited.steps.contains("Ask IT"), "{}", unlimited.steps);
    }

    #[test]
    fn the_limit_of_version_one_is_its_largest_accepted_bucket() {
        let values = Accepted::Values(open_pact_core::AcceptedValues(
            ["le_5min".to_owned(), "le_15min".to_owned()].into(),
        ));
        assert_eq!(lock_limit_minutes(Some(&values)), Some(15));
        assert_eq!(lock_limit_minutes(Some(&max(0))), None);
        assert_eq!(lock_limit_minutes(None), None);
    }

    #[test]
    fn a_cause_of_another_check_or_system_changes_nothing() {
        let required = max(5);
        for os in [Os::Macos, Os::Linux] {
            let with = fix_for_rule(
                "builtin:screen_lock@2",
                "screen_lock",
                "none",
                os,
                Some(&required),
                &[Cause::SaverNone],
            );
            let without = fix_for_rule(
                "builtin:screen_lock@2",
                "screen_lock",
                "none",
                os,
                Some(&required),
                &[],
            );
            assert_eq!(with, without, "{os:?}");
        }
        // A passing value has nothing to fix, with or without a cause.
        assert_eq!(
            windows_fix(
                Some(&required),
                "le_5min",
                &[Cause::SaverWait { secs: 300 }]
            ),
            None
        );
    }

    #[test]
    fn a_cause_that_is_not_known_falls_back_to_the_text_of_the_value() {
        let required = max(5);
        let other = windows_fix(Some(&required), "none", &[Cause::Other]).unwrap();
        assert_eq!(other, windows_fix(Some(&required), "none", &[]).unwrap());
    }

    #[test]
    fn the_unknown_value_of_a_windows_read_that_needs_an_administrator_says_so() {
        let steps = |check: &str, os: Os| {
            fix_hint_for_rule_requiring(&format!("builtin:{check}@1"), check, "unknown", os, None)
                .unwrap()
        };
        for check in [
            "preboot_auth",
            "log_oldest_record_days",
            "process_audit",
            "log_cleared",
            "os_patch_age_days",
        ] {
            assert_eq!(steps(check, Os::Windows), NEEDS_ADMIN_STEPS, "{check}");
        }
        // These two read with no administrator right, so the text does not send the owner there.
        for check in ["antimalware_active_threats", "remote_wipe"] {
            assert!(
                !steps(check, Os::Windows).contains("administrator"),
                "{check}"
            );
        }
        let cause = fix_for_rule(
            "builtin:disk_encryption@1",
            "disk_encryption",
            "unknown",
            Os::Windows,
            None,
            &[Cause::NeedsAdmin],
        )
        .unwrap();
        assert_eq!(cause.steps, NEEDS_ADMIN_STEPS);
    }

    #[test]
    fn the_unknown_value_of_a_control_with_one_usual_cause_gets_its_own_steps() {
        let steps = |check: &str, os: Os| {
            fix_hint_for_rule_requiring(&format!("builtin:{check}@1"), check, "unknown", os, None)
                .unwrap()
        };
        assert!(steps("antimalware_full_scan_age_days", Os::Windows).contains("full scan"));
        assert!(steps("os_patch_age_days", Os::Linux).contains("apt upgrade"));
        // The built-in password check reads nothing, so asking for a rerun would be wrong.
        for os in [Os::Windows, Os::Macos, Os::Linux] {
            assert!(steps("password_set", os).contains("cannot read whether a password is set"));
        }
        // Another control keeps the general text.
        assert!(steps("firewall", Os::Linux).contains("could not read the setting"));
        assert!(steps("os_patch_age_days", Os::Macos).contains("could not read the setting"));
    }
}
