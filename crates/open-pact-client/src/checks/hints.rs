use std::borrow::Cow;

use open_pact_core::{Accepted, Os};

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

/// The hint for the control whose rule is `rule` (`builtin:<id>@2`). The rule version sets what
/// the value measures, so a version-2 text never reaches a version-1 item. `required` is the
/// requirement of the manifest for the control, when the caller has it.
pub fn fix_hint_for_rule_requiring(
    rule: &str,
    check: &str,
    value: &str,
    os: Os,
    required: Option<&Accepted>,
) -> Option<Cow<'static, str>> {
    let version = if rule == format!("builtin:{check}@2") {
        2
    } else {
        1
    };
    fix_hint_version(check, value, os, version, required)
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
    fix_hint_text(check, value, os, version).map(Cow::Borrowed)
}

fn fix_hint_text(check: &str, value: &str, os: Os, version: u32) -> Option<&'static str> {
    let (_, good) = COMPLIANT.iter().find(|(id, _)| *id == check)?;
    if good.contains(&value) {
        return None;
    }
    if value == "unknown"
        && os == Os::Windows
        && matches!(
            check,
            "preboot_auth"
                | "antimalware_active_threats"
                | "log_oldest_record_days"
                | "process_audit"
                | "remote_wipe"
                | "log_cleared"
        )
    {
        return Some(
            "Run the client as a SYSTEM scheduled task or an administrator. Check that the Windows security provider and event logs are available.",
        );
    }
    if value == "unknown" {
        return Some(
            "This check could not read the setting. Run the check again; if it stays unknown, tell IT.",
        );
    }
    match (check, os) {
        ("remote_wipe", Os::Macos) => {
            Some("Turn on Find My Mac: System Settings > Apple Account > iCloud > Find My Mac.")
        }
        ("remote_wipe", _) => Some("This platform does not provide a built-in remote erase check."),
        ("os_auto_updates", _) => {
            Some("Enable automatic security updates in the operating system update settings.")
        }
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
        ("screen_lock", Os::Windows) => Some(
            "Set a lock timeout: Settings > Accounts > Sign-in options > If you've been away, when should Windows require you to sign in again, and a screen saver that asks for a password on resume. Ask IT for the longest time it allows.",
        ),
        ("screen_lock", Os::Linux) => Some(
            "Shorten the automatic screen lock: Settings > Privacy > Screen Lock (GNOME) or System Settings > Screen Locking (KDE). Ask IT for the longest time it allows.",
        ),
        ("os_supported", Os::Macos) => {
            Some("Upgrade macOS: System Settings > General > Software Update.")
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
        ("antimalware_full_scan_age_days", _) => {
            Some("Review the antivirus scan history. XProtect has no user-requested full scan.")
        }
        ("process_audit" | "powershell_logging" | "log_cleared", _) => {
            Some("Review Windows audit and PowerShell logging policy and event history.")
        }
        ("log_oldest_record_days", _) => {
            Some("Review the system log storage policy. macOS unified log retention is size-based.")
        }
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
}
