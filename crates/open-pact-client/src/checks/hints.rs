use std::borrow::Cow;

use open_pact_core::{Accepted, Os};
use time::Date;

use super::cause::{
    AUDIT_COMMAND, AUDIT_LINE_COMMAND, AUTOLOGIN_COMMANDS, Cause, FIREWALL_COMMAND,
    GATEKEEPER_COMMAND, POLICY_UPDATES_COMMAND, PSLOG_COMMAND, Pane, SECURE_BOOT_COMMAND,
    SIGNATURES_COMMAND, SIP_COMMAND, browser_name, iso_date, lock_policy_command,
    net_accounts_command,
};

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
    ("work_account", &["standard"]),
    ("uptime_days", &[]),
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
/// The check has just run, so a day that a step names counts from today.
pub fn fix_for_rule(
    rule: &str,
    check: &str,
    value: &str,
    os: Os,
    required: Option<&Accepted>,
    causes: &[Cause],
) -> Option<Fix> {
    fix_for_rule_on(
        rule,
        check,
        value,
        os,
        required,
        causes,
        time::OffsetDateTime::now_utc().date(),
    )
}

/// `fix_for_rule` for a result that was measured on the day `measured`: a step that names a day
/// counts from the measurement, so it does not move when the owner opens the card on another day.
pub fn fix_for_rule_measured(
    rule: &str,
    check: &str,
    value: &str,
    os: Os,
    required: Option<&Accepted>,
    causes: &[Cause],
    measured: Date,
) -> Option<Fix> {
    fix_for_rule_on(rule, check, value, os, required, causes, measured)
}

/// `fix_for_rule` as of `today`, the day of the measurement, which a step that names a date needs.
fn fix_for_rule_on(
    rule: &str,
    check: &str,
    value: &str,
    os: Os,
    required: Option<&Accepted>,
    causes: &[Cause],
    today: Date,
) -> Option<Fix> {
    let version = if rule == format!("builtin:{check}@2") {
        2
    } else {
        1
    };
    if !failing_on(check, value, os) {
        return None;
    }
    let by_cause = |causes: &[Cause]| {
        if MERGED.contains(&check) {
            // Several causes of these controls are one job: the steps and commands add up.
            merge(
                causes
                    .iter()
                    .filter_map(|cause| cause_fix(check, os, required, cause, today))
                    .collect(),
            )
        } else {
            causes
                .iter()
                .find_map(|cause| cause_fix(check, os, required, cause, today))
        }
    };
    by_cause(causes)
        .or_else(|| by_cause(&implied_causes(check, value, os)))
        .or_else(|| windows_length_command(check, value, os, required))
        .or_else(|| fix_hint_version(check, value, os, version, required).map(Fix::from))
}

/// The controls whose causes are one fix: the steps and the commands of all of them are shown.
const MERGED: &[&str] = &["process_audit", "web_protection"];

/// One fix from several: each step once, one step to a line, each command once, the first page. A
/// step on its own line stays a step of its own for the translation of the app.
fn merge(fixes: Vec<Fix>) -> Option<Fix> {
    let mut steps: Vec<Cow<'static, str>> = Vec::new();
    let mut commands: Vec<Cow<'static, str>> = Vec::new();
    let mut pane = None;
    for fix in &fixes {
        if !steps.contains(&fix.steps) {
            steps.push(fix.steps.clone());
        }
        if let Some(command) = &fix.command
            && !commands.contains(command)
        {
            commands.push(command.clone());
        }
        pane = pane.or(fix.pane);
    }
    let steps = match steps.len() {
        0 => return None,
        1 => steps.remove(0),
        _ => Cow::Owned(steps.join("\n")),
    };
    Some(Fix {
        steps,
        pane,
        command: (!commands.is_empty()).then(|| Cow::Owned(commands.join("\n"))),
    })
}

/// The causes that a value alone shows, for a result that carries none: a job state or a check of an
/// older client. They pick the same steps as the causes that a check finds.
fn implied_causes(check: &str, value: &str, os: Os) -> Vec<Cause> {
    if os != Os::Windows {
        return Vec::new();
    }
    match (check, value) {
        ("auto_login", "on") => vec![Cause::AutoAdminLogon],
        ("secure_boot", "off") => vec![Cause::SecureBootOff],
        ("work_account", "admin") => vec![Cause::AdminAccount],
        ("process_audit", "off") => {
            vec![Cause::AuditProcessCreationOff, Cause::AuditCommandLineOff]
        }
        ("powershell_logging", "off") => vec![Cause::ScriptBlockLoggingNotSet],
        // The profile is not known, and every profile has the same steps.
        ("firewall", "off") => vec![Cause::FirewallPublicOff],
        _ => Vec::new(),
    }
}

/// The command for a Windows password minimum that `net accounts` takes (at most 14).
fn windows_length_command(
    check: &str,
    value: &str,
    os: Os,
    required: Option<&Accepted>,
) -> Option<Fix> {
    match required {
        Some(Accepted::Min(limit))
            if check == "password_min_length"
                && os == Os::Windows
                && value != "unknown"
                && limit.min <= 14 =>
        {
            Some(Fix {
                steps: windows_length_hint(required),
                pane: None,
                command: Some(Cow::Owned(net_accounts_command(limit.min))),
            })
        }
        _ => None,
    }
}

fn fix(steps: &'static str, pane: Option<Pane>, command: Option<&'static str>) -> Option<Fix> {
    Some(Fix {
        steps: Cow::Borrowed(steps),
        pane,
        command: command.map(Cow::Borrowed),
    })
}

/// The steps of a cause, when the cause has steps of its own.
fn cause_fix(
    check: &str,
    os: Os,
    required: Option<&Accepted>,
    cause: &Cause,
    today: Date,
) -> Option<Fix> {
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
        ("screen_lock", Cause::SaverByPolicy) => Some(Fix {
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
        (_, Os::Windows, Cause::LogDays { security, system }) => {
            log_days_fix(required, *security, *system, today)
        }
        (_, Os::Windows, Cause::LogCleared { .. }) => fix(LOG_CLEARED_STEPS, None, None),
        (_, Os::Windows, Cause::AuditProcessCreationOff) => fix(AUDIT_STEPS, None, Some(AUDIT_COMMAND)),
        (_, Os::Windows, Cause::AuditCommandLineOff) => fix(AUDIT_STEPS, None, Some(AUDIT_LINE_COMMAND)),
        (_, Os::Windows, Cause::ScriptBlockLoggingNotSet | Cause::ScriptBlockLoggingOff { .. }) => {
            fix(PSLOG_STEPS, None, Some(PSLOG_COMMAND))
        }
        (_, Os::Windows, Cause::CumulativeUpdate { .. } | Cause::NoCumulativeUpdate) => {
            fix(PATCH_STEPS, Some(Pane::WindowsUpdate), None)
        }
        (_, Os::Windows, Cause::UpdatesPaused { .. }) => fix(PAUSED_STEPS, Some(Pane::WindowsUpdate), None),
        (_, Os::Windows, Cause::UpdatesOffByPolicy) => {
            fix(POLICY_UPDATES_STEPS, None, Some(POLICY_UPDATES_COMMAND))
        }
        (_, Os::Windows, Cause::UpdateAgentOff) => fix(AGENT_OFF_STEPS, Some(Pane::WindowsUpdate), None),
        (_, Os::Windows, Cause::ReleaseEnded { .. }) => fix(ENDED_STEPS, Some(Pane::WindowsUpdate), None),
        (_, Os::Windows, Cause::ReleaseNotListed { .. }) => fix(NOT_LISTED_STEPS, None, None),
        // No cause of BitLocker offers a command: a protector or a drive changes only by the owner's
        // own hand in the page of Windows, or by IT.
        ("preboot_auth", Os::Windows, Cause::BitLockerOff { .. }) => fix(PREBOOT_OFF_STEPS, None, None),
        ("preboot_auth", Os::Windows, Cause::BitLockerSuspended { home }) => {
            fix(PREBOOT_SUSPENDED_STEPS, Some(bitlocker_pane(*home)), None)
        }
        (_, Os::Windows, Cause::BitLockerOff { home: true }) => {
            fix(BL_OFF_HOME_STEPS, Some(bitlocker_pane(true)), None)
        }
        (_, Os::Windows, Cause::BitLockerOff { home: false }) => {
            fix(BL_OFF_PRO_STEPS, Some(bitlocker_pane(false)), None)
        }
        (_, Os::Windows, Cause::BitLockerSuspended { home: true }) => {
            fix(BL_SUSPENDED_HOME_STEPS, Some(bitlocker_pane(true)), None)
        }
        (_, Os::Windows, Cause::BitLockerSuspended { home: false }) => {
            fix(BL_SUSPENDED_PRO_STEPS, Some(bitlocker_pane(false)), None)
        }
        (_, Os::Windows, Cause::BitLockerConverting { encrypting: true }) => {
            fix(BL_ENCRYPTING_STEPS, None, None)
        }
        (_, Os::Windows, Cause::BitLockerConverting { encrypting: false }) => {
            fix(BL_DECRYPTING_STEPS, None, None)
        }
        (_, Os::Windows, Cause::TpmOnlyProtector { has_pin: false }) => fix(PREBOOT_TPM_STEPS, None, None),
        (_, Os::Windows, Cause::TpmOnlyProtector { has_pin: true }) => fix(PREBOOT_PIN_STEPS, None, None),
        (_, Os::Windows, Cause::FirewallDomainOff | Cause::FirewallPrivateOff | Cause::FirewallPublicOff) => {
            fix(
                FIREWALL_STEPS,
                Some(Pane::WindowsFirewall),
                Some(FIREWALL_COMMAND),
            )
        }
        (_, Os::Windows, Cause::RealtimeOff) => fix(REALTIME_STEPS, Some(Pane::WindowsSecurityVirus), None),
        (_, Os::Windows, Cause::DefenderNotPrimary { .. }) => fix(NOT_PRIMARY_STEPS, None, None),
        (_, Os::Windows, Cause::AntivirusOff { .. }) => {
            fix(AV_OFF_STEPS, Some(Pane::WindowsSecurityVirus), None)
        }
        (_, Os::Windows, Cause::ActiveThreats { .. }) => {
            fix(THREATS_STEPS, Some(Pane::WindowsSecurityVirus), None)
        }
        (_, Os::Windows, Cause::SignaturesFrom { .. }) => fix(
            SIGNATURES_STEPS,
            Some(Pane::WindowsSecurityVirus),
            Some(SIGNATURES_COMMAND),
        ),
        (_, Os::Windows, Cause::FullScanAt { .. } | Cause::NoFullScan) => {
            fix(SCAN_STEPS, Some(Pane::WindowsSecurityVirus), None)
        }
        (_, Os::Windows, Cause::SmartScreenOff { policy: false }) => {
            fix(SMARTSCREEN_STEPS, Some(Pane::WindowsAppBrowser), None)
        }
        (_, Os::Windows, Cause::SmartScreenOff { policy: true }) => fix(SMARTSCREEN_POLICY_STEPS, None, None),
        (
            _,
            Os::Windows,
            Cause::BrowserOff {
                browser,
                policy,
                profile,
            },
        ) => Some(Fix::from(browser_steps(
            browser,
            *policy,
            profile.as_deref(),
        ))),
        (_, Os::Windows, Cause::BrowserUnreadable { browser }) => Some(Fix::from(Cow::Owned(format!(
            "The client could not read the settings of {}. Check by hand that protection against dangerous websites is on, or tell IT.",
            browser_name(browser)
        )))),
        (_, Os::Windows, Cause::AutoAdminLogon) => fix(AUTOLOGIN_STEPS, None, Some(AUTOLOGIN_COMMANDS)),
        (_, Os::Windows, Cause::SecureBootOff) => fix(
            SECURE_BOOT_STEPS,
            Some(Pane::WindowsRecovery),
            Some(SECURE_BOOT_COMMAND),
        ),
        (_, Os::Windows, Cause::LegacyBoot) => fix(LEGACY_BOOT_STEPS, None, None),
        (_, Os::Windows, Cause::AdminAccount) => fix(ADMIN_ACCOUNT_STEPS, Some(Pane::WindowsOtherUsers), None),
        (_, Os::Windows, Cause::BootedAt { .. }) => fix(UPTIME_STEPS, None, None),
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
        ("web_protection", Os::Macos, Cause::MacBrowserOff { browser }) => {
            mac_browser_steps(browser).map(|steps| Cow::Borrowed(steps).into())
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
fn mac_browser_steps(browser: &str) -> Option<&'static str> {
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

/// The page that turns on BitLocker: Device encryption on Windows Home, which has no BitLocker panel.
fn bitlocker_pane(home: bool) -> Pane {
    if home {
        Pane::DeviceEncryption
    } else {
        Pane::BitLocker
    }
}

/// The steps that turn on the protection against dangerous websites of one browser. A policy
/// decides for the owner, so the steps send the owner to IT. A browser has one setting for each
/// profile, so the steps name the profile that is off.
fn browser_steps(browser: &str, policy: bool, profile: Option<&str>) -> Cow<'static, str> {
    let name = browser_name(browser);
    if policy {
        return Cow::Owned(format!(
            "A policy turns off the protection against dangerous websites in {name}. Ask IT to remove it."
        ));
    }
    match (browser, profile) {
        ("chrome", None) => Cow::Borrowed(CHROME_STEPS),
        ("edge", None) => Cow::Borrowed(EDGE_STEPS),
        ("brave", None) => Cow::Borrowed(BRAVE_STEPS),
        ("firefox", None) => Cow::Borrowed(FIREFOX_STEPS),
        // The text of a profile has one open part, the folder of the profile.
        ("chrome", Some(profile)) => Cow::Owned(CHROME_PROFILE_STEPS.replace("{}", profile)),
        ("edge", Some(profile)) => Cow::Owned(EDGE_PROFILE_STEPS.replace("{}", profile)),
        ("brave", Some(profile)) => Cow::Owned(BRAVE_PROFILE_STEPS.replace("{}", profile)),
        ("firefox", Some(profile)) => Cow::Owned(FIREFOX_PROFILE_STEPS.replace("{}", profile)),
        _ => Cow::Owned(format!(
            "Turn on protection against dangerous websites in {name}."
        )),
    }
}

/// The steps for a log that keeps too few days: the sizes to raise, and the day when the check
/// passes if nothing more is overwritten. The history that the logs hold counts from the shorter
/// log, so the day is `required - shorter` days from `today`, the day of the measurement. A day
/// that the calendar cannot hold is left out.
fn log_days_fix(
    required: Option<&Accepted>,
    security: u32,
    system: u32,
    today: Date,
) -> Option<Fix> {
    let have = security.min(system);
    let passes = match required {
        Some(Accepted::Min(limit)) => u32::try_from(limit.min)
            .ok()
            .filter(|needed| *needed > have)
            .and_then(|needed| today.checked_add(time::Duration::days(i64::from(needed - have)))),
        _ => None,
    };
    Some(Fix {
        steps: match passes {
            Some(day) => Cow::Owned(format!(
                "Raise the maximum size of the Security and System event logs: open Event Viewer > Windows Logs > Security (then System) > Properties > Maximum log size and enter a larger number. Do not lower a size that is already larger. History that is gone does not come back. With nothing overwritten, the check passes on {}.",
                iso_date(day)
            )),
            None => Cow::Borrowed(LOG_STEPS),
        },
        pane: Some(Pane::EventViewer),
        command: None,
    })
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

/// The steps and the commands of the Windows causes. A command is for an administrator terminal: the app shows it and never runs it.
const LOG_STEPS: &str = "Raise the maximum size of the Security and System event logs: open Event Viewer > Windows Logs > Security (then System) > Properties > Maximum log size and enter a larger number. Do not lower a size that is already larger. History that is gone does not come back.";
const LOG_CLEARED_STEPS: &str = "A log was cleared, and nothing on this computer resets this result. Tell IT why the log was cleared.";
const AUDIT_STEPS: &str = "The check reads the audit policy for process creation and the registry value ProcessCreationIncludeCmdLine_Enabled. Run the command below in an administrator terminal to set what is missing. It works on Windows Home, which has no Group Policy editor. Windows Pro, Enterprise and Education can use Group Policy instead.";
const PSLOG_STEPS: &str = "Run the command below in an administrator terminal. It turns on script block logging for this computer, also on Windows Home. On Windows Pro, Enterprise and Education you can use Group Policy instead: Administrative Templates > Windows Components > Windows PowerShell > Turn on PowerShell Script Block Logging.";
const PATCH_STEPS: &str = "Open Windows Update, select Check for updates, install everything and restart. The check counts the days since the last cumulative update. It does not look for single KB updates.";
const PAUSED_STEPS: &str = "Open Windows Update and select Resume updates.";
const POLICY_UPDATES_STEPS: &str = "A policy turns off automatic updates. Ask IT to remove it. On a computer that you manage yourself, run the command below in an administrator terminal.";
const AGENT_OFF_STEPS: &str = "The Windows Update agent has automatic updates set to Disabled. Updates are not paused, so Resume updates does not change it. Ask IT to set the policy 'Configure Automatic Updates' to a value other than Disabled. Then open Windows Update and select Check for updates.";
const UPDATES_DEFAULT_STEPS: &str = "Open Windows Update and select Resume updates if updates are paused. A policy of IT can also turn automatic updates off. Ask IT.";
const ENDED_STEPS: &str = "This version of Windows no longer gets security updates. Open Windows Update and install the feature update (for example 25H2). If none is offered, tell IT.";
const NOT_LISTED_STEPS: &str = "This client does not know this version of Windows. Tell IT.";
// The steps of BitLocker name the pages of Windows. They offer no command: a command that changes a
// protector can lock the owner out of the drive, and it names a drive that may not be the system drive.
const BL_OFF_STEPS: &str = "Windows Home: open Settings > Privacy & security > Device encryption and turn it on. Windows Pro, Enterprise and Education: open BitLocker Drive Encryption and select Turn on BitLocker for the system drive.";
const BL_OFF_HOME_STEPS: &str = "Open Settings > Privacy & security > Device encryption and turn it on. If the page is missing, this computer does not support Device encryption on Windows Home. Tell IT.";
const BL_OFF_PRO_STEPS: &str = "Open BitLocker Drive Encryption and select Turn on BitLocker for the system drive. Save the recovery key where IT tells you. If a policy blocks it, tell IT.";
const BL_SUSPENDED_HOME_STEPS: &str = "Restart the computer: a suspension that Windows made for an update ends after a restart. If protection stays suspended, open Settings > Privacy & security > Device encryption and check that it is on, or tell IT.";
const BL_SUSPENDED_PRO_STEPS: &str = "Open BitLocker Drive Encryption and select Resume protection for the system drive. If the option is missing or protection is suspended again, tell IT.";
const BL_ENCRYPTING_STEPS: &str = "BitLocker has not finished. Open BitLocker Drive Encryption (Windows Home: Settings > Privacy & security > Device encryption) and look at the system drive. If it shows progress, keep the computer on and on power until it ends. If its work is paused, ask IT before you resume it.";
const BL_DECRYPTING_STEPS: &str = "BitLocker is turning itself off, or its work is paused. Open BitLocker Drive Encryption (Windows Home: Settings > Privacy & security > Device encryption) and look at the system drive. If it shows progress, wait until it ends, then turn BitLocker on again. If its work is paused, ask IT before you resume it.";
const BL_PARTIAL_STEPS: &str = "BitLocker is not fully on for the system drive: it is working, its work is paused, or protection is suspended. Open BitLocker Drive Encryption (Windows Home: Settings > Privacy & security > Device encryption) and look at the system drive. Wait while it shows progress. If its work is paused or protection is suspended, ask IT.";
const PREBOOT_OFF_STEPS: &str = "BitLocker is off, so there is no startup PIN. First turn on BitLocker for the system drive, as the Disk encryption control says.";
const PREBOOT_SUSPENDED_STEPS: &str = "BitLocker protection is suspended, so Windows does not ask for the startup PIN. First resume protection for the system drive, as the Disk encryption control says. A PIN that is set stays.";
const PREBOOT_NONE_STEPS: &str = "BitLocker is off or its protection is suspended, so Windows does not ask for a startup PIN. First turn on or resume BitLocker for the system drive, as the Disk encryption control says.";
const PREBOOT_TPM_STEPS: &str = "This is not the Windows Hello PIN or the account password. It is the PIN that BitLocker asks for before Windows starts. Windows Home cannot set a startup PIN. On Windows Pro, Enterprise and Education, ask IT to turn on the policy 'Require additional authentication at startup' and to add the PIN protector. Do not remove the protector with the TPM chip alone before the PIN works and the recovery key is saved.";
const PREBOOT_PIN_STEPS: &str = "A startup PIN is set, but a protector with the TPM chip alone still unlocks the drive. Ask IT to remove the protector with the TPM chip alone, after the PIN works and the recovery key is saved.";
const PREBOOT_UNKNOWN_STEPS: &str = "This is not the Windows Hello PIN or the account password. It is the PIN BitLocker asks for before Windows starts. Ask IT to set it. Windows Home cannot set a startup PIN.";
const FIREWALL_STEPS: &str = "Open Windows Security > Firewall & network protection, select each network that is off, and turn Microsoft Defender Firewall on. Or run the command below in an administrator terminal. A policy or another firewall product can keep it off.";
const REALTIME_STEPS: &str = "Open Windows Security > Virus & threat protection > Manage settings and turn Real-time protection on.";
const NOT_PRIMARY_STEPS: &str = "This check measures Microsoft Defender, and Defender does not run in normal mode. Turning on protection in another antivirus does not change this result. Tell IT: IT decides whether Defender goes back to normal mode.";
const AV_OFF_STEPS: &str = "Open Windows Security > Virus & threat protection and turn real-time protection on. If another antivirus product protects this computer, open that product and turn its protection on.";
const THREATS_STEPS: &str = "Open Windows Security > Virus & threat protection > Current threats (or Protection history), select the threat and then Actions > Remove. Then run a Quick scan.";
const SIGNATURES_STEPS: &str = "Open Windows Security > Virus & threat protection > Protection updates and select Check for updates. Or run the command below in a PowerShell terminal.";
const SCAN_STEPS: &str = "Open Windows Security > Virus & threat protection > Scan options, select Full scan and then Scan now. Keep the computer on and on power until it ends.";
const SMARTSCREEN_STEPS: &str = "Open Windows Security > App & browser control > Reputation-based protection and turn on Check apps and files.";
const SMARTSCREEN_POLICY_STEPS: &str =
    "A policy turns off SmartScreen (Check apps and files). Ask IT to remove it.";
const CHROME_STEPS: &str =
    "Chrome: open Settings > Privacy and security > Security and select Standard protection.";
const EDGE_STEPS: &str = "Edge: open Settings > Privacy, search, and services > Security and turn on Microsoft Defender SmartScreen.";
const BRAVE_STEPS: &str =
    "Brave: open Settings > Privacy and security > Security and turn on Safe Browsing.";
const CHROME_PROFILE_STEPS: &str = "Chrome, profile folder {}: open Chrome with that profile. Open Settings > Privacy and security > Security and select Standard protection.";
const EDGE_PROFILE_STEPS: &str = "Edge, profile folder {}: open Edge with that profile. Open Settings > Privacy, search, and services > Security and turn on Microsoft Defender SmartScreen.";
const BRAVE_PROFILE_STEPS: &str = "Brave, profile folder {}: open Brave with that profile. Open Settings > Privacy and security > Security and turn on Safe Browsing.";
const FIREFOX_PROFILE_STEPS: &str = "Firefox, profile folder {}: open Firefox with that profile. Open Settings > Privacy & Security > Security and turn on Block dangerous and deceptive content. If it turns off again, a file user.js in the profile folder or a policy sets it: tell IT.";
const FIREFOX_STEPS: &str = "Firefox: open Settings > Privacy & Security > Security and turn on Block dangerous and deceptive content.";
const AUTOLOGIN_STEPS: &str = "Press Win+R, run netplwiz and turn on 'Users must enter a user name and password to use this computer'. Select OK. If that box is missing, first turn off 'For improved security, only allow Windows Hello sign-in' in Settings > Accounts > Sign-in options. As an administrator you can also run the commands below.";
const SECURE_BOOT_STEPS: &str = "Restart into the firmware settings and turn on Secure Boot. In Windows 11: Settings > System > Recovery > Advanced startup > Restart now > Troubleshoot > Advanced options > UEFI Firmware Settings. Or run the command below in an administrator terminal: it restarts the computer at once, so save your work first.";
const LEGACY_BOOT_STEPS: &str =
    "This computer probably starts in legacy BIOS mode, which has no Secure Boot. Tell IT.";
const ADMIN_ACCOUNT_STEPS: &str = "Make a second administrator account first. Then open Settings > Accounts > Other users, select this account and Change account type > Standard user.";
const UPTIME_STEPS: &str = "Restart the computer: Start > Power > Restart. Shut down does not reset this value when Fast Startup is on.";
const WEB_DEFAULT_STEPS: &str = "Turn on Check apps and files in Windows Security > App & browser control > Reputation-based protection. Then turn on protection against dangerous websites in each browser that is off: Chrome, Edge, Brave or Firefox. A policy of IT can keep it off.";
const LOG_DEFAULT_STEPS: &str = "Raise the maximum size of the Security and System event logs in Event Viewer > Windows Logs > Security (then System) > Properties > Maximum log size. History that is gone does not come back.";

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
            "This is a rule of this computer, not your password. Open Local Security Policy (on Windows Pro, Enterprise or Education, not Home) > Account Policies > Password Policy > Minimum password length, set it to {}, with 'Relax minimum password length limits' enabled (needs Windows 10 version 2004 or later), or ask whoever manages this computer. Windows Home cannot set a minimum above 14.",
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
        ("os_auto_updates", Os::Windows) => Some(UPDATES_DEFAULT_STEPS),
        ("os_auto_updates", _) => {
            Some("Enable automatic security updates in the operating system update settings.")
        }
        ("antimalware_realtime", Os::Macos) => Some(
            "This Mac has no antivirus switch. Install the macOS updates: System Settings > General > Software Update.",
        ),
        ("work_account", Os::Windows) => Some(ADMIN_ACCOUNT_STEPS),
        ("work_account", _) => Some(
            "Use a standard account for daily work. Ask IT before you change the type of an account.",
        ),
        ("uptime_days", Os::Windows) => Some(UPTIME_STEPS),
        ("antimalware_realtime", _) => Some(
            "Enable real-time or on-access protection in the operating system antivirus settings.",
        ),
        ("antimalware_active_threats", _) => {
            Some("Review antivirus threats and complete their remediation.")
        }
        ("disk_encryption", Os::Macos) => {
            Some("Enable FileVault: System Settings > Privacy & Security > FileVault.")
        }
        ("disk_encryption", Os::Windows) if value == "partial" => Some(BL_PARTIAL_STEPS),
        ("disk_encryption", Os::Windows) => Some(BL_OFF_STEPS),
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
        ("preboot_auth", Os::Windows) if value == "none" => Some(PREBOOT_NONE_STEPS),
        ("preboot_auth", Os::Windows) => Some(PREBOOT_UNKNOWN_STEPS),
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
        ("log_oldest_record_days", Os::Windows) => Some(LOG_DEFAULT_STEPS),
        ("process_audit", Os::Windows) => Some(
            "Enable successful Audit Process Creation and Include command line in process creation events in Group Policy.",
        ),
        ("powershell_logging", Os::Windows) => Some(
            "Enable Turn on PowerShell Script Block Logging in Group Policy > Windows Components > Windows PowerShell.",
        ),
        ("log_cleared", Os::Windows) => Some(
            "Review Security event 1102 and System event 104 in Event Viewer. Investigate why the logs were cleared.",
        ),
        ("web_protection", Os::Windows) => Some(WEB_DEFAULT_STEPS),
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
                    // A screen lock cause points to the lock command; any other cause (the
                    // causes of the other controls reach the same table) to a command of its own.
                    let lock = matches!(
                        cause,
                        Cause::LockPolicy { .. }
                            | Cause::SaverNone
                            | Cause::SaverOff
                            | Cause::SaverNotSecure
                            | Cause::SaverNeverStarts
                            | Cause::SaverWait { .. }
                            | Cause::SaverFileMissing
                            | Cause::SaverByPolicy
                    );
                    assert!(
                        if lock {
                            command.contains("InactivityTimeoutSecs")
                        } else {
                            !command.is_empty()
                        },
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
            &[Cause::MacBrowserOff {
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
            Cause::MacBrowserOff {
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
            Some(PREBOOT_NONE_STEPS),
        );
        // A drive that is encrypted and has no PIN gets steps that send the owner to IT, with no command.
        let tpm = fix_hint("preboot_auth", "hardware_only", Os::Windows).unwrap();
        assert_eq!(tpm, PREBOOT_UNKNOWN_STEPS);
        assert!(!tpm.contains("manage-bde"), "{tpm}");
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

#[cfg(test)]
mod windows_steps_tests {
    use super::*;

    const TODAY: Date = match Date::from_calendar_date(2026, time::Month::December, 15) {
        Ok(day) => day,
        Err(_) => panic!("a day"),
    };

    fn minimum(min: i32) -> Accepted {
        Accepted::Min(open_pact_core::Minimum {
            min,
            values: Default::default(),
        })
    }

    /// The fix of a Windows control that fails with \`value\` and these \`causes\`.
    fn fix_of(check: &str, value: &str, required: Option<&Accepted>, causes: &[Cause]) -> Fix {
        fix_for_rule_on(
            &format!("builtin:{check}@1"),
            check,
            value,
            Os::Windows,
            required,
            causes,
            TODAY,
        )
        .unwrap_or_else(|| panic!("no fix for {check} {value}"))
    }

    /// Every cause, the control it explains, a value that fails, and what its steps must name.
    fn rows() -> Vec<(&'static str, &'static str, Cause, &'static str)> {
        vec![
            (
                "log_cleared",
                "2026-10-14T08:00:00Z",
                Cause::LogCleared {
                    at: "2026-10-14".into(),
                },
                "Tell IT why",
            ),
            (
                "process_audit",
                "off",
                Cause::AuditProcessCreationOff,
                "ProcessCreationIncludeCmdLine_Enabled",
            ),
            (
                "process_audit",
                "off",
                Cause::AuditCommandLineOff,
                "Windows Home",
            ),
            (
                "powershell_logging",
                "off",
                Cause::ScriptBlockLoggingNotSet,
                "Turn on PowerShell Script Block Logging",
            ),
            (
                "powershell_logging",
                "off",
                Cause::ScriptBlockLoggingOff { machine: true },
                "Windows Home",
            ),
            (
                "os_patch_age_days",
                "40",
                Cause::NoCumulativeUpdate,
                "cumulative update",
            ),
            (
                "os_auto_updates",
                "off",
                Cause::UpdatesPaused { until: None },
                "Resume updates",
            ),
            (
                "os_auto_updates",
                "off",
                Cause::UpdatesOffByPolicy,
                "Ask IT to remove it",
            ),
            (
                "os_auto_updates",
                "off",
                Cause::UpdateAgentOff,
                "Configure Automatic Updates",
            ),
            (
                "os_supported",
                "no",
                Cause::ReleaseEnded {
                    version: "24H2".into(),
                    edition: "Professional".into(),
                    ended: "2026-10-13".into(),
                },
                "feature update",
            ),
            (
                "os_supported",
                "unknown",
                Cause::ReleaseNotListed {
                    version: "22H2".into(),
                    build: "19045".into(),
                    edition: "Professional".into(),
                },
                "does not know",
            ),
            (
                "disk_encryption",
                "none",
                Cause::BitLockerOff { home: false },
                "Turn on BitLocker",
            ),
            (
                "disk_encryption",
                "none",
                Cause::BitLockerOff { home: true },
                "Device encryption",
            ),
            (
                "disk_encryption",
                "none",
                Cause::BitLockerSuspended { home: false },
                "Resume protection",
            ),
            (
                "disk_encryption",
                "none",
                Cause::BitLockerSuspended { home: true },
                "Restart the computer",
            ),
            (
                "preboot_auth",
                "none",
                Cause::BitLockerSuspended { home: false },
                "protection is suspended",
            ),
            (
                "disk_encryption",
                "partial",
                Cause::BitLockerConverting { encrypting: true },
                "its work is paused",
            ),
            (
                "disk_encryption",
                "partial",
                Cause::BitLockerConverting { encrypting: false },
                "turning itself off",
            ),
            (
                "preboot_auth",
                "none",
                Cause::BitLockerOff { home: false },
                "turn on BitLocker",
            ),
            (
                "preboot_auth",
                "hardware_only",
                Cause::TpmOnlyProtector { has_pin: false },
                "Require additional authentication at startup",
            ),
            (
                "preboot_auth",
                "hardware_only",
                Cause::TpmOnlyProtector { has_pin: true },
                "Ask IT to remove the protector",
            ),
            (
                "firewall",
                "off",
                Cause::FirewallPrivateOff,
                "Firewall & network protection",
            ),
            (
                "antimalware_realtime",
                "off",
                Cause::RealtimeOff,
                "Manage settings",
            ),
            (
                "antimalware_realtime",
                "unknown",
                Cause::DefenderNotPrimary {
                    mode: "Passive".into(),
                },
                "does not change this result",
            ),
            (
                "antimalware_active",
                "no",
                Cause::AntivirusOff { count: 1 },
                "Virus & threat protection",
            ),
            (
                "antimalware_active_threats",
                "2",
                Cause::ActiveThreats { count: 2 },
                "Current threats",
            ),
            (
                "antimalware_signature_age_days",
                "9",
                Cause::SignaturesFrom {
                    date: "2026-12-06".into(),
                },
                "Protection updates",
            ),
            (
                "antimalware_full_scan_age_days",
                "40",
                Cause::FullScanAt {
                    date: "2026-11-05".into(),
                },
                "Full scan",
            ),
            (
                "antimalware_full_scan_age_days",
                "unknown",
                Cause::NoFullScan,
                "Full scan",
            ),
            (
                "web_protection",
                "off",
                Cause::SmartScreenOff { policy: false },
                "Reputation-based protection",
            ),
            (
                "web_protection",
                "off",
                Cause::SmartScreenOff { policy: true },
                "Ask IT",
            ),
            (
                "web_protection",
                "off",
                Cause::BrowserOff {
                    browser: "edge".into(),
                    policy: false,
                    profile: None,
                },
                "Microsoft Defender SmartScreen",
            ),
            (
                "web_protection",
                "off",
                Cause::BrowserOff {
                    browser: "chrome".into(),
                    policy: false,
                    profile: Some("Profile 1".into()),
                },
                "profile folder Profile 1",
            ),
            (
                "web_protection",
                "off",
                Cause::BrowserOff {
                    browser: "firefox".into(),
                    policy: true,
                    profile: None,
                },
                "A policy turns off",
            ),
            (
                "web_protection",
                "unknown",
                Cause::BrowserUnreadable {
                    browser: "brave".into(),
                },
                "Check by hand",
            ),
            ("auto_login", "on", Cause::AutoAdminLogon, "netplwiz"),
            (
                "secure_boot",
                "off",
                Cause::SecureBootOff,
                "UEFI Firmware Settings",
            ),
            ("secure_boot", "unknown", Cause::LegacyBoot, "legacy BIOS"),
            (
                "work_account",
                "admin",
                Cause::AdminAccount,
                "second administrator",
            ),
            (
                "uptime_days",
                "40",
                Cause::BootedAt {
                    date: "2026-11-05".into(),
                },
                "Restart",
            ),
        ]
    }

    #[test]
    fn each_windows_cause_has_steps_that_name_what_the_check_reads() {
        for (check, value, cause, names) in rows() {
            let fix = fix_of(check, value, None, std::slice::from_ref(&cause));
            assert!(fix.steps.contains(names), "{cause:?}: {}", fix.steps);
        }
    }

    #[test]
    fn the_steps_of_the_causes_with_a_page_or_a_command_carry_them() {
        let pane = |check, value, cause: Cause| fix_of(check, value, None, &[cause]).pane;
        assert_eq!(
            pane("os_patch_age_days", "40", Cause::NoCumulativeUpdate),
            Some(Pane::WindowsUpdate)
        );
        assert_eq!(
            pane(
                "os_auto_updates",
                "off",
                Cause::UpdatesPaused { until: None }
            ),
            Some(Pane::WindowsUpdate)
        );
        // Windows Home has Device encryption in the Settings, and no BitLocker panel.
        assert_eq!(
            pane(
                "disk_encryption",
                "none",
                Cause::BitLockerSuspended { home: false }
            ),
            Some(Pane::BitLocker)
        );
        for (check, value) in [("disk_encryption", "none"), ("preboot_auth", "none")] {
            assert_eq!(
                pane(check, value, Cause::BitLockerSuspended { home: true }),
                Some(Pane::DeviceEncryption),
                "{check}"
            );
        }
        assert_eq!(
            pane(
                "disk_encryption",
                "none",
                Cause::BitLockerOff { home: true }
            ),
            Some(Pane::DeviceEncryption)
        );
        assert_eq!(
            pane(
                "disk_encryption",
                "none",
                Cause::BitLockerOff { home: false }
            ),
            Some(Pane::BitLocker)
        );
        assert_eq!(
            pane("firewall", "off", Cause::FirewallDomainOff),
            Some(Pane::WindowsFirewall)
        );
        assert_eq!(
            pane("antimalware_realtime", "off", Cause::RealtimeOff),
            Some(Pane::WindowsSecurityVirus)
        );
        assert_eq!(
            pane(
                "web_protection",
                "off",
                Cause::SmartScreenOff { policy: false }
            ),
            Some(Pane::WindowsAppBrowser)
        );
        assert_eq!(
            pane("secure_boot", "off", Cause::SecureBootOff),
            Some(Pane::WindowsRecovery)
        );
        assert_eq!(
            pane("work_account", "admin", Cause::AdminAccount),
            Some(Pane::WindowsOtherUsers)
        );
        let command = |check, value, cause: Cause| fix_of(check, value, None, &[cause]).command;
        // The card never offers a command that changes a protector, turns BitLocker on, or names a
        // drive: those steps are for the page of Windows, or for IT.
        for (check, value, cause) in [
            (
                "preboot_auth",
                "hardware_only",
                Cause::TpmOnlyProtector { has_pin: true },
            ),
            (
                "preboot_auth",
                "hardware_only",
                Cause::TpmOnlyProtector { has_pin: false },
            ),
            (
                "disk_encryption",
                "none",
                Cause::BitLockerSuspended { home: false },
            ),
            (
                "disk_encryption",
                "none",
                Cause::BitLockerOff { home: false },
            ),
            (
                "disk_encryption",
                "partial",
                Cause::BitLockerConverting { encrypting: true },
            ),
            (
                "disk_encryption",
                "partial",
                Cause::BitLockerConverting { encrypting: false },
            ),
        ] {
            let fix = fix_of(check, value, None, std::slice::from_ref(&cause));
            assert_eq!(fix.command, None, "{cause:?}");
            assert!(
                !fix.steps.contains("manage-bde"),
                "{cause:?}: {}",
                fix.steps
            );
        }
        assert_eq!(
            command("firewall", "off", Cause::FirewallPublicOff).as_deref(),
            Some("netsh advfirewall set allprofiles state on")
        );
        // A cause that needs no command and no page has neither.
        let none = fix_of("auto_login", "on", None, &[Cause::LegacyBoot]);
        assert_eq!(none.pane, None);
        assert!(
            command(
                "web_protection",
                "off",
                Cause::SmartScreenOff { policy: false }
            )
            .is_none()
        );
    }

    #[test]
    fn the_automatic_sign_in_steps_name_the_winlogon_setting_that_the_check_reads() {
        let fix = fix_of("auto_login", "on", None, &[Cause::AutoAdminLogon]);
        assert!(fix.steps.contains("netplwiz"), "{}", fix.steps);
        assert!(fix.steps.contains("Windows Hello"), "{}", fix.steps);
        let command = fix.command.unwrap();
        assert!(command.contains(r"Winlogon"), "{command}");
        assert!(
            command.contains("/v AutoAdminLogon /t REG_SZ /d 0"),
            "{command}"
        );
        assert!(command.contains("/v DefaultPassword /f"), "{command}");
        // The old text sent the owner to a page that has no such switch.
        assert!(
            !fix.steps
                .starts_with("Turn off automatic sign-in: Settings"),
            "{}",
            fix.steps
        );
    }

    #[test]
    fn the_event_log_steps_give_the_day_when_the_check_passes() {
        let required = minimum(30);
        let fix = fix_of(
            "log_oldest_record_days",
            "12",
            Some(&required),
            &[Cause::LogDays {
                security: 31,
                system: 12,
            }],
        );
        // 30 days are needed and the shorter log keeps 12: 18 days from the 15th of December.
        assert!(fix.steps.contains("passes on 2027-01-02."), "{}", fix.steps);
        assert!(
            fix.steps
                .contains("Do not lower a size that is already larger"),
            "{}",
            fix.steps
        );
        assert!(
            fix.steps
                .contains("History that is gone does not come back."),
            "{}",
            fix.steps
        );
        assert_eq!(fix.pane, Some(Pane::EventViewer));
        // A command that sets a size can lower a log that is larger already, so there is none.
        assert_eq!(fix.command, None);
        assert!(!fix.steps.contains("wevtutil"), "{}", fix.steps);
        // The day counts from the day of the measurement, not from the day that the card opens.
        let later = fix_for_rule_measured(
            "builtin:log_oldest_record_days@1",
            "log_oldest_record_days",
            "12",
            Os::Windows,
            Some(&required),
            &[Cause::LogDays {
                security: 31,
                system: 12,
            }],
            TODAY,
        )
        .unwrap();
        assert_eq!(later, fix);
        let next_day = fix_for_rule_measured(
            "builtin:log_oldest_record_days@1",
            "log_oldest_record_days",
            "12",
            Os::Windows,
            Some(&required),
            &[Cause::LogDays {
                security: 31,
                system: 12,
            }],
            TODAY.next_day().unwrap(),
        )
        .unwrap();
        assert!(
            next_day.steps.contains("passes on 2027-01-03."),
            "{}",
            next_day.steps
        );
        // A requirement that the calendar cannot hold names no day, and does not stop the client.
        let huge = minimum(i32::MAX);
        let overflow = fix_of(
            "log_oldest_record_days",
            "12",
            Some(&huge),
            &[Cause::LogDays {
                security: 31,
                system: 12,
            }],
        );
        assert!(!overflow.steps.contains("passes on"), "{}", overflow.steps);
        // Without a requirement there is no day to name, and a log that is long enough has none.
        let plain = fix_of(
            "log_oldest_record_days",
            "12",
            None,
            &[Cause::LogDays {
                security: 31,
                system: 12,
            }],
        );
        assert!(!plain.steps.contains("passes on"), "{}", plain.steps);
        let long = minimum(10);
        let enough = fix_of(
            "log_oldest_record_days",
            "12",
            Some(&long),
            &[Cause::LogDays {
                security: 31,
                system: 12,
            }],
        );
        assert!(!enough.steps.contains("passes on"), "{}", enough.steps);
    }

    #[test]
    fn process_auditing_shows_only_the_command_of_each_missing_part() {
        let both = fix_of(
            "process_audit",
            "off",
            None,
            &[Cause::AuditProcessCreationOff, Cause::AuditCommandLineOff],
        );
        let commands = both.command.unwrap();
        assert!(
            commands.contains("auditpol /set /subcategory:"),
            "{commands}"
        );
        assert!(
            commands.contains("0CCE922B-69AE-11D9-BED3-505054503030"),
            "{commands}"
        );
        assert!(
            commands.contains("ProcessCreationIncludeCmdLine_Enabled"),
            "{commands}"
        );
        assert_eq!(commands.lines().count(), 2);
        // The steps are one text, not one for each part.
        assert_eq!(both.steps.matches("Run the command below").count(), 1);
        let one = fix_of("process_audit", "off", None, &[Cause::AuditCommandLineOff]);
        let command = one.command.unwrap();
        assert!(!command.contains("auditpol"), "{command}");
        assert!(
            command.contains("ProcessCreationIncludeCmdLine_Enabled"),
            "{command}"
        );
    }

    #[test]
    fn the_steps_for_two_browsers_that_are_off_name_each_one() {
        let fix = fix_of(
            "web_protection",
            "off",
            None,
            &[
                Cause::SmartScreenOff { policy: false },
                Cause::BrowserOff {
                    browser: "chrome".into(),
                    policy: false,
                    profile: None,
                },
                Cause::BrowserOff {
                    browser: "firefox".into(),
                    policy: false,
                    profile: None,
                },
            ],
        );
        for part in ["Check apps and files", "Chrome:", "Firefox:"] {
            assert!(fix.steps.contains(part), "{part}: {}", fix.steps);
        }
        // Each step is a line of its own, so that the app words each one by itself.
        assert_eq!(fix.steps.lines().count(), 3, "{}", fix.steps);
        assert!(!fix.steps.contains("Edge"), "{}", fix.steps);
        assert_eq!(fix.pane, Some(Pane::WindowsAppBrowser));
    }

    #[test]
    fn a_value_with_no_cause_still_names_the_setting_that_the_check_reads() {
        // A job state of an older client carries no causes. The value picks the same steps.
        for (check, value, names) in [
            ("auto_login", "on", "netplwiz"),
            ("secure_boot", "off", "UEFI Firmware Settings"),
            ("disk_encryption", "none", "BitLocker Drive Encryption"),
            ("preboot_auth", "none", "resume BitLocker"),
            ("preboot_auth", "hardware_only", "Ask IT to set it"),
            ("disk_encryption", "partial", "its work is paused"),
            (
                "process_audit",
                "off",
                "ProcessCreationIncludeCmdLine_Enabled",
            ),
            ("powershell_logging", "off", "Script Block Logging"),
            ("firewall", "off", "Firewall & network protection"),
            ("work_account", "admin", "second administrator"),
            ("os_auto_updates", "off", "Resume updates"),
            ("log_oldest_record_days", "12", "Maximum log size"),
            ("web_protection", "off", "Reputation-based protection"),
            ("uptime_days", "40", "Restart"),
        ] {
            let fix = fix_of(check, value, None, &[]);
            assert!(fix.steps.contains(names), "{check}: {}", fix.steps);
        }
        let with_cause = fix_of("auto_login", "on", None, &[Cause::AutoAdminLogon]);
        assert_eq!(fix_of("auto_login", "on", None, &[]), with_cause);
    }

    #[test]
    fn the_password_length_gets_a_command_only_where_net_accounts_takes_the_number() {
        let fix = |min: i32| fix_of("password_min_length", "4", Some(&minimum(min)), &[]);
        assert_eq!(
            fix(10).command.as_deref(),
            Some("net accounts /minpwlen:10")
        );
        assert_eq!(fix(0).command.as_deref(), Some("net accounts /minpwlen:1"));
        assert_eq!(
            fix(14).command.as_deref(),
            Some("net accounts /minpwlen:14")
        );
        assert_eq!(fix(15).command, None);
        assert!(
            fix(15)
                .steps
                .contains("Windows Home cannot set a minimum above 14")
        );
        // An unknown length is no number to set.
        let unknown = fix_for_rule(
            "builtin:password_min_length@1",
            "password_min_length",
            "unknown",
            Os::Windows,
            Some(&minimum(10)),
            &[],
        )
        .unwrap();
        assert_eq!(unknown.command, None);
    }

    #[test]
    fn a_cause_of_windows_changes_nothing_on_another_system_and_a_passing_value_has_no_fix() {
        for (check, value, cause, _) in rows() {
            for os in [Os::Macos, Os::Linux] {
                let with = fix_for_rule_on(
                    &format!("builtin:{check}@1"),
                    check,
                    value,
                    os,
                    None,
                    std::slice::from_ref(&cause),
                    TODAY,
                );
                let without = fix_for_rule_on(
                    &format!("builtin:{check}@1"),
                    check,
                    value,
                    os,
                    None,
                    &[],
                    TODAY,
                );
                assert_eq!(with, without, "{check} {os:?}");
            }
        }
        assert_eq!(
            fix_for_rule_on(
                "builtin:auto_login@1",
                "auto_login",
                "off",
                Os::Windows,
                None,
                &[Cause::AutoAdminLogon],
                TODAY
            ),
            None
        );
    }

    #[test]
    fn every_cause_that_a_check_gives_has_steps_on_some_windows_control() {
        let checks: Vec<&str> = COMPLIANT.iter().map(|(check, _)| *check).collect();
        for cause in Cause::examples() {
            if cause == Cause::Other || cause.to_string().is_empty() {
                continue;
            }
            let has_steps = checks
                .iter()
                .any(|check| cause_fix(check, Os::Windows, None, &cause, TODAY).is_some());
            assert!(has_steps, "{cause:?}");
        }
    }
}
