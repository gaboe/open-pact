use std::borrow::Cow;

use open_pact_core::{Accepted, Os};

use super::cause::{Cause, LogFiles, Pane, StartupPin, browser_name, iso_date};
use super::fix_command::{EventLog, FixCommand, LOG_MIB_LARGEST, commands_text};
use super::log_size::{MIB, Room, room};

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
];

/// The one text for a macOS control that this client never measures: the result stays unknown.
const MAC_UNMEASURED_TEXT: &str = "This client cannot measure this on a Mac. Tell IT; running the check again does not change the result.";

/// The steps for a Linux value that needs root or a group that the run did not have.
const LINUX_NEEDS_ADMIN_STEPS: &str = "Run the client as root, for example with sudo, so that it can read this value. Ask IT if the check must run as a standard user.";
/// The steps for the journal that the account cannot read in full.
const JOURNAL_GROUP_STEPS: &str =
    "Ask IT, or follow your distribution's documentation for reading the whole system journal.";
/// The steps of each Linux area. The causes say what the check read; these steps send the owner to IT
/// or to the distribution's documentation, with no command, package or setting.
const UPDATES_ASK_IT_STEPS: &str =
    "Ask IT, or follow your distribution's documentation for security updates.";
const LUKS_ASK_IT_STEPS: &str = "Ask IT, or follow your distribution's documentation for LUKS disk encryption and the unlock at boot.";
const CLAMAV_ASK_IT_STEPS: &str = "Ask IT, or follow your distribution's documentation for ClamAV.";
const BROWSER_ASK_IT_STEPS: &str =
    "Ask IT, or follow your distribution's documentation for Safe Browsing in browsers.";
const LOCK_DELAY_STEPS: &str = "Shorten the time before the screen locks. GNOME: the check adds two times. Set Screen Blank in Settings > Power (Blank Screen in older versions) and Automatic Screen Lock Delay in Settings > Privacy > Screen Lock to short times. KDE: System Settings > Screen Locking, set the time before the lock starts to a short time. Ask IT for the longest time it allows.";
const NEVER_IDLE_STEPS: &str = "The screen never goes idle, so the automatic lock never starts. GNOME: in Settings > Power, set Screen Blank (Blank Screen in older versions) to a time other than Never, and in Settings > Privacy > Screen Lock, set Automatic Screen Lock Delay to a short time. Ask IT for the longest time it allows.";
const LOCK_OFF_NEVER_IDLE_STEPS: &str = "The automatic screen lock is off, and the screen never goes idle. GNOME: in Settings > Privacy > Screen Lock, turn on Automatic Screen Lock. In Settings > Power, set Screen Blank (Blank Screen in older versions) to a time other than Never. Then set Automatic Screen Lock Delay to a short time. Ask IT for the longest time it allows.";
const LOCK_OFF_STEPS: &str = "Turn on the automatic screen lock. GNOME: Settings > Privacy > Screen Lock, turn on Automatic Screen Lock, and set the delay. KDE: System Settings > Screen Locking, turn on Lock screen automatically. Ask IT for the longest time it allows.";
const AUTO_LOGIN_STEPS: &str = "Turn off automatic login. GNOME: Settings > Users, unlock, and set Automatic Login to Off. KDE: System Settings > Login Screen (SDDM), and clear the automatic login user. LightDM: remove the autologin-user line from /etc/lightdm/lightdm.conf or from the file in /etc/lightdm/lightdm.conf.d. Ask IT if the login setup is managed.";
const RESTART_STEPS: &str =
    "Restart this computer, then run the check again. Some updates need a restart.";

/// What an owner does to fix a value that fails: the steps in English, which an app words in its
/// language, and what the app can add to them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fix {
    /// The steps, in English. An app translates them with its library table.
    pub steps: Cow<'static, str>,
    /// A settings page that the app can open. The app maps it to a launch command of its own.
    pub pane: Option<Pane>,
    /// The commands for an administrator terminal. An app shows their text and copies it; it runs
    /// only a command whose `run()` says so, and only through its own run path.
    pub commands: Vec<FixCommand>,
}

impl Fix {
    /// The text of the copy box: the text of every command, one line for each step. `None` when
    /// the fix has no command.
    pub fn command_text(&self) -> Option<String> {
        (!self.commands.is_empty()).then(|| commands_text(&self.commands))
    }
}

impl From<Cow<'static, str>> for Fix {
    fn from(steps: Cow<'static, str>) -> Self {
        Fix {
            steps,
            pane: None,
            commands: Vec::new(),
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
    if !failing_on(check, value, os) || restart_cannot_help(check, os, required) {
        return None;
    }
    // A GNOME lock that is off while the screen never goes idle needs both settings, so it has a step of
    // its own: the step of either cause alone would leave the other one failing.
    if check == "screen_lock"
        && os == Os::Linux
        && causes.iter().any(|c| matches!(c, Cause::LockOff { .. }))
        && causes.contains(&Cause::ScreenNeverIdle)
    {
        return Some(Fix::from(lock_off_never_idle_steps(required)));
    }
    let by_cause = |causes: &[Cause]| {
        if MERGED.contains(&check) && os == Os::Windows {
            // Several causes of these Windows controls are one job: the steps and commands add up.
            // A Mac shows the steps of the first cause that has any, so a browser that cannot be read
            // adds no step beside a browser that is off.
            merge(
                causes
                    .iter()
                    .filter_map(|cause| cause_fix(check, os, required, cause))
                    .collect(),
            )
        } else {
            causes
                .iter()
                .find_map(|cause| cause_fix(check, os, required, cause))
        }
    };
    by_cause(causes)
        .or_else(|| by_cause(&implied_causes(check, value, os)))
        .or_else(|| fix_hint_version(check, value, os, version, required).map(Fix::from))
}

/// The Windows controls whose causes are one fix: the steps and the commands of all of them are shown.
const MERGED: &[&str] = &["process_audit", "web_protection"];

/// One fix from several: each step once, one step to a line, each command once, the first page. A
/// step on its own line stays a step of its own for the translation of the app.
fn merge(fixes: Vec<Fix>) -> Option<Fix> {
    let mut steps: Vec<Cow<'static, str>> = Vec::new();
    let mut commands: Vec<FixCommand> = Vec::new();
    let mut pane = None;
    for fix in &fixes {
        if !steps.contains(&fix.steps) {
            steps.push(fix.steps.clone());
        }
        for command in &fix.commands {
            if !commands.contains(command) {
                commands.push(*command);
            }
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
        commands,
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
        ("password_min_length", _) => password_minimum_causes(value),
        _ => Vec::new(),
    }
}

fn fix(steps: &'static str, pane: Option<Pane>, command: Option<FixCommand>) -> Option<Fix> {
    Some(Fix {
        steps: Cow::Borrowed(steps),
        pane,
        commands: command.into_iter().collect(),
    })
}

/// The fix for a drive that the TPM chip alone unlocks and that has no PIN protector. The button
/// shows only where nobody set the policy; where Windows already offers the PIN, the page opens.
fn startup_pin_fix(startup_pin: StartupPin) -> Option<Fix> {
    let lines = |lines: &[&str]| Cow::Owned(lines.join("\n"));
    match startup_pin {
        StartupPin::Unknown => fix(PREBOOT_UNKNOWN_STEPS, None, None),
        StartupPin::Home => fix(PIN_HOME_STEPS, None, None),
        StartupPin::NoRecoveryKey => fix(PIN_NO_RECOVERY_KEY_STEPS, None, None),
        StartupPin::Blocked => fix(PIN_BLOCKED_STEPS, None, None),
        StartupPin::NotSet => Some(Fix {
            steps: lines(&[
                PIN_WHAT_LINE,
                PIN_SAVE_LINE,
                PIN_ALLOW_LINE,
                PIN_KEYBOARD_LINE,
                PIN_SET_LINE,
                PIN_RESTART_LINE,
                PIN_NOT_OFFERED_LINE,
            ]),
            pane: Some(Pane::BitLocker),
            commands: vec![FixCommand::AllowStartupPin],
        }),
        StartupPin::Allowed => Some(Fix {
            steps: lines(&[
                PIN_WHAT_LINE,
                PIN_SAVE_LINE,
                PIN_KEYBOARD_LINE,
                PIN_SET_LINE,
                PIN_RESTART_LINE,
                PIN_NOT_OFFERED_LINE,
            ]),
            pane: Some(Pane::BitLocker),
            commands: Vec::new(),
        }),
    }
}

/// The steps of a cause, when the cause has steps of its own.
fn cause_fix(check: &str, os: Os, required: Option<&Accepted>, cause: &Cause) -> Option<Fix> {
    match (check, os, cause) {
        (_, Os::Windows, Cause::NeedsAdmin) => Some(Cow::Borrowed(NEEDS_ADMIN_STEPS).into()),
        ("password_min_length", Os::Windows, Cause::PasswordMinimum { chars }) => {
            Some(windows_length_fix(*chars, required))
        }
        // The limit is written but Windows has not read it. A restart ends it when the written limit
        // is one the manifest accepts; else the next cause gives the steps that write a fitting one.
        ("screen_lock", Os::Windows, Cause::LockPolicyAfterRestart { secs })
            if lock_limit_minutes(required)
                .is_none_or(|minutes| *secs <= u64::from(lock_secs(minutes))) =>
        {
            fix(RESTART_FOR_LIMIT_STEPS, None, None)
        }
        ("screen_lock", Os::Windows, Cause::LockPolicy { .. }) => {
            let limit = lock_limit_minutes(required);
            Some(Fix {
                steps: match limit {
                    Some(minutes) => {
                        let mut steps = format!(
                            "A policy locks this computer, so the screen saver does not count. Ask IT to set the policy to {minutes} min or less, or set it as an administrator with the command below."
                        );
                        push_longest_line(&mut steps, minutes);
                        Cow::Owned(steps)
                    }
                    None => Cow::Borrowed(
                        "A policy locks this computer, so the screen saver does not count. Ask IT to shorten the time that the policy allows.",
                    ),
                },
                pane: None,
                commands: limit
                    .map(|minutes| FixCommand::LockPolicy {
                        secs: lock_secs(minutes),
                    })
                    .into_iter()
                    .collect(),
            })
        }
        ("screen_lock", Os::Windows, Cause::SaverByPolicy) => Some(match lock_limit_minutes(required) {
            Some(minutes) => {
                let mut fix = windows_lock_fix(minutes, required, false);
                fix.steps = Cow::Owned(format!("{}\n{LOCK_ASK_IT_STEP}", fix.steps));
                fix
            }
            None => Fix {
                steps: Cow::Borrowed(
                    "A policy sets this screen saver setting, so the Screen saver dialog does not change it. Ask IT to change the policy so that the screen locks after the longest time that IT allows, or less.",
                ),
                pane: None,
                commands: Vec::new(),
            },
        }),
        (
            "screen_lock",
            Os::Windows,
            Cause::SaverNone
            | Cause::SaverOff
            | Cause::SaverNotSecure
            | Cause::SaverNeverStarts
            | Cause::SaverWait { .. }
            | Cause::SaverFileMissing
            | Cause::ScreenOffLock { .. }
            | Cause::SleepLock { .. }
            // A record of an older client names the lock time only: it gets the same fix.
            | Cause::LockAfter { .. },
        ) => Some(match lock_limit_minutes(required) {
            Some(minutes) => windows_lock_fix(minutes, required, true),
            None => Fix {
                steps: windows_saver_steps(required),
                pane: Some(Pane::WindowsScreenSaver),
                commands: Vec::new(),
            },
        }),
        (
            _,
            Os::Windows,
            Cause::LogDays {
                security,
                system,
                oldest,
                files,
            },
        ) => log_days_fix(required, *security, *system, *oldest, files.as_ref()),
        (_, Os::Windows, Cause::LogCleared { .. }) => fix(LOG_CLEARED_STEPS, None, None),
        (_, Os::Windows, Cause::AuditProcessCreationOff) => fix(AUDIT_STEPS, None, Some(FixCommand::AuditProcessCreation)),
        (_, Os::Windows, Cause::AuditCommandLineOff) => fix(AUDIT_STEPS, None, Some(FixCommand::AuditCommandLine)),
        (_, Os::Windows, Cause::ScriptBlockLoggingNotSet | Cause::ScriptBlockLoggingOff { .. }) => {
            fix(PSLOG_STEPS, None, Some(FixCommand::ScriptBlockLogging))
        }
        (_, Os::Windows, Cause::CumulativeUpdate { .. } | Cause::NoCumulativeUpdate) => {
            fix(PATCH_STEPS, Some(Pane::WindowsUpdate), None)
        }
        (_, Os::Windows, Cause::UpdatesPaused { .. }) => fix(PAUSED_STEPS, Some(Pane::WindowsUpdate), None),
        (_, Os::Windows, Cause::UpdatesOffByPolicy) => {
            fix(POLICY_UPDATES_STEPS, None, Some(FixCommand::UpdatesPolicy))
        }
        (_, Os::Windows, Cause::UpdateAgentOff) => fix(AGENT_OFF_STEPS, Some(Pane::WindowsUpdate), None),
        (_, Os::Windows, Cause::ReleaseEnded { .. }) => fix(ENDED_STEPS, Some(Pane::WindowsUpdate), None),
        (_, Os::Windows, Cause::ReleaseNotListed { .. }) => fix(NOT_LISTED_STEPS, None, None),
        // No command changes a protector or a drive. The one command only lets Windows offer the
        // startup PIN.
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
        (_, Os::Windows, Cause::TpmOnlyProtector { has_pin: true, .. }) => fix(PREBOOT_PIN_STEPS, None, None),
        (_, Os::Windows, Cause::TpmOnlyProtector { startup_pin, .. }) => startup_pin_fix(*startup_pin),
        (_, Os::Windows, Cause::FirewallDomainOff | Cause::FirewallPrivateOff | Cause::FirewallPublicOff) => {
            fix(
                FIREWALL_STEPS,
                Some(Pane::WindowsFirewall),
                Some(FixCommand::Firewall),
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
            Some(FixCommand::Signatures),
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
        (_, Os::Windows, Cause::AutoAdminLogon) => fix(AUTOLOGIN_STEPS, None, Some(FixCommand::AutoLogin)),
        (_, Os::Windows, Cause::SecureBootOff) => fix(
            SECURE_BOOT_STEPS,
            Some(Pane::WindowsRecovery),
            Some(FixCommand::SecureBootFirmware),
        ),
        (_, Os::Windows, Cause::LegacyBoot) => fix(LEGACY_BOOT_STEPS, None, None),
        (_, Os::Windows, Cause::AdminAccount) => fix(ADMIN_ACCOUNT_STEPS, Some(Pane::WindowsOtherUsers), None),
        (_, Os::Windows, Cause::BootedAt { .. }) => fix(UPTIME_STEPS, None, None),
        ("disk_encryption" | "preboot_auth", Os::Macos, Cause::FileVaultOff) => Some(Fix {
            steps: Cow::Borrowed(
                "Turn on FileVault: System Settings > Privacy & Security > FileVault > Turn On…",
            ),
            pane: Some(Pane::MacFileVault),
            commands: Vec::new(),
        }),
        ("firewall", Os::Macos, Cause::FirewallOff) => Some(Fix {
            steps: Cow::Borrowed("Turn on the Firewall switch: System Settings > Network > Firewall."),
            pane: Some(Pane::MacFirewall),
            commands: Vec::new(),
        }),
        ("sip_enabled", Os::Macos, Cause::SipOff | Cause::SipPartlyOff { .. }) => Some(Fix {
            steps: Cow::Borrowed(
                "Turn System Integrity Protection back on: start in Recovery, open Terminal and run 'csrutil enable', then restart.",
            ),
            pane: None,
            commands: vec![FixCommand::Sip],
        }),
        ("gatekeeper", Os::Macos, Cause::GatekeeperOff) => Some(Fix {
            steps: Cow::Borrowed(
                "Turn Gatekeeper back on: run 'sudo spctl --global-enable' in Terminal.",
            ),
            pane: None,
            commands: vec![FixCommand::Gatekeeper],
        }),
        ("os_auto_updates", Os::Macos, Cause::MacUpdateCheckOff) => Some(Fix {
            steps: Cow::Borrowed(
                "Turn on 'Check for updates': System Settings > General > Software Update > Automatic Updates (i).",
            ),
            pane: Some(Pane::MacSoftwareUpdate),
            commands: Vec::new(),
        }),
        ("os_auto_updates", Os::Macos, Cause::MacUpdateSystemFilesOff) => Some(Fix {
            steps: Cow::Borrowed(
                "Turn on 'Install system data files and security updates': System Settings > General > Software Update > Automatic Updates (i).",
            ),
            pane: Some(Pane::MacSoftwareUpdate),
            commands: Vec::new(),
        }),
        ("os_supported", Os::Macos, Cause::MacVersion { .. }) => Some(Fix {
            steps: Cow::Borrowed(
                "Install macOS 14 or newer: System Settings > General > Software Update.",
            ),
            pane: Some(Pane::MacSoftwareUpdate),
            commands: Vec::new(),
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
            commands: Vec::new(),
        }),
        ("auto_login", Os::Macos, Cause::AutoLoginUser { .. }) => Some(Fix {
            steps: Cow::Borrowed(
                "Turn off automatic login: System Settings > Users & Groups > Automatically log in as > Off.",
            ),
            pane: Some(Pane::MacUsers),
            commands: Vec::new(),
        }),
        ("antimalware_active" | "antimalware_realtime", Os::Macos, Cause::XProtectMissing) => {
            Some(Fix {
                steps: Cow::Borrowed(
                    "Install the macOS updates: System Settings > General > Software Update. They restore the XProtect files.",
                ),
                pane: Some(Pane::MacSoftwareUpdate),
                commands: Vec::new(),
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
            commands: Vec::new(),
        }),
        ("os_patch_age_days", Os::Macos, Cause::MacUpdateAt { .. }) => Some(Fix {
            steps: Cow::Borrowed("Install updates: System Settings > General > Software Update."),
            pane: Some(Pane::MacSoftwareUpdate),
            commands: Vec::new(),
        }),
        ("os_patch_age_days", Os::Macos, Cause::NoMacUpdateEntry) => Some(Fix {
            steps: Cow::Borrowed(
                "Install the latest macOS update: System Settings > General > Software Update. Then run the check again.",
            ),
            pane: Some(Pane::MacSoftwareUpdate),
            commands: Vec::new(),
        }),
        ("antimalware_signature_age_days", Os::Macos, Cause::XProtectPending { .. }) => Some(Fix {
            steps: Cow::Borrowed(
                "Install the pending XProtect update: System Settings > General > Software Update.",
            ),
            pane: Some(Pane::MacSoftwareUpdate),
            commands: Vec::new(),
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
        ("screen_lock", Os::Linux, Cause::LockOff { desktop }) => Some(Fix {
            steps: lock_off_steps(required),
            pane: linux_lock_pane(desktop),
            commands: Vec::new(),
        }),
        ("screen_lock", Os::Linux, Cause::ScreenNeverIdle) => Some(Fix {
            steps: never_idle_steps(required),
            pane: None,
            commands: Vec::new(),
        }),
        ("disk_encryption", Os::Linux, Cause::UnencryptedDevices { .. }) => {
            Some(Cow::Borrowed(LUKS_ASK_IT_STEPS).into())
        }
        ("firewall", Os::Linux, Cause::FirewallNotRead) => Some(Fix {
            steps: Cow::Borrowed(
                "No firewall service reports a state. Install and turn on one. Ubuntu: run 'sudo apt install ufw' and then 'sudo ufw enable'. Fedora: run 'sudo dnf install firewalld' and then 'sudo systemctl enable --now firewalld'.",
            ),
            pane: None,
            commands: Vec::new(),
        }),
        ("antimalware_active", Os::Linux, Cause::ClamavInactive) => {
            Some(Cow::Borrowed(CLAMAV_ASK_IT_STEPS).into())
        }
        ("os_supported", Os::Linux, Cause::DistroEnded { .. }) => Some(Fix {
            steps: Cow::Borrowed(
                "Upgrade to a release that still receives security updates. Ubuntu: run 'sudo do-release-upgrade'. Fedora: follow the Fedora upgrade guide, or ask IT.",
            ),
            pane: None,
            commands: Vec::new(),
        }),
        ("preboot_auth", Os::Linux, Cause::NeedsAdmin) => {
            Some(Cow::Borrowed(LUKS_ASK_IT_STEPS).into())
        }
        (_, Os::Linux, Cause::NeedsAdmin) if check == "log_oldest_record_days" => Some(Fix {
            steps: Cow::Borrowed(JOURNAL_GROUP_STEPS),
            pane: None,
            commands: Vec::new(),
        }),
        (_, Os::Linux, Cause::NeedsAdmin) => Some(Fix {
            steps: Cow::Borrowed(LINUX_NEEDS_ADMIN_STEPS),
            pane: None,
            commands: Vec::new(),
        }),
        ("screen_lock", Os::Linux, Cause::LockAfter { .. }) => Some(Fix {
            steps: lock_delay_steps(required),
            pane: None,
            commands: Vec::new(),
        }),
        ("auto_login", Os::Linux, Cause::AutoLoginOn) => Some(Fix {
            steps: Cow::Borrowed(AUTO_LOGIN_STEPS),
            pane: None,
            commands: Vec::new(),
        }),
        (
            "preboot_auth",
            Os::Linux,
            Cause::NoLuks
            | Cause::HardwareKeyOnly
            | Cause::LuksInKernelCmdline
            | Cause::TryEmptyPassword,
        ) => Some(Cow::Borrowed(LUKS_ASK_IT_STEPS).into()),
        (
            "os_auto_updates",
            Os::Linux,
            Cause::UpdateTimerOff { .. } | Cause::UpdatesDownloadOnly { .. },
        ) => Some(Cow::Borrowed(UPDATES_ASK_IT_STEPS).into()),
        (
            "antimalware_signature_age_days",
            Os::Linux,
            Cause::ClamavNoDatabase | Cause::ClamavDatabaseFrom { .. },
        ) => Some(Cow::Borrowed(CLAMAV_ASK_IT_STEPS).into()),
        (
            "web_protection",
            Os::Linux,
            Cause::BrowserOff { .. }
            | Cause::BrowserUnreadable { .. }
            | Cause::SandboxedBrowser { .. }
            | Cause::NoBrowser,
        ) => Some(Cow::Borrowed(BROWSER_ASK_IT_STEPS).into()),
        ("log_oldest_record_days", Os::Linux, Cause::JournalOldest { .. }) => Some(Fix {
            steps: Cow::Borrowed(JOURNAL_GROUP_STEPS),
            pane: None,
            commands: Vec::new(),
        }),
        ("uptime_days", Os::Linux, Cause::BootedAt { .. }) => Some(Fix {
            steps: Cow::Borrowed(RESTART_STEPS),
            pane: None,
            commands: Vec::new(),
        }),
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

/// The day of `at` in the time zone of this computer, as the owner reads it. A computer whose zone
/// the system does not give reads the day in UTC.
fn local_day(at: time::OffsetDateTime) -> Option<time::Date> {
    let offset = time::UtcOffset::local_offset_at(at).unwrap_or(time::UtcOffset::UTC);
    day_in(at, offset)
}

/// The day of `at` in `offset`.
fn day_in(at: time::OffsetDateTime, offset: time::UtcOffset) -> Option<time::Date> {
    at.checked_to_offset(offset).map(|at| at.date())
}

/// The steps for a log that keeps too few days: the sizes to raise, and the day when the check
/// passes if nothing more is overwritten. `oldest` is the time of the oldest record of the shorter
/// log, and that record reaches the required age at `oldest` plus the required days, so the day is
/// the day of that instant in the zone of this computer. A day that the calendar cannot hold is left out.
/// With the files of both logs, the card also says whether each log is large enough, and offers the
/// command that sets the size of a log that is too small. Without them it keeps the steps for the
/// owner's own hand.
fn log_days_fix(
    required: Option<&Accepted>,
    security: u32,
    system: u32,
    oldest: Option<i64>,
    files: Option<&LogFiles>,
) -> Option<Fix> {
    let have = security.min(system);
    let days = match required {
        Some(Accepted::Min(limit)) => u32::try_from(limit.min).ok().filter(|days| *days > have),
        _ => None,
    };
    let passes = days
        .zip(oldest)
        .and_then(|(days, oldest)| oldest.checked_add(i64::from(days) * 86_400))
        .and_then(|at| time::OffsetDateTime::from_unix_timestamp(at).ok())
        .and_then(local_day);
    if let (Some(files), Some(days), Some(day)) = (files, days, passes) {
        return Some(log_size_fix(files, days, &iso_date(day)));
    }
    Some(Fix {
        steps: match passes {
            Some(day) => Cow::Owned(format!(
                "Raise the maximum size of the Security and System event logs: open Event Viewer > Windows Logs > Security (then System) > Properties > Maximum log size and enter a larger number. Do not lower a size that is already larger. History that is gone does not come back. With nothing overwritten, the check passes on {}.",
                iso_date(day)
            )),
            None => Cow::Borrowed(LOG_STEPS),
        },
        pane: Some(Pane::EventViewer),
        commands: Vec::new(),
    })
}

/// The card of a log history that is too short when the check read the files of both logs. A log
/// that is too busy for any size ends the card at once. Otherwise each log adds what it needs: a
/// policy that sets its size (in force, or not yet read by Windows), or a size to raise with a
/// command. A card with a command names the new size of each log, and one with only policies names
/// each of them. `day` is the day when the check can pass.
fn log_size_fix(files: &LogFiles, days: u32, day: &str) -> Fix {
    let logs = [
        (EventLog::Security, &files.security),
        (EventLog::System, &files.system),
    ];
    let rooms = logs.map(|(log, file)| (log, file, room(file, days)));
    if let Some((log, file, _)) = rooms.iter().find(|(_, _, room)| *room == Room::TooBusy) {
        let steps = match file.policy {
            // A policy that Windows has not read yet: the size to ask for is above what Windows accepts.
            Some(policy) if policy != file.max => format!(
                "The company policy sets the maximum size of the {} log to {} MB, and it applies after the Event Log service restarts or the computer restarts. The log grows too fast for {days} days of history, and no size that this app can ask for holds them. Tell IT.",
                log.name(),
                policy / MIB
            ),
            _ => format!(
                "This computer writes so many events that even {LOG_MIB_LARGEST} MB, the largest size that this app sets, does not hold {days} days of history. Tell IT."
            ),
        };
        return Fix {
            steps: Cow::Owned(steps),
            pane: Some(Pane::EventViewer),
            commands: Vec::new(),
        };
    }
    if rooms.iter().any(|(_, _, room)| *room == Room::Unknown) {
        return Fix {
            steps: Cow::Borrowed(
                "The app cannot tell yet how fast the event logs fill, because the records of a log cover less than an hour or their times do not follow each other. Check again later.",
            ),
            pane: None,
            commands: Vec::new(),
        };
    }
    let commands: Vec<FixCommand> = rooms
        .iter()
        .filter_map(|(log, _, room)| match room {
            Room::Raise { mib } => Some(FixCommand::LogSize {
                log: *log,
                mib: *mib,
            }),
            _ => None,
        })
        .collect();
    let mut sentences: Vec<String> = Vec::new();
    if !commands.is_empty() {
        sentences.push(format!(
            "At this size the logs do not hold {days} days of history."
        ));
        for (log, file, room) in &rooms {
            if matches!(room, Room::Raise { .. }) {
                sentences.push(if file.retain {
                    format!(
                        "The {} log keeps its old events, so when it is full Windows refuses new events unless archiving is set.",
                        log.name()
                    )
                } else {
                    format!(
                        "When the {} log is full, Windows overwrites its oldest events.",
                        log.name()
                    )
                });
            }
        }
    }
    let mut waits = false;
    for (log, file, room) in &rooms {
        match room {
            Room::Policy { mib } => {
                waits = true;
                sentences.push(format!(
                    "A policy sets the maximum size of the {} log to {} MB, so a change on this computer has no effect.",
                    log.name(),
                    file.max_mib()
                ));
                sentences.push(format!(
                    "Ask the person who manages the policy to set at least {mib} MB."
                ));
            }
            Room::PolicyPending {
                mib,
                holds_now,
                holds_after,
            } => {
                sentences.push(format!(
                    "The company policy sets the maximum size of the {} log to {} MB, and it applies after the Event Log service restarts or the computer restarts.",
                    log.name(),
                    file.policy.unwrap_or(file.max) / MIB
                ));
                sentences.push(format!(
                    "Until then the log is limited to {} MB.",
                    file.max_mib()
                ));
                if *holds_after {
                    sentences.push(format!(
                        "Restart the computer. After that, the size of the policy holds {days} days of history."
                    ));
                } else {
                    if *holds_now {
                        sentences.push(format!(
                            "Until the restart the log holds {days} days of history, but the size of the policy does not."
                        ));
                    }
                    sentences.push(format!(
                        "Ask the person who manages the policy to set at least {mib} MB."
                    ));
                }
            }
            _ => {}
        }
    }
    if commands.is_empty() {
        if sentences.is_empty() {
            return Fix {
                steps: Cow::Owned(format!(
                    "The logs are large enough for {days} days of history. Now only time helps: the history grows by one day each day. Do not clear the logs. The control can pass on {day} at the earliest. You do not need to do anything else."
                )),
                pane: None,
                commands,
            };
        }
        if waits {
            sentences.push("After that the history grows by one day each day.".to_owned());
        }
        return Fix {
            steps: Cow::Owned(sentences.join(" ")),
            pane: None,
            commands,
        };
    }
    // The size of each log after the command has run, and the disk that both logs can take then: the
    // new size of a log that gets one, and the size in force of the other.
    let sizes = commands
        .iter()
        .filter_map(|command| match command {
            FixCommand::LogSize { log, mib } => Some(format!("{} {mib} MB", log.name())),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join(", ");
    let total: u64 = rooms
        .iter()
        .map(|(_, file, room)| match room {
            Room::Raise { mib } => u64::from(*mib),
            _ => file.max / MIB,
        })
        .sum();
    sentences.extend([
        "Paste the command below into PowerShell run as an administrator.".to_owned(),
        format!("It sets the maximum size to {sizes} and deletes nothing."),
        format!("The two logs can then take up to {total} MB of disk."),
        "History that is gone does not come back, so this control still fails right after the change.".to_owned(),
        format!("If you make the change today, the control can pass on {day} at the earliest."),
    ]);
    Fix {
        steps: Cow::Owned(sentences.join(" ")),
        pane: Some(Pane::EventViewer),
        commands,
    }
}

/// The steps that turn the Linux screen lock on, with the longest time that the manifest allows when it names one.
fn lock_off_steps(required: Option<&Accepted>) -> Cow<'static, str> {
    match lock_limit_minutes(required) {
        Some(minutes) => Cow::Owned(format!(
            "Turn on the automatic screen lock. GNOME: Settings > Privacy > Screen Lock, turn on Automatic Screen Lock, and set the delay. KDE: System Settings > Screen Locking, turn on Lock screen automatically. The screen must lock after {minutes} min or less."
        )),
        None => Cow::Borrowed(LOCK_OFF_STEPS),
    }
}

/// The steps for a GNOME lock that is off on a screen that never goes idle, with the longest time that the manifest allows when it names one.
fn lock_off_never_idle_steps(required: Option<&Accepted>) -> Cow<'static, str> {
    match lock_limit_minutes(required) {
        Some(minutes) => Cow::Owned(format!(
            "The automatic screen lock is off, and the screen never goes idle. GNOME: in Settings > Privacy > Screen Lock, turn on Automatic Screen Lock. In Settings > Power, set Screen Blank (Blank Screen in older versions) to a time other than Never. Then set Automatic Screen Lock Delay to a short time. The screen must lock after {minutes} min or less."
        )),
        None => Cow::Borrowed(LOCK_OFF_NEVER_IDLE_STEPS),
    }
}

/// The steps for a GNOME screen that never goes idle, with the longest time that the manifest allows when it names one.
fn never_idle_steps(required: Option<&Accepted>) -> Cow<'static, str> {
    match lock_limit_minutes(required) {
        Some(minutes) => Cow::Owned(format!(
            "The screen never goes idle, so the automatic lock never starts. GNOME: in Settings > Power, set Screen Blank (Blank Screen in older versions) to a time other than Never, and in Settings > Privacy > Screen Lock, set Automatic Screen Lock Delay to a short time. The screen must lock after {minutes} min or less."
        )),
        None => Cow::Borrowed(NEVER_IDLE_STEPS),
    }
}

/// The steps that shorten the time before the Linux screen locks, with the longest time that the manifest allows when it names one.
fn lock_delay_steps(required: Option<&Accepted>) -> Cow<'static, str> {
    match lock_limit_minutes(required) {
        Some(minutes) => Cow::Owned(format!(
            "Shorten the time before the screen locks. GNOME: the check adds two times. Set Screen Blank in Settings > Power (Blank Screen in older versions) and Automatic Screen Lock Delay in Settings > Privacy > Screen Lock to short times. KDE: System Settings > Screen Locking, set the time before the lock starts to a short time. The screen must lock after {minutes} min or less."
        )),
        None => Cow::Borrowed(LOCK_DELAY_STEPS),
    }
}

/// Whether a restart cannot fix `check` on `os`: on Linux the manifest asks for a minimum uptime, and
/// a restart lowers the uptime. Windows and macOS keep their restart step.
fn restart_cannot_help(check: &str, os: Os, required: Option<&Accepted>) -> bool {
    os == Os::Linux && check == "uptime_days" && matches!(required, Some(Accepted::Min(_)))
}

/// The settings page of the automatic screen lock on the desktop that the session names. GNOME has
/// none: its Screen Lock page has a different name in each GNOME version, and the check does not
/// read the version, so the steps name the page and no button opens it.
fn linux_lock_pane(desktop: &str) -> Option<Pane> {
    desktop
        .to_lowercase()
        .contains("kde")
        .then_some(Pane::KdeScreenLocking)
}

/// The seconds of a manifest limit in minutes, as the policy takes them: at most 599 940 (166 h 39 min,
/// which is 9999 min).
fn lock_secs(minutes: u32) -> u32 {
    minutes.saturating_mul(60).min(599_940)
}

/// Adds a line that says what the command writes when the manifest asks for more minutes than
/// Windows takes (`lock_secs`). Adds nothing at or below the longest time.
fn push_longest_line(steps: &mut String, asked: u32) {
    let written = lock_secs(asked) / 60;
    if asked > written {
        steps.push('\n');
        steps.push_str(&format!(
            "The longest time that Windows accepts is {written} min, so the command writes that."
        ));
    }
}

/// The fix of a Windows screen lock when the manifest sets a limit: the limit line, and the command that
/// sets it. With `saver`, also the screen saver steps for a user without administrator rights, which
/// the card then opens.
fn windows_lock_fix(asked: u32, required: Option<&Accepted>, saver: bool) -> Fix {
    // The first line names the minutes that the manifest asks for and the minutes that the command
    // writes. They differ only above the longest time that Windows takes.
    let secs = lock_secs(asked);
    let minutes = secs / 60;
    let mut steps = format!(
        "This computer must lock after {asked} min or less. Run the command below as an administrator. Windows then locks after {minutes} min without input, and also when the screen turns off. It applies to every user of this computer. Restart the computer after it."
    );
    push_longest_line(&mut steps, asked);
    if saver {
        steps.push('\n');
        steps.push_str("Without administrator rights, use the screen saver instead.");
        steps.push('\n');
        steps.push_str(&windows_saver_steps(required));
    }
    Fix {
        steps: Cow::Owned(steps),
        pane: saver.then_some(Pane::WindowsScreenSaver),
        commands: vec![FixCommand::LockPolicy { secs }],
    }
}

/// The steps of a lock limit that is written and that Windows reads at its next start.
const RESTART_FOR_LIMIT_STEPS: &str = "The lock limit is set, but Windows counts it only after a restart. Restart the computer, then check again.";

/// The line beside the command when a policy sets the screen saver of the user: the screen saver
/// cannot be the way out, so a user without administrator rights asks IT.
const LOCK_ASK_IT_STEP: &str = "Without administrator rights, ask IT: a policy sets the screen saver, so you cannot change it in the settings.";

/// The steps that set the Windows screen saver: the setting that the check reads.
fn windows_saver_steps(required: Option<&Accepted>) -> Cow<'static, str> {
    match lock_limit_minutes(required) {
        // The same minutes as the command: the dialog takes at most 9999 too.
        Some(minutes) => Cow::Owned(format!(
            "Open the screen saver settings: Settings > Personalization > Lock screen > Screen saver. Choose a screen saver other than (None). Set Wait to {} min or less. Turn on 'On resume, display logon screen'. Select OK.",
            lock_secs(minutes) / 60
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
// The steps of BitLocker name the pages of Windows. No command changes a protector or a drive: a
// command that does can lock the owner out, and it names a drive that may not be the system drive.
// The one command only lets Windows offer the startup PIN.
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
// The lines of the steps that set a startup PIN. A line is a step of its own for the translation.
const PIN_WHAT_LINE: &str = "You set a PIN that BitLocker asks for each time this computer starts. It is not the Windows Hello PIN or the account password.";
const PIN_SAVE_LINE: &str = "First save the recovery key: open BitLocker Drive Encryption, select Back up your recovery key for the system drive, and keep the key outside this computer. If you forget the PIN, only this key opens the drive.";
const PIN_ALLOW_LINE: &str = "Then select Run as administrator, or run the command below in PowerShell as administrator. It makes Windows offer a startup PIN and changes nothing on the drive.";
const PIN_SET_LINE: &str = "In BitLocker Drive Encryption, select Change how drive is unlocked at startup for the system drive, then Enter a PIN. Use digits only, 6 to 20 of them, or more than 6 if Windows asks for it.";
const PIN_KEYBOARD_LINE: &str = "Do not continue on a tablet without a keyboard, or when your only keyboard is a Bluetooth one: you could not type the PIN. Tell IT.";
const PIN_RESTART_LINE: &str = "Restart the computer and type the PIN. If the number keys do not work, use F1 to F9 for 1 to 9 and F10 for 0. Then run the check again.";
const PIN_NOT_OFFERED_LINE: &str = "If BitLocker does not offer a PIN, tell IT.";
const PIN_HOME_STEPS: &str = "Windows Home cannot set a startup PIN. Windows Pro can. Ask IT whether you need Windows Pro or an exception.";
const PIN_NO_RECOVERY_KEY_STEPS: &str = "The system drive has no BitLocker recovery key, so a forgotten PIN would lock you out for good. Do not set a PIN yet. Ask IT to add a recovery key first.";
const PIN_BLOCKED_STEPS: &str = "A policy on this computer does not allow a startup PIN. This app does not change a policy that somebody set. Ask IT to change 'Require additional authentication at startup'.";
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
const ADMIN_ACCOUNT_STEPS: &str = "Make a second administrator account first: open Settings > Accounts > Other users > Add account, select it and Change account type > Administrator. Sign out, sign in to the second account and check that it works. In that account open Settings > Accounts > Other users, select the account that you used before and Change account type > Standard user. Then sign out and sign in to the standard account for daily work.";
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

/// The steps of a Windows password length with no requirement to set: the rule is the computer's.
const WINDOWS_LENGTH_ASK_STEPS: &str =
    "This is a rule of this computer, not your password. Ask whoever manages this computer.";

/// The fix text for the Windows password length, picked by the minimum that the manifest requires:
/// a limit that Local Security Policy takes, or one that Windows does not allow. Without a required
/// minimum, it gives only the ask-whoever-manages-it text. The caller passes a minimum only when the
/// measured length is below it (see `windows_length_fix`), so a minimum of zero or less never reaches
/// this text.
fn windows_length_hint(required: Option<&Accepted>) -> Cow<'static, str> {
    match required {
        Some(Accepted::Min(limit)) if limit.min <= 128 => Cow::Owned(format!(
            "This is a rule of this computer, not your password. Open Local Security Policy (on Windows Pro, Enterprise or Education, not Home) > Account Policies > Password Policy > Minimum password length, set it to at least {}, with 'Relax minimum password length limits' enabled (needs Windows 10 version 2004 or later), or ask whoever manages this computer. Windows Home has no Local Security Policy.",
            limit.min
        )),
        Some(Accepted::Min(_)) => Cow::Borrowed(
            "Windows allows at most 128 characters for this rule. Ask the company to lower this requirement.",
        ),
        _ => Cow::Borrowed(WINDOWS_LENGTH_ASK_STEPS),
    }
}
/// The cause of a measured minimum password length: `none` is 0 characters, and a number is the
/// number. Any other text, such as `unknown`, has no cause.
pub(super) fn password_minimum_causes(text: &str) -> Vec<Cause> {
    let chars = match text {
        "none" => 0,
        other => match other.parse::<u32>() {
            Ok(chars) => chars,
            Err(_) => return Vec::new(),
        },
    };
    vec![Cause::PasswordMinimum { chars }]
}

/// The line of the Windows password length that says what the rule covers. It is shown beside the
/// steps of a length that the command does not set, and beside the steps of one that it sets.
const PASSWORD_SCOPE_STEP: &str = "The rule covers only local accounts. It does not apply to the password of a Microsoft account or to a Windows Hello PIN, and this check does not read them.";

/// The fix of a Windows password length that is below the requirement. For 1 to 14 characters the
/// command sets the requirement; for 15 to 128 the steps name the setting; above that the text says
/// that Windows allows no more. Without a requirement that the measure falls short of, no command.
fn windows_length_fix(chars: u32, required: Option<&Accepted>) -> Fix {
    let minimum = match required {
        Some(Accepted::Min(limit)) if i64::from(chars) < i64::from(limit.min) => Some(limit.min),
        _ => None,
    };
    match minimum {
        Some(min) if (1..=14).contains(&min) => Fix {
            steps: Cow::Owned(
                [
                    format!("This is a rule of this computer, not your password. Run the command below as an administrator: it sets the minimum password length of local accounts to {min}."),
                    "Your current password stays valid. The minimum counts when a local account gets a new password.".to_owned(),
                    PASSWORD_SCOPE_STEP.to_owned(),
                    "If this check fails again later, a policy of an organization sets the minimum. Ask whoever manages this computer.".to_owned(),
                ]
                .join("\n"),
            ),
            pane: None,
            commands: u8::try_from(min)
                .map(|chars| FixCommand::PasswordLength { chars })
                .into_iter()
                .collect(),
        },
        Some(min) if min <= 128 => Fix {
            steps: Cow::Owned(format!("{}\n{PASSWORD_SCOPE_STEP}", windows_length_hint(required))),
            pane: None,
            commands: Vec::new(),
        },
        _ => Fix {
            steps: windows_length_hint(required.filter(|_| minimum.is_some())),
            pane: None,
            commands: Vec::new(),
        },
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

/// `failing` on `os`. Linux has no steps for `work_account`, so an administrator account fails only on
/// the Mac and on Windows: a manifest may accept it, and Linux has no text for it.
fn failing_on(check: &str, value: &str, os: Os) -> bool {
    if check == "work_account" {
        return os != Os::Linux && value != "standard";
    }
    failing(check, value)
}

fn fix_hint_version(
    check: &str,
    value: &str,
    os: Os,
    version: u32,
    required: Option<&Accepted>,
) -> Option<Cow<'static, str>> {
    if check == "screen_lock" && os == Os::Windows && failing(check, value) && value != "unknown" {
        return Some(windows_saver_steps(required));
    }
    fix_hint_text(check, value, os, version).map(Cow::Borrowed)
}

const GENERIC_UNKNOWN_STEPS: &str =
    "This check could not read the setting. Run the check again; if it stays unknown, tell IT.";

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
        ("os_auto_updates" | "os_patch_age_days", Os::Linux) => Some(UPDATES_ASK_IT_STEPS),
        ("disk_encryption" | "preboot_auth", Os::Linux) => Some(LUKS_ASK_IT_STEPS),
        ("antimalware_active" | "antimalware_signature_age_days", Os::Linux) => {
            Some(CLAMAV_ASK_IT_STEPS)
        }
        ("web_protection", Os::Linux) => Some(BROWSER_ASK_IT_STEPS),
        ("antimalware_full_scan_age_days", Os::Windows) => fix_hint_text(check, "none", os, 1),
        (
            "preboot_auth"
            | "log_oldest_record_days"
            | "process_audit"
            | "log_cleared"
            | "os_patch_age_days",
            Os::Windows,
        ) => Some(NEEDS_ADMIN_STEPS),
        _ => Some(GENERIC_UNKNOWN_STEPS),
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
        ("uptime_days", Os::Linux) => Some(RESTART_STEPS),
        ("os_auto_updates", Os::Macos) => Some(
            "Turn on automatic updates: System Settings > General > Software Update > Automatic Updates (i).",
        ),
        ("os_auto_updates", Os::Windows) => Some(UPDATES_DEFAULT_STEPS),
        ("os_auto_updates", Os::Linux) => Some(UPDATES_ASK_IT_STEPS),
        ("antimalware_realtime", Os::Macos) => Some(
            "This Mac has no antivirus switch. Install the macOS updates: System Settings > General > Software Update.",
        ),
        ("work_account", Os::Windows) => Some(ADMIN_ACCOUNT_STEPS),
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
        ("disk_encryption", Os::Linux) => Some(LUKS_ASK_IT_STEPS),
        ("firewall", Os::Macos) => {
            Some("Turn on the Firewall switch: System Settings > Network > Firewall.")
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
            "The two times add up: the screen locks after the screen saver starts or the display turns off (whichever is first) plus the delay before a password is needed. Set the screen saver in System Settings > Wallpaper > Screen Saver… > Start Screen Saver… (on macOS 15 and older: System Settings > Lock Screen > Start Screen Saver when inactive). Set the display in System Settings > Lock Screen: 'Turn display off when inactive' (on a MacBook: 'Turn display off on power adapter when inactive' and 'Turn display off on battery when inactive'). Set the password delay there: 'Require password after screen saver begins or display is turned off'. Setting the password to Immediately is the usual fix. Ask IT for the longest time it allows.",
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
        ("os_patch_age_days", Os::Linux) => Some(UPDATES_ASK_IT_STEPS),
        ("password_min_length", Os::Macos) => Some(
            "This is a rule of this computer, not your password. The open-pact app can raise it with an admin prompt, or ask whoever manages this computer.",
        ),
        ("password_min_length", Os::Windows) => Some(WINDOWS_LENGTH_ASK_STEPS),
        ("password_min_length", Os::Linux) => Some(
            "Set 'minlen' in /etc/security/pwquality.conf and make sure PAM uses pam_pwquality.",
        ),
        ("password_set", Os::Macos) => {
            Some("Set a login password: System Settings > Users & Groups.")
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
        ("antimalware_active", Os::Linux) => Some(CLAMAV_ASK_IT_STEPS),
        ("preboot_auth", Os::Macos) => {
            Some("Enable FileVault in System Settings > Privacy & Security > FileVault.")
        }
        ("preboot_auth", Os::Linux) => Some(LUKS_ASK_IT_STEPS),
        // No cause narrows `none`: the state of the drive is unread, so the text does not say that it is off.
        ("preboot_auth", Os::Windows) if value == "none" => Some(GENERIC_UNKNOWN_STEPS),
        ("preboot_auth", Os::Windows) => Some(PREBOOT_UNKNOWN_STEPS),
        ("antimalware_signature_age_days", Os::Macos) => Some(
            "Install any available updates in System Settings > General > Software Update. Under Automatic Updates, keep “Install system data files and security updates” on.",
        ),
        ("antimalware_signature_age_days", Os::Linux) => Some(CLAMAV_ASK_IT_STEPS),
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
        ("web_protection", _) => Some(BROWSER_ASK_IT_STEPS),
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
    fn a_log_date_too_far_for_the_calendar_gives_the_steps_without_a_day() {
        // 2_912_107 days after the oldest record is 9999-12-31T23:59Z, a valid date in UTC. 2_912_200
        // days is past the calendar in every zone, the earliest offset (UTC-12) included.
        let min = Accepted::Min(open_pact_core::Minimum {
            min: 2_912_200,
            values: Default::default(),
        });
        let fix = log_days_fix(Some(&min), 31, 12, Some(1_796_255_940), None).expect("a fix");
        assert_eq!(fix.steps, LOG_STEPS);
    }

    #[test]
    fn a_day_past_the_calendar_in_an_offset_is_none() {
        let at = time::OffsetDateTime::from_unix_timestamp(253_402_300_740).unwrap();
        assert_eq!(
            day_in(at, time::UtcOffset::from_hms(1, 0, 0).unwrap()),
            None
        );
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
                    let command = fix.command_text().unwrap_or_default();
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
        assert!(!fix.steps.contains("the command below") && fix.command_text().is_none());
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
    fn an_administrator_account_gets_the_steps_of_its_own_system() {
        let fix = mac_fix("work_account", "admin", &[Cause::AdminAccount]);
        assert!(fix.steps.contains("standard user"), "{}", fix.steps);
        assert_eq!(fix.pane, Some(Pane::MacUsers));
        let windows = fix_for_rule(
            "builtin:work_account@1",
            "work_account",
            "admin",
            Os::Windows,
            None,
            &[Cause::AdminAccount],
        )
        .unwrap();
        assert_eq!(windows.pane, Some(Pane::WindowsOtherUsers));
        assert!(
            fix_for_rule(
                "builtin:work_account@1",
                "work_account",
                "admin",
                Os::Linux,
                None,
                &[Cause::AdminAccount],
            )
            .is_none()
        );
        assert_eq!(fix_hint("work_account", "unknown", Os::Linux), None);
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
    fn a_browser_that_cannot_be_read_adds_no_step_beside_one_that_is_off() {
        let causes = [
            Cause::MacBrowserOff {
                browser: "Firefox".to_owned(),
            },
            Cause::BrowserUnreadable {
                browser: "Google Chrome".to_owned(),
            },
        ];
        let fix = mac_fix("web_protection", "off", &causes);
        assert_eq!(fix.steps, mac_browser_steps("Firefox").unwrap());
        assert!(
            !fix.steps.contains("Open the browser once"),
            "{}",
            fix.steps
        );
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
            assert_eq!(sip.command_text().as_deref(), Some("csrutil enable"));
        }
        let gatekeeper = mac_fix("gatekeeper", "off", &[Cause::GatekeeperOff]);
        assert_eq!(
            gatekeeper.command_text().as_deref(),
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
    fn an_unreadable_linux_area_keeps_its_ask_it_step() {
        for (check, step) in [
            ("os_auto_updates", UPDATES_ASK_IT_STEPS),
            ("disk_encryption", LUKS_ASK_IT_STEPS),
            ("preboot_auth", LUKS_ASK_IT_STEPS),
            ("antimalware_active", CLAMAV_ASK_IT_STEPS),
            ("antimalware_signature_age_days", CLAMAV_ASK_IT_STEPS),
            ("web_protection", BROWSER_ASK_IT_STEPS),
        ] {
            assert_eq!(
                fix_hint(check, "unknown", Os::Linux).as_deref(),
                Some(step),
                "{check}"
            );
        }
    }

    #[test]
    fn every_failing_value_has_a_hint_on_every_os() {
        for (check, good) in COMPLIANT {
            for os in Os::ALL {
                for value in ["none", "off", "on", "no", "31", "unknown"] {
                    if good.contains(&value)
                        || (*check == "secure_boot" && os == Os::Macos)
                        || (*check == "work_account" && os == Os::Linux)
                    {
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
            Some(GENERIC_UNKNOWN_STEPS),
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
            Some(LUKS_ASK_IT_STEPS),
        );
    }

    fn minimum(min: i32) -> Accepted {
        Accepted::Min(open_pact_core::Minimum {
            min,
            values: Default::default(),
        })
    }

    /// The steps of the Windows password length for a result with no causes: the text of the value
    /// gives its cause (`implied_causes`), as it does for a claim or a check of an older client.
    fn windows_length_steps(value: &str, required: Option<&Accepted>) -> Cow<'static, str> {
        fix_for_rule(
            "builtin:password_min_length@1",
            "password_min_length",
            value,
            Os::Windows,
            required,
            &[],
        )
        .unwrap()
        .steps
    }

    #[test]
    fn the_password_length_hints_name_no_control_of_an_app() {
        let mut hints = vec![fix_hint("password_min_length", "4", Os::Macos).unwrap()];
        for min in [None, Some(10), Some(14), Some(15), Some(128), Some(129)] {
            let required = min.map(minimum);
            hints.push(windows_length_steps("4", required.as_ref()));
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
    fn the_windows_length_hint_is_one_instruction_picked_by_the_minimum() {
        let hint = |min: Option<i32>| {
            let required = min.map(minimum);
            windows_length_steps("none", required.as_ref())
        };
        for min in [15, 128] {
            let text = hint(Some(min));
            assert!(
                text.contains(&format!("set it to at least {min},")),
                "{min}"
            );
            assert!(text.contains("Local Security Policy"), "{min}");
            assert!(
                text.contains("Relax minimum password length limits"),
                "{min}"
            );
            assert!(text.contains("Windows 10 version 2004 or later"), "{min}");
            assert!(!text.contains("net accounts"), "{min}");
            assert!(!text.contains("<N>"), "{min}");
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
        assert_eq!(
            fix.commands,
            [crate::checks::FixCommand::LockPolicy { secs: 300 }]
        );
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
    fn every_failing_windows_lock_cause_with_a_limit_gives_exactly_the_one_command() {
        let required = max(5);
        let causes = [
            Cause::LockPolicy { secs: 1200 },
            Cause::SaverByPolicy,
            Cause::SaverNone,
            Cause::SaverOff,
            Cause::SaverNotSecure,
            Cause::SaverNeverStarts,
            Cause::SaverWait { secs: 1200 },
            Cause::SaverFileMissing,
            Cause::ScreenOffLock {
                off: 240,
                delay: 240,
                source: None,
            },
            Cause::SleepLock {
                secs: 1200,
                source: Some(crate::checks::PowerSource::Battery),
            },
            // A record of an older client names the time only: it gets the same button.
            Cause::LockAfter { secs: 1200 },
        ];
        for cause in causes {
            let fix = windows_fix(Some(&required), "gt_15min", std::slice::from_ref(&cause))
                .unwrap_or_else(|| panic!("{cause:?}"));
            assert_eq!(
                fix.commands,
                [crate::checks::FixCommand::LockPolicy { secs: 300 }],
                "{cause:?}"
            );
            // Without a limit in the manifest there is no number to set, so no command.
            let free = windows_fix(None, "gt_15min", std::slice::from_ref(&cause)).unwrap();
            assert!(free.commands.is_empty(), "{cause:?}");
        }
    }

    #[test]
    fn a_limit_that_windows_does_not_take_is_cut_to_what_it_takes() {
        assert_eq!(lock_secs(5), 300);
        assert_eq!(lock_secs(9999), 599_940);
        let huge = max(i32::MAX);
        let fix =
            windows_fix(Some(&huge), "gt_15min", &[Cause::LockPolicy { secs: 1200 }]).unwrap();
        assert_eq!(
            fix.commands,
            [crate::checks::FixCommand::LockPolicy { secs: 599_940 }]
        );
        // The steps name the requirement as the manifest has it, and say what the button writes.
        assert!(
            fix.steps
                .contains("set the policy to 2147483647 min or less"),
            "{}",
            fix.steps
        );
        assert!(
            fix.steps.contains(
                "The longest time that Windows accepts is 9999 min, so the command writes that."
            ),
            "{}",
            fix.steps
        );
        let exact = max(10_000);
        let cut = windows_fix(Some(&exact), "none", &[Cause::SaverNone]).unwrap();
        assert!(
            cut.steps.contains("lock after 10000 min or less"),
            "{}",
            cut.steps
        );
        assert!(
            cut.steps
                .contains("Windows then locks after 9999 min without input"),
            "{}",
            cut.steps
        );
        assert!(
            cut.steps.contains("is 9999 min, so the command writes"),
            "{}",
            cut.steps
        );
        // At the longest time itself, or below it, the line is not added.
        for fitting in [max(9999), max(5)] {
            let fit = windows_fix(Some(&fitting), "none", &[Cause::SaverNone]).unwrap();
            assert!(
                !fit.steps.contains("longest time that Windows accepts"),
                "{}",
                fit.steps
            );
        }
        assert_eq!(
            cut.commands,
            [crate::checks::FixCommand::LockPolicy { secs: 599_940 }]
        );
        let none = windows_fix(Some(&huge), "none", &[Cause::SaverNone]).unwrap();
        assert!(
            none.steps.contains("lock after 2147483647 min or less"),
            "{}",
            none.steps
        );
        assert!(
            none.steps.contains("locks after 9999 min"),
            "{}",
            none.steps
        );
    }

    #[test]
    fn a_limit_that_is_written_and_not_read_yet_asks_for_a_restart_and_no_command() {
        let required = max(5);
        // The written limit fits the manifest: only a restart is missing.
        let fix = windows_fix(
            Some(&required),
            "none",
            &[
                Cause::LockPolicyAfterRestart { secs: 300 },
                Cause::SaverNone,
            ],
        )
        .unwrap();
        assert!(fix.steps.contains("Restart the computer"), "{}", fix.steps);
        assert!(fix.commands.is_empty() && fix.pane.is_none(), "{fix:?}");
        // A written limit that is too long is not helped by a restart: the next cause writes a fitting one.
        let long = windows_fix(
            Some(&required),
            "none",
            &[
                Cause::LockPolicyAfterRestart { secs: 1200 },
                Cause::SaverNone,
            ],
        )
        .unwrap();
        assert_eq!(
            long.commands,
            [crate::checks::FixCommand::LockPolicy { secs: 300 }]
        );
        // Without a limit in the manifest, a restart is all that the steps can name.
        let free =
            windows_fix(None, "none", &[Cause::LockPolicyAfterRestart { secs: 300 }]).unwrap();
        assert!(
            free.steps.contains("Restart the computer"),
            "{}",
            free.steps
        );
    }

    #[test]
    fn a_policy_on_the_saver_leaves_the_button_and_the_line_for_it() {
        let required = max(5);
        // The power settings decide, a policy sets the saver: the check names the policy first.
        let fix = windows_fix(
            Some(&required),
            "gt_15min",
            &[
                Cause::SaverByPolicy,
                Cause::SleepLock {
                    secs: 1200,
                    source: None,
                },
            ],
        )
        .unwrap();
        assert_eq!(fix.pane, None);
        assert_eq!(
            fix.commands,
            [crate::checks::FixCommand::LockPolicy { secs: 300 }]
        );
        assert!(fix.steps.contains("ask IT"), "{}", fix.steps);
        assert!(
            !fix.steps
                .contains("Without administrator rights, use the screen saver"),
            "{}",
            fix.steps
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
            fix.command_text().as_deref(),
            Some(
                r#"reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v InactivityTimeoutSecs /t REG_DWORD /d 300 /f"#
            )
        );
        // The seconds come from the requirement, and the value is all that the command carries.
        assert_eq!(
            fix.commands,
            [crate::checks::FixCommand::LockPolicy { secs: 300 }]
        );
        assert!(fix.steps.contains("5 min or less"), "{}", fix.steps);
        // Without a limit there is no number to put in a command.
        let none = windows_fix(None, "gt_15min", &[Cause::LockPolicy { secs: 1200 }]).unwrap();
        assert_eq!(none.command_text(), None);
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
        // The machine limit decides, so the card gives its line and its command, and no page.
        assert_eq!(fix.pane, None);
        assert_eq!(
            fix.commands,
            [crate::checks::FixCommand::LockPolicy { secs: 300 }]
        );
        assert!(fix.steps.contains("5 min or less"), "{}", fix.steps);
        assert!(!fix.steps.contains("Screen saver"), "{}", fix.steps);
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
        assert!(steps("os_patch_age_days", Os::Linux).contains("security updates"));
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

    fn minimum(min: i32) -> Accepted {
        Accepted::Min(open_pact_core::Minimum {
            min,
            values: Default::default(),
        })
    }

    /// The fix of a Windows control that fails with \`value\` and these \`causes\`.
    fn fix_of(check: &str, value: &str, required: Option<&Accepted>, causes: &[Cause]) -> Fix {
        fix_for_rule(
            &format!("builtin:{check}@1"),
            check,
            value,
            Os::Windows,
            required,
            causes,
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
                tpm_only(false, StartupPin::NotSet),
                "Back up your recovery key",
            ),
            (
                "preboot_auth",
                "hardware_only",
                tpm_only(false, StartupPin::Blocked),
                "Require additional authentication at startup",
            ),
            (
                "preboot_auth",
                "hardware_only",
                tpm_only(true, StartupPin::Unknown),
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
        let command =
            |check, value, cause: Cause| fix_of(check, value, None, &[cause]).command_text();
        // The card never offers a command that changes a protector, turns BitLocker on, or names a
        // drive: those steps are for the page of Windows, or for IT. The one command of a BitLocker
        // cause is `AllowStartupPin`, and only where nobody set the policy (see
        // `the_only_bitlocker_command_lets_windows_offer_the_pin`).
        for (check, value, cause) in [
            (
                "preboot_auth",
                "hardware_only",
                tpm_only(true, StartupPin::NotSet),
            ),
            (
                "preboot_auth",
                "hardware_only",
                tpm_only(false, StartupPin::Allowed),
            ),
            (
                "preboot_auth",
                "hardware_only",
                tpm_only(false, StartupPin::Blocked),
            ),
            (
                "preboot_auth",
                "hardware_only",
                tpm_only(false, StartupPin::Home),
            ),
            (
                "preboot_auth",
                "hardware_only",
                tpm_only(false, StartupPin::NoRecoveryKey),
            ),
            (
                "preboot_auth",
                "hardware_only",
                tpm_only(false, StartupPin::Unknown),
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
            assert_eq!(fix.command_text(), None, "{cause:?}");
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

    fn tpm_only(has_pin: bool, startup_pin: StartupPin) -> Cause {
        Cause::TpmOnlyProtector {
            has_pin,
            startup_pin,
        }
    }

    fn startup_pin_fix_of(has_pin: bool, startup_pin: StartupPin) -> Fix {
        fix_of(
            "preboot_auth",
            "hardware_only",
            None,
            &[tpm_only(has_pin, startup_pin)],
        )
    }

    #[test]
    fn the_only_bitlocker_command_lets_windows_offer_the_pin() {
        // Where nobody set the policy: the button, the page, and the one guarded block of the copy box.
        let not_set = startup_pin_fix_of(false, StartupPin::NotSet);
        assert_eq!(not_set.commands, [FixCommand::AllowStartupPin]);
        assert_eq!(not_set.pane, Some(Pane::BitLocker));
        let copied = not_set.command_text().unwrap();
        assert_eq!(copied.lines().count(), 1);
        assert!(
            copied.contains("-notcontains 'UseAdvancedStartup'"),
            "{copied}"
        );
        // Each step is a line of its own, so that the app words each one by itself.
        assert_eq!(not_set.steps.lines().count(), 7, "{}", not_set.steps);
        assert!(not_set.steps.contains("Run as administrator"));
        assert!(not_set.steps.contains("in PowerShell as administrator"));
        assert!(!not_set.steps.contains("administrator terminal"));
        // Where Windows offers the PIN already: the page and no command.
        let allowed = startup_pin_fix_of(false, StartupPin::Allowed);
        assert!(allowed.commands.is_empty());
        assert_eq!(allowed.pane, Some(Pane::BitLocker));
        assert_eq!(allowed.steps.lines().count(), 6, "{}", allowed.steps);
        assert!(!allowed.steps.contains("Run as administrator"));
        // The keyboard warning stands before the line that sets the PIN, in both lists, and names
        // the Bluetooth keyboard too.
        for steps in [&not_set.steps, &allowed.steps] {
            let lines: Vec<&str> = steps.lines().collect();
            let warning = lines
                .iter()
                .position(|line| line.contains("Bluetooth"))
                .expect("the warning");
            let set = lines
                .iter()
                .position(|line| line.contains("Enter a PIN"))
                .expect("the line that sets the PIN");
            assert_eq!(warning + 1, set, "{steps}");
            assert!(
                lines[warning].contains("tablet without a keyboard"),
                "{steps}"
            );
            assert_eq!(
                lines.last(),
                Some(&"If BitLocker does not offer a PIN, tell IT.")
            );
        }
        // Every other state, and a PIN beside the TPM protector: neither a command nor a page.
        for fix in [
            startup_pin_fix_of(false, StartupPin::Home),
            startup_pin_fix_of(false, StartupPin::NoRecoveryKey),
            startup_pin_fix_of(false, StartupPin::Blocked),
            startup_pin_fix_of(false, StartupPin::Unknown),
            startup_pin_fix_of(true, StartupPin::NotSet),
            startup_pin_fix_of(true, StartupPin::Allowed),
        ] {
            assert!(fix.commands.is_empty() && fix.pane.is_none(), "{fix:?}");
        }
        // No BitLocker cause, with any state, gets a text with a protector command or a drive.
        let mut causes = vec![
            Cause::BitLockerOff { home: false },
            Cause::BitLockerOff { home: true },
            Cause::BitLockerSuspended { home: false },
            Cause::BitLockerSuspended { home: true },
            Cause::BitLockerConverting { encrypting: true },
            Cause::BitLockerConverting { encrypting: false },
        ];
        for startup_pin in [
            StartupPin::Unknown,
            StartupPin::Home,
            StartupPin::NoRecoveryKey,
            StartupPin::Blocked,
            StartupPin::NotSet,
            StartupPin::Allowed,
        ] {
            causes.push(tpm_only(false, startup_pin));
            causes.push(tpm_only(true, startup_pin));
        }
        for cause in causes {
            // The causes of a TPM-only drive come from the startup control only.
            let checks: &[&str] = if matches!(cause, Cause::TpmOnlyProtector { .. }) {
                &["preboot_auth"]
            } else {
                &["preboot_auth", "disk_encryption"]
            };
            for check in checks {
                let Some(fix) = fix_for_rule(
                    &format!("builtin:{check}@1"),
                    check,
                    "hardware_only",
                    Os::Windows,
                    None,
                    std::slice::from_ref(&cause),
                ) else {
                    continue;
                };
                let check = *check;
                let command = fix.command_text().unwrap_or_default();
                for banned in ["manage-bde", "protectors", "C:"] {
                    assert!(!command.contains(banned), "{cause:?}: {command}");
                    assert!(!fix.steps.contains(banned), "{cause:?}: {}", fix.steps);
                }
                let allowed = matches!(
                    cause,
                    Cause::TpmOnlyProtector {
                        has_pin: false,
                        startup_pin: StartupPin::NotSet
                    }
                );
                assert_eq!(
                    fix.commands.is_empty(),
                    !(allowed && check == "preboot_auth"),
                    "{cause:?} {check}"
                );
            }
        }
    }

    #[test]
    fn the_steps_of_a_startup_pin_say_to_save_the_recovery_key_before_the_change() {
        for fix in [
            startup_pin_fix_of(false, StartupPin::NotSet),
            startup_pin_fix_of(false, StartupPin::Allowed),
        ] {
            let lines: Vec<&str> = fix.steps.lines().collect();
            assert!(
                lines[1].starts_with("First save the recovery key"),
                "{lines:?}"
            );
            assert!(
                lines[1].contains("only this key opens the drive"),
                "{lines:?}"
            );
        }
    }

    #[test]
    fn the_automatic_sign_in_steps_name_the_winlogon_setting_that_the_check_reads() {
        let fix = fix_of("auto_login", "on", None, &[Cause::AutoAdminLogon]);
        assert!(fix.steps.contains("netplwiz"), "{}", fix.steps);
        assert!(fix.steps.contains("Windows Hello"), "{}", fix.steps);
        let command = fix.command_text().unwrap();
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
    fn the_event_log_steps_give_the_local_day_when_the_check_passes() {
        let required = minimum(30);
        // The oldest record of the shorter log is from 2026-12-02T23:59:00Z.
        let oldest = 1_796_255_940;
        let logs = |oldest| {
            [Cause::LogDays {
                security: 31,
                system: 12,
                oldest,
                files: None,
            }]
        };
        let fix = fix_of(
            "log_oldest_record_days",
            "12",
            Some(&required),
            &logs(Some(oldest)),
        );
        // The record is 30 days old at 2027-01-01T23:59:00Z. The steps name the day of that instant on
        // this computer; in Prague (UTC+1 in January) it is already the 2nd.
        let at = time::OffsetDateTime::from_unix_timestamp(oldest + 30 * 86_400).unwrap();
        let prague = time::UtcOffset::from_hms(1, 0, 0).unwrap();
        assert_eq!(
            day_in(at, prague),
            Some(time::Date::from_calendar_date(2027, time::Month::January, 2).unwrap())
        );
        assert!(
            fix.steps.contains(&format!(
                "passes on {}.",
                iso_date(local_day(at).expect("a day"))
            )),
            "{}",
            fix.steps
        );
        assert!(
            fix.steps
                .contains("Do not lower a size that is already larger"),
            "{}",
            fix.steps
        );
    }

    /// A log of `used` and `max` megabytes whose oldest record is `days` old.
    fn log_file(used: u64, max: u64, days: u64) -> crate::checks::LogFile {
        crate::checks::LogFile {
            span_secs: days * 86_400,
            used: used * MIB,
            max: max * MIB,
            policy: None,
            retain: false,
        }
    }

    /// The same log with a policy of `megabytes`.
    fn with_policy(file: crate::checks::LogFile, megabytes: u64) -> crate::checks::LogFile {
        crate::checks::LogFile {
            policy: Some(megabytes * MIB),
            ..file
        }
    }

    /// The fix of a log history of 12 days with the files of both logs, 90 days required.
    fn log_size_card(security: crate::checks::LogFile, system: crate::checks::LogFile) -> Fix {
        fix_of(
            "log_oldest_record_days",
            "12",
            Some(&minimum(90)),
            &[Cause::LogDays {
                security: 31,
                system: 12,
                // 2026-12-02T23:59:00Z.
                oldest: Some(1_796_255_940),
                files: Some(LogFiles { security, system }),
            }],
        )
    }

    #[test]
    fn a_log_that_is_too_small_gets_its_command_and_the_two_sizes_add_up() {
        // Security is large enough, so only System gets a command; the disk is the new System size
        // and the Security maximum.
        let one = log_size_card(log_file(20, 2816, 31), log_file(20, 20, 12));
        assert_eq!(
            one.commands,
            [FixCommand::LogSize {
                log: EventLog::System,
                mib: 256
            }]
        );
        assert_eq!(one.pane, Some(Pane::EventViewer));
        assert!(one.steps.contains("up to 3072 MB of disk"), "{}", one.steps);
        assert!(one.steps.contains("do not hold 90 days"), "{}", one.steps);
        assert!(one.steps.contains("can pass on 2027-03-0"), "{}", one.steps);
        // Both too small: two commands, Security first, one list for one prompt.
        let both = log_size_card(log_file(20, 20, 3), log_file(20, 20, 12));
        assert_eq!(
            both.commands,
            [
                FixCommand::LogSize {
                    log: EventLog::Security,
                    mib: 1024
                },
                FixCommand::LogSize {
                    log: EventLog::System,
                    mib: 256
                }
            ]
        );
        assert_eq!(
            both.command_text().as_deref(),
            Some(
                "& { $m = (Get-WinEvent -ListLog Security -ErrorAction Stop).MaximumSizeInBytes; if ($m -is [long] -and $m -lt 1073741824) { wevtutil sl Security /ms:1073741824 } }\n& { $m = (Get-WinEvent -ListLog System -ErrorAction Stop).MaximumSizeInBytes; if ($m -is [long] -and $m -lt 268435456) { wevtutil sl System /ms:268435456 } }"
            )
        );
    }

    #[test]
    fn logs_that_are_large_enough_say_that_only_time_helps_and_have_no_button() {
        let wait = log_size_card(log_file(20, 2816, 2), log_file(20, 2816, 2));
        assert!(wait.commands.is_empty());
        assert_eq!(wait.pane, None);
        assert!(
            wait.steps
                .starts_with("The logs are large enough for 90 days"),
            "{}",
            wait.steps
        );
        assert!(
            wait.steps.contains("can pass on 2027-03-0"),
            "{}",
            wait.steps
        );
    }

    #[test]
    fn a_policy_that_sets_the_size_gives_no_button_and_names_the_size_to_ask_for() {
        let policy = log_size_card(
            with_policy(log_file(20, 20, 12), 20),
            log_file(20, 2816, 12),
        );
        assert!(policy.commands.is_empty());
        assert_eq!(policy.pane, None);
        assert!(
            policy
                .steps
                .starts_with("A policy sets the maximum size of the Security log to 20 MB"),
            "{}",
            policy.steps
        );
        assert!(policy.steps.contains("at least 256 MB"), "{}", policy.steps);
    }

    #[test]
    fn the_card_names_the_new_size_of_each_log_and_not_only_their_sum() {
        // Security wraps in 1 day and System in 3, 90 days required.
        let both = log_size_card(log_file(20, 20, 1), log_file(20, 20, 3));
        assert!(
            both.steps.contains(
                "It sets the maximum size to Security 2816 MB, System 1024 MB and deletes nothing."
            ),
            "{}",
            both.steps
        );
        assert!(
            both.steps.contains("up to 3840 MB of disk"),
            "{}",
            both.steps
        );
        // One log gets a command: only it is named.
        let one = log_size_card(log_file(20, 2816, 31), log_file(20, 20, 3));
        assert!(
            one.steps
                .contains("It sets the maximum size to System 1024 MB and deletes nothing."),
            "{}",
            one.steps
        );
    }

    #[test]
    fn a_policy_that_windows_has_not_read_yet_is_no_size_in_force_and_makes_no_promise_to_wait() {
        // The System log is limited to 20 MB, a policy of 3072 MB applies after a restart.
        let pending = log_size_card(
            log_file(20, 2816, 31),
            with_policy(log_file(20, 20, 1), 3072),
        );
        assert!(pending.commands.is_empty());
        assert_eq!(pending.pane, None);
        assert!(
            pending.steps.contains("The company policy sets the maximum size of the System log to 3072 MB, and it applies after the Event Log service restarts or the computer restarts."),
            "{}",
            pending.steps
        );
        assert!(
            pending
                .steps
                .contains("Until then the log is limited to 20 MB."),
            "{}",
            pending.steps
        );
        for promise in [
            "large enough",
            "only time helps",
            "grows by one day",
            "Ask the person",
        ] {
            assert!(
                !pending.steps.contains(promise),
                "{promise}: {}",
                pending.steps
            );
        }
        // A policy that is smaller than the need asks for the size, and still has no button.
        let small = log_size_card(
            log_file(20, 2816, 31),
            with_policy(log_file(20, 20, 1), 1024),
        );
        assert!(small.commands.is_empty());
        assert!(
            small
                .steps
                .contains("Ask the person who manages the policy to set at least 2816 MB."),
            "{}",
            small.steps
        );
    }

    #[test]
    fn a_pending_policy_that_holds_the_days_says_restart_and_one_that_does_not_asks_for_a_size() {
        let logs = |security, system| log_size_card(security, system);
        // The Security log is limited to 2816 MB, which holds the 1800 MB of 90 days, and the policy
        // of 1024 MB applies after the restart: enough until then, too small after it.
        let later = logs(
            with_policy(log_file(20, 2816, 1), 1024),
            log_file(20, 2816, 31),
        );
        assert!(later.commands.is_empty());
        assert!(
            later.steps.contains(
                "Until the restart the log holds 90 days of history, but the size of the policy does not."
            ) && later
                .steps
                .contains("Ask the person who manages the policy to set at least 2816 MB."),
            "{}",
            later.steps
        );
        assert!(
            !later.steps.contains("Restart the computer."),
            "{}",
            later.steps
        );
        // 20 MB in 6 hours is 7200 MB for 90 days, above the 3840 MB of the app, and the policy of
        // 8192 MB holds it after the restart: restart, and nobody has to be told.
        let six_hours = crate::checks::LogFile {
            span_secs: 6 * 3_600,
            ..log_file(20, 20, 1)
        };
        let restart = logs(with_policy(six_hours, 8192), log_file(20, 2816, 31));
        assert!(restart.commands.is_empty());
        assert!(
            restart.steps.contains(
                "Restart the computer. After that, the size of the policy holds 90 days of history."
            ),
            "{}",
            restart.steps
        );
        assert!(!restart.steps.contains("Tell IT"), "{}", restart.steps);
        assert!(
            !restart.steps.contains("Ask the person"),
            "{}",
            restart.steps
        );
    }

    #[test]
    fn a_pending_policy_below_a_need_above_the_largest_size_names_the_policy_and_asks_it() {
        // The maximum of 8192 MB holds the 7200 MB of 90 days now. The policy of 4096 MB applies after
        // the restart and does not hold them, so the card names it and asks IT to raise it, no Tell IT.
        let six_hours = crate::checks::LogFile {
            span_secs: 6 * 3_600,
            ..log_file(20, 8192, 1)
        };
        let card = log_size_card(with_policy(six_hours, 4096), log_file(20, 2816, 31));
        assert!(card.commands.is_empty(), "{}", card.steps);
        assert!(
            card.steps.contains("The company policy sets the maximum size of the Security log to 4096 MB")
                && card.steps.contains("Until the restart the log holds 90 days of history, but the size of the policy does not.")
                && card.steps.contains("Ask the person who manages the policy to set at least 11008 MB."),
            "{}",
            card.steps
        );
        assert!(!card.steps.contains("Tell IT"), "{}", card.steps);
    }

    #[test]
    fn a_pending_policy_that_windows_cannot_hold_says_tell_it_and_names_no_size() {
        // The reviewer's input: 1536 MB in one hour, a maximum of 3072 MB and a policy of 512 MB.
        let hour = crate::checks::LogFile {
            span_secs: 3_600,
            used: 1_536 * MIB,
            max: 3_072 * MIB,
            policy: Some(512 * MIB),
            retain: false,
        };
        let card = log_size_card(hour, log_file(20, 2816, 31));
        assert!(card.commands.is_empty(), "{}", card.steps);
        assert!(
            card.steps
                .contains("The company policy sets the maximum size of the Security log to 512 MB"),
            "{}",
            card.steps
        );
        assert!(card.steps.ends_with("Tell IT."), "{}", card.steps);
        assert!(!card.steps.contains("Ask the person"), "{}", card.steps);
    }

    #[test]
    fn a_log_with_records_of_less_than_an_hour_shows_no_button_and_asks_to_check_again_later() {
        let short = crate::checks::LogFile {
            span_secs: 59 * 60,
            ..log_file(20, 20, 1)
        };
        // The other log needs a size, but the card makes no offer until both rates are known.
        let card = log_size_card(short, log_file(20, 20, 12));
        assert!(card.commands.is_empty());
        assert_eq!(card.pane, None);
        assert!(card.steps.ends_with("Check again later."), "{}", card.steps);
        // A log that is too busy still tells IT first.
        let busy = log_size_card(short, log_file(60, 20, 1));
        assert!(busy.steps.ends_with("Tell IT."), "{}", busy.steps);
    }

    #[test]
    fn a_policy_on_one_log_and_a_size_to_raise_on_the_other_name_both() {
        let both = log_size_card(with_policy(log_file(20, 20, 12), 20), log_file(20, 20, 12));
        // The System log gets its command, and the card says why the Security log gets none.
        assert_eq!(
            both.commands,
            [FixCommand::LogSize {
                log: EventLog::System,
                mib: 256
            }]
        );
        assert!(
            both.steps
                .contains("A policy sets the maximum size of the Security log to 20 MB"),
            "{}",
            both.steps
        );
        assert!(both.steps.contains("at least 256 MB"), "{}", both.steps);
        assert!(
            both.steps
                .contains("It sets the maximum size to System 256 MB"),
            "{}",
            both.steps
        );
        // Two logs under a policy that is not read yet name both policies.
        let pending = log_size_card(
            with_policy(log_file(20, 20, 12), 3072),
            with_policy(log_file(20, 20, 12), 3072),
        );
        assert!(pending.commands.is_empty());
        for name in ["Security", "System"] {
            assert!(
                pending.steps.contains(&format!(
                    "sets the maximum size of the {name} log to 3072 MB"
                )),
                "{name}: {}",
                pending.steps
            );
        }
    }

    #[test]
    fn the_card_says_that_a_log_overwrites_only_when_it_does() {
        let retaining = |file: crate::checks::LogFile| crate::checks::LogFile {
            retain: true,
            ..file
        };
        let overwrites = log_size_card(log_file(20, 20, 3), log_file(20, 2816, 2));
        assert!(
            overwrites
                .steps
                .contains("When the Security log is full, Windows overwrites its oldest events."),
            "{}",
            overwrites.steps
        );
        let retains = log_size_card(retaining(log_file(20, 20, 3)), log_file(20, 2816, 2));
        assert!(
            retains.steps.contains("The Security log keeps its old events, so when it is full Windows refuses new events unless archiving is set."),
            "{}",
            retains.steps
        );
        assert!(!retains.steps.contains("overwrites"), "{}", retains.steps);
        // One log of each kind gets its own sentence.
        let mixed = log_size_card(log_file(20, 20, 3), retaining(log_file(20, 20, 3)));
        assert!(
            mixed
                .steps
                .contains("When the Security log is full, Windows overwrites"),
            "{}",
            mixed.steps
        );
        assert!(
            mixed.steps.contains("The System log keeps its old events"),
            "{}",
            mixed.steps
        );
    }

    #[test]
    fn a_log_that_is_only_hours_old_is_too_busy_when_the_real_span_asks_for_more_than_the_largest_size()
     {
        let young = crate::checks::LogFile {
            span_secs: 2 * 3_600,
            ..log_file(20, 20, 1)
        };
        let busy = log_size_card(young, log_file(20, 2816, 31));
        assert!(busy.commands.is_empty());
        assert!(busy.steps.ends_with("Tell IT."), "{}", busy.steps);
    }

    #[test]
    fn a_log_that_is_too_busy_for_the_largest_size_tells_it() {
        let busy = log_size_card(log_file(60, 20, 1), log_file(20, 20, 12));
        assert!(busy.commands.is_empty());
        assert_eq!(busy.pane, Some(Pane::EventViewer));
        assert!(
            busy.steps.contains("even 3840 MB") && busy.steps.ends_with("Tell IT."),
            "{}",
            busy.steps
        );
    }

    #[test]
    fn a_log_history_without_the_files_or_without_a_day_keeps_the_steps_and_has_no_command() {
        let logs = |oldest, files| {
            [Cause::LogDays {
                security: 31,
                system: 12,
                oldest,
                files,
            }]
        };
        let files = Some(LogFiles {
            security: log_file(20, 20, 12),
            system: log_file(20, 20, 12),
        });
        for (required, causes) in [
            (Some(minimum(90)), logs(Some(1_796_255_940), None)),
            (Some(minimum(90)), logs(None, files)),
            (None, logs(Some(1_796_255_940), files)),
        ] {
            let fix = fix_of("log_oldest_record_days", "12", required.as_ref(), &causes);
            assert!(fix.commands.is_empty());
            assert!(
                fix.steps
                    .contains("Do not lower a size that is already larger"),
                "{}",
                fix.steps
            );
        }
    }

    #[test]
    fn a_card_holds_values_of_the_closed_list_that_the_run_path_runs() {
        use crate::checks::FixCommand;
        let logging = fix_of(
            "powershell_logging",
            "off",
            None,
            &[Cause::ScriptBlockLoggingNotSet],
        );
        assert_eq!(logging.commands, [FixCommand::ScriptBlockLogging]);
        let audit = fix_of(
            "process_audit",
            "off",
            None,
            &[Cause::AuditProcessCreationOff, Cause::AuditCommandLineOff],
        );
        assert_eq!(
            audit.commands,
            [
                FixCommand::AuditProcessCreation,
                FixCommand::AuditCommandLine
            ]
        );
        // The same cause twice is one command.
        let twice = fix_of(
            "process_audit",
            "off",
            None,
            &[Cause::AuditCommandLineOff, Cause::AuditCommandLineOff],
        );
        assert_eq!(twice.commands, [FixCommand::AuditCommandLine]);
    }

    #[test]
    fn process_auditing_shows_only_the_command_of_each_missing_part() {
        let both = fix_of(
            "process_audit",
            "off",
            None,
            &[Cause::AuditProcessCreationOff, Cause::AuditCommandLineOff],
        );
        let commands = both.command_text().unwrap();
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
        assert_eq!(both.steps.matches("the command below").count(), 1);
        let one = fix_of("process_audit", "off", None, &[Cause::AuditCommandLineOff]);
        let command = one.command_text().unwrap();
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
        // A startup value of none with no cause: the drive state is unread, so the text does not say off.
        let unread = fix_of("preboot_auth", "none", None, &[]);
        assert!(
            unread.steps.contains("could not read the setting"),
            "{}",
            unread.steps
        );
        assert!(!unread.steps.contains("off"), "{}", unread.steps);
    }

    #[test]
    fn the_password_length_never_gets_a_command() {
        let measured = |value: &str, min: i32| {
            fix_for_rule(
                "builtin:password_min_length@1",
                "password_min_length",
                value,
                Os::Windows,
                Some(&minimum(min)),
                &[],
            )
            .unwrap()
        };
        // Up to 14 characters the command sets the requirement. From 15 the steps name it, and no command.
        for min in [10, 12, 14] {
            let fix = measured("none", min);
            assert_eq!(
                fix.command_text(),
                Some(format!("net accounts /minpwlen:{min}")),
                "{min}"
            );
            assert!(fix.steps.contains(&format!("to {min}.")), "{}", fix.steps);
        }
        for min in [15, 128] {
            let fix = measured("none", min);
            assert_eq!(fix.command_text(), None, "{min}");
            assert!(
                fix.steps.contains(&format!("set it to at least {min},")),
                "{}",
                fix.steps
            );
            assert!(!fix.steps.contains("net accounts"), "{}", fix.steps);
        }
        // Above what Windows allows (129 and more) and with no requirement: no command.
        for min in [129, 1000] {
            assert_eq!(measured("none", min).command_text(), None, "{min}");
        }
        // A requirement of 0 or less is met by every length: nothing to set.
        assert_eq!(measured("none", 0).command_text(), None);
        // The command gives the requirement of the manifest, whatever length was measured below it.
        for value in ["0", "4", "11"] {
            assert_eq!(
                measured(value, 12).commands,
                [crate::checks::FixCommand::PasswordLength { chars: 12 }],
                "{value}"
            );
        }
        // The same fix comes with the cause and without it.
        let with_cause = fix_for_rule(
            "builtin:password_min_length@1",
            "password_min_length",
            "none",
            Os::Windows,
            Some(&minimum(10)),
            &[Cause::PasswordMinimum { chars: 0 }],
        );
        assert_eq!(with_cause, Some(measured("none", 10)));
        // A measured length that meets the requirement gets no steps.
        for value in ["12", "14"] {
            let met = measured(value, 12);
            assert_eq!(met.command_text(), None, "{value}");
            assert!(!met.steps.contains("at least"), "{}", met.steps);
        }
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
        assert_eq!(unknown.command_text(), None);
        // No requirement, no command.
        let free = fix_for_rule(
            "builtin:password_min_length@1",
            "password_min_length",
            "none",
            Os::Windows,
            None,
            &[],
        )
        .unwrap();
        assert_eq!(free.command_text(), None);
    }

    #[test]
    fn a_measured_length_gives_its_cause_and_a_length_that_is_no_number_gives_none() {
        assert_eq!(
            password_minimum_causes("none"),
            [Cause::PasswordMinimum { chars: 0 }]
        );
        assert_eq!(
            password_minimum_causes("8"),
            [Cause::PasswordMinimum { chars: 8 }]
        );
        for text in ["unknown", "", "-1", "many"] {
            assert!(password_minimum_causes(text).is_empty(), "{text}");
        }
    }

    #[test]
    fn a_cause_of_windows_changes_nothing_on_another_system_and_a_passing_value_has_no_fix() {
        for (check, value, cause, _) in rows() {
            for os in [Os::Macos, Os::Linux] {
                // A Mac reads these three causes too, and words its own steps for them.
                if os == Os::Macos
                    && matches!(
                        cause,
                        Cause::AdminAccount
                            | Cause::BootedAt { .. }
                            | Cause::BrowserUnreadable { .. }
                    )
                {
                    continue;
                }
                let with = fix_for_rule(
                    &format!("builtin:{check}@1"),
                    check,
                    value,
                    os,
                    None,
                    std::slice::from_ref(&cause),
                );
                let without =
                    fix_for_rule(&format!("builtin:{check}@1"), check, value, os, None, &[]);
                assert_eq!(with, without, "{check} {os:?}");
            }
        }
        assert_eq!(
            fix_for_rule(
                "builtin:auto_login@1",
                "auto_login",
                "off",
                Os::Windows,
                None,
                &[Cause::AutoAdminLogon],
            ),
            None
        );
    }

    #[test]
    fn every_cause_that_a_check_gives_has_steps_on_some_windows_or_mac_control() {
        let checks: Vec<&str> = COMPLIANT.iter().map(|(check, _)| *check).collect();
        for cause in Cause::examples() {
            // The log and the XProtect data of a Mac have no setting, and a Linux desktop or a
            // distribution that the client does not read has none either, and the patch age of Linux
            // is explained by its causes and fixed by the generic ask-IT step, so these causes only explain.
            if cause == Cause::Other
                || cause.to_string().is_empty()
                || matches!(
                    cause,
                    Cause::LogOldest { .. }
                        | Cause::XProtectFrom { .. }
                        | Cause::DesktopNotChecked { .. }
                        | Cause::DesktopNotNamed
                        | Cause::DistroNotChecked { .. }
                        | Cause::SecurityUpdatesPending
                        | Cause::LastUpgradeAt { .. }
                        | Cause::PowerNeverLocks { .. }
                )
            {
                continue;
            }
            let has_steps = checks.iter().any(|check| {
                Os::ALL
                    .into_iter()
                    .any(|os| cause_fix(check, os, None, &cause).is_some())
            });
            assert!(has_steps, "{cause:?}");
        }
    }
}

#[cfg(test)]
mod linux_cause_fix_tests {
    use super::*;
    use open_pact_core::Os;

    #[test]
    fn a_disabled_linux_lock_names_its_desktop_page() {
        let fix = fix_for_rule(
            "builtin:screen_lock@2",
            "screen_lock",
            "none",
            Os::Linux,
            None,
            &[Cause::LockOff {
                desktop: "KDE".into(),
            }],
        )
        .unwrap();
        assert_eq!(fix.pane, Some(Pane::KdeScreenLocking));
        assert!(fix.steps.contains("System Settings > Screen Locking"));
    }

    #[test]
    fn an_unread_firewall_gets_the_install_steps() {
        let fix = fix_for_rule(
            "builtin:firewall@1",
            "firewall",
            "unknown",
            Os::Linux,
            None,
            &[Cause::FirewallNotRead],
        )
        .unwrap();
        assert!(fix.steps.contains("sudo ufw enable"));
        assert_eq!(fix.command_text(), None);
    }

    #[test]
    fn a_stopped_clamav_gets_the_generic_step() {
        let fix = fix_for_rule(
            "builtin:antimalware_active@1",
            "antimalware_active",
            "no",
            Os::Linux,
            None,
            &[Cause::ClamavInactive],
        )
        .unwrap();
        assert_eq!(fix.steps, CLAMAV_ASK_IT_STEPS);
        assert_eq!(fix.command_text(), None);
    }
}

#[cfg(test)]
mod linux_new_cause_tests {
    use super::*;
    use open_pact_core::Os;

    fn fix(check: &str, value: &str, cause: Cause) -> Fix {
        fix_for_rule(
            &format!("builtin:{check}@1"),
            check,
            value,
            Os::Linux,
            None,
            &[cause],
        )
        .unwrap_or_else(|| panic!("no fix for {check} {value}"))
    }

    #[test]
    fn the_boot_unlock_causes_get_the_luks_step() {
        for cause in [
            Cause::NoLuks,
            Cause::HardwareKeyOnly,
            Cause::LuksInKernelCmdline,
            Cause::TryEmptyPassword,
        ] {
            let fix = fix("preboot_auth", "hardware_only", cause);
            assert_eq!(fix.steps, LUKS_ASK_IT_STEPS);
            assert_eq!(fix.command_text(), None);
            assert_eq!(fix.pane, None);
        }
        let needs_admin = fix("preboot_auth", "unknown", Cause::NeedsAdmin);
        assert_eq!(needs_admin.steps, LUKS_ASK_IT_STEPS);
        assert!(!needs_admin.steps.contains("sudo"));
    }

    #[test]
    fn the_update_and_antivirus_causes_get_their_generic_steps() {
        for cause in [
            Cause::UpdateTimerOff {
                unit: "apt-daily-upgrade.timer".into(),
            },
            Cause::UpdatesDownloadOnly {
                unit: "dnf5-automatic.timer".into(),
            },
        ] {
            let fix = fix("os_auto_updates", "off", cause);
            assert_eq!(fix.steps, UPDATES_ASK_IT_STEPS);
            assert_eq!(fix.command_text(), None);
        }
        let missing = fix(
            "antimalware_signature_age_days",
            "unknown",
            Cause::ClamavNoDatabase,
        );
        assert_eq!(missing.steps, CLAMAV_ASK_IT_STEPS);
        let stale = fix(
            "antimalware_signature_age_days",
            "31",
            Cause::ClamavDatabaseFrom {
                date: "2026-11-14".into(),
            },
        );
        assert_eq!(stale.steps, CLAMAV_ASK_IT_STEPS);
        assert_eq!(stale.command_text(), None);
    }

    #[test]
    fn the_browser_causes_get_the_generic_browser_step() {
        for cause in [
            Cause::BrowserOff {
                browser: "Chromium".into(),
                profile: None,
                policy: true,
            },
            Cause::BrowserOff {
                browser: "Chromium".into(),
                profile: Some("Default".into()),
                policy: false,
            },
            Cause::BrowserUnreadable {
                browser: "Chromium".into(),
            },
            Cause::SandboxedBrowser {
                browser: "Snap".into(),
            },
            Cause::NoBrowser,
        ] {
            let fix = fix("web_protection", "off", cause);
            assert_eq!(fix.steps, BROWSER_ASK_IT_STEPS);
            assert_eq!(fix.command_text(), None);
        }
    }

    #[test]
    fn the_journal_boot_and_account_causes_name_their_steps() {
        assert!(
            fix("log_oldest_record_days", "unknown", Cause::NeedsAdmin)
                .steps
                .contains("Ask IT")
        );
        assert!(
            fix(
                "log_oldest_record_days",
                "5",
                Cause::JournalOldest {
                    date: "2026-11-01".into()
                }
            )
            .steps
            .contains(JOURNAL_GROUP_STEPS)
        );
        assert!(
            fix(
                "uptime_days",
                "3",
                Cause::BootedAt {
                    date: "2026-12-01".into()
                }
            )
            .steps
            .contains("Restart this computer")
        );
    }

    #[test]
    fn windows_and_mac_keep_their_steps_for_a_minimum_uptime_and_an_admin_account() {
        let min = Accepted::Min(open_pact_core::Minimum {
            min: 2,
            values: Default::default(),
        });
        let booted = [Cause::BootedAt {
            date: "2026-12-01".into(),
        }];
        let windows = fix_for_rule(
            "builtin:uptime_days@1",
            "uptime_days",
            "1",
            Os::Windows,
            Some(&min),
            &booted,
        )
        .unwrap();
        assert_eq!(windows.steps, UPTIME_STEPS);
        let mac = fix_for_rule(
            "builtin:uptime_days@1",
            "uptime_days",
            "1",
            Os::Macos,
            Some(&min),
            &booted,
        )
        .unwrap();
        assert_eq!(mac.steps, "Restart this Mac: Apple menu > Restart.");
        let admin = fix_for_rule(
            "builtin:work_account@1",
            "work_account",
            "admin",
            Os::Windows,
            None,
            &[Cause::AdminAccount],
        )
        .unwrap();
        assert_eq!(admin.steps, ADMIN_ACCOUNT_STEPS);
    }

    #[test]
    fn a_restart_does_not_help_a_minimum_uptime() {
        let min = Accepted::Min(open_pact_core::Minimum {
            min: 2,
            values: Default::default(),
        });
        let booted = [Cause::BootedAt {
            date: "2026-12-01".into(),
        }];
        assert_eq!(
            fix_for_rule(
                "builtin:uptime_days@1",
                "uptime_days",
                "1",
                Os::Linux,
                Some(&min),
                &booted
            ),
            None
        );
        let max = Accepted::Max(open_pact_core::Maximum { max: 30 });
        assert!(
            fix_for_rule(
                "builtin:uptime_days@1",
                "uptime_days",
                "40",
                Os::Linux,
                Some(&max),
                &booted
            )
            .is_some()
        );
    }

    #[test]
    fn a_gnome_lock_that_never_starts_names_the_blank_screen_setting_and_the_limit() {
        let limit = Accepted::Max(open_pact_core::Maximum { max: 2 });
        let fix = fix_for_rule(
            "builtin:screen_lock@2",
            "screen_lock",
            "none",
            Os::Linux,
            Some(&limit),
            &[Cause::ScreenNeverIdle],
        )
        .unwrap();
        assert!(fix.steps.contains("Screen Blank"), "{}", fix.steps);
        assert!(fix.steps.contains("2 min or less"), "{}", fix.steps);
        assert!(!fix.steps.contains("Ask IT"), "{}", fix.steps);
        assert_eq!(fix.pane, None);
        // A lock that is on and slow says the limit too.
        let slow = fix_for_rule(
            "builtin:screen_lock@2",
            "screen_lock",
            "3",
            Os::Linux,
            Some(&limit),
            &[Cause::LockAfter { secs: 180 }],
        )
        .unwrap();
        assert!(slow.steps.contains("2 min or less"), "{}", slow.steps);
        // A lock that is off on GNOME has steps and no button: the check does not read the version.
        let off = fix_for_rule(
            "builtin:screen_lock@2",
            "screen_lock",
            "none",
            Os::Linux,
            None,
            &[Cause::LockOff {
                desktop: "ubuntu:GNOME".into(),
            }],
        )
        .unwrap();
        assert_eq!(off.pane, None);
        assert!(off.steps.contains("Ask IT"), "{}", off.steps);
        // A lock that is off on a screen that never goes idle has a step for both settings.
        let both = fix_for_rule(
            "builtin:screen_lock@2",
            "screen_lock",
            "none",
            Os::Linux,
            Some(&limit),
            &[
                Cause::LockOff {
                    desktop: "GNOME".into(),
                },
                Cause::ScreenNeverIdle,
            ],
        )
        .unwrap();
        assert!(
            both.steps.contains("Automatic Screen Lock") && both.steps.contains("Screen Blank"),
            "{}",
            both.steps
        );
        assert!(both.steps.contains("2 min or less"), "{}", both.steps);
    }

    #[test]
    fn the_lock_delay_and_the_automatic_login_name_their_settings() {
        let delay = fix("screen_lock", "gt_5min", Cause::LockAfter { secs: 1200 });
        assert!(delay.steps.contains("Automatic Screen Lock Delay"));
        assert_eq!(delay.pane, None);
        let login = fix("auto_login", "on", Cause::AutoLoginOn);
        assert!(login.steps.contains("Automatic Login"));
        assert_eq!(login.pane, None);
    }
}
