//! The facts that explain a failing value. A check returns them beside its value: the facts that it
//! read and that decide the value, never a guess. They are evidence for the owner. They are not
//! signed and never leave the device: the claim, the gateway and `claims.jsonl` do not hold them.

use std::fmt;

use serde::{Deserialize, Serialize};

/// The power source of a Windows power setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PowerSource {
    /// Plugged in.
    Mains,
    /// On battery.
    Battery,
}

/// Whether the owner can set a startup PIN in Windows, for a drive that the TPM chip alone unlocks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupPin {
    /// The policy could not be read, or an older client wrote the cause.
    #[default]
    Unknown,
    /// Windows Home: no startup PIN.
    Home,
    /// The drive has no recovery password: a forgotten PIN would lose the data.
    NoRecoveryKey,
    /// Somebody set the policy, and it does not allow a PIN.
    Blocked,
    /// Nobody set the policy, so Windows offers no PIN. The only state with the button.
    NotSet,
    /// Windows offers the PIN. Only the owner's step is left.
    Allowed,
}

/// One fact that the client read and that explains a value that may fail.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Cause {
    /// The read needs an elevated token, and the run had none.
    NeedsAdmin,
    /// Windows screen lock: a machine policy locks the computer after `secs`, and it decides the
    /// value whatever the screen saver says.
    LockPolicy { secs: u64 },
    /// Windows screen lock: a machine policy locks the computer after `secs`, but Windows read the
    /// policy before the value was written, so the limit counts only after the next restart. The
    /// result then leaves the limit out.
    LockPolicyAfterRestart { secs: u64 },
    /// Windows screen lock: the screen turns off after `off` seconds, and Windows asks for a password
    /// `delay` seconds after that. `source` names the power source that decides, when the two sources
    /// differ.
    ScreenOffLock {
        off: u64,
        delay: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source: Option<PowerSource>,
    },
    /// Windows screen lock: the computer sleeps after `secs`, and Windows asks for a password when it wakes.
    /// `source` names the power source that decides, when the two sources differ.
    SleepLock {
        secs: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source: Option<PowerSource>,
    },
    /// Windows screen lock: neither the screen turning off nor the sleep locks this computer.
    /// `source` names the power source where it does not, when the other one does; `some_accounts`
    /// is true when only some accounts of this computer do not lock.
    PowerNeverLocks {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source: Option<PowerSource>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        some_accounts: bool,
    },
    /// Windows password: the minimum length of local passwords is `chars`; 0 means no minimum.
    PasswordMinimum { chars: u32 },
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
    /// macOS: System Integrity Protection is on, but the protection `protection` of its configuration is off.
    SipPartlyOff { protection: String },
    /// macOS: the XProtect scan service is not registered, or its last run did not succeed.
    XProtectUnhealthy,
    /// macOS: the oldest unified log record is from `date`.
    LogOldest { date: String },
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
    MacBrowserOff { browser: String },
    /// macOS: a company policy that the user cannot change turns Safe Browsing off in `browser`.
    BrowserPolicyOff { browser: String },
    /// macOS: the scheduled run does not read the profile of a browser that no policy decides. The
    /// value is the last one that the app measured, or unknown, and only a check that the owner
    /// starts in the app names the browser.
    NeedsForegroundCheck,
    /// The Security and System event logs keep this many days of history. The shorter one counts.
    /// `oldest` is the time of the oldest record of the shorter log, in seconds since 1970, when
    /// the check read it: the day when that record reaches an age counts from it.
    LogDays {
        security: u32,
        system: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        oldest: Option<i64>,
        /// The files of both logs, read by an administrator. They decide the size that the card
        /// asks for. Missing when the check could not read them.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        files: Option<LogFiles>,
    },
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
    /// exists too, and the TPM-only protector was not deleted. `startup_pin`: whether Windows offers
    /// the owner a startup PIN.
    TpmOnlyProtector {
        has_pin: bool,
        #[serde(default)]
        startup_pin: StartupPin,
    },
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
        #[serde(default)]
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
    /// Linux screen lock: the automatic lock is off in `desktop`.
    LockOff { desktop: String },
    /// Linux screen lock: the screen locks `secs` after the last input.
    LockAfter { secs: u64 },
    /// GNOME screen lock: the screen never goes idle (Blank Screen is Never), so the lock never
    /// starts, whatever the lock setting says.
    ScreenNeverIdle,
    /// Linux screen lock: the desktop is one that the client does not read.
    DesktopNotChecked { desktop: String },
    /// Linux screen lock: the session names no desktop, so the client cannot tell which lock to read.
    DesktopNotNamed,
    /// Linux disk encryption: these local devices hold data with no encryption layer above them.
    UnencryptedDevices { names: String },
    /// Linux firewall: neither firewalld nor ufw reports a state.
    FirewallNotRead,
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
    /// Linux boot unlock: a hardware key without a PIN opens a volume with the root or swap at boot.
    HardwareKeyOnly,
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
    /// Apps of a packaging that the client does not read, where a browser may be. `browser` names
    /// the packaging: "Flatpak" or "Snap".
    SandboxedBrowser { browser: String },
    /// The client finds no browser in the places it reads.
    NoBrowser,
    /// The oldest journal entry that this account can read is from `date` (YYYY-MM-DD).
    JournalOldest { date: String },
    /// Linux patch age: the package manager lists security updates that are not installed.
    SecurityUpdatesPending,
    /// Linux patch age: the last whole-system upgrade in the package history is from `date`
    /// (YYYY-MM-DD).
    LastUpgradeAt { date: String },
    /// A kind that a newer client wrote. The card shows no line for it.
    #[serde(other)]
    Other,
}

/// The file of one event log, as the check read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogFile {
    /// Seconds from the oldest record of the log to its newest record. 0 when the newest record is
    /// not newer than the oldest one (the clock went back).
    pub span_secs: u64,
    /// The size of the file, in bytes.
    pub used: u64,
    /// The maximum size in force, in bytes.
    pub max: u64,
    /// The maximum that a policy sets, in bytes. A command on this computer does not change it.
    /// Windows reads the policy when the Event Log service starts, so it can differ from `max`
    /// until then.
    #[serde(
        default,
        deserialize_with = "policy_form",
        skip_serializing_if = "Option::is_none"
    )]
    pub policy: Option<u64>,
    /// The log keeps its old events when it is full (retention) instead of overwriting them.
    #[serde(default, skip_serializing_if = "is_false")]
    pub retain: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// The policy of a stored `LogFile`: a number of bytes, null, or the `false` that the first test
/// build wrote for "no policy". A `true` of that build names no size, so it is an error, and the
/// state reader drops that cause (see `lenient_causes`).
fn policy_form<'de, D: serde::Deserializer<'de>>(reader: D) -> Result<Option<u64>, D::Error> {
    use serde::de::Error;
    match serde_json::Value::deserialize(reader)? {
        serde_json::Value::Null | serde_json::Value::Bool(false) => Ok(None),
        serde_json::Value::Number(bytes) => bytes
            .as_u64()
            .map(Some)
            .ok_or_else(|| D::Error::custom("the policy size is no unsigned number")),
        _ => Err(D::Error::custom("the policy is no size")),
    }
}

/// Reads the causes of a stored state and drops each cause that does not parse: a cause that an
/// older client wrote in another form must never make the whole state unreadable, because the
/// scheduled run reads it before its check. A control whose causes all drop is left out.
pub(crate) fn lenient_causes<'de, D: serde::Deserializer<'de>>(
    reader: D,
) -> Result<Option<std::collections::BTreeMap<String, Vec<Cause>>>, D::Error> {
    let stored: Option<std::collections::BTreeMap<String, Vec<serde_json::Value>>> =
        Option::deserialize(reader)?;
    Ok(stored
        .map(|controls| {
            controls
                .into_iter()
                .filter_map(|(control, values)| {
                    let causes: Vec<Cause> = values
                        .into_iter()
                        .filter_map(|value| serde_json::from_value(value).ok())
                        .collect();
                    (!causes.is_empty()).then_some((control, causes))
                })
                .collect::<std::collections::BTreeMap<_, _>>()
        })
        .filter(|controls| !controls.is_empty()))
}

impl LogFile {
    /// The maximum size in whole megabytes, as the sentences write it.
    pub(crate) fn max_mib(&self) -> u64 {
        self.max / super::log_size::MIB
    }
}

/// The files of the Security log and of the System log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogFiles {
    pub security: LogFile,
    pub system: LogFile,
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
            Cause::LockPolicyAfterRestart { secs } => write!(
                f,
                "The limit of {} applies after the next restart.",
                span(*secs)
            ),
            Cause::ScreenOffLock { off, delay, source } if *delay == 0 => match source {
                None => write!(
                    f,
                    "The screen turns off after {}, and only then Windows asks for sign-in.",
                    span(*off)
                ),
                Some(PowerSource::Mains) => write!(
                    f,
                    "When plugged in, the screen turns off after {}, and only then Windows asks for sign-in.",
                    span(*off)
                ),
                Some(PowerSource::Battery) => write!(
                    f,
                    "On battery, the screen turns off after {}, and only then Windows asks for sign-in.",
                    span(*off)
                ),
            },
            Cause::ScreenOffLock { off, delay, source } => match source {
                None => write!(
                    f,
                    "The screen turns off after {} and Windows asks for sign-in {} later: {} in total.",
                    span(*off),
                    span(*delay),
                    span(off.saturating_add(*delay))
                ),
                Some(PowerSource::Mains) => write!(
                    f,
                    "When plugged in, the screen turns off after {} and Windows asks for sign-in {} later: {} in total.",
                    span(*off),
                    span(*delay),
                    span(off.saturating_add(*delay))
                ),
                Some(PowerSource::Battery) => write!(
                    f,
                    "On battery, the screen turns off after {} and Windows asks for sign-in {} later: {} in total.",
                    span(*off),
                    span(*delay),
                    span(off.saturating_add(*delay))
                ),
            },
            Cause::SleepLock { secs, source } => match source {
                None => write!(
                    f,
                    "The computer goes to sleep after {}, and only then Windows asks for sign-in.",
                    span(*secs)
                ),
                Some(PowerSource::Mains) => write!(
                    f,
                    "When plugged in, the computer goes to sleep after {}, and only then Windows asks for sign-in.",
                    span(*secs)
                ),
                Some(PowerSource::Battery) => write!(
                    f,
                    "On battery, the computer goes to sleep after {}, and only then Windows asks for sign-in.",
                    span(*secs)
                ),
            },
            Cause::PasswordMinimum { chars: 0 } => f.write_str(
                "Windows on this computer has no minimum password length, so a local account can have a short password or none.",
            ),
            Cause::PasswordMinimum { chars } => write!(
                f,
                "The minimum password length of local accounts on this computer is {chars}."
            ),
            Cause::PowerNeverLocks {
                source,
                some_accounts,
            } => f.write_str(match (source, some_accounts) {
                (None, false) => {
                    "Turning off the screen or sleep does not lock this computer either."
                }
                (None, true) => {
                    "Turning off the screen or sleep does not lock some accounts on this computer either."
                }
                (Some(PowerSource::Mains), false) => {
                    "When plugged in, turning off the screen or sleep does not lock this computer either."
                }
                (Some(PowerSource::Mains), true) => {
                    "When plugged in, turning off the screen or sleep does not lock some accounts on this computer either."
                }
                (Some(PowerSource::Battery), false) => {
                    "On battery, turning off the screen or sleep does not lock this computer either."
                }
                (Some(PowerSource::Battery), true) => {
                    "On battery, turning off the screen or sleep does not lock some accounts on this computer either."
                }
            }),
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
            Cause::SipPartlyOff { protection } => write!(
                f,
                "System Integrity Protection is on, but the protection {protection} is turned off."
            ),
            Cause::XProtectUnhealthy => f.write_str(
                "The XProtect scan service is not registered or did not run normally.",
            ),
            Cause::LogOldest { date } => write!(f, "The oldest unified log record is from {date}."),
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
            Cause::MacBrowserOff { browser } => {
                write!(f, "Safe Browsing is turned off in {browser}.")
            }
            Cause::BrowserPolicyOff { browser } => write!(
                f,
                "A company policy turns Safe Browsing off in {browser}. The settings of the browser do not change it."
            ),
            Cause::NeedsForegroundCheck => f.write_str(
                "The scheduled check does not read the browser settings of your profile. Only a check that you start in this app names the browser.",
            ),
            Cause::LogDays { security, system, files: None, .. } => write!(f, "The Security log keeps {security} d of history and the System log {system} d. The shorter one counts."),
            Cause::LogDays { security, system, files: Some(files), .. } => write!(
                f,
                "The Security log is limited to {} MB and keeps {security} d of history. The System log is limited to {} MB and keeps {system} d. The shorter one counts.",
                files.security.max_mib(),
                files.system.max_mib(),
            ),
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
            Cause::TpmOnlyProtector { has_pin: false, .. } => f.write_str("BitLocker is on, but the TPM chip unlocks the system drive by itself. Windows starts with no PIN, so anyone who has this computer gets to the sign-in screen with the drive already unlocked."),
            Cause::TpmOnlyProtector { has_pin: true, .. } => f.write_str("A startup PIN is set, but a protector with the TPM chip alone is still there, so Windows starts without the PIN."),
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
            Cause::FirewallNotRead => f.write_str("Neither firewalld nor ufw reports a state."),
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
            Cause::HardwareKeyOnly => f.write_str(
                "A key without a PIN (TPM2, FIDO2 or Clevis) unlocks a volume with the root or swap at boot, so no passphrase is asked.",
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
            Cause::SandboxedBrowser { browser } => write!(
                f,
                "The computer has {browser} apps. The client does not read a browser that is installed that way."
            ),
            Cause::NoBrowser => {
                f.write_str("The client finds no browser in the places it reads.")
            }
            Cause::JournalOldest { date } => write!(
                f,
                "The oldest journal entry that this account can read is from {date}."
            ),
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
            Cause::SipPartlyOff {
                protection: "Kext Signing".to_owned(),
            },
            Cause::XProtectUnhealthy,
            Cause::LogOldest {
                date: "2026-01-05".to_owned(),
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
            Cause::MacBrowserOff {
                browser: "Google Chrome".to_owned(),
            },
            Cause::BrowserPolicyOff {
                browser: "Firefox".to_owned(),
            },
            Cause::NeedsForegroundCheck,
            Cause::LogDays {
                security: 31,
                system: 12,
                oldest: Some(1_796_000_000),
                files: None,
            },
            Cause::LogDays {
                security: 31,
                system: 12,
                oldest: Some(1_796_000_000),
                files: Some(LogFiles {
                    security: LogFile {
                        span_secs: 2_678_400,
                        used: 20_971_520,
                        max: 67_108_864,
                        policy: None,
                        retain: false,
                    },
                    system: LogFile {
                        span_secs: 1_036_800,
                        used: 20_971_520,
                        max: 20_971_520,
                        policy: Some(3_221_225_472),
                        retain: true,
                    },
                }),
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
            Cause::TpmOnlyProtector {
                has_pin: false,
                startup_pin: StartupPin::Unknown,
            },
            Cause::TpmOnlyProtector {
                has_pin: false,
                startup_pin: StartupPin::Home,
            },
            Cause::TpmOnlyProtector {
                has_pin: false,
                startup_pin: StartupPin::NoRecoveryKey,
            },
            Cause::TpmOnlyProtector {
                has_pin: false,
                startup_pin: StartupPin::Blocked,
            },
            Cause::TpmOnlyProtector {
                has_pin: false,
                startup_pin: StartupPin::NotSet,
            },
            Cause::TpmOnlyProtector {
                has_pin: false,
                startup_pin: StartupPin::Allowed,
            },
            Cause::TpmOnlyProtector {
                has_pin: true,
                startup_pin: StartupPin::Unknown,
            },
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
            Cause::FirewallNotRead,
            Cause::ClamavInactive,
            Cause::AutoLoginOn,
            Cause::DistroEnded {
                release: "Ubuntu 22.04".into(),
            },
            Cause::DistroNotChecked {
                id: "debian".into(),
            },
            Cause::NoLuks,
            Cause::HardwareKeyOnly,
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
            Cause::SandboxedBrowser {
                browser: "Flatpak".into(),
            },
            Cause::NoBrowser,
            Cause::JournalOldest {
                date: "2026-11-01".into(),
            },
            Cause::SecurityUpdatesPending,
            Cause::LastUpgradeAt {
                date: "2026-11-20".into(),
            },
            Cause::ScreenOffLock {
                off: 240,
                delay: 240,
                source: None,
            },
            Cause::ScreenOffLock {
                off: 240,
                delay: 0,
                source: Some(PowerSource::Battery),
            },
            Cause::ScreenOffLock {
                off: 240,
                delay: 240,
                source: Some(PowerSource::Mains),
            },
            Cause::SleepLock {
                secs: 1200,
                source: None,
            },
            Cause::SleepLock {
                secs: 1200,
                source: Some(PowerSource::Battery),
            },
            Cause::SleepLock {
                secs: 1200,
                source: Some(PowerSource::Mains),
            },
            Cause::PowerNeverLocks {
                source: None,
                some_accounts: false,
            },
            Cause::PowerNeverLocks {
                source: None,
                some_accounts: true,
            },
            Cause::PowerNeverLocks {
                source: Some(PowerSource::Battery),
                some_accounts: false,
            },
            Cause::PowerNeverLocks {
                source: Some(PowerSource::Mains),
                some_accounts: true,
            },
            Cause::PowerNeverLocks {
                source: Some(PowerSource::Battery),
                some_accounts: true,
            },
            Cause::PowerNeverLocks {
                source: Some(PowerSource::Mains),
                some_accounts: false,
            },
            Cause::PasswordMinimum { chars: 4 },
            Cause::LockPolicyAfterRestart { secs: 300 },
            Cause::Other,
        ]
    }
}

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
    /// The KDE screen locking page.
    KdeScreenLocking,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_policy_of_a_stored_log_file_reads_a_size_null_and_the_false_of_the_first_build() {
        let read = |policy: &str| {
            serde_json::from_str::<LogFile>(&format!(
                r#"{{"span_secs":86400,"used":1,"max":2,"policy":{policy}}}"#
            ))
        };
        assert_eq!(read("3221225472").unwrap().policy, Some(3_221_225_472));
        assert_eq!(read("null").unwrap().policy, None);
        assert_eq!(read("false").unwrap().policy, None);
        // A `true` names no size, a negative number is no size, and a text is none.
        for policy in ["true", "-1", "\"big\"", "1.5"] {
            assert!(read(policy).is_err(), "{policy}");
        }
        let none: LogFile =
            serde_json::from_str(r#"{"span_secs":86400,"used":1,"max":2}"#).unwrap();
        assert_eq!(none.policy, None);
    }

    /// The place of each variant. A new variant does not compile until it has one here, and
    /// `every_cause_has_one_example` fails until `examples` shows it.
    fn place(cause: &Cause) -> usize {
        match cause {
            Cause::NeedsAdmin => 0,
            Cause::LockPolicy { .. } => 1,
            Cause::ScreenOffLock { .. } => 91,
            Cause::SleepLock { .. } => 92,
            Cause::PowerNeverLocks { .. } => 93,
            Cause::PasswordMinimum { .. } => 94,
            Cause::LockPolicyAfterRestart { .. } => 95,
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
            Cause::SipPartlyOff { .. } => 20,
            Cause::XProtectUnhealthy => 21,
            Cause::LogOldest { .. } => 22,
            Cause::MacUpdateAt { .. } => 23,
            Cause::NoMacUpdateEntry => 24,
            Cause::XProtectFrom { .. } => 25,
            Cause::XProtectPending { .. } => 26,
            Cause::ScanAt { .. } => 27,
            Cause::NoScanInLog => 28,
            Cause::MacBrowserOff { .. } => 29,
            Cause::BrowserPolicyOff { .. } => 30,
            Cause::NeedsForegroundCheck => 31,
            Cause::LogDays { .. } => 32,
            Cause::LogCleared { .. } => 33,
            Cause::AuditProcessCreationOff => 34,
            Cause::AuditCommandLineOff => 35,
            Cause::ScriptBlockLoggingNotSet => 36,
            Cause::ScriptBlockLoggingOff { .. } => 37,
            Cause::CumulativeUpdate { .. } => 38,
            Cause::NoCumulativeUpdate => 39,
            Cause::UpdatesPaused { .. } => 40,
            Cause::UpdatesOffByPolicy => 41,
            Cause::UpdateAgentOff => 42,
            Cause::ReleaseEnded { .. } => 43,
            Cause::ReleaseNotListed { .. } => 44,
            Cause::BitLockerOff { .. } => 45,
            Cause::BitLockerSuspended { .. } => 46,
            Cause::BitLockerConverting { .. } => 47,
            Cause::TpmOnlyProtector { .. } => 48,
            Cause::FirewallDomainOff => 49,
            Cause::FirewallPrivateOff => 50,
            Cause::FirewallPublicOff => 51,
            Cause::RealtimeOff => 52,
            Cause::DefenderNotPrimary { .. } => 53,
            Cause::AntivirusOff { .. } => 54,
            Cause::ActiveThreats { .. } => 55,
            Cause::SignaturesFrom { .. } => 56,
            Cause::FullScanAt { .. } => 57,
            Cause::NoFullScan => 58,
            Cause::SmartScreenOff { .. } => 59,
            Cause::BrowserOff { .. } => 60,
            Cause::BrowserUnreadable { .. } => 61,
            Cause::AutoAdminLogon => 62,
            Cause::SecureBootOff => 63,
            Cause::LegacyBoot => 64,
            Cause::AdminAccount => 65,
            Cause::BootedAt { .. } => 66,
            Cause::LockOff { .. } => 67,
            Cause::LockAfter { .. } => 68,
            Cause::ScreenNeverIdle => 69,
            Cause::DesktopNotChecked { .. } => 70,
            Cause::DesktopNotNamed => 71,
            Cause::UnencryptedDevices { .. } => 72,
            Cause::FirewallNotRead => 73,
            Cause::ClamavInactive => 74,
            Cause::AutoLoginOn => 75,
            Cause::DistroEnded { .. } => 76,
            Cause::DistroNotChecked { .. } => 77,
            Cause::NoLuks => 78,
            Cause::HardwareKeyOnly => 79,
            Cause::LuksInKernelCmdline => 80,
            Cause::TryEmptyPassword => 81,
            Cause::UpdateTimerOff { .. } => 82,
            Cause::UpdatesDownloadOnly { .. } => 83,
            Cause::ClamavNoDatabase => 84,
            Cause::ClamavDatabaseFrom { .. } => 85,
            Cause::SandboxedBrowser { .. } => 86,
            Cause::NoBrowser => 87,
            Cause::JournalOldest { .. } => 88,
            Cause::SecurityUpdatesPending => 89,
            Cause::LastUpgradeAt { .. } => 90,
            Cause::Other => 96,
        }
    }

    #[test]
    fn every_cause_has_one_example() {
        let mut places: Vec<usize> = Cause::examples().iter().map(place).collect();
        // A cause with a flag has one example for each state of it.
        places.dedup();
        assert_eq!(places, (0..places.len()).collect::<Vec<_>>());
        // The last place is the highest that `place` names.
        assert_eq!(places.len(), 97);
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
    fn a_tpm_only_cause_of_an_older_client_reads_with_an_unknown_startup_pin() {
        let cause: Cause =
            serde_json::from_str(r#"{"kind":"tpm_only_protector","has_pin":false}"#).unwrap();
        assert_eq!(
            cause,
            Cause::TpmOnlyProtector {
                has_pin: false,
                startup_pin: StartupPin::Unknown,
            }
        );
    }

    #[test]
    fn a_browser_off_without_a_policy_field_reads_as_not_by_policy() {
        let cause: Cause =
            serde_json::from_str(r#"{"kind":"browser_off","browser":"Firefox"}"#).unwrap();
        assert_eq!(
            cause,
            Cause::BrowserOff {
                browser: "Firefox".to_owned(),
                policy: false,
                profile: None,
            }
        );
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
