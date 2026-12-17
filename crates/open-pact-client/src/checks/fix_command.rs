//! The fix commands that a control card can show. A command is a value of a closed list, not a
//! string: the card renders its text from the same steps that the app runs, so what the owner
//! copies and what the Run button does cannot drift. No text from the UI, the manifest or the
//! gateway reaches a run path; the parameters are numbers and a closed list: the lock time of
//! `LockPolicy`, the length of `PasswordLength`, and the log and size of `LogSize`.

use std::borrow::Cow;

use open_pact_core::ControlValue;

use super::cause::Pane;

/// One fix command that a card can show. The list is closed, as `Pane` is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FixCommand {
    /// Windows: turns PowerShell script block logging on.
    ScriptBlockLogging,
    /// Windows: audits the creation of processes.
    AuditProcessCreation,
    /// Windows: adds the command line to the process creation audit.
    AuditCommandLine,
    /// Windows: removes the policy that turns automatic updates off.
    UpdatesPolicy,
    /// Windows: turns the firewall on for every profile.
    Firewall,
    /// Windows: updates the antimalware signatures.
    Signatures,
    /// Windows: turns automatic sign-in off (two steps).
    AutoLogin,
    /// Windows: sets the machine policy that locks the screen after `secs`.
    LockPolicy { secs: u32 },
    /// Windows: sets the minimum length of local passwords to `chars` characters.
    PasswordLength { chars: u8 },
    /// Windows: sets the maximum size of an event log to `mib` megabytes. The size stays between
    /// `LOG_MIB_SMALLEST` and `LOG_MIB_LARGEST`, whatever the caller gives.
    LogSize { log: EventLog, mib: u32 },
    /// Windows: restarts into the firmware setup, where Secure Boot is turned on.
    SecureBootFirmware,
    /// macOS: turns Gatekeeper on.
    Gatekeeper,
    /// macOS: turns System Integrity Protection on, in the Terminal of Recovery.
    Sip,
    /// Windows: sets the policy that lets Windows offer a BitLocker startup PIN. It changes no
    /// protector and no drive: the owner sets the PIN in the BitLocker window, which opens next.
    AllowStartupPin,
}

/// The smallest and the largest size that `LogSize` sets, in megabytes. The largest keeps the size
/// below 4 GB, which is the most that the registry value of the maximum size holds.
pub(super) const LOG_MIB_SMALLEST: u32 = 256;
pub(super) const LOG_MIB_LARGEST: u32 = 3840;

/// The size in bytes that `LogSize` sets for `mib`: the number stays between the smallest and the
/// largest size. The command text and the guard of the run both use it.
fn log_bytes(mib: u32) -> u64 {
    u64::from(mib.clamp(LOG_MIB_SMALLEST, LOG_MIB_LARGEST)) << 20
}

/// The PowerShell statement that starts a size write of LogSize. It reads the maximum in force as a
/// number of bytes into $m, and the write runs only when $m is a number that is smaller than the new
/// size. So a log that another hand made larger is never lowered, and a maximum that cannot be read
/// sets nothing. Another administrator can raise the maximum between this read and the write, a few
/// milliseconds apart; that window is accepted. The copy box and the Run button both use it.
pub fn log_guard(log: EventLog, mib: u32) -> String {
    format!(
        "& {{ $m = (Get-WinEvent -ListLog {} -ErrorAction Stop).MaximumSizeInBytes; if ($m -is [long] -and $m -lt {})",
        log.name(),
        log_bytes(mib)
    )
}

/// The PowerShell of the guard of `AllowStartupPin`: the statements that put the value names of the
/// key of the policy in `$n`, and the condition under which the six writes run, which is that the
/// switch `UseAdvancedStartup` is not among the names. The decision is by the name, so a value of
/// any type, an empty one too, is a policy that somebody set, and a key that is missing has no
/// names. Another administrator can write the policy between this read and the writes, a few
/// milliseconds apart; that window is accepted. The Run button uses it.
pub fn startup_pin_guard() -> (String, String) {
    (
        format!(
            "$n = @(); $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('{FVE_SUBKEY}'); if ($null -ne $k) {{ $n = $k.GetValueNames(); $k.Close() }}"
        ),
        format!("$n -notcontains '{FVE_POLICY_SWITCH}'"),
    )
}

/// The copy box of `AllowStartupPin`: one line that opens the policy key and writes the six values
/// only where the switch `UseAdvancedStartup` is not among the value names, the same condition as the
/// Run button. `$ErrorActionPreference = 'Stop'` ends the block at the first error of a read or a
/// write, so no later value is written after it. The values are those of `FVE_VALUES`, as the
/// button's steps are.
fn startup_pin_copy() -> String {
    let writes: Vec<String> = FVE_VALUES
        .iter()
        .map(|(name, data)| format!("$k.SetValue('{name}', {data}, 'DWord')"))
        .collect();
    format!(
        "& {{ $ErrorActionPreference = 'Stop'; $k = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey('{FVE_SUBKEY}'); if ($k.GetValueNames() -notcontains '{FVE_POLICY_SWITCH}') {{ {} }}; $k.Close() }}",
        writes.join("; ")
    )
}

/// An event log whose size a command sets. The list is closed: the name of a log never comes from
/// a text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventLog {
    Security,
    System,
}

impl EventLog {
    /// The name of the log as Windows writes it.
    pub fn name(self) -> &'static str {
        match self {
            EventLog::Security => "Security",
            EventLog::System => "System",
        }
    }
}

/// A system program by name. A run path maps each one to a full path of the system, never to
/// `PATH`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tool {
    Reg,
    Auditpol,
    Netsh,
    Net,
    /// The event log tool `wevtutil`.
    Wevtutil,
    /// The PowerShell cmdlet `Update-MpSignature`, which has no file of its own.
    UpdateMpSignature,
    Shutdown,
    Spctl,
    Csrutil,
}

impl Tool {
    /// The words that start the command in the copy box. `spctl` needs root, so the box says `sudo`.
    fn shown(self) -> &'static str {
        match self {
            Tool::Reg => "reg",
            Tool::Auditpol => "auditpol",
            Tool::Netsh => "netsh",
            Tool::Net => "net",
            Tool::Wevtutil => "wevtutil",
            Tool::UpdateMpSignature => "Update-MpSignature",
            Tool::Shutdown => "shutdown",
            Tool::Spctl => "sudo spctl",
            Tool::Csrutil => "csrutil",
        }
    }
}

/// One program call of a command, with its arguments as the program reads them (no quotes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    pub tool: Tool,
    pub args: Vec<Cow<'static, str>>,
}

impl Step {
    fn new(tool: Tool, args: &[&'static str]) -> Self {
        Self {
            tool,
            args: args.iter().map(|arg| Cow::Borrowed(*arg)).collect(),
        }
    }

    /// The step as one line of the copy box.
    fn text(&self) -> String {
        let mut line = self.tool.shown().to_owned();
        for arg in &self.args {
            line.push(' ');
            line.push_str(&shown_arg(arg));
        }
        line
    }
}

/// Whether the app can run a command itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FixRun {
    /// The app runs it as an administrator, and the card shows a Run button.
    Elevated,
    /// The owner copies it: it needs a place that the app cannot reach, or it ends the session.
    CopyOnly,
}

const SYSTEM_POLICY: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
const WINLOGON: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
/// The key of the policy "Require additional authentication at startup".
const FVE: &str = r"HKLM\SOFTWARE\Policies\Microsoft\FVE";
/// The same key as `FVE`, without the hive, as the registry API of .NET names it.
const FVE_SUBKEY: &str = r"SOFTWARE\Policies\Microsoft\FVE";
/// The value that says whether the policy is set. The last step writes it, so a run that stops
/// halfway leaves the policy not set, and the button works again. The script reads it first.
const FVE_POLICY_SWITCH: &str = "UseAdvancedStartup";
/// The values of `AllowStartupPin`, in the order of their steps. Each is a `REG_DWORD`. The TPM
/// alone and the PIN are optional, so that the way back to no PIN stays open. The two options with a
/// startup key are not allowed: a key on a USB drive reads as `unknown` in the check, and the
/// Windows window cannot set the key with the PIN.
const FVE_VALUES: [(&str, &str); 6] = [
    ("EnableBDEWithNoTPM", "0"),
    ("UseTPM", "2"),
    ("UseTPMPIN", "2"),
    ("UseTPMKey", "0"),
    ("UseTPMKeyPIN", "0"),
    (FVE_POLICY_SWITCH, "1"),
];

impl FixCommand {
    /// Every command once, with a lock time for `LockPolicy`.
    pub fn examples() -> Vec<FixCommand> {
        vec![
            FixCommand::ScriptBlockLogging,
            FixCommand::AuditProcessCreation,
            FixCommand::AuditCommandLine,
            FixCommand::UpdatesPolicy,
            FixCommand::Firewall,
            FixCommand::Signatures,
            FixCommand::AutoLogin,
            FixCommand::LockPolicy { secs: 300 },
            FixCommand::SecureBootFirmware,
            FixCommand::Gatekeeper,
            FixCommand::Sip,
            FixCommand::PasswordLength { chars: 10 },
            FixCommand::LogSize {
                log: EventLog::Security,
                mib: 1024,
            },
            FixCommand::AllowStartupPin,
        ]
    }

    /// The page of the system settings that opens after the command ran, where the owner does the
    /// step that the command only made possible.
    pub fn continues_in(&self) -> Option<Pane> {
        match self {
            FixCommand::AllowStartupPin => Some(Pane::BitLocker),
            _ => None,
        }
    }

    /// Whether the owner must tell the app that the recovery key is saved before the command runs.
    /// The app cannot prove it: the answer is the only evidence, and it never sees the key.
    pub fn needs_recovery_key(&self) -> bool {
        matches!(self, FixCommand::AllowStartupPin)
    }

    /// Whether the command needs a restart before it takes effect. The lock time of a machine policy
    /// is read when Windows starts, so the card says so after the run.
    pub fn needs_restart(&self) -> bool {
        matches!(self, FixCommand::LockPolicy { .. })
    }

    /// The control whose value the command raises to a limit, when a fresh reading can tell that the
    /// limit is already met. The other commands have none. The lock command has none: the lock of
    /// the check is the shortest of several sources and can be a screen saver of one account, so no
    /// reading of it tells what the machine key holds. The elevated script reads the key itself.
    pub fn limited_control(&self) -> Option<&'static str> {
        match self {
            FixCommand::PasswordLength { .. } => Some("password_min_length"),
            _ => None,
        }
    }

    /// Whether `fresh`, the value of `limited_control` read now, still falls short of what the command
    /// writes. A value that is no number (`none`, `unknown`) falls short, so the command runs. A command
    /// without a limit always runs.
    pub fn still_needed(&self, fresh: &ControlValue) -> bool {
        match (self, fresh) {
            (FixCommand::PasswordLength { chars }, ControlValue::Integer(length)) => {
                i64::from(*length) < i64::from(*chars)
            }
            _ => true,
        }
    }

    /// The program calls of the command, in order.
    pub fn steps(&self) -> Vec<Step> {
        match self {
            FixCommand::ScriptBlockLogging => vec![Step::new(
                Tool::Reg,
                &[
                    "add",
                    r"HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging",
                    "/v",
                    "EnableScriptBlockLogging",
                    "/t",
                    "REG_DWORD",
                    "/d",
                    "1",
                    "/f",
                ],
            )],
            FixCommand::AuditProcessCreation => vec![Step::new(
                Tool::Auditpol,
                &[
                    "/set",
                    "/subcategory:{0CCE922B-69AE-11D9-BED3-505054503030}",
                    "/success:enable",
                ],
            )],
            FixCommand::AuditCommandLine => vec![Step::new(
                Tool::Reg,
                &[
                    "add",
                    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit",
                    "/v",
                    "ProcessCreationIncludeCmdLine_Enabled",
                    "/t",
                    "REG_DWORD",
                    "/d",
                    "1",
                    "/f",
                ],
            )],
            FixCommand::UpdatesPolicy => vec![Step::new(
                Tool::Reg,
                &[
                    "delete",
                    r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU",
                    "/v",
                    "NoAutoUpdate",
                    "/f",
                ],
            )],
            FixCommand::Firewall => vec![Step::new(
                Tool::Netsh,
                &["advfirewall", "set", "allprofiles", "state", "on"],
            )],
            FixCommand::Signatures => vec![Step::new(Tool::UpdateMpSignature, &[])],
            FixCommand::AutoLogin => vec![
                Step::new(
                    Tool::Reg,
                    &[
                        "add",
                        WINLOGON,
                        "/v",
                        "AutoAdminLogon",
                        "/t",
                        "REG_SZ",
                        "/d",
                        "0",
                        "/f",
                    ],
                ),
                Step::new(
                    Tool::Reg,
                    &["delete", WINLOGON, "/v", "DefaultPassword", "/f"],
                ),
            ],
            FixCommand::PasswordLength { chars } => vec![Step {
                tool: Tool::Net,
                args: ["accounts"]
                    .map(Cow::Borrowed)
                    .into_iter()
                    .chain([Cow::Owned(format!("/minpwlen:{chars}"))])
                    .collect(),
            }],
            FixCommand::LockPolicy { secs } => vec![Step {
                tool: Tool::Reg,
                args: [
                    "add",
                    SYSTEM_POLICY,
                    "/v",
                    "InactivityTimeoutSecs",
                    "/t",
                    "REG_DWORD",
                    "/d",
                ]
                .map(Cow::Borrowed)
                .into_iter()
                .chain([Cow::Owned(secs.to_string()), Cow::Borrowed("/f")])
                .collect(),
            }],
            FixCommand::LogSize { log, mib } => vec![Step {
                tool: Tool::Wevtutil,
                args: ["sl"]
                    .map(Cow::Borrowed)
                    .into_iter()
                    .chain([
                        Cow::Borrowed(log.name()),
                        Cow::Owned(format!("/ms:{}", log_bytes(*mib))),
                    ])
                    .collect(),
            }],
            FixCommand::AllowStartupPin => FVE_VALUES
                .iter()
                .map(|(name, data)| {
                    Step::new(
                        Tool::Reg,
                        &["add", FVE, "/v", name, "/t", "REG_DWORD", "/d", data, "/f"],
                    )
                })
                .collect(),
            FixCommand::SecureBootFirmware => {
                vec![Step::new(Tool::Shutdown, &["/r", "/fw", "/t", "0"])]
            }
            FixCommand::Gatekeeper => vec![Step::new(Tool::Spctl, &["--global-enable"])],
            FixCommand::Sip => vec![Step::new(Tool::Csrutil, &["enable"])],
        }
    }

    /// The text of the copy box, one line for each step. The startup PIN is the one exception: its
    /// line is `startup_pin_copy`, written from the values of its steps, and no step is formatted for
    /// it. So the card text and the run path cannot drift.
    pub fn text(&self) -> String {
        if *self == FixCommand::AllowStartupPin {
            return startup_pin_copy();
        }
        let lines = self.steps().iter().map(Step::text).collect::<Vec<_>>();
        match self {
            // The command that raises a size is a guarded PowerShell line, as the button runs it, so
            // a copied command never lowers a maximum that is larger by now.
            FixCommand::LogSize { log, mib } => lines
                .iter()
                .map(|line| format!("{} {{ {line} }} }}", log_guard(*log, *mib)))
                .collect::<Vec<_>>()
                .join("\n"),
            _ => lines.join("\n"),
        }
    }

    /// Whether the app runs the command. The Windows commands that set one policy value run; the rest
    /// are copied.
    pub fn run(&self) -> FixRun {
        match self {
            FixCommand::ScriptBlockLogging
            | FixCommand::AuditProcessCreation
            | FixCommand::AuditCommandLine
            | FixCommand::LockPolicy { .. }
            | FixCommand::PasswordLength { .. }
            | FixCommand::LogSize { .. }
            | FixCommand::AllowStartupPin => FixRun::Elevated,
            FixCommand::UpdatesPolicy
            | FixCommand::Firewall
            | FixCommand::Signatures
            | FixCommand::AutoLogin
            | FixCommand::SecureBootFirmware
            | FixCommand::Gatekeeper
            | FixCommand::Sip => FixRun::CopyOnly,
        }
    }
}

/// The copy box text of several commands: one line for each step, the commands in order.
pub fn commands_text(commands: &[FixCommand]) -> String {
    commands
        .iter()
        .map(FixCommand::text)
        .collect::<Vec<_>>()
        .join("\n")
}

/// One argument as the copy box shows it: in double quotes when it holds a space, a backslash or a
/// brace. A switch with a value (`/name:value`) quotes only its value.
fn shown_arg(arg: &str) -> String {
    let needs_quotes = |text: &str| text.contains([' ', '\\', '{', '"']);
    if let Some((switch, value)) = arg.split_once(':')
        && switch.starts_with('/')
    {
        return if needs_quotes(value) {
            format!("{switch}:\"{value}\"")
        } else {
            arg.to_owned()
        };
    }
    if needs_quotes(arg) {
        format!("\"{arg}\"")
    } else {
        arg.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A place for each command, so that a new command does not compile before the tests name it.
    fn place(command: &FixCommand) -> usize {
        match command {
            FixCommand::ScriptBlockLogging => 0,
            FixCommand::AuditProcessCreation => 1,
            FixCommand::AuditCommandLine => 2,
            FixCommand::UpdatesPolicy => 3,
            FixCommand::Firewall => 4,
            FixCommand::Signatures => 5,
            FixCommand::AutoLogin => 6,
            FixCommand::LockPolicy { .. } => 7,
            FixCommand::SecureBootFirmware => 8,
            FixCommand::Gatekeeper => 9,
            FixCommand::Sip => 10,
            FixCommand::PasswordLength { .. } => 11,
            FixCommand::LogSize { .. } => 12,
            FixCommand::AllowStartupPin => 13,
        }
    }

    /// The copy box of the startup PIN command, as one line.
    fn fve_golden() -> &'static str {
        r#"& { $ErrorActionPreference = 'Stop'; $k = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey('SOFTWARE\Policies\Microsoft\FVE'); if ($k.GetValueNames() -notcontains 'UseAdvancedStartup') { $k.SetValue('EnableBDEWithNoTPM', 0, 'DWord'); $k.SetValue('UseTPM', 2, 'DWord'); $k.SetValue('UseTPMPIN', 2, 'DWord'); $k.SetValue('UseTPMKey', 0, 'DWord'); $k.SetValue('UseTPMKeyPIN', 0, 'DWord'); $k.SetValue('UseAdvancedStartup', 1, 'DWord') }; $k.Close() }"#
    }

    #[test]
    fn every_command_is_listed_once() {
        let places: Vec<usize> = FixCommand::examples().iter().map(place).collect();
        assert_eq!(places, (0..places.len()).collect::<Vec<_>>());
    }

    #[test]
    fn the_copy_text_of_every_command_is_the_text_the_cards_always_showed() {
        let texts: Vec<String> = FixCommand::examples()
            .iter()
            .map(FixCommand::text)
            .collect();
        assert_eq!(
            texts,
            [
                r#"reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f"#,
                r#"auditpol /set /subcategory:"{0CCE922B-69AE-11D9-BED3-505054503030}" /success:enable"#,
                r#"reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f"#,
                r#"reg delete "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" /v NoAutoUpdate /f"#,
                "netsh advfirewall set allprofiles state on",
                "Update-MpSignature",
                "reg add \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\" /v AutoAdminLogon /t REG_SZ /d 0 /f\nreg delete \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\" /v DefaultPassword /f",
                r#"reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v InactivityTimeoutSecs /t REG_DWORD /d 300 /f"#,
                "shutdown /r /fw /t 0",
                "sudo spctl --global-enable",
                "csrutil enable",
                "net accounts /minpwlen:10",
                "& { $m = (Get-WinEvent -ListLog Security -ErrorAction Stop).MaximumSizeInBytes; if ($m -is [long] -and $m -lt 1073741824) { wevtutil sl Security /ms:1073741824 } }",
                fve_golden(),
            ]
        );
    }

    #[test]
    fn the_app_runs_the_windows_commands_that_set_one_value() {
        let elevated: Vec<FixCommand> = FixCommand::examples()
            .into_iter()
            .filter(|command| command.run() == FixRun::Elevated)
            .collect();
        assert_eq!(
            elevated,
            [
                FixCommand::ScriptBlockLogging,
                FixCommand::AuditProcessCreation,
                FixCommand::AuditCommandLine,
                FixCommand::LockPolicy { secs: 300 },
                FixCommand::PasswordLength { chars: 10 },
                FixCommand::LogSize {
                    log: EventLog::Security,
                    mib: 1024
                },
                FixCommand::AllowStartupPin,
            ]
        );
    }

    #[test]
    fn the_startup_pin_command_writes_the_policy_switch_last_and_names_no_drive_or_protector() {
        let steps = FixCommand::AllowStartupPin.steps();
        assert_eq!(steps.len(), 6);
        let written: Vec<(&str, &str)> = steps
            .iter()
            .map(|step| {
                assert_eq!(step.tool, Tool::Reg);
                (&*step.args[3], &*step.args[7])
            })
            .collect();
        assert_eq!(
            written,
            [
                ("EnableBDEWithNoTPM", "0"),
                ("UseTPM", "2"),
                ("UseTPMPIN", "2"),
                ("UseTPMKey", "0"),
                ("UseTPMKeyPIN", "0"),
                ("UseAdvancedStartup", "1"),
            ]
        );
        let text = FixCommand::AllowStartupPin.text();
        for banned in ["manage-bde", "protectors", "C:", "-delete", "-add"] {
            assert!(!text.contains(banned), "{text}");
        }
    }

    #[test]
    fn the_copied_startup_pin_command_is_one_line_that_stops_at_the_first_error() {
        let text = FixCommand::AllowStartupPin.text();
        // One line, one block: a paste cannot run a write outside the guard.
        assert_eq!(text.lines().count(), 1, "{text}");
        assert_eq!(text, fve_golden());
        // The error stop comes first, so a failed read or write ends the block.
        assert!(
            text.starts_with("& { $ErrorActionPreference = 'Stop'; "),
            "{text}"
        );
        // The six writes are .NET calls, and none is a `reg` program.
        assert_eq!(text.matches("SetValue(").count(), 6, "{text}");
        assert!(!text.contains("reg"), "{text}");
        // The decision is by the name of the value, in the key as .NET names it.
        assert!(
            text.contains("if ($k.GetValueNames() -notcontains 'UseAdvancedStartup') { "),
            "{text}"
        );
        assert_eq!(format!(r"HKLM\{FVE_SUBKEY}"), FVE);
        // The Run button reads the value names with OpenSubKey; the copied line uses CreateSubKey.
        let (read, condition) = startup_pin_guard();
        assert!(
            condition.contains("-notcontains 'UseAdvancedStartup'"),
            "{condition}"
        );
        assert!(read.contains("GetValueNames()"), "{read}");
        assert!(!read.contains("GetValue("), "{read}");
    }

    #[test]
    fn only_the_startup_pin_command_continues_in_a_page_and_asks_for_the_recovery_key() {
        let commands = FixCommand::examples();
        let pages: Vec<FixCommand> = commands
            .iter()
            .copied()
            .filter(|command| command.continues_in().is_some())
            .collect();
        assert_eq!(pages, [FixCommand::AllowStartupPin]);
        assert_eq!(
            FixCommand::AllowStartupPin.continues_in(),
            Some(Pane::BitLocker)
        );
        let asked: Vec<FixCommand> = commands
            .into_iter()
            .filter(FixCommand::needs_recovery_key)
            .collect();
        assert_eq!(asked, [FixCommand::AllowStartupPin]);
    }

    #[test]
    fn the_log_size_takes_a_log_from_a_closed_list_and_a_size_that_stays_in_range() {
        let text = |log, mib| FixCommand::LogSize { log, mib }.text();
        // The copy box holds the guard that the button runs: a larger maximum stays.
        assert_eq!(
            text(EventLog::System, 256),
            "& { $m = (Get-WinEvent -ListLog System -ErrorAction Stop).MaximumSizeInBytes; if ($m -is [long] -and $m -lt 268435456) { wevtutil sl System /ms:268435456 } }"
        );
        assert_eq!(
            text(EventLog::Security, 2816),
            "& { $m = (Get-WinEvent -ListLog Security -ErrorAction Stop).MaximumSizeInBytes; if ($m -is [long] -and $m -lt 2952790016) { wevtutil sl Security /ms:2952790016 } }"
        );
        // A number out of range is clamped, so no caller can ask for a size outside it.
        assert_eq!(text(EventLog::System, 0), text(EventLog::System, 256));
        assert_eq!(
            text(EventLog::Security, u32::MAX),
            "& { $m = (Get-WinEvent -ListLog Security -ErrorAction Stop).MaximumSizeInBytes; if ($m -is [long] -and $m -lt 4026531840) { wevtutil sl Security /ms:4026531840 } }"
        );
        let step = &FixCommand::LogSize {
            log: EventLog::System,
            mib: 512,
        }
        .steps()[0];
        assert_eq!(step.tool, Tool::Wevtutil);
        assert_eq!(step.args.len(), 3);
    }

    #[test]
    fn only_the_lock_policy_needs_a_restart() {
        let restarts: Vec<FixCommand> = FixCommand::examples()
            .into_iter()
            .filter(FixCommand::needs_restart)
            .collect();
        assert_eq!(restarts, [FixCommand::LockPolicy { secs: 300 }]);
    }

    #[test]
    fn a_command_that_restarts_or_needs_recovery_is_copy_only_for_good() {
        assert_eq!(FixCommand::SecureBootFirmware.run(), FixRun::CopyOnly);
        assert_eq!(FixCommand::Sip.run(), FixRun::CopyOnly);
    }

    #[test]
    fn the_lock_policy_takes_its_seconds_and_nothing_else() {
        let text = FixCommand::LockPolicy { secs: 900 }.text();
        assert!(text.ends_with("/d 900 /f"), "{text}");
        assert_eq!(
            FixCommand::LockPolicy { secs: 900 }.steps()[0].args.len(),
            9
        );
    }

    #[test]
    fn only_the_password_limit_has_a_control_that_a_fresh_reading_can_clear() {
        let limited: Vec<(FixCommand, &str)> = FixCommand::examples()
            .into_iter()
            .filter_map(|command| Some((command, command.limited_control()?)))
            .collect();
        assert_eq!(
            limited,
            [(
                FixCommand::PasswordLength { chars: 10 },
                "password_min_length"
            )]
        );
    }

    #[test]
    fn a_reading_that_meets_the_limit_clears_the_command_and_any_other_reading_keeps_it() {
        // The lock command is never cleared by a reading: its script reads the machine key.
        let lock = FixCommand::LockPolicy { secs: 300 };
        assert!(lock.still_needed(&ControlValue::Integer(1)));
        assert!(lock.still_needed(&ControlValue::Integer(5)));
        let password = FixCommand::PasswordLength { chars: 10 };
        // The card showed 8; the rule is 10; the policy is now at 14 or 10.
        assert!(!password.still_needed(&ControlValue::Integer(14)));
        assert!(!password.still_needed(&ControlValue::Integer(10)));
        assert!(password.still_needed(&ControlValue::Integer(9)));
        assert!(password.still_needed(&ControlValue::from("unknown")));
        // A command with no limit is never cleared.
        assert!(FixCommand::AuditProcessCreation.still_needed(&ControlValue::Integer(0)));
    }

    #[test]
    fn a_switch_with_a_value_quotes_only_the_value() {
        assert_eq!(shown_arg("/success:enable"), "/success:enable");
        assert_eq!(shown_arg("/subcategory:{A-B}"), "/subcategory:\"{A-B}\"");
        assert_eq!(shown_arg(r"HKLM\SOFTWARE"), r#""HKLM\SOFTWARE""#);
        assert_eq!(shown_arg("/f"), "/f");
    }
}
