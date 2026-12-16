//! The fix commands that a control card can show. A command is a value of a closed list, not a
//! string: the card renders its text from the same steps that the app runs, so what the owner
//! copies and what the Run button does cannot drift. No text from the UI, the manifest or the
//! gateway reaches a run path; the one parameter is the lock time of `LockPolicy`, a number.

use std::borrow::Cow;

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
    /// Windows: restarts into the firmware setup, where Secure Boot is turned on.
    SecureBootFirmware,
    /// macOS: turns Gatekeeper on.
    Gatekeeper,
    /// macOS: turns System Integrity Protection on, in the Terminal of Recovery.
    Sip,
}

/// A system program by name. A run path maps each one to a full path of the system, never to
/// `PATH`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tool {
    Reg,
    Auditpol,
    Netsh,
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
        ]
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
            FixCommand::SecureBootFirmware => {
                vec![Step::new(Tool::Shutdown, &["/r", "/fw", "/t", "0"])]
            }
            FixCommand::Gatekeeper => vec![Step::new(Tool::Spctl, &["--global-enable"])],
            FixCommand::Sip => vec![Step::new(Tool::Csrutil, &["enable"])],
        }
    }

    /// The text of the copy box, one line for each step. It is rendered from `steps`, so the card
    /// text and the run path cannot drift.
    pub fn text(&self) -> String {
        self.steps()
            .iter()
            .map(Step::text)
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Whether the app runs the command. Only the three Windows commands of the first slice run.
    pub fn run(&self) -> FixRun {
        match self {
            FixCommand::ScriptBlockLogging
            | FixCommand::AuditProcessCreation
            | FixCommand::AuditCommandLine => FixRun::Elevated,
            FixCommand::UpdatesPolicy
            | FixCommand::Firewall
            | FixCommand::Signatures
            | FixCommand::AutoLogin
            | FixCommand::LockPolicy { .. }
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
        }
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
            ]
        );
    }

    #[test]
    fn the_app_runs_exactly_the_three_windows_commands_of_the_first_slice() {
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
            ]
        );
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
    fn a_switch_with_a_value_quotes_only_the_value() {
        assert_eq!(shown_arg("/success:enable"), "/success:enable");
        assert_eq!(shown_arg("/subcategory:{A-B}"), "/subcategory:\"{A-B}\"");
        assert_eq!(shown_arg(r"HKLM\SOFTWARE"), r#""HKLM\SOFTWARE""#);
        assert_eq!(shown_arg("/f"), "/f");
    }
}
