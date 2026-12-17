//! The Run button of a fix command. The card shows a command of the closed list `FixCommand`; this
//! module runs those same values as an administrator and tells the window how it ended. No string
//! of the UI, a manifest or a result reaches it. On Windows it starts the PowerShell of the system
//! folder, by its full path, through the `runas` verb: one UAC prompt for the whole card. The
//! script holds one call for each step of each command, every program by its full path.

use crate::ownership::{
    ELEVATED_NO_EXIT_CODE, ELEVATED_NOT_STARTED, elevated_wait_line, powershell_literal,
};
use crate::update::{
    CAUSE_UAC_CANCELLED_TASK, Invocation, Platform, shell_invocation, windows_program_in,
    windows_system_folder,
};
use crate::{CommandLog, End, Runner};
use open_pact_client::{FixCommand, FixRun, Tool, log_guard, startup_pin_guard};
use open_pact_core::ControlValue;
use std::path::Path;
use std::time::Duration;

/// The time the owner has to answer the prompt of the administrator, and the command to run.
const PROMPT_TIME: Duration = Duration::from_secs(300);

/// How a run ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ran {
    /// Every step ended with 0, and a step wrote.
    Done,
    /// Every command of the script kept a setting that was already there: a value as strict as the
    /// rule, or, for the startup PIN, a policy switch that somebody set. So the script wrote nothing
    /// and ended with `NOTHING_WRITTEN`. No restart is due.
    NothingWritten,
    /// The script could not read the current value of its one guarded command, so it wrote nothing
    /// and ended with `COULD_NOT_READ`. The window says so and checks again.
    CouldNotRead,
    /// The owner closed the administrator prompt: nothing was changed.
    Cancelled,
    /// The script ended with this code. A step before the failing one may have changed the system.
    Failed(i32),
    /// The elevated process did not start: nothing was changed. The text says why.
    NotStarted(String),
    /// The app cannot tell how the run ended: the wait was over, or the process gave no exit code.
    Unknown,
}

/// The program file of a tool that the app runs, in the system folder. `None` for every other
/// tool: the app runs only the registry, the audit policy, the account policy of `net.exe` and the
/// size of an event log with `wevtutil.exe`.
fn windows_file(tool: Tool) -> Option<&'static str> {
    match tool {
        Tool::Reg => Some("reg.exe"),
        Tool::Auditpol => Some("auditpol.exe"),
        Tool::Net => Some("net.exe"),
        Tool::Wevtutil => Some("wevtutil.exe"),
        _ => None,
    }
}

/// The exit code of a script that wrote nothing because every guarded command kept a setting that
/// was already there: a value as strict as the rule, or a startup policy switch that exists. The tools of the steps end with 0, 1 or 2, so 200 is no code of
/// theirs. A script that mixes a guarded command that skipped with another command that wrote ends
/// with 0, so the restart note of the lock may show for a skipped lock; no card holds both.
pub const NOTHING_WRITTEN: i32 = 200;

/// The exit code of a script that stopped before its write because it could not read the current
/// value of its guarded command. A failed read is never a missing value: a missing key or value
/// is read as `$null` and the step runs. Only a card with one guarded command gets this code, so
/// no step ran before the read and the notice that nothing was changed is true.
pub const COULD_NOT_READ: i32 = 201;

/// The script lines that put the minimum password length of this computer in `$min`. A call that
/// fails, or a script that cannot compile it, ends the script with `COULD_NOT_READ`.
fn password_read() -> String {
    format!(
        "$min = try {{\nAdd-Type -Namespace OpenPact -Name Modals -MemberDefinition '[DllImport(\"netapi32.dll\")] public static extern int NetUserModalsGet([MarshalAs(UnmanagedType.LPWStr)] string server, int level, out IntPtr buffer); [DllImport(\"netapi32.dll\")] public static extern int NetApiBufferFree(IntPtr buffer);'\n$buffer = [IntPtr]::Zero\nif ([OpenPact.Modals]::NetUserModalsGet($null, 0, [ref]$buffer) -ne 0) {{ throw 'NetUserModalsGet failed' }}\n$length = [Runtime.InteropServices.Marshal]::ReadInt32($buffer)\n[void][OpenPact.Modals]::NetApiBufferFree($buffer)\n$length\n}} catch {{ exit {COULD_NOT_READ} }}"
    )
}

/// The script lines that put one registry value of the machine hive in the variable `$variable`.
/// A missing key or value gives `$null`. A read that fails (not a missing key or value) ends the
/// script with `COULD_NOT_READ`.
fn registry_read(variable: &str, key: &str, value: &str) -> String {
    format!(
        "${variable} = $null\ntry {{\n$key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('{key}')\nif ($null -ne $key) {{ ${variable} = $key.GetValue('{value}'); $key.Close() }}\n}} catch {{ exit {COULD_NOT_READ} }}"
    )
}

/// The script lines that put the inactivity limit of this computer in `$now`. A missing key or
/// value gives `$null`, which runs the step.
fn lock_read() -> String {
    registry_read(
        "now",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "InactivityTimeoutSecs",
    )
}

/// The lines that read the setting of a guarded command, and the condition under which its steps
/// run. The script reads the setting itself, with no text of a language, because the reading that
/// the window made came before the administrator prompt and the setting may have changed while it
/// was open. A missing value, a value that is no number, or one that falls short of the rule runs
/// the steps. A read that fails writes nothing.
fn guard(command: &FixCommand) -> Option<(String, String)> {
    match command {
        // The inactivity limit of the machine: 0 and a missing value are no limit.
        FixCommand::LockPolicy { secs } => Some((
            lock_read(),
            format!("($now -isnot [int]) -or ($now -le 0) -or ($now -gt {secs})"),
        )),
        // The minimum length of the local accounts: the field `usrmod0_min_passwd_len` that
        // NetUserModalsGet gives at level 0, the same call that the check reads. ADSI has no such
        // property on a computer, and `net accounts` prints a text of the language of the system.
        FixCommand::PasswordLength { chars } => {
            Some((password_read(), format!("$min -lt {chars}")))
        }
        // The policy of the startup authentication: written only where the switch is not among the
        // value names of its key, whatever the type or the content of a value, so a policy that
        // appeared after the check, or one that a company set, is never overwritten. The read tests
        // the names of the copied line, which opens the key with CreateSubKey; the button opens it with
        // OpenSubKey. A read that throws ends the script with `COULD_NOT_READ`.
        FixCommand::AllowStartupPin => {
            let (read, condition) = startup_pin_guard();
            Some((
                format!("try {{\n{read}\n}} catch {{ exit {COULD_NOT_READ} }}"),
                condition,
            ))
        }
        _ => None,
    }
}

/// The PowerShell script that runs the steps of `commands` in order. A step that ends with a code
/// other than 0 ends the script with that code. The script ends with 0 when every step passed. A
/// command with a limit runs only when the setting that it raises is missing, 0 or looser than the
/// new value (see `guard`), so a stricter value that another hand set stays. The size of a log is
/// set only when its current maximum is smaller than the new one (the condition of `log_guard`,
/// which the copy box shows too), so a larger log that another hand set stays. When every command
/// was guarded and skipped, the script ends with `NOTHING_WRITTEN`.
fn windows_script(folder: &str, commands: &[FixCommand]) -> Result<String, String> {
    let mut script = String::from("$ErrorActionPreference = 'Stop'\n");
    let tracks = commands.iter().any(|command| guard(command).is_some());
    if tracks {
        script.push_str("$wrote = $false\n");
    }
    for command in commands {
        let guarded = guard(command);
        if let Some((read, condition)) = &guarded {
            script.push_str(&format!("{read}\nif ({condition}) {{\n"));
        }
        let log_closing = match command {
            FixCommand::LogSize { log, mib } => {
                // The same condition as the copy box. It reads the maximum in force as bytes from
                // Windows, not the registry value, which a policy can leave behind, and a log that
                // cannot be read, which is not a number, sets no size.
                script.push_str(&format!("{} {{\n", log_guard(*log, *mib)));
                "}\n}\n"
            }
            _ => "",
        };
        for step in command.steps() {
            let Some(file) = windows_file(step.tool) else {
                return Err("This command does not run in the app.".to_owned());
            };
            script.push_str(&format!(
                "& {}",
                powershell_literal(&windows_program_in(folder, file))
            ));
            for arg in &step.args {
                script.push(' ');
                script.push_str(&powershell_literal(arg));
            }
            script.push_str("\nif ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }\n");
        }
        if tracks {
            script.push_str("$wrote = $true\n");
        }
        if guarded.is_some() {
            script.push_str("}\n");
        }
        script.push_str(log_closing);
    }
    if tracks {
        script.push_str(&format!("if (-not $wrote) {{ exit {NOTHING_WRITTEN} }}\n"));
    }
    script.push_str("exit 0");
    Ok(script)
}

/// The call that runs `commands` as an administrator: the PowerShell of the system folder starts
/// an elevated PowerShell with the script as `-EncodedCommand`, so no quote of the script reaches a
/// command line. The wrapper waits for it and ends with its exit code. A command that the app does
/// not run itself, or no command, gives an error.
pub fn elevated_fix(commands: &[FixCommand]) -> Result<Invocation, String> {
    elevated_fix_in(&windows_system_folder(), commands)
}

/// `elevated_fix` with the Windows system folder given, so a test can fix it.
fn elevated_fix_in(folder: &str, commands: &[FixCommand]) -> Result<Invocation, String> {
    if commands.is_empty() {
        return Err("There is no command to run.".to_owned());
    }
    if commands
        .iter()
        .any(|command| command.run() != FixRun::Elevated)
    {
        return Err(
            "This command runs only when you copy it into an administrator terminal.".to_owned(),
        );
    }
    let script = windows_script(folder, commands)?;
    let arguments = format!(
        "'-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand ' + [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes({}))",
        powershell_literal(&script)
    );
    let powershell = windows_program_in(folder, r"WindowsPowerShell\v1.0\powershell.exe");
    let line = elevated_wait_line(&powershell_literal(&powershell), &arguments);
    Ok(shell_invocation(Platform::Windows, &line))
}

/// How the wrapper ended, from its log. Exit 0 is done. A closed prompt, a start that failed and a
/// process without an exit code say so on stderr; any other code is the code of the script.
pub fn ran_from(log: CommandLog) -> Ran {
    if matches!(log.end, End::Killed | End::Running) {
        return Ran::Unknown;
    }
    if log.exit == Some(0) {
        return Ran::Done;
    }
    if log.stderr.contains(CAUSE_UAC_CANCELLED_TASK) {
        return Ran::Cancelled;
    }
    if let Some(start) = log.stderr.find(ELEVATED_NOT_STARTED) {
        let reason = log.stderr[start + ELEVATED_NOT_STARTED.len()..]
            .lines()
            .next()
            .unwrap_or_default();
        return Ran::NotStarted(reason.trim().to_owned());
    }
    if log.stderr.contains(ELEVATED_NO_EXIT_CODE) {
        return Ran::Unknown;
    }
    match log.exit {
        Some(NOTHING_WRITTEN) => Ran::NothingWritten,
        Some(COULD_NOT_READ) => Ran::CouldNotRead,
        Some(code) => Ran::Failed(code),
        None => Ran::Unknown,
    }
}

/// The commands of a card that the value of this computer now still calls for. A command that raises
/// a limit is left out when `read` gives the value of its control and that value already meets the
/// limit: a card that was shown some time ago must not lower what another hand made stricter since.
/// A value that cannot be read leaves the command in.
pub fn still_needed(
    commands: &[FixCommand],
    read: impl Fn(&str) -> Option<ControlValue>,
) -> Vec<FixCommand> {
    commands
        .iter()
        .filter(|command| {
            command
                .limited_control()
                .and_then(&read)
                .is_none_or(|fresh| command.still_needed(&fresh))
        })
        .copied()
        .collect()
}

/// Runs `commands` as an administrator and waits for the end. The window runs the check after it.
pub fn run_fix(runner: &Runner, commands: &[FixCommand]) -> Ran {
    if !cfg!(windows) {
        return Ran::NotStarted("This command runs only on Windows.".to_owned());
    }
    let call = match elevated_fix(commands) {
        Ok(call) => call,
        Err(error) => return Ran::NotStarted(error),
    };
    run_call(runner, Path::new(&call.program), &call.args, PROMPT_TIME)
}

/// Runs the wrapper and says how it ended. Only a call that never started a process is
/// `NotStarted`. A call that failed after the process started (the wait ran out, a pipe broke)
/// may have run a step, so it is `Unknown` and the window checks again.
fn run_call(runner: &Runner, program: &Path, args: &[String], wait: Duration) -> Ran {
    let timed = runner.with_timeout(wait);
    let (index, outcome) = timed.stream_any_logged(program, args, |_| {});
    match outcome {
        Ok(log) => ran_from(log),
        Err(error) => match timed.logs().get(index) {
            Some(entry) if entry.end != End::NotStarted => Ran::Unknown,
            _ => Ran::NotStarted(error),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use open_pact_client::EventLog;

    /// The Windows system folder that the tests pass, so their expected text is the same on every
    /// machine.
    const SYSTEM: &str = r"C:\Windows\System32";

    fn script_of(commands: &[FixCommand]) -> String {
        windows_script(SYSTEM, commands).unwrap()
    }

    fn log(exit: Option<i32>, stderr: &str, end: End) -> CommandLog {
        CommandLog {
            exit,
            stderr: stderr.to_owned(),
            end,
            ..CommandLog::default()
        }
    }

    #[test]
    fn the_script_of_a_registry_command_names_each_program_by_its_full_path_and_quotes_each_word() {
        assert_eq!(
            script_of(&[FixCommand::ScriptBlockLogging]),
            "$ErrorActionPreference = 'Stop'\n\
             & 'C:\\Windows\\System32\\reg.exe' 'add' 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging' '/v' 'EnableScriptBlockLogging' '/t' 'REG_DWORD' '/d' '1' '/f'\n\
             if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }\n\
             exit 0"
        );
    }

    #[test]
    fn the_script_of_the_lock_command_writes_the_inactivity_limit_in_seconds() {
        assert_eq!(
            script_of(&[FixCommand::LockPolicy { secs: 300 }]),
            "$ErrorActionPreference = 'Stop'\n\
             $wrote = $false\n\
             $now = $null\n\
             try {\n\
             $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System')\n\
             if ($null -ne $key) { $now = $key.GetValue('InactivityTimeoutSecs'); $key.Close() }\n\
             } catch { exit 201 }\n\
             if (($now -isnot [int]) -or ($now -le 0) -or ($now -gt 300)) {\n\
             & 'C:\\Windows\\System32\\reg.exe' 'add' 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' '/v' 'InactivityTimeoutSecs' '/t' 'REG_DWORD' '/d' '300' '/f'\n\
             if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }\n\
             $wrote = $true\n\
             }\n\
             if (-not $wrote) { exit 200 }\n\
             exit 0"
        );
    }

    #[test]
    fn the_script_of_the_startup_pin_command_writes_only_where_no_policy_is_set() {
        let script = script_of(&[FixCommand::AllowStartupPin]);
        let reg = |name: &str, data: &str| {
            format!(
                "& 'C:\\Windows\\System32\\reg.exe' 'add' 'HKLM\\SOFTWARE\\Policies\\Microsoft\\FVE' '/v' '{name}' '/t' 'REG_DWORD' '/d' '{data}' '/f'\n\
                 if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}\n"
            )
        };
        let expected = format!(
            "$ErrorActionPreference = 'Stop'\n\
             $wrote = $false\n\
             try {{\n\
             $n = @(); $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\\Policies\\Microsoft\\FVE'); if ($null -ne $k) {{ $n = $k.GetValueNames(); $k.Close() }}\n\
             }} catch {{ exit 201 }}\n\
             if ($n -notcontains 'UseAdvancedStartup') {{\n\
             {}{}{}{}{}{}\
             $wrote = $true\n\
             }}\n\
             if (-not $wrote) {{ exit 200 }}\n\
             exit 0",
            reg("EnableBDEWithNoTPM", "0"),
            reg("UseTPM", "2"),
            reg("UseTPMPIN", "2"),
            reg("UseTPMKey", "0"),
            reg("UseTPMKeyPIN", "0"),
            reg("UseAdvancedStartup", "1"),
        );
        assert_eq!(script, expected);
        // The policy switch is the last write, so a run that stops halfway leaves it not set.
        let switch = script.find("'UseAdvancedStartup' '/t'").unwrap();
        assert!(script[switch..].find("'/v'").is_none(), "{script}");
        // Every step runs the full path of reg.exe: nothing else is started.
        assert_eq!(script.matches("& '").count(), 6, "{script}");
        assert_eq!(script.matches("reg.exe' 'add'").count(), 6, "{script}");
    }

    #[test]
    fn a_fresh_reading_that_meets_the_limit_leaves_the_command_out() {
        let read = |value: ControlValue| move |_: &str| Some(value.clone());
        let lock = FixCommand::LockPolicy { secs: 300 };
        let password = FixCommand::PasswordLength { chars: 10 };
        // The card showed 8 characters. Since then another hand made it stricter.
        assert!(still_needed(&[password], read(ControlValue::Integer(14))).is_empty());
        assert!(still_needed(&[password], read(ControlValue::Integer(10))).is_empty());
        // Still short: the command stays.
        assert_eq!(
            still_needed(&[password], read(ControlValue::Integer(9))),
            [password]
        );
        // A value that cannot be read leaves the command in; a command with no limit always runs.
        assert_eq!(still_needed(&[password], |_: &str| None), [password]);
        assert_eq!(
            still_needed(&[password], read(ControlValue::from("unknown"))),
            [password]
        );
        // The lock command has no reading to clear it, whatever the lock of the check says: the
        // lock of the check can come from a screen saver of one account, and the script of the
        // command reads the machine key itself.
        for value in [ControlValue::Integer(1), ControlValue::Integer(5)] {
            assert_eq!(still_needed(&[lock], read(value)), [lock]);
        }
        let audit = FixCommand::AuditProcessCreation;
        assert_eq!(
            still_needed(&[audit], read(ControlValue::Integer(99))),
            [audit]
        );
        // One of two commands is left out.
        assert_eq!(
            still_needed(&[audit, password], read(ControlValue::Integer(14))),
            [audit]
        );
    }

    #[test]
    fn the_lock_command_asks_the_registry_for_the_current_value_by_the_registry_api_and_not_by_text()
     {
        let script = script_of(&[FixCommand::LockPolicy { secs: 900 }]);
        assert!(
            script.contains(
                "OpenSubKey('SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System')"
            ),
            "{script}"
        );
        assert!(script.contains("($now -gt 900)"), "{script}");
        // The write sits inside the guard, and the guard closes before the end.
        let guard = script.find("if (($now").unwrap();
        let write = script.find("reg.exe").unwrap();
        assert!(
            guard < write
                && script
                    .find("}\nif (-not $wrote)")
                    .is_some_and(|end| write < end)
        );
    }

    #[test]
    fn the_script_of_the_password_command_reads_the_minimum_itself_and_runs_net_exe_only_for_a_lower_one()
     {
        let script = script_of(&[FixCommand::PasswordLength { chars: 10 }]);
        // The same call as the check, no text of a language: NetUserModalsGet at level 0.
        assert!(
            script.contains("NetUserModalsGet($null, 0, [ref]$buffer)"),
            "{script}"
        );
        assert!(!script.contains("net.exe' 'accounts'\n"), "{script}");
        let expected_tail = "if ($min -lt 10) {\n\
             & 'C:\\Windows\\System32\\net.exe' 'accounts' '/minpwlen:10'\n\
             if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }\n\
             $wrote = $true\n\
             }\n\
             if (-not $wrote) { exit 200 }\n\
             exit 0";
        assert!(script.ends_with(expected_tail), "{script}");
        assert!(
            script.starts_with("$ErrorActionPreference = 'Stop'\n$wrote = $false\n$min = try {\n"),
            "{script}"
        );
        // A read that fails or cannot compile ends the script before the write.
        assert!(
            script.contains("} catch { exit 201 }\nif ($min -lt 10) {"),
            "{script}"
        );
    }

    #[test]
    fn a_script_that_wrote_nothing_ends_with_its_own_code_and_the_client_names_it() {
        // The two guarded scripts end with 200 when they skip; a card with no guard never does.
        for command in [
            FixCommand::LockPolicy { secs: 300 },
            FixCommand::PasswordLength { chars: 10 },
            FixCommand::AllowStartupPin,
        ] {
            assert!(
                script_of(&[command]).contains("if (-not $wrote) { exit 200 }\nexit 0"),
                "{command:?}"
            );
        }
        assert!(!script_of(&[FixCommand::ScriptBlockLogging]).contains("200"));
        assert_eq!(NOTHING_WRITTEN, 200);
        assert_eq!(
            ran_from(log(Some(NOTHING_WRITTEN), "", End::Ended)),
            Ran::NothingWritten
        );
        assert_eq!(COULD_NOT_READ, 201);
        assert_eq!(
            ran_from(log(Some(COULD_NOT_READ), "", End::Ended)),
            Ran::CouldNotRead
        );
        // A card with an unguarded command always counts it as written.
        let mixed = script_of(&[
            FixCommand::AuditProcessCreation,
            FixCommand::LockPolicy { secs: 300 },
        ]);
        assert!(mixed.contains("$wrote = $true\n"), "{mixed}");
        let audit = mixed.find("auditpol.exe").unwrap();
        let first_write = mixed.find("$wrote = $true").unwrap();
        assert!(first_write > audit, "{mixed}");
    }

    #[test]
    fn the_script_of_the_log_sizes_runs_wevtutil_of_the_system_folder_once_for_each_log() {
        let script = script_of(&[
            FixCommand::LogSize {
                log: EventLog::Security,
                mib: 2816,
            },
            FixCommand::LogSize {
                log: EventLog::System,
                mib: 256,
            },
        ]);
        assert_eq!(
            script,
            "$ErrorActionPreference = 'Stop'\n\
             & { $m = (Get-WinEvent -ListLog Security -ErrorAction Stop).MaximumSizeInBytes; if ($m -is [long] -and $m -lt 2952790016) {\n\
             & 'C:\\Windows\\System32\\wevtutil.exe' 'sl' 'Security' '/ms:2952790016'\n\
             if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }\n\
             }\n\
             }\n\
             & { $m = (Get-WinEvent -ListLog System -ErrorAction Stop).MaximumSizeInBytes; if ($m -is [long] -and $m -lt 268435456) {\n\
             & 'C:\\Windows\\System32\\wevtutil.exe' 'sl' 'System' '/ms:268435456'\n\
             if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }\n\
             }\n\
             }\n\
             exit 0"
        );
    }

    /// The log is set only when the maximum in force is smaller than the new one: a card that is
    /// older than a larger size that another hand set must not lower it. The condition is the one
    /// that the copy box shows, so the pasted command and the button cannot differ.
    #[test]
    fn the_log_size_is_set_only_when_the_maximum_in_force_is_smaller_and_the_copy_box_says_so() {
        for (log, mib) in [(EventLog::Security, 2816), (EventLog::System, u32::MAX)] {
            let command = FixCommand::LogSize { log, mib };
            let script = script_of(&[command]);
            // Every line of the copy box is the guarded line of the script, on one line.
            for line in command.text().lines() {
                let (guard, write) = line.rsplit_once(" { ").unwrap();
                assert!(script.contains(guard), "{script}");
                assert!(write.starts_with("wevtutil sl "), "{line}");
            }
            assert!(
                script.contains(&format!("{} {{", log_guard(log, mib))),
                "{script}"
            );
        }
        let script = script_of(&[FixCommand::LogSize {
            log: EventLog::System,
            mib: u32::MAX,
        }]);
        // The size of the guard is the size of the command, also when the number was out of range.
        assert!(script.contains("-lt 4026531840) {"), "{script}");
        assert!(script.contains("'/ms:4026531840'"), "{script}");
        // The write sits inside the guard, and the guard closes before the end.
        let guard = script.find("$m = (Get-WinEvent").unwrap();
        let write = script.find("wevtutil.exe").unwrap();
        assert!(guard < write && script.find("}\nexit 0").is_some_and(|end| write < end));
        // A guard and a command with no guard sit side by side without spoiling each other.
        let mixed = script_of(&[
            FixCommand::PasswordLength { chars: 10 },
            FixCommand::LogSize {
                log: EventLog::System,
                mib: 256,
            },
        ]);
        assert_eq!(mixed.matches("Get-WinEvent").count(), 1, "{mixed}");
        assert!(
            mixed.find("net.exe").unwrap() < mixed.find("Get-WinEvent").unwrap(),
            "{mixed}"
        );
        assert!(mixed.ends_with("}\nexit 0"), "{mixed}");
    }

    #[test]
    fn one_script_runs_every_command_of_a_card_in_order_so_one_prompt_covers_it() {
        let script = script_of(&[
            FixCommand::AuditProcessCreation,
            FixCommand::AuditCommandLine,
        ]);
        let audit = script.find(r"auditpol.exe' '/set' '/subcategory:{0CCE922B-69AE-11D9-BED3-505054503030}' '/success:enable'");
        let line = script.find("ProcessCreationIncludeCmdLine_Enabled");
        assert!(
            audit.is_some() && line.is_some() && audit < line,
            "{script}"
        );
        assert_eq!(script.matches("if ($LASTEXITCODE -ne 0)").count(), 2);
        assert!(script.ends_with("exit 0"));
    }

    #[test]
    fn a_tool_that_the_first_slice_does_not_run_gives_no_script() {
        for command in [
            FixCommand::Signatures,
            FixCommand::Firewall,
            FixCommand::SecureBootFirmware,
            FixCommand::Gatekeeper,
        ] {
            assert!(windows_script(SYSTEM, &[command]).is_err(), "{command:?}");
        }
    }

    #[test]
    fn the_wrapper_asks_for_one_administrator_prompt_and_waits_for_the_exit_code() {
        let call = elevated_fix_in(SYSTEM, &[FixCommand::ScriptBlockLogging]).unwrap();
        assert_eq!(call.program, crate::update::windows_powershell());
        let line = call.args.last().unwrap();
        assert!(line.contains("$info.Verb = 'runas'; $info.UseShellExecute = $true"));
        assert!(
            line.contains("-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand")
        );
        assert!(line.contains("[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("));
        assert!(line.contains("$run.WaitForExit()"));
        assert!(line.contains("$e.NativeErrorCode -eq 1223) { [Console]::Error.WriteLine('uac-cancelled-task'); exit 1 }"));
        assert!(line.ends_with("exit $run.ExitCode"));
        assert!(line.contains(r"'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'"));
        assert!(!call.detached && !call.long_wait);
    }

    #[test]
    fn a_command_that_the_app_does_not_run_is_refused_before_any_prompt() {
        for command in FixCommand::examples() {
            let call = elevated_fix(&[command]);
            assert_eq!(
                call.is_ok(),
                command.run() == FixRun::Elevated,
                "{command:?}"
            );
        }
        // One command that is copy only spoils the whole list: nothing runs half.
        assert!(elevated_fix(&[FixCommand::ScriptBlockLogging, FixCommand::Sip]).is_err());
        assert!(elevated_fix(&[]).is_err());
    }

    #[test]
    fn the_exit_code_and_the_stderr_of_the_wrapper_say_how_the_run_ended() {
        assert_eq!(ran_from(log(Some(0), "", End::Ended)), Ran::Done);
        assert_eq!(
            ran_from(log(Some(1), "uac-cancelled-task\n", End::Ended)),
            Ran::Cancelled
        );
        assert_eq!(
            ran_from(log(
                Some(1),
                "The administrator process did not start: The system cannot find the file.\n",
                End::Ended
            )),
            Ran::NotStarted("The system cannot find the file.".into())
        );
        assert_eq!(
            ran_from(log(
                Some(1),
                "The administrator process gave no exit code.\n",
                End::Ended
            )),
            Ran::Unknown
        );
        assert_eq!(ran_from(log(Some(3), "", End::Ended)), Ran::Failed(3));
        assert_eq!(ran_from(log(None, "", End::Ended)), Ran::Unknown);
        assert_eq!(ran_from(log(None, "", End::Killed)), Ran::Unknown);
    }

    /// The wait that runs out stops the wrapper after the process of the administrator may have
    /// started, so the run is unconfirmed and the window checks again. Only a program that never
    /// started is a start that failed.
    #[cfg(unix)]
    #[test]
    fn a_wait_that_runs_out_is_unknown_and_a_program_that_never_started_is_not_started() {
        let runner = Runner::default();
        let slow = vec!["5".to_owned()];
        assert_eq!(
            run_call(
                &runner,
                Path::new("/bin/sleep"),
                &slow,
                Duration::from_millis(200)
            ),
            Ran::Unknown
        );
        assert!(matches!(
            run_call(
                &runner,
                Path::new("/nonexistent/wrapper"),
                &[],
                Duration::from_secs(5)
            ),
            Ran::NotStarted(_)
        ));
    }
}
