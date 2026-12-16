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
use open_pact_client::{FixCommand, FixRun, Step, Tool};
use std::path::Path;
use std::time::Duration;

/// The time the owner has to answer the prompt of the administrator, and the command to run.
const PROMPT_TIME: Duration = Duration::from_secs(300);

/// How a run ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ran {
    /// Every step ended with 0.
    Done,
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
/// tool: the first slice runs only the registry and the audit policy.
fn windows_file(tool: Tool) -> Option<&'static str> {
    match tool {
        Tool::Reg => Some("reg.exe"),
        Tool::Auditpol => Some("auditpol.exe"),
        _ => None,
    }
}

/// The PowerShell script that runs `steps` in order. A step that ends with a code other than 0
/// ends the script with that code. The script ends with 0 when every step passed.
fn windows_script(folder: &str, steps: &[Step]) -> Result<String, String> {
    let mut script = String::from("$ErrorActionPreference = 'Stop'\n");
    for step in steps {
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
    let steps: Vec<Step> = commands.iter().flat_map(FixCommand::steps).collect();
    let script = windows_script(folder, &steps)?;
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
    log.exit.map_or(Ran::Unknown, Ran::Failed)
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

    /// The Windows system folder that the tests pass, so their expected text is the same on every
    /// machine.
    const SYSTEM: &str = r"C:\Windows\System32";

    fn script_of(commands: &[FixCommand]) -> String {
        let steps: Vec<Step> = commands.iter().flat_map(FixCommand::steps).collect();
        windows_script(SYSTEM, &steps).unwrap()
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
            assert!(
                windows_script(SYSTEM, &command.steps()).is_err(),
                "{command:?}"
            );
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
