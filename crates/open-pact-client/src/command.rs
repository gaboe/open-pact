//! The command line: commands, their home access, and how the client names itself in hints.

use crate::home::Home;
use crate::{schedule, status};
use std::path::{Path, PathBuf};

/// What a command line asks for, after a parser read it. The CLI maps its arguments to this and
/// calls [`run`](crate::run); the library has no parser of its own.
#[derive(Clone, Debug)]
pub struct Invocation {
    /// Directory for keys, the signed manifest and logs [default: ~/.config/open-pact]
    pub home: Option<PathBuf>,
    /// Allow a plain http:// gateway other than localhost. For development only
    pub insecure_dev: bool,
    pub command: Command,
}

/// The command prints JSON, so a failure before it starts is JSON too.
pub fn prints_json(command: &Command) -> bool {
    match command {
        Command::Status(options) => options.json,
        command => matches!(
            command,
            Command::Join { preview: true, .. }
                | Command::Join { json: true, .. }
                | Command::Check { json: true, .. }
                | Command::Accept { preview: true, .. }
                | Command::Manifest {
                    command: ManifestCommand::History { json: true }
                }
                | Command::Manifest {
                    command: ManifestCommand::Check { json: true }
                }
                | Command::Uninstall { json: true, .. }
                | Command::Log {
                    command: LogCommand::Show { json: true, .. }
                }
        ),
    }
}

#[derive(Clone, Debug)]
pub enum Command {
    Status(status::Options),
    Join {
        invitation: Option<String>,
        yes: bool,
        software_key: bool,
        no_wait: bool,
        preview: bool,
        json: bool,
        auto_send: Option<Toggle>,
        /// `--json` only: the manifest hash that the owner confirms the first send for, after
        /// `approval_needed` named it. A hash that is not the signed manifest confirms nothing.
        confirm_first_send: Option<open_pact_core::ManifestHash>,
    },
    Check {
        dry_run: bool,
        timings: bool,
        json: bool,
    },
    Accept {
        yes: bool,
        preview: bool,
        /// Sign only the manifest with this hash.
        hash: Option<String>,
    },
    Manifest {
        command: ManifestCommand,
    },
    Schedule {
        command: schedule::Command,
    },
    Log {
        command: LogCommand,
    },
    /// Remove this device from open-pact. `dry_run` shows the list and changes nothing; `yes`
    /// removes without asking.
    Uninstall {
        dry_run: bool,
        yes: bool,
        json: bool,
    },
    DeleteDeviceKey,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Toggle {
    On,
    Off,
}

#[derive(Clone, Debug)]
pub enum ManifestCommand {
    Show,
    Check { json: bool },
    Builtins { json: bool },
    History { json: bool },
}

#[derive(Clone, Debug)]
pub enum LogCommand {
    Head,
    Prove {
        index: Option<u64>,
    },
    /// `json`: print the sends as one document ([`SentData`](crate::SentData)), newest first; `limit` keeps the
    /// newest ones only (`--json` only).
    Show {
        json: bool,
        limit: Option<usize>,
    },
}

/// The command prefix the owner types next: with `--home` only when join used another home.
pub(crate) fn client_command(home: &Path) -> String {
    match Home::new(None) {
        Ok(default) if default.0 == home => "open-pact-client".to_string(),
        _ => format!(
            "open-pact-client --home {}",
            shell_quote_arg(&home.display().to_string())
        ),
    }
}

#[cfg(windows)]
pub(crate) fn shell_quote_arg(argument: &str) -> String {
    format!("'{}'", argument.replace('\'', "''"))
}

#[cfg(not(windows))]
pub(crate) fn shell_quote_arg(argument: &str) -> String {
    format!("'{}'", argument.replace('\'', "'\\''"))
}

/// What a command does to the client home, and so which home lock it takes (see `home_lock`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HomeAccess {
    /// Reads only, or writes nothing because of `--dry-run` or `--preview`: no lock, and no lock
    /// file is created.
    Reads,
    /// Writes the home: the dispatch takes the lock for the whole command and waits for it.
    Writes,
    /// A tick of the user job: the dispatch takes the lock, and skips the run when it is held.
    Tick,
    /// Takes its own lock, or has no home to protect: the uninstall holds the lock itself once it
    /// has verified its list, and a SYSTEM tick keeps its state under the machine folders.
    Own,
}

/// The one table of what each command does to the home. It matches every command with no
/// wildcard, so a new command or flag does not compile until it chooses a row here.
pub(crate) fn home_access(command: &Command) -> HomeAccess {
    match command {
        Command::Status(_) => HomeAccess::Reads,
        Command::Join { preview: true, .. } => HomeAccess::Reads,
        Command::Join { preview: false, .. } => HomeAccess::Writes,
        // `check --json` always sends a claim.
        Command::Check { json: true, .. } => HomeAccess::Writes,
        Command::Check { dry_run: true, .. } => HomeAccess::Reads,
        Command::Check { dry_run: false, .. } => HomeAccess::Writes,
        Command::Accept { preview: true, .. } => HomeAccess::Reads,
        Command::Accept { preview: false, .. } => HomeAccess::Writes,
        Command::Manifest { command } => match command {
            ManifestCommand::Show
            | ManifestCommand::Check { .. }
            | ManifestCommand::Builtins { .. }
            | ManifestCommand::History { .. } => HomeAccess::Reads,
        },
        Command::Schedule { command } => match command {
            schedule::Command::On { dry_run: true, .. }
            | schedule::Command::Off { dry_run: true, .. } => HomeAccess::Reads,
            schedule::Command::On { dry_run: false, .. }
            | schedule::Command::Off { dry_run: false, .. } => HomeAccess::Writes,
            schedule::Command::Status | schedule::Command::Probe { .. } => HomeAccess::Reads,
            schedule::Command::Run { system: true, .. } => HomeAccess::Own,
            schedule::Command::Run { system: false, .. } => HomeAccess::Tick,
        },
        Command::Log { command } => match command {
            LogCommand::Head | LogCommand::Show { .. } => HomeAccess::Reads,
            LogCommand::Prove { .. } => HomeAccess::Writes,
        },
        Command::Uninstall { dry_run: true, .. } => HomeAccess::Reads,
        Command::Uninstall { dry_run: false, .. } => HomeAccess::Own,
        Command::DeleteDeviceKey => HomeAccess::Writes,
    }
}

/// Whether the command repairs an interrupted VPN installation before it runs. The repair writes the
/// VPN files and takes the VPN lock, so only a command that holds the home lock does it
/// (`HomeAccess::Writes` and `Tick`): the same table that takes the lock decides, so a command that
/// reads, a `--dry-run` or `--preview`, the uninstall and the SYSTEM job never create a VPN lock, a
/// marker or a file, and the repair never runs beside an uninstall.
pub fn recovers_vpn_first(command: &Command) -> bool {
    matches!(home_access(command), HomeAccess::Writes | HomeAccess::Tick)
}

#[cfg(test)]
mod tests;
