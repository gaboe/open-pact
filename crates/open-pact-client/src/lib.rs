/// Under `--json` a command prints JSON and nothing else. These stand in for the standard macros:
/// text goes to a note buffer while JSON output is on. Textual scope covers every module below.
macro_rules! println {
    () => {
        if $crate::json_out::active() {
            $crate::json_out::note_line(String::new());
        } else {
            ::std::println!();
        }
    };
    ($($arg:tt)*) => {
        if $crate::json_out::active() {
            $crate::json_out::note_line(format!($($arg)*));
        } else {
            ::std::println!($($arg)*);
        }
    };
}

/// A warning that cannot be written must not stop the command, so this one ignores a stderr that is
/// closed or full. `std::eprintln!` panics there.
macro_rules! eprintln {
    () => {{
        use ::std::io::Write as _;
        let _ = ::std::writeln!(::std::io::stderr());
    }};
    ($($arg:tt)*) => {{
        use ::std::io::Write as _;
        if $crate::json_out::active() {
            $crate::json_out::note_line(format!($($arg)*));
        }
        if $crate::json_out::stderr_allowed() {
            let _ = ::std::writeln!(::std::io::stderr(), $($arg)*);
        }
    }};
}

macro_rules! print {
    ($($arg:tt)*) => {
        if $crate::json_out::active() {
            $crate::json_out::note_partial(format!($($arg)*));
        } else {
            ::std::print!($($arg)*);
        }
    };
}

mod accept;
mod approval;
pub mod background;
mod check;
mod checks;
mod child_window;
mod claim;
mod command;
mod device_config;
mod device_key;
mod errors;
#[cfg(test)]
mod fake_gateway;
mod foreground_value;
mod gateway;
mod home;
mod home_fs;
mod home_lock;
mod host;
mod it_text;
mod join;
mod json_out;
mod locallog;
mod log_command;
mod log_sync;
pub mod machine;
mod manifest;
mod manifest_check;
mod notify;
pub mod release_verify;
mod rules;
mod schedule;
#[cfg(target_os = "macos")]
mod secure_enclave;
mod sent_data;
mod session;
pub mod status;
mod system_check;
#[cfg(test)]
mod test_support;
mod timings;
mod tray;
mod ui;
mod uninstall;
mod update;
mod update_answer;
mod vpn;
mod vpn_names;

use std::future::Future;
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use anyhow::{Result, bail};
#[cfg(target_os = "macos")]
pub use checks::{
    DisplaySources, IdleTrigger, Lock, ScreenLockParts, password_policy, screen_lock_parts,
};
pub use device_config::RunAs;
use device_key::DeviceKey;
pub use device_key::{KeyStore, NEEDS_ELEVATION_CODE, NeedsElevation};

/// The key file that `home` holds, when its device key is a file. `None` when it has no such file.
pub fn device_key_file(home: &std::path::Path) -> Option<std::path::PathBuf> {
    DeviceKey::key_file(home)
}
use open_pact_core::ManifestHash;
pub use rules::{
    CheckedVersion, CompanyRules, Comparison, FailReason, History, RulesTerms, SystemControl,
    SystemRules, VersionCheck,
};
#[cfg(test)]
use serde_json::json;

pub use accept::{AcceptPreview, MANIFEST_CHANGED};
use accept::{accept_expecting, accept_preview_json};
use approval::APPROVAL_POLL_INTERVAL;
use check::{check, check_dry_run, check_json};
#[cfg(windows)]
pub use checks::read_process_audit;
pub use checks::{
    Cause, EventLog, Fix, FixCommand, FixRun, LogFile, LogFiles, NEEDS_ADMIN_ASK_IT_STEPS,
    NEEDS_ADMIN_STEPS, Pane, PowerSource, StartupPin, Step, Tool, commands_text, fix_for_rule,
    fix_hint_for_rule_requiring, log_guard, read_now, startup_pin_guard,
};
pub use command::{
    Command, Invocation, LogCommand, ManifestCommand, Toggle, prints_json, recovers_vpn_first,
};
use command::{HomeAccess, home_access};
pub use errors::{
    APPROVAL_NEEDED_CODE, ApprovalNeeded, ApprovedSetup, MANIFEST_CHANGED_CODE, ManifestChanged,
    PLAN_CHANGED_CODE, PlanChanged, SETUP_FAILED_CODE, SetupFailed, SetupIdentity,
    SystemJobRefused,
};
use home::Home;
pub use host::{Host, InputSource, InterruptFuture, Interrupted, with_host};
pub use it_text::{
    AdministratorNeeded, Failure, InvitationRefused, ItError, ItText, failure_of,
    invitation_refusal, is_administrator_needed, is_invitation_refused,
};
pub use join::INVITATION_REFUSED;
pub use join::plan::JoinAction;
pub use join::preview::{JoinPreview, PreviewCompany, PreviewControl};
use join::preview::{PreviewChoices, join_preview_json};
pub use join::run::{JoinResult, JoinStage};
use join::run::{join_json, join_json_answers};
use join::setup::JOIN_ANSWERS;
use join::wizard::run_wizard;
use join::{JoinOptions, join, resume_join};
pub use json_out::{ClaimReport, ControlReport, JoinStep, StepState, WAITING_FOR_JOB};
use log_command::{log_head, log_prove, log_show, log_show_json};
pub use manifest::ManifestChange;
use manifest::{manifest_builtins, manifest_show};
use rules::{company_rules_json, company_rules_text};
pub use schedule::CONNECT_REUSE_SECS;
pub use schedule::Command as ScheduleCommand;
pub use schedule::JobStatus;
pub use schedule::Retarget;
pub use sent_data::{ClaimOrigin, SendResult, Sent, SentData};
pub use session::{Cancelled, JoinChoices, Session};

/// Keeps the launchd of the user out of the rest of this process. A test of an app that calls the
/// library calls it, because the `cfg(test)` of the library is off there.
pub fn stub_out_launchd() {
    tray::stub_out_launchd();
}
pub use status::{EnrolmentChanged, Options as StatusOptions};
pub use system_check::SystemCheck;
use uninstall::uninstall_command;
pub use uninstall::{
    Enrolled, Failure as UninstallFailure, Plan as UninstallPlan, Run as UninstallRun,
    Step as UninstallStep,
};
pub use update::Notice;

/// Runs one command of the CLI. A caller that wants Ctrl-C and the standard input wraps this in
/// [`with_host`]. An interrupt ends the command with an [`Interrupted`] error.
pub async fn run(cli: Invocation, executable: &Path) -> Result<ExitCode> {
    if let Command::Schedule {
        command: schedule::Command::Probe { address, name },
    } = &cli.command
    {
        schedule::probe_command(address, name.as_deref()).await?;
        return Ok(ExitCode::SUCCESS);
    }
    if let Command::Manifest {
        command: ManifestCommand::Check { json },
    } = &cli.command
    {
        return manifest_check::run(*json);
    }
    if let Command::Manifest {
        command: ManifestCommand::Builtins { json },
    } = &cli.command
    {
        std::io::stdout().write_all(manifest_builtins(*json)?.as_bytes())?;
        return Ok(ExitCode::SUCCESS);
    }
    let home = Home::new(cli.home)?;
    let (insecure_dev, command) = (cli.insecure_dev, cli.command);
    // The home lock comes first: before the VPN recovery of Windows and before every lock of one
    // operation (`claim.lock`, the schedule lock). Nothing below takes it again, except a join
    // that waits for IT: it sets the lock down for the wait through the lease (see `home_lock`).
    let lock = match home_access(&command) {
        HomeAccess::Writes => Some(home_lock::writer(&home.0).await?),
        HomeAccess::Tick => {
            // The wake is marked before the lock: a tick that finds the home busy is still a wake.
            schedule::touch_wake(&home, &home);
            match home_lock::tick(&home.0)? {
                Some(lock) => Some(lock),
                // Another command writes the home: this tick does nothing, the next one runs.
                None => return Ok(ExitCode::SUCCESS),
            }
        }
        HomeAccess::Reads | HomeAccess::Own => None,
    };
    // The dispatch future is large: it lives on the heap, not on the caller's stack.
    let dispatched = Box::pin(dispatch(&home, insecure_dev, command, executable));
    match lock {
        Some(lock) => home_lock::scoped(home_lock::Lease::new(&home.0, lock), dispatched).await,
        None => dispatched.await,
    }
}

/// Runs `command` after the entry took the home lock the command needs.
async fn dispatch(
    home: &Home,
    insecure_dev: bool,
    command: Command,
    executable: &Path,
) -> Result<ExitCode> {
    // The VPN recovery of Windows writes the VPN files, so only a command that holds the home lock
    // runs it: one that reads, one that promises to write no file, one that holds its own lock and
    // the SYSTEM job never do.
    #[cfg(windows)]
    if recovers_vpn_first(&command) {
        match home.recover_vpn_at_startup() {
            Ok(true) => {}
            Ok(false) => {
                eprintln!(
                    "warning: VPN recovery skipped because another process holds the VPN lock"
                )
            }
            Err(error) => eprintln!("warning: VPN recovery failed: {error:#}"),
        }
    }
    match command {
        Command::Status(options) => status::run(home, options, insecure_dev, executable).await,
        Command::Join {
            invitation,
            preview: true,
            software_key,
            no_wait,
            json,
            auto_send,
            ..
        } => Ok(join_preview_json(
            home,
            invitation
                .as_deref()
                .expect("a preview needs the invitation"),
            insecure_dev,
            &PreviewChoices {
                software_key,
                auto_send: auto_send != Some(Toggle::Off),
                no_wait,
                unattended: !json && !host::interactive(),
            },
            json_out::Json::new(std::io::stdout(), json_out::Answers::default()),
        )
        .await),
        Command::Join {
            invitation,
            software_key,
            no_wait,
            json: true,
            auto_send,
            confirm_first_send,
            ..
        } => Ok(join_json(
            home,
            invitation.as_deref(),
            software_key,
            JoinOptions {
                insecure_dev,
                executable,
                no_wait,
                poll_interval: APPROVAL_POLL_INTERVAL,
            },
            json_out::Json::new(
                std::io::stdout(),
                join_json_answers(auto_send, confirm_first_send)?,
            ),
        )
        .await),
        Command::Join {
            invitation,
            yes,
            software_key,
            no_wait,
            auto_send,
            ..
        } => {
            let answers = json_out::Answers {
                auto_send: auto_send != Some(Toggle::Off),
                ..json_out::Answers::default()
            };
            JOIN_ANSWERS
                .scope(answers, async {
                    match invitation {
                        Some(invitation) => {
                            run_wizard(
                                home,
                                Some(&invitation),
                                no_wait,
                                join(
                                    home,
                                    &invitation,
                                    yes,
                                    software_key,
                                    JoinOptions {
                                        insecure_dev,
                                        executable,
                                        no_wait,
                                        poll_interval: APPROVAL_POLL_INTERVAL,
                                    },
                                ),
                            )
                            .await
                        }
                        None => {
                            run_wizard(
                                home,
                                None,
                                no_wait,
                                resume_join(
                                    home,
                                    insecure_dev,
                                    executable,
                                    no_wait,
                                    APPROVAL_POLL_INTERVAL,
                                ),
                            )
                            .await
                        }
                    }
                })
                .await
        }
        Command::Check { json: true, .. } => Ok(check_json(
            home,
            insecure_dev,
            executable,
            json_out::Json::new(std::io::stdout(), json_out::Answers::default()),
        )
        .await),
        Command::Check { dry_run: false, .. } => check(home, insecure_dev, executable).await,
        Command::Check {
            dry_run: true,
            timings,
            ..
        } => {
            let started = std::time::Instant::now();
            let result = check_dry_run(home, insecure_dev).await;
            if timings {
                eprintln!("{}", timings::measure(started.elapsed()));
            }
            result
        }
        Command::Accept { preview: true, .. } => Ok(accept_preview_json(
            home,
            insecure_dev,
            json_out::Json::new(std::io::stdout(), json_out::Answers::default()),
        )
        .await),
        Command::Accept { yes, hash, .. } => {
            let expected = hash
                .map(|text| {
                    ManifestHash::try_from(text).map_err(|error| anyhow::anyhow!("--hash: {error}"))
                })
                .transpose()?;
            accept_expecting(home, yes, insecure_dev, executable, expected.as_ref()).await
        }
        Command::Manifest {
            command: ManifestCommand::Show,
        } => {
            print!("{}", manifest_show(home)?);
            Ok(ExitCode::SUCCESS)
        }
        Command::Manifest {
            command: ManifestCommand::History { json: true },
        } => Ok(company_rules_json(
            home,
            insecure_dev,
            json_out::Json::new(std::io::stdout(), json_out::Answers::default()),
        )
        .await),
        Command::Manifest {
            command: ManifestCommand::History { json: false },
        } => company_rules_text(home, insecure_dev).await,
        Command::Manifest {
            command: ManifestCommand::Check { .. } | ManifestCommand::Builtins { .. },
        } => unreachable!("handled before the home is read"),
        Command::Schedule { command } => {
            schedule::run(home, command, executable).await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Log {
            command: LogCommand::Head,
        } => log_head(home).map(|()| ExitCode::SUCCESS),
        Command::Log {
            command: LogCommand::Prove { index },
        } => log_prove(home, index, insecure_dev).await,
        Command::Log {
            command: LogCommand::Show { json: false, .. },
        } => log_show(&home.file("claims.jsonl")).map(|()| ExitCode::SUCCESS),
        Command::Log {
            command: LogCommand::Show { json: true, limit },
        } => Ok(log_show_json(home, limit).await),
        Command::DeleteDeviceKey => {
            DeviceKey::delete(&home.0)?;
            println!("Device key deleted.");
            Ok(ExitCode::SUCCESS)
        }
        Command::Uninstall { dry_run, yes, json } => {
            uninstall_command(home, dry_run, yes, json, executable).await
        }
    }
}

/// Polls `future` so that a panic in it comes back as an error.
pub async fn catch_panic(future: impl Future<Output = Result<ExitCode>>) -> Result<ExitCode> {
    let mut future = std::pin::pin!(future);
    std::future::poll_fn(|cx| {
        let polled =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| future.as_mut().poll(cx)));
        match polled {
            Ok(poll) => poll,
            Err(payload) => {
                let text = payload
                    .downcast_ref::<&str>()
                    .map(|text| (*text).to_owned())
                    .or_else(|| payload.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "unknown cause".to_owned());
                std::task::Poll::Ready(Err(anyhow::anyhow!("internal error: {text}")))
            }
        }
    })
    .await
}

#[cfg(test)]
mod tests;
