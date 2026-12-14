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
mod vpn;
mod vpn_names;

use std::future::Future;
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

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
use open_pact_core::{Manifest, ManifestHash};
pub use rules::{
    CheckedVersion, CompanyRules, Comparison, FailReason, History, RulesTerms, SystemControl,
    SystemRules, VersionCheck,
};
use serde_json::Value;
#[cfg(test)]
use serde_json::json;

#[cfg(test)]
pub(crate) use accept::accept;
pub use accept::{AcceptPreview, MANIFEST_CHANGED};
pub(crate) use accept::{
    accept_expecting, accept_preview, accept_preview_json, agreeing_turns_sending_on,
    schedule_policy,
};
#[cfg(test)]
pub(crate) use approval::wait_for_approval;
pub(crate) use approval::{
    APPROVAL_POLL_INTERVAL, WaitError, print_approved_next_step, setup_pending, wait_after_join,
};
pub(crate) use check::{
    check, check_dry_run, check_impl, check_json, check_report, check_run, record_verified_send,
};
pub use checks::fix_hint_for_rule_requiring;
pub(crate) use claim::{
    collect_results, current_os, disclosable_checkpoint, disclosable_virtualized,
    print_claim_log_status, print_hints, virtualized,
};
pub use command::{
    Command, Invocation, LogCommand, ManifestCommand, Toggle, prints_json, recovers_vpn_first,
};
pub(crate) use command::{HomeAccess, client_command, home_access, shell_quote_arg};
pub use errors::{
    APPROVAL_NEEDED_CODE, ApprovalNeeded, ApprovedSetup, MANIFEST_CHANGED_CODE, ManifestChanged,
    PLAN_CHANGED_CODE, PlanChanged, SETUP_FAILED_CODE, SetupFailed, SetupIdentity,
    SystemJobRefused,
};
pub(crate) use errors::{JobChanged, setup_identity};
pub(crate) use gateway::{
    Nonce, PublishedManifest, Response, base, check_scheme, client_builder, get_json, get_text,
    http_client, http_client_with, is_retryable_http_error, read_limited,
};
pub(crate) use home::{
    COMPANY_KEY, Enrolment, Home, LEGACY_LOG_HEAD, LOG_CHECKPOINT, LOG_KEY, ReadingCopy,
    read_optional_file, remove_file_if_exists, user_profile,
};
pub use host::{Host, InputSource, InterruptFuture, Interrupted, with_host};
pub use it_text::{
    AdministratorNeeded, Failure, InvitationRefused, ItError, ItText, failure_of,
    invitation_refusal, is_administrator_needed, is_invitation_refused,
};
pub use join::INVITATION_REFUSED;
pub use join::plan::JoinAction;
pub(crate) use join::plan::{
    PlanInputs, SetupChoices, SetupContext, after_approval_actions, approval_choices,
    failure_parts, install_failure, join_approval, join_plan, setup_answers, setup_failed,
};
pub use join::preview::{JoinPreview, PreviewCompany, PreviewControl};
pub(crate) use join::preview::{
    PreviewChoices, control_title, join_preview, join_preview_json, preview_controls,
    requirement_text,
};
pub use join::run::{JoinResult, JoinStage};
pub(crate) use join::run::{join_json, join_json_answers, join_run};
#[cfg(test)]
pub(crate) use join::setup::{FAIL_JOB_STEP, PRETEND_JOB_ON};
pub(crate) use join::setup::{
    JOIN_ANSWERS, WizardResume, after_approval, interactive_answers, is_acceptance, is_denial,
    last_claim_denied, stop_for_join, turn_job_on, wizard_resume,
};
pub(crate) use join::wizard::{
    WIZARD_APPROVAL_WAIT, run_wizard, set_wizard_step, stopped_message, wizard_enabled, wizard_step,
};
pub(crate) use join::{
    JoinOptions, device_code, invitation_refused, join, keys_stay_line, owner_flag_says_off,
    refused_as_revoked, resume_join, save_join_approval,
};
pub use json_out::{ClaimReport, ControlReport, JoinStep, StepState, WAITING_FOR_JOB};
pub(crate) use log_command::{commitment, log_head, log_prove, log_show, log_show_json};
pub(crate) use log_sync::{
    CheckpointVerifyError, Consent, LogSync, OwnEntries, Pins, alarm, b64, device_answer,
    fetch_my_entries, fetch_my_entries_for_wait, get_checkpoint, policy_query, print_log_upgrade,
    report_log, retry_delay, status_after_log_denial, sync_checkpoint, sync_checkpoint_quiet,
    sync_checkpoint_with, sync_log, sync_log_with, verify_checkpoint, verify_checkpoint_unstored,
    verify_my_entries,
};
pub use manifest::ManifestChange;
pub(crate) use manifest::{
    enforced_manifest, manifest_builtins, manifest_change_list, manifest_change_notice,
    manifest_changes, manifest_show, print_summary, stored_manifest_mismatch,
};
pub(crate) use rules::{company_rules, company_rules_json, company_rules_text};
pub use schedule::CONNECT_REUSE_SECS;
pub use schedule::Command as ScheduleCommand;
pub use schedule::JobStatus;
pub use schedule::Retarget;
pub use sent_data::{ClaimOrigin, SendResult, Sent, SentData};
pub use session::{Cancelled, JoinChoices, Session};
pub use status::{EnrolmentChanged, Options as StatusOptions};
pub use system_check::SystemCheck;
pub(crate) use ui::confirm;
pub(crate) use uninstall::uninstall_command;
pub use uninstall::{
    Enrolled, Failure as UninstallFailure, Plan as UninstallPlan, Run as UninstallRun,
    Step as UninstallStep,
};
pub use update::Notice;
#[cfg(test)]
pub(crate) use vpn::INTERRUPT_AFTER;
pub(crate) use vpn::{check_vpn_pair, vpn_csr};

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
mod tests {
    use super::*;
    use crate::approval::ApprovalWait;
    use crate::approval::approval_confirmation;
    use crate::approval::approval_exit;
    use crate::approval::approved_next_hint;
    use crate::device_config::DeviceConfig;
    use crate::join::setup::setup_device;
    use crate::test_support::{
        approval_fixture, enrolled_home_with, executable, json_capture, my_entries_response,
        preview_gateway, put_gateway_in_enrolment, witnessed_join_fixture, witnessed_manifest,
    };
    use open_pact_core::Checkpoint;
    use open_pact_core::LogHash;
    use open_pact_core::Note;
    use std::path::PathBuf;

    #[cfg(windows)]
    #[test]
    fn default_home_uses_userprofile_when_home_is_unset() {
        const CHILD: &str = "OPEN_PACT_TEST_DEFAULT_HOME_CHILD";
        if std::env::var_os(CHILD).is_some() {
            assert!(std::env::var_os("HOME").is_none());
            assert_eq!(
                Home::new(None).unwrap().0,
                PathBuf::from(r"C:\Users\example")
                    .join(".config")
                    .join("open-pact")
            );
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::default_home_uses_userprofile_when_home_is_unset",
                "--nocapture",
            ])
            .env_remove("HOME")
            .env("USERPROFILE", r"C:\Users\example")
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout}{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    use fake_gateway::{
        Company, DEMO_MANIFEST, FakeGateway, Reply, Witness, not_found, serve_log, snapshot,
    };

    #[tokio::test]
    async fn approved_resume_checks_status_when_wizard_is_disabled() {
        const CHILD: &str = "OPEN_PACT_APPROVED_RESUME_TEST_CHILD";

        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "tests::approved_resume_checks_status_when_wizard_is_disabled",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "{stdout}\n{stderr}");
            assert!(
                stdout.contains("This device is already approved."),
                "{stdout}\n{stderr}"
            );
            assert!(
                !stdout.contains("Read this code to IT"),
                "{stdout}\n{stderr}"
            );
            assert!(
                stdout.contains("Next: open-pact-client --home "),
                "{stdout}\n{stderr}"
            );
            assert!(stdout.contains("Local claim log:"), "{stdout}\n{stderr}");
            return;
        }

        let company = Company::new();
        let witness = Witness::new();
        let toml = witnessed_manifest(&witness);
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), "", &company, &toml);
        let (manifest, mut enrolment, entries, _, approved_checkpoint) =
            approval_fixture(&home, &company, &witness);
        let response = my_entries_response(&approved_checkpoint, &entries, 3);
        let entries_for_log = entries.clone();
        let log_key = company.log.vkey();
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/log/key" => (200, format!("{log_key}\n")),
            "GET /v1/log/checkpoint" => (200, approved_checkpoint.clone()),
            "POST /v1/nonce" => (200, json!({"nonce":"resume"}).to_string()),
            "POST /v1/device/status" => (200, json!({"state":"approved"}).to_string()),
            "POST /v1/log/mine" => (200, response.clone()),
            _ => serve_log(&entries_for_log, line).unwrap_or_else(not_found),
        })
        .await;
        put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);
        home.write(device_config::FILE, br#"{"setup_answered": true}"#)
            .unwrap();
        let accepted_claim = serde_json::to_vec(&json!({
            "status": "accepted",
            "warnings": [],
            "certificate_pem": "earlier certificate",
            "ca_pem": "earlier CA",
            "log_checkpoint": "fictional verified checkpoint"
        }))
        .unwrap();
        locallog::append_with_status(
            &home.file("claims.jsonl"),
            b"completed setup",
            &accepted_claim,
            Some(200),
        )
        .unwrap();
        assert_eq!(wizard_resume(&home).unwrap(), WizardResume::Complete);

        let code = wait_after_join(
            &http_client().unwrap(),
            &home,
            &enrolment,
            &manifest,
            JoinOptions {
                insecure_dev: true,
                executable: &std::env::current_exe().unwrap(),
                no_wait: false,
                poll_interval: APPROVAL_POLL_INTERVAL,
            },
            false,
        )
        .await
        .unwrap();

        assert_eq!(code, ExitCode::SUCCESS);
        let requests = gateway.requests();
        let status = requests
            .iter()
            .position(|request| request == "POST /v1/device/status")
            .unwrap();
        let proof = requests
            .iter()
            .position(|request| request == "POST /v1/log/mine")
            .unwrap();
        assert!(status < proof, "status is checked before its signed proof");
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.as_str() == "POST /v1/device/status")
                .count(),
            1
        );
    }

    // ----- JSON output stays clean on the real stdout and stderr -----

    const CHILD: &str = "OPEN_PACT_JSON_TEST_CHILD";
    const BEGIN: &str = "BEGIN-JSON-OUTPUT";
    const END: &str = "END-JSON-OUTPUT";

    /// True in the child process that `run_child` starts for the test `name`.
    fn in_child(name: &str) -> bool {
        std::env::var(CHILD).as_deref() == Ok(name)
    }

    /// Runs the test `name` again in a child of this test binary, so the test sees the real stdout
    /// and stderr of a process. The parent test judges the child's output.
    fn run_child(name: &str, stderr: std::process::Stdio) -> std::process::Output {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("tests::{name}"), "--nocapture"])
            .args(["--test-threads=1"])
            .env(CHILD, name)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(stderr)
            .output()
            .unwrap()
    }

    /// The lines the child wrote to its stdout between its markers.
    fn marked_lines(stdout: &str) -> Vec<&str> {
        stdout
            .lines()
            .skip_while(|line| *line != BEGIN)
            .skip(1)
            .take_while(|line| *line != END)
            .collect()
    }

    #[tokio::test]
    async fn child_join_json_on_the_real_stdout() {
        if !in_child("child_join_json_on_the_real_stdout") {
            return;
        }
        let (_gateway, invitation) = witnessed_join_fixture().await;
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        println!("\n{BEGIN}");
        let code = join_json(
            &home,
            Some(&invitation),
            true,
            JoinOptions {
                insecure_dev: false,
                executable: &std::env::current_exe().unwrap(),
                no_wait: true,
                poll_interval: Duration::from_millis(1),
            },
            json_out::Json::new(std::io::stdout(), json_out::Answers::default()),
        )
        .await;
        println!("{END}");
        assert_eq!(code, ExitCode::SUCCESS);
    }

    #[test]
    fn a_new_join_with_json_writes_only_json_to_the_real_stdout() {
        let output = run_child(
            "child_join_json_on_the_real_stdout",
            std::process::Stdio::null(),
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{stdout}");
        let lines = marked_lines(&stdout);
        assert!(lines.len() > 8, "{stdout}");
        for line in &lines {
            let value: Value = serde_json::from_str(line)
                .unwrap_or_else(|error| panic!("stdout holds {line:?}: {error}"));
            assert!(value.is_object(), "{line}");
        }
        assert!(
            lines.last().unwrap().contains("\"result\":\"enrolled\""),
            "{lines:?}"
        );
    }

    #[tokio::test]
    async fn child_warning_on_a_broken_stderr() {
        if !in_child("child_warning_on_a_broken_stderr") {
            return;
        }
        let (capture, json) = json_capture();
        let code = json_out::scope(json, async {
            eprintln!("warning: fictional split view");
            json_out::failed("fictional failure")
        })
        .await;
        println!("\n{BEGIN}\nSURVIVED\n{END}");
        assert_eq!(code, ExitCode::FAILURE);
        assert_eq!(capture.lines(), [json!({"error": "fictional failure"})]);
    }

    #[test]
    fn a_warning_on_a_broken_stderr_does_not_panic() {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let output = run_child(
            "child_warning_on_a_broken_stderr",
            std::process::Stdio::from(writer),
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{stdout}");
        assert_eq!(marked_lines(&stdout), ["SURVIVED"]);
    }

    #[tokio::test]
    async fn a_panic_in_a_command_comes_back_as_an_error() {
        let result = catch_panic(async { panic!("fictional panic") }).await;
        let text = format!("{:#}", result.expect_err("a panic is an error"));
        assert!(text.contains("fictional panic"), "{text}");
        let result = catch_panic(async { Ok(ExitCode::SUCCESS) }).await;
        assert!(matches!(result, Ok(code) if code == ExitCode::SUCCESS));
    }

    struct Broken;

    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("fictional full disk"))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_document_that_cannot_be_written_fails_the_command() {
        let company = Company::new();
        let toml = DEMO_MANIFEST.to_string();
        let (_gateway, invitation) = preview_gateway(&company, &toml).await;
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        let json = json_out::Json::new(Broken, json_out::Answers::default());

        let code = join_preview_json(
            &home,
            &invitation.encode(),
            false,
            &PreviewChoices::default(),
            json,
        )
        .await;

        assert_eq!(code, ExitCode::FAILURE);
    }

    #[tokio::test]
    async fn a_failed_write_is_remembered_until_the_command_ends() {
        let json = json_out::Json::new(Broken, json_out::Answers::default());
        let (before, after) = json_out::scope(json, async {
            let before = json_out::write_failure();
            json_out::document(&json!({"fictional": true}));
            (before, json_out::write_failure())
        })
        .await;
        assert_eq!(before, None);
        assert!(after.is_some_and(|error| error.contains("fictional full disk")));
    }
}
