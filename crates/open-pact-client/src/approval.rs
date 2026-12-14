//! Waiting for the approval of a device and reading its status.

use crate::claim::print_claim_log_status;
use crate::command::client_command;
use crate::device_config;
use crate::device_key::DeviceKey;
use crate::gateway::{Nonce, base, is_retryable_http_error};
use crate::home::{Enrolment, Home, LOG_CHECKPOINT};
use crate::home_lock;
use crate::host;
use crate::host::Interrupted;
use crate::join::setup::after_approval;
use crate::join::wizard::{WIZARD_APPROVAL_WAIT, stopped_message, wizard_step};
use crate::join::{JoinOptions, device_code};
use crate::json_out;
use crate::log_command::commitment;
use crate::log_sync::{
    CheckpointVerifyError, Pins, fetch_my_entries_for_wait, verify_checkpoint_unstored,
    verify_my_entries,
};
use crate::ui;
use anyhow::Result;
use anyhow::bail;
use open_pact_core::{
    DeviceAuthPurpose, DeviceStatus, EntryKind, Manifest, MyEntriesRequest, device_auth_statement,
};
use serde::Deserialize;
use std::io::{IsTerminal, Write};
use std::process::ExitCode;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Approval {
    Pending,
    Approved,
    Revoked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ApprovalProgress {
    Pending,
    ProofPending,
    Approved,
    Revoked,
}

struct ApprovalWaitOptions {
    poll_interval: Duration,
    interruptible: bool,
    show_waiting: bool,
    initial: Option<std::result::Result<ApprovalProgress, WaitError>>,
}

#[derive(Deserialize)]
struct DeviceStatusResponse {
    state: Approval,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ApprovalWait {
    Approved,
    Revoked,
    Interrupted,
}

#[derive(Debug)]
pub(crate) enum WaitError {
    Network,
    Alarm(String),
    Fatal(anyhow::Error),
}

impl WaitError {
    pub(crate) fn from_error(error: anyhow::Error) -> Self {
        if error.chain().any(|cause| {
            cause
                .downcast_ref::<reqwest::Error>()
                .is_some_and(is_retryable_http_error)
        }) {
            Self::Network
        } else {
            Self::Fatal(error)
        }
    }

    pub(crate) fn body_error(_error: reqwest::Error) -> Self {
        Self::Network
    }
}

pub(crate) const APPROVAL_POLL_INTERVAL: Duration = Duration::from_secs(10);

async fn fetch_device_status(
    http: &reqwest::Client,
    home: &Home,
    enrolment: &Enrolment,
) -> std::result::Result<Approval, WaitError> {
    let device = DeviceKey::load(&home.0).map_err(WaitError::Fatal)?;
    let nonce_bytes = http
        .post(format!("{}/v1/nonce", base(&enrolment.gateway)))
        .send()
        .await
        .map_err(|e| WaitError::from_error(e.into()))?
        .error_for_status()
        .map_err(|e| WaitError::from_error(e.into()))?
        .bytes()
        .await
        .map_err(WaitError::body_error)?;
    let nonce: Nonce =
        serde_json::from_slice(&nonce_bytes).map_err(|e| WaitError::Fatal(e.into()))?;
    let statement = device_auth_statement(
        DeviceAuthPurpose::DeviceStatus,
        &enrolment.device,
        &nonce.nonce,
    );
    let request = MyEntriesRequest {
        pseudonym: enrolment.device.clone(),
        nonce: nonce.nonce,
        device_key: device.public_key(),
        signature: device.sign(&statement).map_err(WaitError::Fatal)?,
    };
    let bytes = http
        .post(format!("{}/v1/device/status", base(&enrolment.gateway)))
        .json(&request)
        .send()
        .await
        .map_err(|e| WaitError::from_error(e.into()))?
        .error_for_status()
        .map_err(|e| WaitError::from_error(e.into()))?
        .bytes()
        .await
        .map_err(WaitError::body_error)?;
    let response: DeviceStatusResponse =
        serde_json::from_slice(&bytes).map_err(|e| WaitError::Fatal(e.into()))?;
    Ok(response.state)
}

fn remember_device_status(home: &Home, status: DeviceStatus) -> Result<()> {
    let mut enrolment = home.enrolment()?;
    if enrolment.last_status == Some(status) {
        return Ok(());
    }
    enrolment.last_status = Some(status);
    home.write("enrolment.json", &serde_json::to_vec_pretty(&enrolment)?)?;
    Ok(())
}

/// Verifies the gateway checkpoint and every private entry before trusting an approval entry.
async fn verify_approval_entry(
    http: &reqwest::Client,
    home: &Home,
    enrolment: &Enrolment,
    manifest: &Manifest,
    writes: &mut PollWrites,
) -> std::result::Result<bool, WaitError> {
    let response =
        fetch_my_entries_for_wait(http, home, enrolment, manifest.body().log.as_ref()).await?;
    let pins = Pins::load(home).map_err(WaitError::Fatal)?;
    let prev = home.checkpoint().map_err(WaitError::Fatal)?;
    let checkpoint = match verify_checkpoint_unstored(
        http,
        &enrolment.gateway,
        &pins.log,
        manifest.body().log.as_ref(),
        prev.as_ref(),
        &response.checkpoint,
    )
    .await
    .map_err(WaitError::Fatal)?
    {
        Ok(checkpoint) => {
            // Kept for the write under the home lock, with the status.
            writes.checkpoint = Some(response.checkpoint.clone());
            checkpoint
        }
        Err(CheckpointVerifyError::Network(_)) => return Err(WaitError::Network),
        Err(CheckpointVerifyError::Alarm(error)) => return Err(WaitError::Alarm(error)),
    };
    let commitment = commitment(enrolment).map_err(WaitError::Fatal)?;
    if let Err(error) = verify_my_entries(
        &response,
        enrolment,
        &commitment,
        &checkpoint,
        &enrolment.manifest,
    ) {
        return Err(WaitError::Alarm(error.to_string()));
    }
    Ok(response.device.iter().any(|item| {
        item.entry.kind == EntryKind::DeviceApproved && item.entry.data["commitment"] == commitment
    }))
}

/// What one poll of the gateway learned and the join writes after it, under the home lock.
#[derive(Default)]
struct PollWrites {
    status: Option<DeviceStatus>,
    checkpoint: Option<String>,
}

/// The reads of one poll: the status, and for an approved device the entries and the checkpoint.
/// It holds no home lock and writes nothing: what it learned goes to `writes`.
async fn read_approval(
    http: &reqwest::Client,
    home: &Home,
    enrolment: &Enrolment,
    manifest: &Manifest,
    writes: &mut PollWrites,
) -> std::result::Result<ApprovalProgress, WaitError> {
    let status = fetch_device_status(http, home, enrolment).await?;
    writes.status = Some(match status {
        Approval::Pending => DeviceStatus::Pending,
        Approval::Approved => DeviceStatus::Approved,
        Approval::Revoked => DeviceStatus::Revoked,
    });
    match status {
        Approval::Pending => Ok(ApprovalProgress::Pending),
        Approval::Revoked => Ok(ApprovalProgress::Revoked),
        Approval::Approved => {
            match verify_approval_entry(http, home, enrolment, manifest, writes).await {
                Ok(true) => Ok(ApprovalProgress::Approved),
                Ok(false) => Ok(ApprovalProgress::ProofPending),
                Err(error) => Err(error),
            }
        }
    }
}

/// One poll of the gateway for the approval. The calls to the gateway run without the home lock,
/// so that an uninstall, a check or a tick of the job works meanwhile. The lock is taken up only
/// for the writes (the device status and the log checkpoint), after a check that the device on
/// disk is still the one that waited, for the manifest it waited for; else nothing is written and
/// the poll ends with that message.
async fn poll_approval(
    http: &reqwest::Client,
    home: &Home,
    enrolment: &Enrolment,
    manifest: &Manifest,
) -> std::result::Result<ApprovalProgress, WaitError> {
    let mut dropped = 0;
    loop {
        home_lock::set_down();
        let started = PollStart::read(home);
        let mut writes = PollWrites::default();
        let progress = read_approval(http, home, enrolment, manifest, &mut writes).await;
        // A read that failed for good may have failed because the home is gone: the check says so.
        let needs_lock = writes.status.is_some()
            || writes.checkpoint.is_some()
            || matches!(progress, Err(WaitError::Fatal(_)));
        if !needs_lock {
            return progress;
        }
        home_lock::take_up().await.map_err(WaitError::Fatal)?;
        let written = require_same_registration(home, enrolment).and_then(|()| {
            if PollStart::read(home) != started {
                // Another command saved a checkpoint or a status while the poll was on the
                // network. What this poll learned is older: it is dropped, nothing is written.
                return Ok(false);
            }
            if let Some(status) = writes.status {
                remember_device_status(home, status)?;
            }
            if let Some(text) = &writes.checkpoint {
                home.write(LOG_CHECKPOINT, text.as_bytes())?;
            }
            Ok(true)
        });
        home_lock::set_down();
        if written.map_err(WaitError::Fatal)? {
            return progress;
        }
        // Another process changes the saved state during every poll: without a limit the join
        // would ask the gateway again and again without a pause. It stops with an error, and a new
        // `join` resumes from the state on disk.
        dropped += 1;
        if dropped > MAX_IMMEDIATE_REPOLLS {
            return Err(WaitError::Fatal(anyhow::anyhow!(
                "Another command kept changing the saved state of this device while the join waited for IT. Nothing was lost. Run join again to continue."
            )));
        }
    }
}

/// How many polls in a row may start again at once because another command saved newer state.
const MAX_IMMEDIATE_REPOLLS: usize = 5;

/// The saved log checkpoint and device status that a poll starts from. The poll verifies the new
/// checkpoint against the first one and writes it later, under the home lock: it writes only while
/// both are still what it started from, else another command saved newer state meanwhile and the
/// poll starts again from it. An unreadable file reads as none, here and under the lock.
#[derive(PartialEq, Eq)]
struct PollStart {
    checkpoint: Option<String>,
    status: Option<DeviceStatus>,
}

impl PollStart {
    fn read(home: &Home) -> Self {
        Self {
            checkpoint: home.read_text(LOG_CHECKPOINT).ok().flatten(),
            status: home
                .read_json::<Enrolment>("enrolment.json")
                .ok()
                .flatten()
                .and_then(|enrolment| enrolment.last_status),
        }
    }
}

/// A wait for IT ran without the home lock. Before the join writes again, the device on disk must be
/// the one that waited, for the manifest that it waited for: an uninstall, a new join with another
/// invitation and an `accept` may have run meanwhile. Gives the error that ends the join, and the
/// caller writes nothing. The caller holds the home lock.
fn require_same_registration(home: &Home, waited: &Enrolment) -> Result<()> {
    let now: Option<Enrolment> = home.read_json("enrolment.json")?;
    match now {
        // The enrolment and the stored manifest are two files: an `accept` that stopped between its
        // two writes leaves them apart, and a join writes nothing into that.
        Some(now) if now.device == waited.device && now.manifest == waited.manifest => {
            home.signed_manifest().map(|_| ())
        }
        Some(now) if now.device == waited.device => bail!(
            "The manifest this device signed changed while the join waited for IT ({} is now {}). Nothing was written. Run join again to review it.",
            waited.manifest,
            now.manifest
        ),
        Some(_) => bail!(
            "This device was enrolled again while the join waited for IT, so this join stops. Nothing was changed. Run join again."
        ),
        None => bail!(
            "This device is not enrolled anymore: another command removed it while the join waited for IT. Nothing was changed. Run join again with the invitation."
        ),
    }
}

fn print_waiting_line(message: &str) {
    if json_out::active() {
        return;
    }
    let mut stdout = std::io::stdout().lock();
    if stdout.is_terminal() {
        let _ = write!(stdout, "\r\x1b[2K  {message}");
        let _ = stdout.flush();
    } else {
        println!("  {message}");
    }
}

#[cfg(test)]
pub(crate) async fn wait_for_approval(
    http: &reqwest::Client,
    home: &Home,
    enrolment: &Enrolment,
    manifest: &Manifest,
    poll_interval: Duration,
    interruptible: bool,
) -> Result<Result<ApprovalWait, String>> {
    wait_for_approval_with_status(
        http,
        home,
        enrolment,
        manifest,
        ApprovalWaitOptions {
            poll_interval,
            interruptible,
            show_waiting: true,
            initial: None,
        },
    )
    .await
}

async fn wait_for_approval_with_status(
    http: &reqwest::Client,
    home: &Home,
    enrolment: &Enrolment,
    manifest: &Manifest,
    options: ApprovalWaitOptions,
) -> Result<Result<ApprovalWait, String>> {
    let ApprovalWaitOptions {
        poll_interval,
        interruptible,
        show_waiting,
        initial,
    } = options;
    let first_message = match initial.as_ref() {
        Some(Ok(ApprovalProgress::ProofPending)) => {
            "IT approved the device. Waiting for the signed log proof..."
        }
        _ => "Waiting for IT approval...",
    };
    if show_waiting {
        print_waiting_line(first_message);
    }
    let mut warning_printed = false;
    let mut first_poll = true;
    let mut initial = initial;
    loop {
        if !first_poll {
            // The wait writes nothing: the home lock is set down for it, so that a check, an
            // accept, an uninstall or a tick of the job works while IT takes its time.
            home_lock::set_down();
            if interruptible {
                tokio::select! {
                    () = host::interrupted() => return Ok(Ok(ApprovalWait::Interrupted)),
                _ = tokio::time::sleep(poll_interval) => {}
                }
            } else {
                tokio::time::sleep(poll_interval).await;
            }
        }
        let first = first_poll;
        first_poll = false;
        let progress_result = if let Some(initial) = initial.take() {
            initial
        } else if interruptible {
            tokio::select! {
                () = host::interrupted() => return Ok(Ok(ApprovalWait::Interrupted)),
                result = poll_approval(http, home, enrolment, manifest) => result,
            }
        } else {
            poll_approval(http, home, enrolment, manifest).await
        };
        let progress = match progress_result {
            Ok(progress) => progress,
            Err(WaitError::Network) => {
                if !warning_printed {
                    eprintln!("warning: could not reach the gateway for IT approval; retrying");
                    warning_printed = true;
                }
                continue;
            }
            Err(WaitError::Alarm(error)) => return Ok(Err(error)),
            Err(WaitError::Fatal(error)) => return Err(error),
        };
        match progress {
            ApprovalProgress::Revoked => return Ok(Ok(ApprovalWait::Revoked)),
            ApprovalProgress::Approved => return Ok(Ok(ApprovalWait::Approved)),
            ApprovalProgress::Pending if !first && show_waiting => {
                print_waiting_line("Waiting for IT approval...")
            }
            ApprovalProgress::Pending => {}
            ApprovalProgress::ProofPending if show_waiting => {
                print_waiting_line("IT approved the device. Waiting for the signed log proof...")
            }
            ApprovalProgress::ProofPending => {}
        }
    }
}

pub(crate) fn print_approved_next_step(command: &str, setup_pending: bool) {
    println!("\n  {}", ui::bold(approval_confirmation(), ui::styled()));
    println!("\n{}", approved_next_hint(command, setup_pending));
}

/// Whether step 5 of the wizard has not run for this device: the job and the first claim
/// that the owner approved or still has to approve wait for `join`.
pub(crate) fn setup_pending(home: &Home) -> bool {
    device_config::DeviceConfig::load(home).is_ok_and(|config| !config.setup_answered)
}

/// What to run after IT approved the device. While step 5 is pending, `join` does it: `check` and
/// `schedule on` alone would skip the list that the owner approved when they signed.
pub(crate) fn approved_next_hint(command: &str, setup_pending: bool) -> String {
    if setup_pending {
        format!(
            "Next: {command} join, which does the rest of the list you approved when you signed and sends the first claim"
        )
    } else {
        format!(
            "Next: {command} check\nThen, if the company allows automatic sending: {command} schedule on"
        )
    }
}

pub(crate) fn approval_confirmation() -> &'static str {
    "This device is approved."
}

fn step_four_intro(progress: Option<ApprovalProgress>, device_code: &str) -> String {
    match progress {
        Some(ApprovalProgress::Approved) => "  This device is already approved.\n".to_string(),
        Some(ApprovalProgress::ProofPending) => String::new(),
        _ => {
            format!("  {device_code}\n\n  Read this code to IT. IT approves the device with it.\n")
        }
    }
}

pub(crate) fn approval_exit(wait: ApprovalWait, command: &str, setup_pending: bool) -> ExitCode {
    match wait {
        ApprovalWait::Approved => {
            print_approved_next_step(command, setup_pending);
            ExitCode::SUCCESS
        }
        ApprovalWait::Revoked => {
            println!("\nThis device was revoked. Contact IT before you continue.");
            ExitCode::FAILURE
        }
        ApprovalWait::Interrupted => {
            println!("\n{}", stopped_message(4, &format!("{command} join")));
            ExitCode::from(130)
        }
    }
}

pub(crate) async fn wait_after_join(
    http: &reqwest::Client,
    home: &Home,
    enrolment: &Enrolment,
    manifest: &Manifest,
    options: JoinOptions<'_>,
    wizard: bool,
) -> Result<ExitCode> {
    let command = client_command(&home.0);
    let wizard = wizard && !options.no_wait;
    if options.no_wait {
        wizard_step(4, "Wait for IT approval");
        json_out::step_waiting(
            serde_json::json!({ "device_code": device_code(&enrolment.device) }),
        );
        let code = ui::device_code_line(&device_code(&enrolment.device), ui::styled());
        print!("{}", step_four_intro(None, &code));
        println!("\nNext, after IT approves:");
        println!(
            "  1. {command} join, which does the rest of the list you approved when you signed and sends the first claim"
        );
        print_claim_log_status(home, None, Some("IT has not approved this device yet"));
        return Ok(ExitCode::SUCCESS);
    }

    let _ = WIZARD_APPROVAL_WAIT.try_with(|active| active.set(true));
    wizard_step(4, "Wait for IT approval");
    let result = tokio::select! {
        () = host::interrupted() => {
            println!("\n{}", stopped_message(4, &format!("{command} join")));
            return Err(Interrupted.into());
        }
        result = async {
            // A new enrolment reads its first status as a resume does, so a first answer that
            // ends the join shows no waiting status before it.
            let initial = Some(poll_approval(http, home, enrolment, manifest).await);
            let initial_progress = initial
                .as_ref()
                .and_then(|result| result.as_ref().ok().copied());
            // A first poll that ended for good (an uninstall, a changed registration, an alarm)
            // ends the join at once: no waiting status or device code is shown before it.
            // A network error keeps the retry of the wait.
            match initial {
                Some(Err(WaitError::Fatal(error))) => return Err(error),
                Some(Err(WaitError::Alarm(alarm))) => return Ok(Err(alarm)),
                _ => {}
            }
            let code = ui::device_code_line(&device_code(&enrolment.device), ui::styled());
            let intro_code = if matches!(
                initial_progress,
                Some(ApprovalProgress::Approved | ApprovalProgress::ProofPending)
            ) {
                ""
            } else {
                json_out::step_waiting(
                    serde_json::json!({ "device_code": device_code(&enrolment.device) }),
                );
                &code
            };
            print!("{}", step_four_intro(initial_progress, intro_code));
            let wait_message = if wizard {
                match initial_progress {
                    Some(ApprovalProgress::Approved | ApprovalProgress::Revoked) => None,
                    Some(ApprovalProgress::ProofPending) => {
                        Some("IT approved the device. Waiting for the signed log proof...")
                    }
                    _ => Some("The client is still waiting for IT approval. Keep this window open."),
                }
            } else {
                None
            };
            if let Some(message) = wait_message {
                println!("  {message}");
            }
            let approval = wait_for_approval_with_status(
                http,
                home,
                enrolment,
                manifest,
                ApprovalWaitOptions {
                    poll_interval: options.poll_interval,
                    interruptible: false,
                    show_waiting: !wizard
                        && !matches!(
                            initial_progress,
                            Some(ApprovalProgress::Approved | ApprovalProgress::Revoked)
                        ),
                    initial,
                },
            );
            approval.await
        } => result,
    };
    let _ = WIZARD_APPROVAL_WAIT.try_with(|active| active.set(false));
    let approval = result?;
    match approval {
        Ok(ApprovalWait::Approved) if wizard => {
            // Step 5 writes the home again: take the lock up, and check that the device is still
            // the one that waited, for the manifest it waited for.
            home_lock::take_up().await?;
            require_same_registration(home, enrolment)?;
            println!("\n  {}", ui::bold(approval_confirmation(), ui::styled()));
            json_out::step_done(4, Some(serde_json::json!({ "state": "approved" })));
            Box::pin(after_approval(
                home,
                options.insecure_dev,
                options.executable,
                true,
            ))
            .await
        }
        Ok(wait) => {
            let code = approval_exit(wait, &command, setup_pending(home));
            if wait == ApprovalWait::Interrupted && !wizard {
                return Ok(code);
            }
            match wait {
                ApprovalWait::Approved => {
                    print_claim_log_status(home, None, Some("setup and check have not run yet"))
                }
                ApprovalWait::Revoked => {
                    print_claim_log_status(home, None, Some("IT revoked this device"));
                }
                ApprovalWait::Interrupted => {}
            }
            Ok(code)
        }
        Err(error) => {
            eprintln!(
                "\nTRANSPARENCY LOG ALARM: the gateway's signed history or proof does not match.\n!! {error}"
            );
            print_claim_log_status(home, None, Some("the approval proof did not verify"));
            Ok(ExitCode::from(2))
        }
    }
}

#[cfg(test)]
mod tests;
