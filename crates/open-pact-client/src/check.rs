//! The check command: dry run, report, JSON, and the run itself.

use crate::claim;
use crate::command::client_command;
use crate::device_config;
use crate::home::Home;
use crate::join::setup::{WizardResume, last_claim_denied, wizard_resume};
use crate::json_out;
use crate::log_sync::print_log_upgrade;
use crate::schedule;
use anyhow::Result;
#[cfg(test)]
use serde_json::json;
use std::path::Path;
use std::process::ExitCode;

pub(crate) async fn check(home: &Home, insecure_dev: bool, executable: &Path) -> Result<ExitCode> {
    check_impl(home, insecure_dev, executable, true).await
}

/// Shows the request `check` would send now. It makes GET requests only and writes no file.
pub(crate) async fn check_dry_run(home: &Home, insecure_dev: bool) -> Result<ExitCode> {
    let preview = match check_preview(home, insecure_dev).await {
        Ok(preview) => preview,
        Err(error) if error.is::<claim::LegacyLogHead>() => {
            print_log_upgrade(home);
            return Ok(ExitCode::FAILURE);
        }
        Err(error) => return Err(error),
    };
    match preview {
        claim::Preview::Request {
            request,
            last_status,
        } => {
            eprintln!(
                "Dry run: GET requests only. No signed request was sent and no file was written. This is the claim that `check` \
                 would send now. The nonce, the time and the VPN certificate request are filled in when it is sent."
            );
            println!("{}", serde_json::to_string_pretty(&request)?);
            if let Some(status) = last_status {
                println!(
                    "Last known status: {status}. check asks the gateway again; if the status still holds, check sends nothing."
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        claim::Preview::NotSent(outcome) => {
            let why = outcome
                .why_nothing_is_sent()
                .unwrap_or_else(|| "the gateway turned the claim away".to_owned());
            eprintln!("Dry run: `check` would send no claim now, because {why}.");
            Ok(outcome.exit_code())
        }
    }
}

pub(crate) async fn check_preview(home: &Home, insecure_dev: bool) -> Result<claim::Preview> {
    claim::prepare(home, true, insecure_dev, device_config::Surface::Check)
        .await?
        .dry_run(home)
        .await
}

pub(crate) async fn check_impl(
    home: &Home,
    insecure_dev: bool,
    executable: &Path,
    show_resume_hint: bool,
) -> Result<ExitCode> {
    match check_run(home, insecure_dev, executable, show_resume_hint).await {
        Ok(outcome) => Ok(outcome.exit_code()),
        Err(error) if error.is::<claim::LegacyLogHead>() => {
            print_log_upgrade(home);
            Ok(ExitCode::FAILURE)
        }
        Err(error) => Err(error),
    }
}

/// What one `check` came to: the exit code of the CLI, and either the claim the gateway answered
/// or the reason there is none.
pub(crate) struct CheckRun {
    pub(crate) code: ExitCode,
    pub(crate) report: Result<json_out::ClaimReport, String>,
}

/// Sends the claim like `check`. It runs under [`json_out::scope`], which keeps the claim.
pub(crate) async fn check_report(
    home: &Home,
    insecure_dev: bool,
    executable: &Path,
) -> Result<CheckRun> {
    let outcome = check_run(home, insecure_dev, executable, false).await?;
    Ok(CheckRun {
        code: outcome.exit_code(),
        report: json_out::claim().ok_or_else(|| outcome.failure_text()),
    })
}

/// `check --json`: sends the claim like `check` and prints what happened as one JSON document.
pub(crate) async fn check_json(
    home: &Home,
    insecure_dev: bool,
    executable: &Path,
    json: std::sync::Arc<json_out::Json>,
) -> ExitCode {
    json_out::scope(json, async {
        match check_report(home, insecure_dev, executable).await {
            Ok(run) => {
                match &run.report {
                    Ok(report) => json_out::document(report),
                    Err(text) => json_out::error(text),
                }
                json_out::settle(run.code)
            }
            Err(error) => json_out::settle(json_out::failed(&format!("{error:#}"))),
        }
    })
    .await
}

pub(crate) async fn check_run(
    home: &Home,
    insecure_dev: bool,
    executable: &Path,
    show_resume_hint: bool,
) -> Result<claim::Outcome> {
    let _claim_lock = claim::lock(home).await?;
    let prepared = claim::prepare(home, false, insecure_dev, device_config::Surface::Check).await?;
    if let Some(notice) = device_config::legacy_notice(
        home,
        device_config::Surface::Check,
        &client_command(&home.0),
        &device_config::DeviceConfig::load(home).unwrap_or_default(),
    ) {
        println!("{notice}\n");
    }
    prepared.print_local_report();
    if show_resume_hint {
        let config = device_config::DeviceConfig::load(home).unwrap_or_default();
        if let Some(line) = schedule::outdated_job_notice(home, &config, executable) {
            println!("{line}");
        }
        let command = client_command(&home.0);
        match wizard_resume(home)? {
            WizardResume::Setup => {
                println!("Wizard step [5/6] is unfinished. Continue with: {command} join");
            }
            // A denied claim already answered the first check: the report above lists what to fix,
            // and join would only send the same claim again.
            WizardResume::FirstCheck if !last_claim_denied(home) => {
                println!("Wizard step [6/6] is unfinished. Continue with: {command} join");
            }
            WizardResume::FirstCheck => {}
            WizardResume::Complete => {}
        }
    }
    let outcome = prepared
        .send(home, || std::future::ready(true), |_, _| {})
        .await?;
    if matches!(outcome, claim::Outcome::Accepted { .. })
        && let Err(error) = record_verified_send(home)
    {
        eprintln!("warning: could not clear the saved approval of the first send: {error:#}");
    }
    Ok(outcome)
}

/// A claim is accepted and its log checkpoint verified: the first send is done, whichever command
/// sent it. One write marks it (`verified_send`) and spends what the owner approved for the first
/// send. Step 5 keeps its approval until it ran. The caller holds the claim lock.
pub(crate) fn record_verified_send(home: &Home) -> Result<()> {
    let mut config = device_config::DeviceConfig::load_or_migrate(home, true)?;
    let spent = config.setup_answered && config.join_approval.take().is_some();
    if spent || !config.verified_send {
        config.verified_send = true;
        config.save(home)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
