//! Step 5 and the first claim of a join: setup, the job, and the first send.

use crate::approval::{print_approved_next_step, setup_pending};
use crate::bail;
use crate::check::{check_impl, check_run};
use crate::claim;
use crate::claim::current_os;
use crate::command::client_command;
use crate::device_config;
use crate::device_key::DeviceKey;
use crate::errors::{JobChanged, setup_identity};
use crate::gateway::Response;
use crate::home::{Home, read_optional_file};
use crate::it_text::ItText;
use crate::join::plan::{
    SetupChoices, SetupContext, after_approval_actions, approval_choices, failure_parts,
    install_failure, setup_answers, setup_failed,
};
use crate::join::wizard::{set_wizard_step, wizard_step};
use crate::join::{owner_flag_says_off, save_join_approval};
use crate::json_out;
use crate::locallog;
use crate::schedule;
use crate::ui::confirm;
use crate::{ApprovalNeeded, JoinAction, PlanChanged, SetupFailed, SetupIdentity};
use anyhow::Result;
use open_pact_core::{Manifest, Os};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[cfg(test)]
thread_local! {
    /// A test sets it to make the job step of `apply_setup` fail without touching the OS.
    pub(crate) static FAIL_JOB_STEP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// A test sets it to make the job step succeed and save the choice, without touching the OS.
    pub(crate) static PRETEND_JOB_ON: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The job step that turns sending on, for `join` and for an `accept` that adds a schedule: the
/// same install as `schedule on`, with its output and its SYSTEM and Windows rules.
pub(crate) async fn turn_job_on(
    home: &Home,
    run_as: Option<device_config::RunAs>,
    executable: &Path,
) -> Result<()> {
    #[cfg(test)]
    {
        if FAIL_JOB_STEP.get() {
            bail!("the job step is made to fail by a test");
        }
        if PRETEND_JOB_ON.get() {
            // What `schedule on` saves, without the OS job.
            let _claim_lock = claim::lock(home).await?;
            let mut config = device_config::DeviceConfig::load_or_migrate(home, true)?;
            config.auto_send = true;
            config.owner_chose_off = false;
            config.run_as = run_as.unwrap_or(config.run_as);
            config.system_job_pending = false;
            return config.save(home);
        }
    }
    schedule::turn_on(home, run_as, false, executable, None).await
}

/// What the wizard says when the job did not go. What the owner approved stays, so `join` stops
/// it again.
fn removal_failure(error: &anyhow::Error, command: &str) -> SetupFailed {
    let (cause, scripts) = failure_parts(error);
    SetupFailed(
        format!(
            "The job was not removed: {cause}\nWhat you approved stays. Run `{command} join` to try again."
        ),
        scripts,
    )
}

/// The executable that a read of the job registration names. The registration does not depend on
/// it: the id of the job comes from the home.
fn probe_executable() -> PathBuf {
    std::env::current_exe().unwrap_or_default()
}

/// The job that a join with sending off stops, from how the OS registers it now and not from the
/// flag of the device config. A user job that is loaded without a file cannot be told apart from
/// another one, so it is refused, not ignored. A SYSTEM task is a job whatever `auto_send` says: a
/// task that an administrator left after `schedule off` stays registered. This account reads
/// its registration only when it is elevated; else the job has no identity, and step 5 asks IT to
/// verify it before anything removes it (see `apply_setup`).
fn registered_job(home: &Home, os: Os) -> Result<Option<device_config::StoppedJob>> {
    let jobs = schedule::installed_jobs(home, &probe_executable())?;
    if let Some((id, _)) = jobs.user {
        let Some(identity) = jobs.user_identity else {
            bail!(
                "The job {id} is loaded but its file is missing, so this client cannot tell how it is registered. Nothing was changed. Run `{} schedule off` to remove it, then join again.",
                client_command(&home.0)
            );
        };
        return Ok(Some(device_config::StoppedJob {
            id,
            identity: Some(identity),
            system: false,
        }));
    }
    if let Some(registration) = jobs.system_registration {
        let (id, _) = schedule::job_description(&home.0, device_config::RunAs::System, os)?;
        return Ok(Some(device_config::StoppedJob {
            id,
            identity: match registration {
                schedule::SystemRegistration::Read(identity) => identity,
                schedule::SystemRegistration::Unreadable => None,
            },
            system: true,
        }));
    }
    Ok(None)
}

/// The job that signing with these answers stops: none when sending is on for this manifest.
pub(crate) fn stop_for_join(
    home: &Home,
    os: Os,
    manifest: &Manifest,
    auto_send: bool,
) -> Result<Option<device_config::StoppedJob>> {
    if auto_send && manifest.body().schedule.is_some() {
        return Ok(None);
    }
    registered_job(home, os)
}

/// The approval that the owner gives with these choices, for the manifest that is signed now.
fn approval_of(manifest: &Manifest, choices: &SetupChoices) -> device_config::JoinApproval {
    device_config::JoinApproval {
        manifest: Some(manifest.hash().clone()),
        auto_send: choices.auto_send,
        run_as: choices.run_as,
        stops_job: choices.stop.clone(),
        _legacy_folders: Default::default(),
    }
}

/// Saves the choices, installs or removes the job to match, and only then marks step 5 as done.
/// The approval stays until the first send (step 6) is done: a resume of step 6 asks again when
/// the signed manifest is another one by then (see `first_send_consent`). A job that fails to
/// install or to go ends the step with an error and keeps the approved choices, so the next
/// `join` does the same again. The caller holds the home
/// lock, so no other command of this client changes the job meanwhile; under it the job is read
/// again, and step 5 stops only the job that the approved list names.
pub(crate) async fn apply_setup(
    home: &Home,
    choices: SetupChoices,
    executable: &Path,
) -> Result<()> {
    // The job that this step stops: the approved one, while it is registered still.
    let mut to_stop = None;
    {
        let _claim_lock = claim::lock(home).await?;
        let mut config = device_config::DeviceConfig::load_or_migrate(home, true)?;
        if !choices.auto_send {
            let now = registered_job(home, current_os()?)?;
            // A job that is gone already is a step done. A job that is another one than the owner
            // approved, or that the list does not name, is not touched.
            if now.is_some() && now != choices.stop {
                return Err(JobChanged.into());
            }
            // A SYSTEM job that this account cannot read cannot be checked against the list. Only
            // IT, from an elevated prompt, verifies it and removes it. Nothing is changed.
            if let Some(job) = &now
                && job.system
                && job.identity.is_none()
            {
                let text = ItText::say(format!(
                    "The SYSTEM job {} runs for this device. This account cannot read it, so it cannot check that it is the job you approved, and it did not touch it.",
                    job.id
                ))
                .then_script(
                    "Ask IT to verify it and remove it from an elevated prompt:",
                    schedule::system_stop_text(&home.0),
                )
                .then_say("What you approved stays.");
                return Err(setup_failed(&text).into());
            }
            to_stop = now;
        }
        // A SYSTEM job needs the machine client, which can be missing. `run_as` changes only when
        // the job is installed, so an active user job keeps running while the owner fixes it.
        // `owner_chose_off` is not written here: only an explicit action of the owner writes it
        // (the join flag, `schedule off`, `schedule on`), never the effective choice of this step.
        let system = choices.auto_send && choices.run_as == device_config::RunAs::System;
        config.system_job_pending = system;
        if !system {
            config.run_as = choices.run_as;
        }
        config.save(home)?;
    }
    if choices.auto_send {
        if let Err(error) = turn_job_on(home, Some(choices.run_as), executable).await {
            return Err(install_failure(
                &error,
                choices.run_as == device_config::RunAs::System,
                &client_command(&home.0),
            )
            .into());
        }
    } else if let Some(stop) = &to_stop
        && let Err(error) = schedule::turn_off_approved(home, executable, stop).await
    {
        // Another process changed the job after the read under the claim lock: nothing was
        // removed, and the owner sees the list that is true now.
        if error.is::<JobChanged>() {
            return Err(error);
        }
        return Err(removal_failure(&error, &client_command(&home.0)).into());
    }
    let _claim_lock = claim::lock(home).await?;
    let mut config = device_config::DeviceConfig::load_or_migrate(home, true)?;
    config.setup_answered = true;
    config.join_unfinished = false;
    if !choices.auto_send {
        // The job is gone or was never there: the flag says so too.
        config.auto_send = false;
        config.system_job_pending = false;
    }
    config.save(home)?;
    Ok(())
}

/// What step 5 shows the owner and the choices it starts from.
fn setup_context(home: &Home) -> Result<SetupContext> {
    let manifest = home.signed_manifest()?;
    let os = current_os()?;
    let current = device_config::DeviceConfig::load_or_migrate(home, true)?;
    let (stop, stop_error) = match registered_job(home, os) {
        Ok(stop) => (stop, None),
        Err(error) => (None, Some(format!("{error:#}"))),
    };
    Ok(SetupContext {
        os,
        current,
        stop,
        stop_error,
        manifest,
        elevated: DeviceKey::process_is_elevated(),
    })
}

tokio::task_local! {
    /// What the owner passed to an interactive `join` with `--auto-send`.
    pub(crate) static JOIN_ANSWERS: json_out::Answers;
}

/// What an interactive join carries: the answers of its flags, on by default.
pub(crate) fn interactive_answers() -> json_out::Answers {
    JOIN_ANSWERS
        .try_with(Clone::clone)
        .unwrap_or_else(|_| json_out::Answers {
            auto_send: true,
            ..json_out::Answers::default()
        })
}

/// The owner's choices of step 5, and whether a saved approval is out of date. A join that waited
/// for IT does what the owner approved when they signed, not what the flags or the elevation of
/// this run would choose. The approval holds for the manifest the owner signed and for the job
/// it names: when the signed manifest is another one (`accept` ran meanwhile), or the job is
/// registered differently, it is out of date. The choices then keep the owner's intent and take
/// the job from the registration now, and the owner approves that list again.
fn setup_choices(context: &SetupContext) -> (SetupChoices, bool) {
    if let Some(approval) = &context.current.join_approval {
        let mut choices =
            approval_choices(approval, &context.manifest, context.current.owner_chose_off);
        let same_manifest = approval.manifest.as_ref() == Some(context.manifest.hash());
        // A job that is gone since the owner approved stopping it is a step done: a run that
        // stopped it and ended before it saved `setup_answered` resumes without asking again.
        let job_changed =
            !choices.auto_send && context.stop.is_some() && choices.stop != context.stop;
        let stale = !same_manifest || job_changed;
        if stale && !choices.auto_send {
            choices.stop = context.stop.clone();
        }
        return (choices, stale);
    }
    let choices = match json_out::answers() {
        Some(answers) => setup_answers(context, &answers),
        None => setup_answers(context, &interactive_answers()),
    };
    (choices, false)
}

/// The steps of a list in words, the way the owner reads them.
fn action_lines(actions: &[JoinAction]) -> Vec<String> {
    actions.iter().map(ToString::to_string).collect()
}

/// Forgets an approval that no longer describes this device. The owner approves again.
pub(crate) async fn forget_join_approval(home: &Home) -> Result<()> {
    let _claim_lock = claim::lock(home).await?;
    let mut config = device_config::DeviceConfig::load_or_migrate(home, true)?;
    if config.join_approval.take().is_some() {
        // The forgotten approval leaves its join unfinished, also for a profile of an older client.
        config.join_unfinished = true;
        config.save(home)?;
    }
    Ok(())
}

/// Wizard step 5: the job that the owner approved, then the first check.
pub(crate) async fn setup_device(
    home: &Home,
    insecure_dev: bool,
    executable: &Path,
) -> Result<ExitCode> {
    wizard_step(5, "Set up this device");
    let context = setup_context(home)?;
    let (mut choices, stale) = setup_choices(&context);
    if !choices.auto_send
        && let Some(error) = &context.stop_error
    {
        bail!("{error}");
    }
    let saved = context.current.join_approval.is_some();
    let approved = saved && !stale;
    let lines = |choices: &SetupChoices| -> Result<Vec<String>> {
        Ok(action_lines(&after_approval_actions(
            home,
            &context.manifest,
            context.os,
            choices,
        )?))
    };
    if json_out::active() {
        let given = json_out::answers()
            .map(|answers| answers.approved)
            .unwrap_or_default();
        let planned = |now: &SetupChoices| -> Result<PlanChanged> {
            Ok(PlanChanged {
                steps: lines(now)?,
                auto_send: now.auto_send,
                identity: setup_identity(&context, now),
            })
        };
        match given {
            json_out::Approval::Shown(shown) => {
                // What the device would do now, from the state it is in now: the shown list is
                // done only when it is that list, for that manifest and that job. This holds when
                // a saved approval is still valid too: an explicit confirmation is the owner's
                // last word, and it is compared with what would run.
                let now = if approved {
                    choices.clone()
                } else {
                    setup_answers(
                        &context,
                        &json_out::Answers {
                            auto_send: shown.auto_send,
                            ..json_out::Answers::default()
                        },
                    )
                };
                if lines(&now)? != shown.steps || setup_identity(&context, &now) != shown.identity {
                    return Err(planned(&now)?.into());
                }
                choices = now;
            }
            // The saved approval is for this manifest and this job: it runs.
            _ if approved => {}
            json_out::Approval::Flags if stale => {
                // The flags ask for one thing and the saved approval holds another one for a
                // manifest or a job that is not this one. The saved approval does not run. It is
                // dropped, the caller gets the list that these flags would do, and the same flags
                // on the next call approve it.
                let now = setup_answers(&context, &json_out::answers().unwrap_or_default());
                let changed = planned(&now)?;
                forget_join_approval(home).await?;
                return Err(changed.into());
            }
            json_out::Approval::Flags => {}
            json_out::Approval::No => {
                return Err(ApprovalNeeded {
                    steps: lines(&choices)?,
                    auto_send: choices.auto_send,
                    identity: setup_identity(&context, &choices),
                }
                .into());
            }
        }
    }
    if !json_out::active() {
        println!(
            "  {}",
            if approved {
                "Doing what you approved when you signed:"
            } else if stale {
                "This device changed after you signed. It now has to do:"
            } else {
                "This device joined before the list was approved as a whole. It still has to do:"
            }
        );
        for (at, action) in after_approval_actions(home, &context.manifest, context.os, &choices)?
            .iter()
            .enumerate()
        {
            println!("    {}. {action}", at + 1);
        }
        if context.manifest.body().schedule.is_none() {
            println!(
                "    The company did not define automatic sending. You send claims by hand with `check`."
            );
        }
        if !approved && !confirm("Do all of this?").await? {
            println!("Nothing more was done. Run join again when you want to finish.");
            return Ok(ExitCode::FAILURE);
        }
    }
    if !approved {
        // The owner confirmed this list now. Keep it before the first write of step 5, so that a
        // step that fails is done again from this list, not from a question.
        // A join that stored no approval has no flag on record yet: its flag is the owner's word.
        // Only the owner's raw no is written here: a join that ends early never clears an older one.
        let owner_chose_off = context
            .current
            .join_approval
            .is_none()
            .then(owner_flag_says_off)
            .filter(|off| *off);
        save_join_approval(
            home,
            approval_of(&context.manifest, &choices),
            owner_chose_off,
        )
        .await?;
    }
    let detail = serde_json::json!({ "auto_send": choices.auto_send });
    if let Err(error) = Box::pin(apply_setup(home, choices.clone(), executable)).await {
        if error.is::<JobChanged>() {
            // Another process changed the job after the list was read. Nothing was done to it.
            let context = setup_context(home)?;
            let now = SetupChoices {
                stop: if choices.auto_send {
                    None
                } else {
                    context.stop.clone()
                },
                ..choices
            };
            return Err(PlanChanged {
                steps: action_lines(&after_approval_actions(
                    home,
                    &context.manifest,
                    context.os,
                    &now,
                )?),
                auto_send: now.auto_send,
                identity: setup_identity(&context, &now),
            }
            .into());
        }
        return Err(error);
    }
    json_out::step_done(5, Some(detail));
    Box::pin(first_claim(home, insecure_dev, executable)).await
}

/// Wizard step 6: the first check and claim, which the owner approved when they signed. The
/// approval is spent when the claim is accepted; until then it holds the manifest it was for.
async fn first_claim(home: &Home, insecure_dev: bool, executable: &Path) -> Result<ExitCode> {
    if !first_send_consent(home).await? {
        return Ok(ExitCode::FAILURE);
    }
    let code = Box::pin(send_first_claim(home, insecure_dev, executable)).await?;
    if code == ExitCode::SUCCESS {
        forget_join_approval(home).await?;
    }
    Ok(code)
}

/// The owner approved the first send for the manifest they signed. When `accept` signed another
/// one since (a first send that failed, then an `accept`), the send would go out under a manifest
/// they did not approve it for: they are asked again. An app gets [`ApprovalNeeded`] with the one
/// line it shows, and passes it back to approve it. No saved approval asks nothing.
async fn first_send_consent(home: &Home) -> Result<bool> {
    let config = device_config::DeviceConfig::load_or_migrate(home, false)?;
    let signed = home.signed_manifest()?.hash().clone();
    let answers = if json_out::active() {
        json_out::answers().unwrap_or_default()
    } else {
        json_out::Answers::default()
    };
    // A manifest hash that the caller gave names the manifest it confirms: when it is not the
    // signed one, no saved approval and no history lets the send go on under the signed one.
    let wrong_hash = answers
        .first_send
        .as_ref()
        .is_some_and(|given| given != &signed);
    let sent_before = claims_may_have_been_sent(home);
    let auto_send = match &config.join_approval {
        Some(approval) if !wrong_hash && approval.manifest.as_ref() == Some(&signed) => {
            return Ok(true);
        }
        Some(approval) => approval.auto_send,
        // A claim was accepted and its checkpoint verified: the first send is done, and nothing is
        // left to ask.
        None if !wrong_hash && config.verified_send => return Ok(true),
        // An older client finished step 5 and did not save what the owner approved: nothing says
        // that the owner approved this first send, so they are asked for the manifest of now.
        None => config.auto_send,
    };
    let not_sent = if sent_before {
        ""
    } else {
        " Nothing was sent yet."
    };
    let line = if wrong_hash {
        format!(
            "Send the first check under the manifest {signed}. The manifest hash that you gave differs from the signed manifest.{not_sent}"
        )
    } else if config.join_approval.is_some() {
        format!(
            "Send the first check under the manifest {signed}. You signed it after you approved the first send.{not_sent}"
        )
    } else {
        format!(
            "Send the first check under the manifest {signed}. No approval of the first send is saved for this device.{not_sent}"
        )
    };
    if json_out::active() {
        // An app passes back the line it showed. The CLI passes the manifest hash that the error
        // text named (`--confirm-first-send`): the line is fixed by the hash.
        let confirmed = !wrong_hash
            && (answers.first_send.as_ref() == Some(&signed)
                || matches!(
                    &answers.approved,
                    json_out::Approval::Shown(shown)
                        if shown.steps == [line.clone()] && shown.identity.manifest == signed
                ));
        if !confirmed {
            return Err(ApprovalNeeded {
                steps: vec![line],
                auto_send,
                identity: SetupIdentity {
                    manifest: signed,
                    job: None,
                },
            }
            .into());
        }
    } else {
        println!("  {line}");
        if !confirm("Send the first check now?").await? {
            println!("Nothing was sent. Run join again when you want to send it.");
            return Ok(false);
        }
    }
    // This consent holds for the manifest that is signed now, so a send that fails again does
    // not ask a second time (with a saved approval: an older client saved none).
    let _claim_lock = claim::lock(home).await?;
    let mut config = device_config::DeviceConfig::load_or_migrate(home, true)?;
    if let Some(approval) = config.join_approval.as_mut() {
        approval.manifest = Some(signed);
        config.save(home)?;
    }
    Ok(true)
}

/// Whether `claims.jsonl` holds a record of a send, or cannot be read. A history that does not
/// read, or holds a damaged record, counts as a send that may have happened. Only a missing file
/// or one without records says that nothing was sent.
fn claims_may_have_been_sent(home: &Home) -> bool {
    locallog::read_lenient(&home.file("claims.jsonl")).map_or(true, |(records, damaged)| {
        damaged > 0 || !records.is_empty()
    })
}

async fn send_first_claim(home: &Home, insecure_dev: bool, executable: &Path) -> Result<ExitCode> {
    set_wizard_step(6);
    if json_out::active() {
        wizard_step(6, "First check and claim");
        let outcome = check_run(home, insecure_dev, executable, false).await?;
        let detail = match json_out::claim() {
            Some(report) => serde_json::to_value(report)?,
            None => json_out::not_sent_detail(&outcome.failure_text()),
        };
        json_out::step_done(6, Some(detail));
        return Ok(outcome.exit_code());
    }
    wizard_step(6, "First check and claim");
    check_impl(home, insecure_dev, executable, false).await
}

pub(crate) async fn after_approval(
    home: &Home,
    insecure_dev: bool,
    executable: &Path,
    wizard: bool,
) -> Result<ExitCode> {
    if !wizard {
        print_approved_next_step(&client_command(&home.0), setup_pending(home));
        return Ok(ExitCode::SUCCESS);
    }
    match wizard_resume(home)? {
        WizardResume::Setup => return Box::pin(setup_device(home, insecure_dev, executable)).await,
        WizardResume::Complete => {
            println!("This device setup is complete.");
            json_out::steps_skipped(&[5, 6]);
            // The first send is done, so what the owner approved for it is spent.
            forget_join_approval(home).await?;
            return Ok(ExitCode::SUCCESS);
        }
        WizardResume::FirstCheck => json_out::steps_skipped(&[5]),
    }
    Box::pin(first_claim(home, insecure_dev, executable)).await
}

/// The last valid claim got the gateway's signed denial (403 with a reasons list). A refusal of
/// the nonce alone is no denial: the gateway looked at no result.
pub(crate) fn last_claim_denied(home: &Home) -> bool {
    locallog::read_tail(&home.file("claims.jsonl"), 1)
        .is_ok_and(|records| records.last().is_some_and(is_denial))
}

/// The gateway accepted this send: a successful send, unless a later record of the same bytes
/// marks it `unverified` (the log in its answer did not verify). That later record is no send of
/// its own and is no acceptance here; the reader that finds the first record must look for it.
pub(crate) fn is_acceptance(record: &locallog::Record) -> bool {
    !record.unverified
        && record
            .status
            .is_some_and(|status| (200..300).contains(&status))
        && record.response().is_ok_and(|response| {
            matches!(
                serde_json::from_slice::<Response>(&response),
                Ok(Response::Accepted { .. })
            )
        })
}

/// The gateway answered this send with its signed denial (see `last_claim_denied`).
pub(crate) fn is_denial(record: &locallog::Record) -> bool {
    record.status == Some(403)
        && record.response().is_ok_and(|response| {
            matches!(
                serde_json::from_slice::<Response>(&response),
                Ok(Response::Denied { reasons, .. }) if !open_pact_core::is_nonce_refusal(&reasons)
            )
        })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WizardResume {
    Setup,
    FirstCheck,
    Complete,
}

pub(crate) fn wizard_resume(home: &Home) -> Result<WizardResume> {
    // Only step 5 sets `setup_answered`. An import or a command can create the file without it. A file
    // that does not read counts as answered, because step 5 would only fail on it again.
    let configured = match device_config::DeviceConfig::load(home) {
        Ok(config) => config.setup_answered,
        Err(_) => true,
    };
    let (records, damaged) = match locallog::read_lenient(&home.file("claims.jsonl")) {
        Ok(history) => history,
        Err(error) => {
            println!(
                "warning: could not read claim history; wizard completion cannot be confirmed ({error})"
            );
            return Ok(if configured {
                WizardResume::FirstCheck
            } else {
                WizardResume::Setup
            });
        }
    };
    if damaged > 0 {
        println!(
            "warning: skipped {damaged} damaged claim history record(s); checked valid records for wizard completion"
        );
    }
    if !configured {
        return Ok(WizardResume::Setup);
    }
    let Some(record) = records.last() else {
        return Ok(WizardResume::FirstCheck);
    };
    if !record
        .status
        .is_some_and(|status| (200..300).contains(&status))
    {
        return Ok(WizardResume::FirstCheck);
    }
    let response = record.response()?;
    let Ok(Response::Accepted {
        certificate_pem: Some(certificate),
        ca_pem,
        ..
    }) = serde_json::from_slice::<Response>(&response)
    else {
        return Ok(WizardResume::FirstCheck);
    };
    let installed_certificate = read_optional_file(&home.file("vpn-cert.pem"))
        .ok()
        .flatten();
    let installed_ca = read_optional_file(&home.file("ca.pem")).ok().flatten();
    if installed_certificate.as_deref() == Some(certificate.as_bytes())
        && installed_ca.as_deref() == Some(ca_pem.as_bytes())
    {
        Ok(WizardResume::Complete)
    } else {
        Ok(WizardResume::FirstCheck)
    }
}

#[cfg(test)]
mod tests;
