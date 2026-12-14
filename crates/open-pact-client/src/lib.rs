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
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result, bail};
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
use open_pact_core::DeviceStatus;
#[cfg(test)]
use open_pact_core::PublicKey;
use open_pact_core::{
    Endorsement, EnrolRequest, Invitation, Manifest, ManifestHash, Os, Pseudonym, SignedManifest,
    dev_key,
};
pub use rules::{
    CheckedVersion, CompanyRules, Comparison, FailReason, History, RulesTerms, SystemControl,
    SystemRules, VersionCheck,
};
use serde::Serialize;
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
pub use join::plan::JoinAction;
pub(crate) use join::plan::{
    PlanInputs, SetupChoices, SetupContext, after_approval_actions, approval_choices,
    failure_parts, install_failure, join_approval, join_plan, setup_answers, setup_failed,
};
#[cfg(test)]
pub(crate) use join::setup::{FAIL_JOB_STEP, PRETEND_JOB_ON};
pub(crate) use join::setup::{
    JOIN_ANSWERS, WizardResume, after_approval, apply_setup, forget_join_approval,
    interactive_answers, is_acceptance, is_denial, last_claim_denied, setup_device, stop_for_join,
    turn_job_on, wizard_resume,
};
pub(crate) use join::wizard::{
    WIZARD_APPROVAL_WAIT, run_wizard, set_wizard_step, stopped_message, wizard_enabled, wizard_step,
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

#[derive(Clone, Copy)]
struct JoinOptions<'a> {
    insecure_dev: bool,
    /// The installed program the OS job runs.
    executable: &'a Path,
    no_wait: bool,
    poll_interval: Duration,
}

/// What the gateway says for an unknown, an expired, a used and someone else's invitation.
const INVALID_INVITATION_REASON: &str = "invalid or used invitation";

/// The last line of a refused invitation, the one an app shows. It does not tell the causes apart.
pub const INVITATION_REFUSED: &str = "The invitation was refused. It has expired or it was already used. Get a new invitation from the join page and try again.";

/// Whether the gateway refused the enrolment because of the invitation.
fn invitation_refused(status: reqwest::StatusCode, body: &Value) -> bool {
    status == reqwest::StatusCode::FORBIDDEN
        && body["reasons"].as_array().is_some_and(|reasons| {
            reasons
                .iter()
                .any(|reason| reason == INVALID_INVITATION_REASON)
        })
}

/// Whether a join names the key file of the device key. Only Windows does: another system keeps a
/// file only as a fallback that the owner did not choose. A test names it on every system, so that it
/// can read what the join says.
const NAMES_KEY_FILE: bool = cfg!(windows) || cfg!(test);

/// The step 3 detail: what the join says about the device key, so an app shows the store and the
/// path of a key file.
fn key_detail(
    mut detail: serde_json::Value,
    store: Option<KeyStore>,
    key_file: Option<&Path>,
    reason: crate::device_key::KeyFileReason,
) -> serde_json::Value {
    detail["key_store"] = serde_json::json!(store);
    // A path that is not UTF-8 shows with replacement characters: it never ends the command.
    detail["key_file"] =
        serde_json::json!(key_file.map(|path| path.to_string_lossy().into_owned()));
    detail["key_file_reason"] = serde_json::json!(key_file.map(|_| reason));
    detail
}

fn key_file_line(path: &Path, reason: crate::device_key::KeyFileReason) -> String {
    format!(
        "  Device key   file: {}, {}.",
        path.to_string_lossy(),
        reason.words()
    )
}

/// A join that finds its enrolment skips steps 1 to 3. It still says where the device key is: the
/// key file of this home is the one it reuses.
fn report_saved_key(home: &Home) {
    let (detail, line) = saved_key(&home.0, NAMES_KEY_FILE);
    json_out::steps_skipped(&[1, 2]);
    json_out::step_skipped(3, Some(detail));
    if let Some(line) = line {
        println!("{line}");
    }
}

/// The step 3 detail and the CLI line for the key that `home` already holds. Only Windows names a
/// key file.
fn saved_key(home: &Path, windows: bool) -> (serde_json::Value, Option<String>) {
    let key_file = DeviceKey::key_file(home).filter(|_| windows);
    let reason = crate::device_key::KeyFileReason::ExistingFile;
    let detail = key_detail(
        serde_json::json!({}),
        DeviceKey::existing_store(home),
        key_file.as_deref(),
        reason,
    );
    (detail, key_file.map(|path| key_file_line(&path, reason)))
}

/// A resume without an invitation names the key file only when it is the key of the saved
/// enrolment: a replaced or damaged file with the same name is an error, not a reused key.
fn check_saved_key(home: &Home, enrolment: &Enrolment) -> Result<()> {
    if DeviceKey::existing_store(&home.0).is_none() {
        bail!(
            "This home has an enrolment but no device key. Run open-pact-client join with a new invitation after removing the old enrolment. Recovery command: `{}` delete-device-key",
            client_command(&home.0)
        );
    }
    if DeviceKey::existing_store(&home.0) != Some(KeyStore::File) {
        return Ok(());
    }
    let device = DeviceKey::load(&home.0)?;
    if Pseudonym::of(&device.public_key()) != enrolment.device {
        bail!(
            "This home has an enrolment for a different device key. Run open-pact-client join with a new invitation after removing the old enrolment. Recovery command: `{}` delete-device-key",
            client_command(&home.0)
        );
    }
    Ok(())
}

async fn continue_saved_join(
    http: &reqwest::Client,
    home: &Home,
    enrolment: &Enrolment,
    manifest: &Manifest,
    options: JoinOptions<'_>,
) -> Result<ExitCode> {
    let wizard = wizard_enabled(options.no_wait);
    Box::pin(wait_after_join(
        http, home, enrolment, manifest, options, wizard,
    ))
    .await
}

async fn resume_join(
    home: &Home,
    insecure_dev: bool,
    executable: &Path,
    no_wait: bool,
    poll_interval: Duration,
) -> Result<ExitCode> {
    let enrolment: Enrolment = home
        .read_json("enrolment.json")?
        .context("join needs the invitation until this device is enrolled")?;
    check_scheme(&enrolment.gateway, insecure_dev)?;
    Pins::load(home)
        .context("this device has no pinned gateway keys; run join with the invitation")?;
    let http = http_client()?;
    let published: PublishedManifest =
        match get_json(&http, format!("{}/v1/manifest", base(&enrolment.gateway))).await {
            Ok(published) => published,
            Err(error) => return Err(error),
        };
    let manifest = Manifest::parse(published.toml.as_bytes())?;
    if !published.company.verify(manifest.hash()) {
        bail!("the company signature does not match this manifest; refusing to resume");
    }
    if manifest.hash() != &enrolment.manifest {
        bail!("the gateway manifest no longer matches this device's enrolment");
    }
    let stored_manifest = Manifest::parse(&home.read_file("manifest.toml")?)?;
    if stored_manifest.hash() != &enrolment.manifest {
        bail!("manifest.toml no longer matches the hash you signed");
    }
    let checkpoint = match sync_checkpoint(
        &http,
        home,
        &enrolment.gateway,
        manifest.body().log.as_ref(),
    )
    .await
    {
        Ok(checkpoint) => checkpoint,
        Err(error) => return Err(error),
    };
    if let Err(error) = checkpoint {
        report_log(alarm(error), home);
        print_claim_log_status(home, None, Some("the log checkpoint did not verify"));
        return Ok(ExitCode::from(2));
    }
    check_saved_key(home, &enrolment)?;
    report_saved_key(home);
    continue_saved_join(
        &http,
        home,
        &enrolment,
        &manifest,
        JoinOptions {
            insecure_dev,
            executable,
            no_wait,
            poll_interval,
        },
    )
    .await
}

/// What the owner approves when a caller gives the answers up front (`join --json`, an app): the
/// list that the caller showed.
fn answered_join_approval(
    home: &Home,
    manifest: &Manifest,
    os: Os,
    current: &device_config::DeviceConfig,
    answers: &json_out::Answers,
) -> Result<device_config::JoinApproval> {
    let stop = stop_for_join(home, os, manifest, answers.auto_send)?;
    Ok(join_approval(
        manifest,
        os,
        DeviceKey::process_is_elevated(),
        current,
        answers.auto_send,
        stop.as_ref(),
    ))
}

/// The join flag as given (`--auto-send off`, an unchecked box), whatever the manifest defines.
fn owner_flag_says_off() -> bool {
    !if json_out::active() {
        json_out::answers().unwrap_or_default().auto_send
    } else {
        interactive_answers().auto_send
    }
}

/// Keeps what the owner approved when they signed, so that a join that waits for IT and resumes
/// later does exactly that.
async fn save_join_approval(
    home: &Home,
    approval: device_config::JoinApproval,
    owner_chose_off: Option<bool>,
) -> Result<()> {
    let _claim_lock = claim::lock(home).await?;
    let mut config = device_config::DeviceConfig::load_or_migrate(home, true)?;
    config.join_approval = Some(approval);
    config.join_unfinished = true;
    // The owner's no is kept with the first stored choice, so an `accept` that runs before the
    // join finishes cannot turn sending on against it.
    if let Some(off) = owner_chose_off {
        config.owner_chose_off = off;
    }
    config.save(home)
}

/// Keeps the signed join: the approved list first, then the enrolment. A process that ends between
/// the two writes leaves an approval and no enrolment, which the next join replaces. The other
/// order would leave an enrolment that resumes without the list the owner approved.
async fn keep_enrolment(
    home: &Home,
    approval: device_config::JoinApproval,
    owner_chose_off: bool,
    enrolment: &Enrolment,
) -> Result<()> {
    save_join_approval(home, approval, Some(owner_chose_off)).await?;
    home.write("enrolment.json", &serde_json::to_vec_pretty(enrolment)?)?;
    Ok(())
}

/// What joining does, as a list: shown before the one question that approves it. Gives what the
/// owner approves with it. `waits` and `finishes` say what this run does after the enrolment.
async fn print_join_plan(
    home: &Home,
    manifest: &Manifest,
    gateway: &str,
    os: Os,
    software_key: bool,
    tpm_open: bool,
    no_wait: bool,
) -> Result<device_config::JoinApproval> {
    let current = device_config::DeviceConfig::load_or_migrate(home, false)?;
    let answers = interactive_answers();
    let elevated = DeviceKey::process_is_elevated();
    let stop = stop_for_join(home, os, manifest, answers.auto_send)?;
    let plan = join_plan(&PlanInputs {
        home,
        manifest,
        gateway,
        os,
        elevated,
        software_key,
        tpm_open,
        auto_send: answers.auto_send,
        current: &current,
        stop: stop.clone(),
        waits: !no_wait,
        finishes: wizard_enabled(no_wait),
    })?;
    println!("Joining does all of this:");
    for (at, action) in plan.iter().enumerate() {
        println!("  {}. {action}", at + 1);
    }
    if manifest.body().schedule.is_none() {
        println!(
            "  The company did not define automatic sending. You send claims by hand with `check`."
        );
    } else if answers.auto_send {
        println!(
            "  You can turn automatic sending off later with `{} schedule off`.",
            client_command(&home.0)
        );
    } else {
        println!("  You asked for no automatic sending, so no job is turned on.");
    }
    println!();
    Ok(join_approval(
        manifest,
        os,
        elevated,
        &current,
        answers.auto_send,
        stop.as_ref(),
    ))
}

async fn join(
    home: &Home,
    invitation: &str,
    yes: bool,
    software_key: bool,
    options: JoinOptions<'_>,
) -> Result<ExitCode> {
    let JoinOptions {
        insecure_dev,
        executable,
        no_wait,
        poll_interval,
    } = options;
    let invitation = Invitation::decode(invitation)?;
    let gateway = invitation.gateway.as_str();
    check_scheme(gateway, insecure_dev)?;
    // The home lock is held here. Before any key is made or loaded, and before the elevation check
    // and the saved enrolment, the key state of the home must still be the one that the approved
    // plan showed.
    if let Some(answers) = json_out::answers() {
        let holds_key = DeviceKey::existing_store(&home.0).is_some();
        if (answers.key_store.is_some() && holds_key) || (answers.key_reuse && !holds_key) {
            bail!(
                "the device key of this home changed after you reviewed the join, so the plan you approved no longer holds: nothing was registered, review the join again"
            );
        }
    }
    // A new device on Windows needs the TPM key and the SYSTEM job: both need an elevated process.
    // Stop before any request, so that the refusal leaves nothing on the gateway.
    #[cfg(windows)]
    if DeviceKey::join_needs_elevation(&home.0, software_key)? {
        return Err(NeedsElevation.into());
    }
    #[cfg(unix)]
    if unsafe { libc::geteuid() } == 0 {
        println!(
            "You are running join as root, for example with sudo. The client would then check \
             root's settings instead of yours and keep its keys in root's home. Run join without \
             sudo, as the account that uses this device."
        );
        if !yes && !confirm("Continue as root anyway?").await? {
            if !wizard_enabled(no_wait) {
                println!("Stopped. Nothing was sent.");
            }
            return Ok(ExitCode::FAILURE);
        }
    }
    let wanted = Pins {
        company: invitation.company.clone(),
        log: invitation.log_key(),
    };
    if let Ok(pinned) = Pins::load(home)
        && let Some(changed) = pinned.differs(&wanted.company, &wanted.log.vkey())
    {
        report_log(
            alarm(format!(
                "{changed} (the new invitation). Use a separate --home for another company"
            )),
            home,
        );
        return Ok(ExitCode::from(2));
    }
    let saved_enrolment = home.read_json::<Enrolment>("enrolment.json")?;
    let same_gateway_enrolment = saved_enrolment
        .as_ref()
        .is_some_and(|saved| saved.gateway == gateway);
    let invitation_step_shown = !same_gateway_enrolment;
    if invitation_step_shown {
        wizard_step(1, "Check the invitation");
    }
    let http = http_client()?;
    let published: PublishedManifest =
        match get_json(&http, format!("{}/v1/manifest", base(gateway))).await {
            Ok(published) => published,
            Err(error) => return Err(error),
        };
    let manifest = Manifest::parse(published.toml.as_bytes())?;
    if !published.company.verify(manifest.hash()) {
        bail!("the company signature does not match this manifest; refusing to show it");
    }
    let log = match get_text(&http, format!("{}/v1/log/key", base(gateway))).await {
        Ok(log) => log,
        Err(error) => return Err(error),
    };
    if let Some(mismatch) = wanted.differs(&published.company.key.fingerprint(), &log) {
        bail!(
            "{gateway} is not the gateway in your invitation: {}. Nothing was sent. \
             Ask IT for a new invitation and report this",
            mismatch.replace(" changed: pinned ", " differs: the invitation names ")
        );
    }
    open_pact_core::check_supported(&manifest).map_err(|e| {
        anyhow::anyhow!("{e}; refusing to show or sign this manifest. Nothing was sent")
    })?;
    // An app shows the manifest, then asks. The company may publish another one between the two.
    if let Some(approved) = json_out::answers().and_then(|answers| answers.manifest)
        && approved != *manifest.hash()
    {
        return Err(ManifestChanged {
            approved,
            now: manifest.hash().clone(),
        }
        .into());
    }
    let saved_enrolment_matches = saved_enrolment
        .as_ref()
        .is_some_and(|saved| saved.gateway == gateway && saved.manifest == *manifest.hash());
    if !saved_enrolment_matches && !invitation_step_shown {
        wizard_step(1, "Check the invitation");
    }
    wanted.save(home)?;
    json_out::step_done(
        1,
        Some(serde_json::json!({
            "gateway": gateway,
            "company_key_fingerprint": published.company.key.fingerprint(),
        })),
    );
    if !saved_enrolment_matches {
        println!("  The gateway keys match your invitation.");
        for line in invitation.describe().lines() {
            println!("  {line}");
        }
    }
    if home.has_legacy_log_head() {
        std::fs::remove_file(home.file(LEGACY_LOG_HEAD))?;
        println!("Removed the old hash-chain log head; this device now pins the Merkle log.");
    }
    let checkpoint = match sync_checkpoint(&http, home, gateway, manifest.body().log.as_ref()).await
    {
        Ok(checkpoint) => checkpoint,
        Err(error) => return Err(error),
    };
    if let Err(e) = checkpoint {
        report_log(alarm(e), home);
        print_claim_log_status(home, None, Some("the log checkpoint did not verify"));
        return Ok(ExitCode::from(2));
    }
    if let Some(existing) = saved_enrolment
        .filter(|existing| existing.gateway == gateway && existing.manifest == *manifest.hash())
    {
        match DeviceKey::load(&home.0) {
            Ok(device) if Pseudonym::of(&device.public_key()) == existing.device => {
                report_saved_key(home);
                return continue_saved_join(
                    &http,
                    home,
                    &existing,
                    &manifest,
                    JoinOptions {
                        insecure_dev,
                        executable,
                        no_wait,
                        poll_interval,
                    },
                )
                .await;
            }
            Ok(_) => bail!(
                "This home has an enrolment for a different device key. Run open-pact-client join with a new invitation after removing the old enrolment. Recovery command: `{}` delete-device-key",
                client_command(&home.0)
            ),
            Err(error)
                if error.chain().any(|cause| {
                    cause
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound)
                }) => {}
            Err(error) => return Err(error),
        }
    }
    let os = current_os()?;
    wizard_step(2, "Review and sign the manifest");
    let reading = ReadingCopy::write(home, &published.toml)?;
    print_summary(&manifest, &published.company.key.fingerprint(), os)?;
    println!(
        "  Read the whole manifest before you sign: {}\n",
        reading.0.display()
    );
    // The device key store of the plan that the owner approves. The key of step 3 follows this
    // value, so the owner never gets another store than the one in the list.
    // A caller that showed the plan names the store it showed (an app, through `key_store`): the
    // join then asks the TPM nothing and plans nothing. Else the plan of this run is the one shown.
    // The home lock is held here. Before any key is made or loaded, the key state of the home must
    // still be the one that the approved plan showed.
    let approved_store = json_out::answers()
        .and_then(|answers| answers.key_store)
        .filter(|_| DeviceKey::existing_store(&home.0).is_none());
    let tpm_open = approved_store.is_none() && DeviceKey::tpm_provider_opens(&home.0, software_key);
    let planned = approved_store.or_else(|| {
        DeviceKey::planned_store(
            &home.0,
            software_key,
            os,
            DeviceKey::process_is_elevated(),
            tpm_open,
        )
    });
    let approval = if json_out::active() {
        let current = device_config::DeviceConfig::load_or_migrate(home, false)?;
        answered_join_approval(
            home,
            &manifest,
            os,
            &current,
            &json_out::answers().unwrap_or_default(),
        )?
    } else {
        print_join_plan(
            home,
            &manifest,
            gateway,
            os,
            software_key,
            tpm_open,
            no_wait,
        )
        .await?
    };
    if !yes && !confirm("Sign the manifest and do all of this?").await? {
        if !wizard_enabled(no_wait) {
            println!("Not signed. Nothing was sent. Run join again when you want to enrol.");
        }
        return Ok(ExitCode::FAILURE);
    }
    drop(reading);
    json_out::step_done(
        2,
        Some(serde_json::json!({ "manifest_hash": manifest.hash() })),
    );
    wizard_step(3, "Enrol this device");
    let owner = dev_key::load_or_create(&home.file("owner-dev.pem"))?;
    // The key file names its own reason: an existing file, the flag, or no usable TPM.
    let key_file_reason = if DeviceKey::existing_store(&home.0) == Some(KeyStore::File) {
        crate::device_key::KeyFileReason::ExistingFile
    } else if software_key {
        crate::device_key::KeyFileReason::SoftwareKeyAsked
    } else {
        crate::device_key::KeyFileReason::NoUsableTpm
    };
    let device = DeviceKey::load_or_create_planned(&home.0, software_key, planned)?;
    let signed = SignedManifest {
        toml: published.toml.clone(),
        company: published.company,
        owner: Endorsement::sign(&owner, manifest.hash()),
    };
    let request = EnrolRequest::sign_with(
        signed,
        invitation.code.clone(),
        &owner,
        &device.public_key(),
        |statement| device.sign(statement),
    )?;
    let resp = match http
        .post(format!("{}/v1/enroll", base(gateway)))
        .json(&request)
        .send()
        .await
    {
        Ok(response) => response,
        Err(error) => return Err(error.into()),
    };
    let status = resp.status();
    // A refusal whose body breaks off is still a refusal: the body counts as empty, and the keys
    // line still comes. Only a success needs the whole body.
    let text = match resp.text().await {
        Ok(text) => text,
        Err(_) if !status.is_success() => String::new(),
        Err(error) => return Err(error.into()),
    };
    let parsed = serde_json::from_str::<Value>(&text);
    if !status.is_success() {
        // A gateway in front of the server can refuse with text or HTML: the keys line still comes.
        let body = parsed.unwrap_or(Value::String(text));
        // Only a revoked device makes the keys useless: the gateway refuses its pseudonym for
        // good, so the next join needs a new device key. Any other refusal keeps the keys. One
        // message, so that the JSON error line carries the refusal and what happened to the keys.
        let note = if refused_as_revoked(&body) {
            drop(device);
            match DeviceKey::delete(&home.0) {
                Ok(()) => "The gateway revoked this device, so its device key was deleted. The next join makes a new one.".to_string(),
                Err(error) => format!(
                    "The gateway revoked this device. Its device key could not be deleted: {error:#} Run `{} delete-device-key` to delete it.",
                    client_command(&home.0)
                ),
            }
        } else {
            keys_stay_line(&home.0)
        };
        if invitation_refused(status, &body) {
            // One text for an unknown, an expired and a used invitation, as the gateway answers
            // them alike. The last line is what an app shows. The raw answer goes to IT: an app
            // keeps it for the details, the command line prints it above the advice.
            let answer = format!("Gateway answer ({status}): {body} {note}");
            if json_out::keeps_scripts_aside() {
                json_out::keep_for_it(answer);
            } else {
                println!("{answer}");
            }
            println!("{INVITATION_REFUSED} {note}");
        } else {
            println!("Enrolment refused ({status}): {body} {note}");
        }
        return Ok(ExitCode::FAILURE);
    }
    let body: Value = parsed.context("decode the enrolment response")?;
    home.write("manifest.toml", published.toml.as_bytes())?;
    let log_entries = match (
        body["manifest_log_index"].as_u64(),
        body["log_index"].as_u64(),
    ) {
        (Some(manifest), Some(enrolment)) => Some(OwnEntries {
            manifest,
            enrolment,
        }),
        _ => None,
    };
    let enrolment = Enrolment {
        gateway: gateway.to_string(),
        manifest: manifest.hash().clone(),
        device: Pseudonym::of(&device.public_key()),
        salt: body["salt"].as_str().context("salt")?.to_string(),
        log_entries,
        last_status: match body["state"].as_str() {
            Some("pending") => Some(DeviceStatus::Pending),
            Some("approved") => Some(DeviceStatus::Approved),
            Some("revoked") => Some(DeviceStatus::Revoked),
            _ => None,
        },
    };
    // The flag as given, whatever the manifest defines: a manifest without a schedule can get one.
    let owner_chose_off = owner_flag_says_off();
    keep_enrolment(home, approval, owner_chose_off, &enrolment).await?;
    let client_home = std::path::absolute(&home.0).unwrap_or_else(|_| home.0.clone());
    println!("  Signed       {}  (the manifest above)", manifest.hash());
    println!("  Enrolled as  {}", enrolment.device);
    let key_file = DeviceKey::key_file(&home.0).filter(|_| NAMES_KEY_FILE);
    json_out::step_done(
        3,
        Some(key_detail(
            serde_json::json!({ "device": enrolment.device, "state": body["state"] }),
            Some(device.store()),
            key_file.as_deref(),
            key_file_reason,
        )),
    );
    println!(
        "  Device key   {}, trust level {:?} (asserted by this client; without attestation the gateway counts it as L0)",
        device.describe(),
        device.trust_level()
    );
    if let Some(path) = &key_file {
        println!("{}", key_file_line(path, key_file_reason));
    }
    if let Some(index) = body["log_index"].as_u64() {
        println!(
            "  Public log   enrolment is entry #{index}. Prove it with: open-pact-client log prove"
        );
    }
    println!(
        "               The log records only sha256(salt || pseudonym). The salt stays in enrolment.json."
    );
    println!("  Client home  {}", client_home.display());
    let state = body["state"].as_str();
    if state == Some("revoked") {
        println!("This device was revoked. Contact IT before you continue.");
        return Ok(ExitCode::FAILURE);
    }
    if matches!(state, Some("pending" | "approved")) {
        return continue_saved_join(
            &http,
            home,
            &enrolment,
            &manifest,
            JoinOptions {
                insecure_dev,
                executable,
                no_wait,
                poll_interval,
            },
        )
        .await;
    }
    Ok(ExitCode::SUCCESS)
}

fn device_code(device: &Pseudonym) -> String {
    device.as_str().trim_start_matches("pseudonym:")[..12].to_string()
}

/// Whether the gateway refused an enrolment because the device is revoked.
fn refused_as_revoked(body: &Value) -> bool {
    body["reasons"]
        .as_array()
        .is_some_and(|reasons| reasons.iter().any(|reason| reason == "device revoked"))
}

/// The line after a refused enrolment that keeps the keys: nothing was registered, and the next
/// join uses the keys that are in the home.
fn keys_stay_line(home: &Path) -> String {
    format!(
        "Nothing was registered. The keys stay in {}; the next join uses them again. To remove them, run `{} uninstall`.",
        uninstall::shown(home),
        client_command(home)
    )
}

#[derive(Debug, Serialize)]
pub struct PreviewCompany {
    pub name: String,
    pub key_fingerprint: String,
    pub matches_invitation: bool,
}

#[derive(Debug, Serialize)]
pub struct PreviewControl {
    pub id: String,
    pub title: String,
    pub requirement: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rationale: Option<String>,
}

/// What `join --preview` prints: the manifest as the owner would sign it.
#[derive(Debug, Serialize)]
pub struct JoinPreview {
    pub company: PreviewCompany,
    pub gateway: String,
    pub manifest_hash: ManifestHash,
    pub controls: Vec<PreviewControl>,
    pub disclosed_metadata: Vec<String>,
    pub schedule: Option<open_pact_core::Schedule>,
    /// Everything joining does, in order. Signing approves all of it.
    pub plan: Vec<JoinAction>,
}

impl JoinPreview {
    /// Whether the plan shows no new device key, because the home holds one already. A join that
    /// gets it in `JoinChoices::key_reuse` stops when that key is gone.
    #[must_use]
    pub fn key_reuse(&self) -> bool {
        self.key_store().is_none()
    }

    /// The store of the new device key that the plan shows, or `None` when the home holds a key
    /// already. A join that gets it in `JoinChoices::key_store` makes the key there.
    #[must_use]
    pub fn key_store(&self) -> Option<KeyStore> {
        self.plan.iter().find_map(|action| match action {
            JoinAction::CreateDeviceKey { store, .. } => Some(*store),
            _ => None,
        })
    }
}

/// The id of a control in words: `password_min_length` is "Password min length".
/// The controls of a manifest as the owner reads them. `join --preview` and `manifest history` show them.
fn preview_controls(body: &open_pact_core::ManifestBody, os: Os) -> Vec<PreviewControl> {
    body.controls
        .iter()
        .map(|control| PreviewControl {
            id: control.id.clone(),
            title: control_title(&control.id),
            requirement: requirement_text(control, os),
            rationale: control.description.clone(),
        })
        .collect()
}

fn control_title(id: &str) -> String {
    let mut words = id.replace('_', " ");
    if let Some(first) = words.get_mut(..1) {
        first.make_ascii_uppercase();
    }
    words
}

/// What a control asks of this system: its rule, `n/a`, or `report only`.
fn requirement_text(control: &open_pact_core::Control, os: Os) -> String {
    control
        .required
        .get(&os)
        .map_or_else(|| "report only".into(), ToString::to_string)
}

/// `join --preview`: everything join does up to showing the manifest, and then nothing. It makes
/// GET requests only, signs nothing and writes no file. A gateway that does not match the
/// invitation is reported in `matches_invitation`, and the exit code is 1.
/// What the owner chose, besides the invitation, that changes the list `join --preview` shows.
#[derive(Clone, Debug)]
pub(crate) struct PreviewChoices {
    pub(crate) software_key: bool,
    pub(crate) auto_send: bool,
    /// `--no-wait`: the command ends after the enrolment.
    pub(crate) no_wait: bool,
    /// The run it previews has no terminal and no `--json`: it stops after the enrolment, as with
    /// `--no-wait`, and a later `join` does the rest.
    pub(crate) unattended: bool,
}

impl Default for PreviewChoices {
    fn default() -> Self {
        Self {
            software_key: false,
            auto_send: true,
            no_wait: false,
            unattended: false,
        }
    }
}

async fn join_preview(
    home: &Home,
    invitation: &str,
    insecure_dev: bool,
    choices: &PreviewChoices,
) -> Result<(JoinPreview, bool)> {
    let invitation = Invitation::decode(invitation)?;
    let gateway = invitation.gateway.as_str();
    check_scheme(gateway, insecure_dev)?;
    let wanted = Pins {
        company: invitation.company.clone(),
        log: invitation.log_key(),
    };
    if let Ok(pinned) = Pins::load(home)
        && let Some(changed) = pinned.differs(&wanted.company, &wanted.log.vkey())
    {
        bail!("{changed} (the new invitation). Use a separate --home for another company");
    }
    let http = http_client()?;
    let published: PublishedManifest =
        get_json(&http, format!("{}/v1/manifest", base(gateway))).await?;
    let manifest = Manifest::parse(published.toml.as_bytes())?;
    if !published.company.verify(manifest.hash()) {
        bail!("the company signature does not match this manifest; refusing to show it");
    }
    let log = get_text(&http, format!("{}/v1/log/key", base(gateway))).await?;
    let fingerprint = published.company.key.fingerprint();
    let matches = wanted.differs(&fingerprint, &log).is_none();
    open_pact_core::check_supported(&manifest).map_err(|e| {
        anyhow::anyhow!("{e}; refusing to show or sign this manifest. Nothing was sent")
    })?;
    let os = current_os()?;
    let body = manifest.body();
    let current = device_config::DeviceConfig::load_or_migrate(home, false).unwrap_or_default();
    let stop = stop_for_join(home, os, &manifest, choices.auto_send)?;
    let plan = join_plan(&PlanInputs {
        home,
        manifest: &manifest,
        gateway: &invitation.gateway,
        os,
        elevated: DeviceKey::process_is_elevated(),
        software_key: choices.software_key,
        tpm_open: DeviceKey::tpm_provider_opens(&home.0, choices.software_key),
        auto_send: choices.auto_send,
        current: &current,
        stop,
        waits: !choices.no_wait,
        finishes: !choices.no_wait && !choices.unattended,
    })?;
    let preview = JoinPreview {
        company: PreviewCompany {
            name: body.issuer.clone(),
            key_fingerprint: fingerprint,
            matches_invitation: matches,
        },
        gateway: invitation.gateway.clone(),
        manifest_hash: manifest.hash().clone(),
        controls: preview_controls(body, os),
        disclosed_metadata: body
            .disclosed_metadata
            .iter()
            .map(ToString::to_string)
            .collect(),
        schedule: body.schedule.clone(),
        plan,
    };
    Ok((preview, matches))
}

async fn join_preview_json(
    home: &Home,
    invitation: &str,
    insecure_dev: bool,
    choices: &PreviewChoices,
    json: std::sync::Arc<json_out::Json>,
) -> ExitCode {
    json_out::scope(json, async {
        match join_preview(home, invitation, insecure_dev, choices).await {
            Ok((preview, matches)) => {
                json_out::document(&preview);
                json_out::settle(if matches {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                })
            }
            Err(error) => json_out::settle(json_out::failed(&format!("{error:#}"))),
        }
    })
    .await
}

/// How far a finished join got: `done` when the device is approved and its first claim was
/// accepted, `approved` when IT approved it, `enrolled` before that.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum JoinStage {
    Enrolled,
    Approved,
    Done,
}

/// What a finished join reached. `join --json` prints the first three fields as its last line.
#[derive(Clone, Debug, Serialize)]
pub struct JoinResult {
    pub result: JoinStage,
    pub device: Pseudonym,
    pub manifest_hash: ManifestHash,
    /// The first claim, when the join sent one. It is not part of the last line.
    #[serde(skip)]
    pub claim: Option<json_out::ClaimReport>,
}

fn join_stage(home: &Home, enrolment: &Enrolment) -> JoinStage {
    if enrolment.last_status != Some(DeviceStatus::Approved) {
        JoinStage::Enrolled
    } else if matches!(wizard_resume(home), Ok(WizardResume::Complete)) {
        JoinStage::Done
    } else {
        JoinStage::Approved
    }
}

/// What one join run came to: the exit code of the CLI, and either the result or the last thing
/// the run said about why it did not finish.
struct JoinRun {
    code: ExitCode,
    finished: Result<JoinResult, anyhow::Error>,
}

/// The wizard with its questions answered by the caller. It runs under [`json_out::scope`] and
/// ends the step it left open: with the result line when it finished, with the error line when it
/// did not.
async fn join_run(
    home: &Home,
    invitation: Option<&str>,
    software_key: bool,
    options: JoinOptions<'_>,
) -> Result<JoinRun> {
    let JoinOptions {
        insecure_dev,
        executable,
        no_wait,
        poll_interval,
    } = options;
    let operation = async move {
        match invitation {
            Some(invitation) => Box::pin(join(home, invitation, true, software_key, options)).await,
            None => {
                Box::pin(resume_join(
                    home,
                    insecure_dev,
                    executable,
                    no_wait,
                    poll_interval,
                ))
                .await
            }
        }
    };
    let code = run_wizard(home, invitation, no_wait, operation).await?;
    let enrolment = home.read_json::<Enrolment>("enrolment.json").ok().flatten();
    let claim = json_out::claim();
    let denied_claim = claim.as_ref().is_some_and(|report| !report.accepted);
    Ok(match enrolment {
        Some(enrolment) if code == ExitCode::SUCCESS || denied_claim => {
            let result = JoinResult {
                result: join_stage(home, &enrolment),
                device: enrolment.device,
                manifest_hash: enrolment.manifest,
                claim,
            };
            json_out::finish(&result);
            JoinRun {
                code,
                finished: Ok(result),
            }
        }
        _ => {
            let text = json_out::last_note().unwrap_or_else(|| "join did not finish".to_owned());
            json_out::error(&text);
            // The raw answers of a refused invitation ride along: the cause is the text, the answers
            // are the scripts.
            let for_it = json_out::take_for_it();
            let error = if for_it.is_empty() {
                anyhow::anyhow!(text)
            } else {
                invitation_refusal(
                    ItText::say(INVITATION_REFUSED).then_script("", for_it.join("\n")),
                )
            };
            JoinRun {
                code,
                finished: Err(error),
            }
        }
    })
}

/// What the flags of `join --json` answer.
fn join_json_answers(
    auto_send: Option<Toggle>,
    confirm_first_send: Option<ManifestHash>,
) -> Result<json_out::Answers> {
    Ok(json_out::Answers {
        auto_send: auto_send != Some(Toggle::Off),
        // `--auto-send on|off` is the caller's explicit answer for sending: it approves the list
        // the caller makes. Without that flag the join approves nothing, and a resumed join that holds no
        // saved approval asks first.
        approved: if auto_send.is_some() {
            json_out::Approval::Flags
        } else {
            json_out::Approval::No
        },
        // The first send (step 6) after an `accept`, or after an older client, is confirmed by
        // the manifest hash that the `approval_needed` text named.
        first_send: confirm_first_send,
        ..json_out::Answers::default()
    })
}

/// `join --json`: the wizard with its questions answered by flags, one JSON line per step event
/// and a last line that says how far it got. A failure ends with `{"error": ...}`.
async fn join_json(
    home: &Home,
    invitation: Option<&str>,
    software_key: bool,
    options: JoinOptions<'_>,
    json: std::sync::Arc<json_out::Json>,
) -> ExitCode {
    json_out::scope(json, async {
        match join_run(home, invitation, software_key, options).await {
            Ok(run) => json_out::settle(run.code),
            Err(error) if host::is_interrupt(&error) => {
                json_out::error("interrupted");
                json_out::settle(ExitCode::from(130))
            }
            Err(error) => json_out::settle(json_out::failed_error(&error)),
        }
    })
    .await
}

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
    use crate::test_support::{
        accept_home, action_names, answering_host, approval_fixture, claim_fixture_replying,
        cosigned_empty_checkpoint, counting_host, demo_manifest, enrolled_home, enrolled_home_with,
        executable, grown_checkpoint, join_fixture, json_capture, my_entries_response, plan_inputs,
        preview_gateway, put_gateway_in_enrolment, save_approval, session_of, step_log, valid_pair,
        with_password_rule, witnessed_join_fixture, witnessed_manifest,
    };
    use open_pact_core::Checkpoint;
    use open_pact_core::LogHash;
    use open_pact_core::Note;

    #[cfg(unix)]
    #[test]
    fn a_key_file_path_that_is_not_utf8_never_stops_the_command() {
        use std::os::unix::ffi::OsStrExt;
        let path = Path::new(std::ffi::OsStr::from_bytes(b"/home/\xff/device-dev.pem"));
        let detail = key_detail(
            serde_json::json!({}),
            Some(KeyStore::File),
            Some(path),
            crate::device_key::KeyFileReason::NoUsableTpm,
        );
        assert_eq!(detail["key_file"], "/home/\u{fffd}/device-dev.pem");
        let line = key_file_line(path, crate::device_key::KeyFileReason::NoUsableTpm);
        assert!(line.contains("/home/\u{fffd}/device-dev.pem"), "{line}");
    }

    #[test]
    fn a_resumed_join_names_the_key_file_it_reuses() {
        let dir = tempfile::tempdir().unwrap();
        let file = DeviceKey::key_file_path(dir.path());
        std::fs::write(&file, b"key").unwrap();
        let (detail, line) = saved_key(dir.path(), true);
        assert_eq!(detail["key_store"], "file");
        assert_eq!(detail["key_file"], file.display().to_string());
        assert_eq!(detail["key_file_reason"], "existing_file");
        assert_eq!(
            line.unwrap(),
            format!(
                "  Device key   file: {}, because this home already had this key file.",
                file.display()
            )
        );
        let (detail, line) = saved_key(dir.path(), false);
        assert_eq!(detail["key_store"], "file");
        assert!(detail["key_file"].is_null(), "only Windows names the file");
        assert_eq!(line, None);
    }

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

    use std::fs;

    use fake_gateway::{
        Company, DEMO_MANIFEST, FakeGateway, Reply, Witness, not_found, serve_log, snapshot,
    };

    #[tokio::test]
    async fn join_retries_a_dropped_or_truncated_status_response() {
        for (first_status, first_body) in
            [(0, String::new()), (598, r#"{"state":"pending""#.into())]
        {
            let company = Company::new();
            let dir = tempfile::tempdir().unwrap();
            let home = enrolled_home(dir.path(), "", &company);
            let enrolment = home.enrolment().unwrap();
            let manifest = Manifest::parse(DEMO_MANIFEST.as_bytes()).unwrap();
            let gateway = FakeGateway::start(move |line, nth| match line {
                "POST /v1/nonce" => (200, json!({"nonce":format!("network-{nth}")}).to_string()),
                "POST /v1/device/status" if nth == 0 => (first_status, first_body.clone()),
                "POST /v1/device/status" => (200, r#"{"state":"revoked"}"#.into()),
                _ => not_found(),
            })
            .await;
            let mut enrolment = enrolment;
            put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);

            let waited = wait_for_approval(
                &http_client().unwrap(),
                &home,
                &enrolment,
                &manifest,
                Duration::from_millis(1),
                false,
            )
            .await
            .unwrap()
            .unwrap();

            assert_eq!(waited, ApprovalWait::Revoked);
            assert_eq!(
                gateway
                    .requests()
                    .iter()
                    .filter(|request| request.as_str() == "POST /v1/device/status")
                    .count(),
                2
            );
            assert!(
                !gateway
                    .requests()
                    .iter()
                    .any(|request| request == "POST /v1/log/mine")
            );
        }
    }

    #[tokio::test]
    async fn join_stops_on_a_complete_malformed_status_response() {
        let company = Company::new();
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home(dir.path(), "", &company);
        let mut enrolment = home.enrolment().unwrap();
        let manifest = Manifest::parse(DEMO_MANIFEST.as_bytes()).unwrap();
        let gateway = FakeGateway::start(|line, nth| match line {
            "POST /v1/nonce" => (200, json!({"nonce":format!("malformed-{nth}")}).to_string()),
            "POST /v1/device/status" => (200, "not json".into()),
            _ => not_found(),
        })
        .await;
        put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);

        let error = wait_for_approval(
            &http_client().unwrap(),
            &home,
            &enrolment,
            &manifest,
            Duration::from_millis(1),
            false,
        )
        .await
        .unwrap_err()
        .to_string();

        assert!(error.contains("expected ident"), "{error}");
        assert_eq!(
            gateway
                .requests()
                .iter()
                .filter(|request| request.as_str() == "POST /v1/device/status")
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn join_retries_a_transient_consistency_proof_fetch_failure() {
        let company = Company::new();
        let witness = Witness::new();
        let toml = witnessed_manifest(&witness);
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), "", &company, &toml);
        let (manifest, mut enrolment, entries, _, approved_checkpoint) =
            approval_fixture(&home, &company, &witness);
        let response = my_entries_response(&approved_checkpoint, &entries, 3);
        let gateway = FakeGateway::start(move |line, nth| match line {
            "POST /v1/nonce" => (200, json!({"nonce":format!("proof-{nth}")}).to_string()),
            "POST /v1/device/status" => (200, r#"{"state":"approved"}"#.into()),
            "POST /v1/log/mine" => (200, response.clone()),
            line if line.starts_with("GET /v1/log/proof/consistency?") && nth == 0 => {
                (503, "{}".into())
            }
            line => serve_log(&entries, line).unwrap_or_else(not_found),
        })
        .await;
        put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);

        let waited = wait_for_approval(
            &http_client().unwrap(),
            &home,
            &enrolment,
            &manifest,
            Duration::from_millis(1),
            false,
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(waited, ApprovalWait::Approved);
        assert_eq!(
            gateway
                .requests()
                .iter()
                .filter(|request| request.as_str() == "POST /v1/device/status")
                .count(),
            2
        );
        assert_eq!(
            gateway
                .requests()
                .iter()
                .filter(|request| request.starts_with("GET /v1/log/proof/consistency?"))
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn join_refuses_to_resume_an_enrolment_with_another_device_key() {
        let company = Company::new();
        let witness = Witness::new();
        let manifest = witnessed_manifest(&witness);
        let published = Company::published(&manifest, &company.key);
        let log = company.log.vkey();
        let mut checkpoint = Note::parse(&company.empty_checkpoint()).unwrap();
        witness.cosign(
            &mut checkpoint,
            u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap(),
        );
        let checkpoint = checkpoint.to_string();
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => (200, published.clone()),
            "GET /v1/log/key" => (200, format!("{log}\n")),
            "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
            _ => not_found(),
        })
        .await;
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), &gateway.url, &company, &manifest);
        DeviceKey::delete(dir.path()).unwrap();
        DeviceKey::load_or_create(dir.path(), true).unwrap();
        let invitation = Invitation::new(
            &gateway.url,
            &PublicKey::from(&company.key),
            &company.log,
            open_pact_core::InvitationCode::from_bytes([7; 32]),
        )
        .encode();

        let error = join(
            &home,
            &invitation,
            true,
            true,
            JoinOptions {
                insecure_dev: false,
                executable: &std::env::current_exe().unwrap(),
                no_wait: true,
                poll_interval: APPROVAL_POLL_INTERVAL,
            },
        )
        .await
        .unwrap_err()
        .to_string();

        assert!(error.contains("This home has an enrolment for a different device key."));
        assert!(error.contains("delete-device-key"));
        assert!(
            !gateway
                .requests()
                .iter()
                .any(|request| request == "POST /v1/enroll" || request == "POST /v1/device/status")
        );
    }

    #[tokio::test]
    async fn join_reenrols_after_the_saved_device_key_is_deleted() {
        let witness = Witness::new();
        let toml = witnessed_manifest(&witness);
        let company = Company::new();
        let published = Company::published(&toml, &company.key);
        let log = company.log.vkey();
        let mut checkpoint = company.sign(&Checkpoint {
            origin: company.log.origin().into(),
            size: 1,
            root: LogHash([3; 32]),
        });
        witness.cosign(
            &mut checkpoint,
            u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap(),
        );
        let checkpoint = checkpoint.to_string();
        let checkpoint_for_gateway = checkpoint.clone();
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => (200, published.clone()),
            "GET /v1/log/key" => (200, format!("{log}\n")),
            "GET /v1/log/checkpoint" => (200, checkpoint_for_gateway.clone()),
            "POST /v1/enroll" => (
                200,
                json!({"salt":"11".repeat(32),"state":"pending"}).to_string(),
            ),
            _ => not_found(),
        })
        .await;
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), &gateway.url, &company, &toml);
        home.write(LOG_CHECKPOINT, checkpoint.as_bytes()).unwrap();
        let original = home.enrolment().unwrap();
        let old_invitation = Invitation::new(
            &gateway.url,
            &PublicKey::from(&company.key),
            &company.log,
            open_pact_core::InvitationCode::from_bytes([7; 32]),
        )
        .encode();

        DeviceKey::delete(dir.path()).unwrap();
        DeviceKey::load_or_create(dir.path(), true).unwrap();
        let mismatch = join(
            &home,
            &old_invitation,
            true,
            true,
            JoinOptions {
                insecure_dev: false,
                executable: &std::env::current_exe().unwrap(),
                no_wait: true,
                poll_interval: APPROVAL_POLL_INTERVAL,
            },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(mismatch.contains("This home has an enrolment for a different device key."));
        assert!(gateway.posts().is_empty(), "mismatch must not enrol");

        DeviceKey::delete(dir.path()).unwrap();
        let new_invitation = Invitation::new(
            &gateway.url,
            &PublicKey::from(&company.key),
            &company.log,
            open_pact_core::InvitationCode::from_bytes([8; 32]),
        )
        .encode();
        let exit = join(
            &home,
            &new_invitation,
            true,
            true,
            JoinOptions {
                insecure_dev: false,
                executable: &std::env::current_exe().unwrap(),
                no_wait: true,
                poll_interval: APPROVAL_POLL_INTERVAL,
            },
        )
        .await
        .unwrap();

        assert_eq!(exit, ExitCode::SUCCESS);
        assert_eq!(gateway.posts(), vec!["POST /v1/enroll"]);
        let replacement = home.enrolment().unwrap();
        assert_ne!(replacement.device, original.device);
        assert!(dir.path().join("device-dev.pem").exists());
    }

    #[tokio::test]
    async fn check_reports_consistency_proof_url_and_json_error() {
        let company = Company::new();
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home(dir.path(), "", &company);
        let new = Checkpoint {
            origin: company.log.origin().into(),
            size: 2,
            root: LogHash([1; 32]),
        };
        let new_note = company.sign(&new).to_string();
        let old = Checkpoint {
            origin: company.log.origin().into(),
            size: 1,
            root: LogHash([2; 32]),
        };
        let gateway = FakeGateway::start(|line, _| {
            if line.starts_with("GET /v1/log/proof/consistency?") {
                (200, "not json".into())
            } else {
                not_found()
            }
        })
        .await;
        let error = verify_checkpoint(
            &http_client().unwrap(),
            &home,
            &gateway.url,
            &company.log,
            None,
            Some(&old),
            &new_note,
        )
        .await
        .unwrap()
        .unwrap_err()
        .alarm_text();

        assert!(error.contains(&format!(
            "GET {}/v1/log/proof/consistency?from=1&to=2",
            gateway.url
        )));
        assert!(
            error.contains("expected ident at line 1 column 2"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn join_waits_for_approval_and_verifies_its_log_entry() {
        let company = Company::new();
        let witness = Witness::new();
        let toml = witnessed_manifest(&witness);
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), "", &company, &toml);
        let (_manifest, mut enrolment, entries, before_approval, approved_checkpoint) =
            approval_fixture(&home, &company, &witness);
        let response = my_entries_response(&approved_checkpoint, &entries, 3);
        let entries_for_log = entries.clone();
        let published = Company::published(&toml, &company.key);
        let log_key = company.log.vkey();
        // The approved device's first two mine calls answer 503: the wait keeps polling.
        let gateway = FakeGateway::start_with(move |line, nth| match line {
            "POST /v1/log/mine" if nth < 2 => Reply::new(503, "{}").header("Retry-After", "1"),
            "POST /v1/log/mine" => Reply::new(200, response.clone()),
            "GET /v1/manifest" => Reply::new(200, published.clone()),
            "GET /v1/log/key" => Reply::new(200, format!("{log_key}\n")),
            "GET /v1/log/checkpoint" => Reply::new(
                200,
                if nth == 0 {
                    before_approval.clone()
                } else {
                    approved_checkpoint.clone()
                },
            ),
            "POST /v1/nonce" => {
                Reply::new(200, json!({"nonce":format!("approval-{nth}")}).to_string())
            }
            "POST /v1/device/status" => Reply::new(
                200,
                json!({"state": if nth == 0 { "pending" } else { "approved" }}).to_string(),
            ),
            _ => {
                let (status, body) = serve_log(&entries_for_log, line).unwrap_or_else(not_found);
                Reply::new(status, body)
            }
        })
        .await;
        put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);
        let invitation = Invitation::new(
            &gateway.url,
            &PublicKey::from(&company.key),
            &company.log,
            open_pact_core::InvitationCode::from_bytes([7; 32]),
        )
        .encode();

        let code = join(
            &home,
            &invitation,
            true,
            true,
            JoinOptions {
                insecure_dev: false,
                executable: &std::env::current_exe().unwrap(),
                no_wait: false,
                poll_interval: Duration::from_millis(1),
            },
        )
        .await
        .unwrap();

        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(approval_confirmation(), "This device is approved.");
        assert_eq!(
            approved_next_hint("open-pact-client", false),
            "Next: open-pact-client check\nThen, if the company allows automatic sending: open-pact-client schedule on"
        );
        let pending = approved_next_hint("open-pact-client", true);
        assert!(pending.contains("open-pact-client join"), "{pending}");
        assert!(!pending.contains("schedule on"), "{pending}");
        let requests = gateway.requests();
        assert!(!requests.iter().any(|request| request == "POST /v1/enroll"));
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.as_str() == "POST /v1/device/status")
                .count(),
            3,
            "the wait polls the status again after the second mine 503"
        );
        let second_status = requests
            .iter()
            .enumerate()
            .filter(|(_, request)| request.as_str() == "POST /v1/device/status")
            .nth(1)
            .unwrap()
            .0;
        let log_read = requests
            .iter()
            .position(|request| request == "POST /v1/log/mine")
            .unwrap();
        assert!(
            second_status < log_read,
            "approval status precedes private log read"
        );
        let mines = gateway.bodies("POST /v1/log/mine");
        assert_eq!(mines.len(), 3, "two 503 answers, then the proof");
        let nonces: std::collections::BTreeSet<String> = mines
            .iter()
            .map(|body| {
                serde_json::from_str::<serde_json::Value>(body).unwrap()["nonce"]
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect();
        assert_eq!(nonces.len(), 3, "every mine call signs a fresh nonce");
        assert!(
            !requests.iter().any(|request| request == "POST /v1/claim"),
            "a non-terminal join stops before finish and check"
        );
        let resumed = resume_join(
            &home,
            false,
            &std::env::current_exe().unwrap(),
            false,
            Duration::from_millis(1),
        )
        .await
        .unwrap();
        assert_eq!(resumed, ExitCode::SUCCESS);
        let resumed_requests = gateway.requests();
        assert!(
            !resumed_requests
                .iter()
                .any(|request| request == "POST /v1/enroll")
        );
        assert!(
            !resumed_requests
                .iter()
                .any(|request| request == "POST /v1/claim")
        );
    }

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

    #[tokio::test]
    async fn join_waits_until_the_approval_entry_reaches_the_signed_checkpoint() {
        let company = Company::new();
        let witness = Witness::new();
        let toml = witnessed_manifest(&witness);
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), "", &company, &toml);
        let (manifest, mut enrolment, entries, before_approval, approved_checkpoint) =
            approval_fixture(&home, &company, &witness);
        let lagging_response = my_entries_response(&before_approval, &entries, 2);
        let approved_response = my_entries_response(&approved_checkpoint, &entries, 3);
        let entries_for_log = entries.clone();
        let gateway = FakeGateway::start(move |line, nth| match line {
            "POST /v1/nonce" => (200, json!({"nonce":format!("lag-{nth}")}).to_string()),
            "POST /v1/device/status" => (200, r#"{"state":"approved"}"#.into()),
            "POST /v1/log/mine" if nth == 0 => (200, lagging_response.clone()),
            "POST /v1/log/mine" => (200, approved_response.clone()),
            _ => serve_log(&entries_for_log, line).unwrap_or_else(not_found),
        })
        .await;
        put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);

        let waited = wait_for_approval(
            &http_client().unwrap(),
            &home,
            &enrolment,
            &manifest,
            Duration::from_millis(1),
            false,
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(waited, ApprovalWait::Approved);
        assert_eq!(
            gateway
                .requests()
                .iter()
                .filter(|request| request.as_str() == "POST /v1/log/mine")
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn join_stops_when_it_revokes_a_waiting_device() {
        let company = Company::new();
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home(dir.path(), "", &company);
        let manifest = Manifest::parse(DEMO_MANIFEST.as_bytes()).unwrap();
        let mut enrolment = home.enrolment().unwrap();
        let gateway = FakeGateway::start(|line, nth| match line {
            "POST /v1/nonce" => (200, json!({"nonce":format!("revoked-{nth}")}).to_string()),
            "POST /v1/device/status" => (
                200,
                json!({"state": if nth == 0 { "pending" } else { "revoked" }}).to_string(),
            ),
            _ => not_found(),
        })
        .await;
        put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);

        let waited = wait_for_approval(
            &http_client().unwrap(),
            &home,
            &enrolment,
            &manifest,
            Duration::from_millis(1),
            false,
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(waited, ApprovalWait::Revoked);
        assert_eq!(
            approval_exit(waited, "open-pact-client", false),
            ExitCode::FAILURE
        );
        assert!(
            !gateway
                .requests()
                .iter()
                .any(|request| request == "POST /v1/log/mine")
        );
    }

    #[tokio::test]
    async fn join_no_wait_does_not_poll_status() {
        let company = Company::new();
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home(dir.path(), "", &company);
        let mut enrolment = home.enrolment().unwrap();
        let manifest = Manifest::parse(DEMO_MANIFEST.as_bytes()).unwrap();
        let gateway = FakeGateway::start(|_, _| not_found()).await;
        put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);

        let code = wait_after_join(
            &http_client().unwrap(),
            &home,
            &enrolment,
            &manifest,
            JoinOptions {
                insecure_dev: true,
                executable: &std::env::current_exe().unwrap(),
                no_wait: true,
                poll_interval: APPROVAL_POLL_INTERVAL,
            },
            false,
        )
        .await
        .unwrap();

        assert_eq!(code, ExitCode::SUCCESS);
        assert!(gateway.posts().is_empty());
    }

    #[tokio::test]
    async fn join_pins_the_manifest_response_it_shows_and_signs() {
        let company = Company::new();
        let attacker = dev_key::generate();
        let forged = DEMO_MANIFEST.replace(
            r#"data_controller = "Company Ltd., dpo@company.example""#,
            r#"data_controller = "Someone else""#,
        );
        assert_ne!(forged, DEMO_MANIFEST);
        let real = Company::published(DEMO_MANIFEST, &company.key);
        let (log, checkpoint) = (company.log.vkey(), company.empty_checkpoint());
        let gateway = FakeGateway::start(move |line, nth| match line {
            "GET /v1/manifest" if nth == 0 => (200, Company::published(&forged, &attacker)),
            "GET /v1/manifest" => (200, real.clone()),
            "GET /v1/log/key" => (200, format!("{log}\n")),
            "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
            _ => not_found(),
        })
        .await;
        let invitation = Invitation::new(
            &gateway.url,
            &PublicKey::from(&company.key),
            &company.log,
            open_pact_core::InvitationCode::from_bytes([7; 32]),
        )
        .encode();
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());

        let joined = join(
            &home,
            &invitation,
            true,
            true,
            JoinOptions {
                insecure_dev: false,
                executable: &std::env::current_exe().unwrap(),
                no_wait: true,
                poll_interval: APPROVAL_POLL_INTERVAL,
            },
        )
        .await;

        assert_eq!(gateway.posts(), Vec::<String>::new(), "no enrolment sent");
        assert!(!home.file(COMPANY_KEY).exists(), "nothing pinned");
        let error = format!("{:#}", joined.expect_err("join must fail"));
        assert!(error.contains("company key differs"), "{error}");
    }

    async fn join_with_manifest(toml: String) -> (FakeGateway, anyhow::Result<ExitCode>) {
        let company = Company::new();
        let published = Company::published(&toml, &company.key);
        let (log, checkpoint) = (company.log.vkey(), company.empty_checkpoint());
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => (200, published.clone()),
            "GET /v1/log/key" => (200, format!("{log}\n")),
            "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
            _ => not_found(),
        })
        .await;
        let invitation = Invitation::new(
            &gateway.url,
            &PublicKey::from(&company.key),
            &company.log,
            open_pact_core::InvitationCode::from_bytes([7; 32]),
        )
        .encode();
        let dir = tempfile::tempdir().unwrap();
        let joined = join(
            &Home(dir.path().to_path_buf()),
            &invitation,
            true,
            true,
            JoinOptions {
                insecure_dev: false,
                executable: &std::env::current_exe().unwrap(),
                no_wait: true,
                poll_interval: APPROVAL_POLL_INTERVAL,
            },
        )
        .await;
        (gateway, joined)
    }

    #[tokio::test]
    async fn join_refuses_a_builtin_this_client_does_not_implement() {
        for (from, to) in [
            (
                r#"check = "builtin:disk_encryption@1""#,
                r#"check = "builtin:nonexistent@999""#,
            ),
            (
                r#"check = "builtin:disk_encryption@1""#,
                r#"check = "builtin:disk_encryption@2""#,
            ),
            (r#"id = "firewall""#, r#"id = "installed_apps""#),
        ] {
            assert!(DEMO_MANIFEST.contains(from));
            let (gateway, joined) = join_with_manifest(DEMO_MANIFEST.replace(from, to)).await;
            assert_eq!(
                gateway.posts(),
                Vec::<String>::new(),
                "{to}: nothing signed or sent"
            );
            let error = format!("{:#}", joined.expect_err(to));
            assert!(error.contains("does not implement"), "{error}");
        }
    }

    #[tokio::test]
    async fn join_preview_describes_the_manifest_and_writes_and_sends_nothing() {
        let company = Company::new();
        let toml = DEMO_MANIFEST.to_string();
        let manifest = Manifest::parse(toml.as_bytes()).unwrap();
        let (gateway, invitation) = preview_gateway(&company, &toml).await;
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        let before = snapshot(dir.path());
        let (capture, json) = json_capture();

        let code = join_preview_json(
            &home,
            &invitation.encode(),
            false,
            &PreviewChoices::default(),
            json,
        )
        .await;

        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(snapshot(dir.path()), before, "no file written");
        assert!(gateway.posts().is_empty(), "{:?}", gateway.posts());
        let preview: Value = serde_json::from_str(&capture.text()).expect("one JSON document");
        assert_eq!(preview["company"]["name"], manifest.body().issuer.as_str());
        assert_eq!(preview["company"]["key_fingerprint"], company.fingerprint());
        assert_eq!(preview["company"]["matches_invitation"], true);
        assert_eq!(preview["gateway"], gateway.url);
        assert_eq!(preview["manifest_hash"], manifest.hash().as_str());
        let controls = preview["controls"].as_array().unwrap();
        assert_eq!(controls.len(), manifest.body().controls.len());
        assert!(
            controls
                .iter()
                .all(|control| control["requirement"].is_string())
        );
        assert_eq!(
            preview["disclosed_metadata"].as_array().unwrap().len(),
            manifest.body().disclosed_metadata.len()
        );
        assert_eq!(
            preview["schedule"],
            serde_json::to_value(&manifest.body().schedule).unwrap()
        );
        assert_eq!(preview["schedule"]["mode"], "vpn");
        let plan: Vec<&str> = preview["plan"]
            .as_array()
            .unwrap()
            .iter()
            .map(|action| action["action"].as_str().unwrap())
            .collect();
        assert_eq!(
            plan,
            [
                "sign_manifest",
                "create_device_key",
                "enrol",
                "turn_on_job",
                "first_claim"
            ],
            "the preview lists what signing does"
        );
        assert_eq!(preview["plan"][2]["gateway"], gateway.url);
    }

    /// The questions that join asks before the list when the process runs as root, as the
    /// container scenarios do: "Continue as root anyway?".
    fn root_questions() -> usize {
        #[cfg(unix)]
        if unsafe { libc::geteuid() } == 0 {
            return 1;
        }
        0
    }

    fn join_options(executable: &Path) -> JoinOptions<'_> {
        JoinOptions {
            insecure_dev: false,
            executable,
            no_wait: true,
            poll_interval: APPROVAL_POLL_INTERVAL,
        }
    }

    #[tokio::test]
    async fn join_asks_once_and_sends_nothing_on_no() {
        let (gateway, invitation) = witnessed_join_fixture().await;
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().join("client"));
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let executable = std::env::current_exe().unwrap();

        // As root, the first question is "Continue as root anyway?": yes, so that the no is for
        // the list.
        let answers = if root_questions() == 1 {
            vec!["y\n", "n\n"]
        } else {
            vec!["n\n"]
        };
        let code = host::with_host(
            answering_host(answers, &asked),
            join(&home, &invitation, false, true, join_options(&executable)),
        )
        .await
        .unwrap();

        assert_eq!(code, ExitCode::FAILURE);
        assert_eq!(
            asked.load(std::sync::atomic::Ordering::SeqCst),
            1 + root_questions()
        );
        assert_eq!(gateway.posts(), Vec::<String>::new(), "nothing was sent");
        for name in [
            "enrolment.json",
            "device.json",
            "owner-dev.pem",
            "device-dev.pem",
        ] {
            assert!(!home.file(name).exists(), "{name} was not written");
        }
        assert!(
            schedule::installed_jobs(&home, &executable)
                .unwrap()
                .user
                .is_none()
        );
    }

    #[tokio::test]
    async fn join_asks_once_for_the_whole_list_and_turns_nothing_on_before_approval() {
        let (gateway, invitation) = witnessed_join_fixture().await;
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().join("client"));
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let executable = std::env::current_exe().unwrap();

        let code = host::with_host(
            counting_host("y\n", &asked),
            join(&home, &invitation, false, true, join_options(&executable)),
        )
        .await
        .unwrap();

        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(
            asked.load(std::sync::atomic::Ordering::SeqCst),
            1 + root_questions(),
            "one question for the list"
        );
        assert_eq!(
            gateway.posts(),
            ["POST /v1/enroll"],
            "only the enrolment went out"
        );
        assert!(home.file("enrolment.json").exists());
        let saved = DeviceConfig::load(&home).unwrap();
        assert!(
            !saved.auto_send && !saved.setup_answered,
            "no choice is applied before IT approves"
        );
        let approval = saved
            .join_approval
            .expect("the approved list is kept for the resume");
        assert!(
            approval.auto_send,
            "the owner approved the job: it is on by default"
        );
        assert!(
            schedule::installed_jobs(&home, &executable)
                .unwrap()
                .user
                .is_none(),
            "no job before the signature and the approval"
        );
    }

    #[tokio::test]
    async fn a_resumed_join_does_what_was_approved_and_not_what_its_own_flags_say() {
        let fixture = claim_fixture_replying(
            None,
            |signed| signed.to_string(),
            grown_checkpoint,
            valid_pair,
            None,
            None,
        )
        .await;
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        // The owner approved no automatic sending and one folder. The run that resumes says the
        // opposite on its command line.
        save_approval(&fixture.home, false);
        let flags = json_out::Answers {
            auto_send: true,
            ..json_out::Answers::default()
        };

        let code = JOIN_ANSWERS
            .scope(
                flags,
                host::with_host(
                    counting_host("", &asked),
                    after_approval(
                        &fixture.home,
                        false,
                        &std::env::current_exe().unwrap(),
                        true,
                    ),
                ),
            )
            .await
            .unwrap();

        assert_eq!(code, ExitCode::SUCCESS);
        let saved = DeviceConfig::load(&fixture.home).unwrap();
        assert!(!saved.auto_send, "no job that the owner did not approve");
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn an_old_record_in_json_mode_stops_with_the_remaining_steps_and_changes_nothing() {
        let fixture = claim_fixture_replying(
            None,
            |signed| signed.to_string(),
            grown_checkpoint,
            valid_pair,
            None,
            None,
        )
        .await;
        let (capture, json) = json_capture();
        let error = json_out::scope(json, async {
            let error = setup_device(&fixture.home, false, &std::env::current_exe().unwrap())
                .await
                .unwrap_err();
            let _ = json_out::failed_error(&error);
            error
        })
        .await;

        let needed = error.downcast_ref::<ApprovalNeeded>().expect("typed error");
        assert!(!needed.steps.is_empty(), "the steps are listed");
        let lines = capture.lines();
        assert_eq!(
            lines.last().unwrap()["code"],
            APPROVAL_NEEDED_CODE,
            "{lines:?}"
        );
        let saved = DeviceConfig::load(&fixture.home).unwrap();
        assert!(
            !saved.setup_answered && !saved.auto_send,
            "nothing was done"
        );
        assert!(
            !fixture
                .gateway
                .posts()
                .contains(&"POST /v1/claim".to_string()),
            "no claim"
        );
    }

    #[tokio::test]
    async fn an_old_record_in_json_mode_goes_on_when_the_caller_approved_the_list() {
        let fixture = claim_fixture_replying(
            None,
            |signed| signed.to_string(),
            grown_checkpoint,
            valid_pair,
            None,
            None,
        )
        .await;
        let answers = json_out::Answers {
            auto_send: false,
            approved: json_out::Approval::Flags,
            ..json_out::Answers::default()
        };

        let code = json_out::scope(
            json_out::Json::observed(answers, |_| {}),
            setup_device(&fixture.home, false, &std::env::current_exe().unwrap()),
        )
        .await
        .unwrap();

        assert_eq!(code, ExitCode::SUCCESS);
        assert!(DeviceConfig::load(&fixture.home).unwrap().setup_answered);
    }

    #[tokio::test]
    async fn the_approved_list_is_saved_before_the_enrolment_so_a_crash_cannot_lose_it() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().join("client"));
        std::fs::create_dir_all(&home.0).unwrap();
        let enrolment = Enrolment {
            gateway: "https://gateway.example".into(),
            manifest: open_pact_core::ManifestHash::of(b"manifest"),
            device: Pseudonym::of(
                &DeviceKey::load_or_create(&home.0, true)
                    .unwrap()
                    .public_key(),
            ),
            salt: "salt".into(),
            log_entries: None,
            last_status: None,
        };
        // The enrolment file cannot be written: a folder holds its name. The process ends there.
        std::fs::create_dir(home.file("enrolment.json")).unwrap();
        let approval = device_config::JoinApproval {
            manifest: None,
            auto_send: false,
            run_as: device_config::RunAs::User,
            stops_job: None,

            _legacy_folders: Default::default(),
        };

        let outcome = keep_enrolment(&home, approval, false, &enrolment).await;

        assert!(outcome.is_err(), "the write of the enrolment failed");
    }

    #[tokio::test]
    async fn an_old_record_without_an_approved_list_asks_once_before_it_does_step_5() {
        let fixture = claim_fixture_replying(
            None,
            |signed| signed.to_string(),
            grown_checkpoint,
            valid_pair,
            None,
            None,
        )
        .await;
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let flags = json_out::Answers {
            auto_send: false,
            ..json_out::Answers::default()
        };

        let code = JOIN_ANSWERS
            .scope(
                flags,
                host::with_host(
                    counting_host("n\n", &asked),
                    after_approval(
                        &fixture.home,
                        false,
                        &std::env::current_exe().unwrap(),
                        true,
                    ),
                ),
            )
            .await
            .unwrap();

        assert_eq!(code, ExitCode::FAILURE);
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(
            !DeviceConfig::load(&fixture.home).unwrap().setup_answered,
            "nothing was done on a no"
        );
        assert!(
            !fixture
                .gateway
                .posts()
                .contains(&"POST /v1/claim".to_string()),
            "no claim on a no"
        );
    }

    #[tokio::test]
    async fn the_join_refuses_to_sign_a_manifest_that_changed_after_the_owner_read_it() {
        let (gateway, invitation) = witnessed_join_fixture().await;
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().join("client"));
        let executable = std::env::current_exe().unwrap();
        let answers = json_out::Answers {
            auto_send: true,
            manifest: Some(ManifestHash::of(b"the manifest that the owner read\n")),
            ..json_out::Answers::default()
        };

        let error = json_out::scope(
            json_out::Json::observed(answers, |_| {}),
            host::with_host(
                Host::closed(),
                join(&home, &invitation, true, true, join_options(&executable)),
            ),
        )
        .await
        .unwrap_err();

        assert!(
            format!("{error:#}").contains("changed the manifest after you read it"),
            "{error:#}"
        );
        assert!(
            error.is::<ManifestChanged>(),
            "an app maps the refusal to a new review"
        );
        assert!(gateway.posts().is_empty(), "nothing was sent");
        assert!(!home.file("enrolment.json").exists());
        assert!(!home.file("owner-dev.pem").exists(), "nothing was signed");
    }

    #[cfg(unix)]
    #[test]
    fn a_join_that_stops_before_the_approval_lists_the_rest_as_a_later_run() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().join("client"));
        let manifest = Manifest::parse(demo_manifest().as_bytes()).unwrap();
        let current = DeviceConfig::default();
        let mut inputs = plan_inputs(&home, &manifest, &current, Os::Linux);
        inputs.waits = false;
        inputs.finishes = false;
        let plan = join_plan(&inputs).unwrap();
        assert_eq!(
            action_names(&plan),
            [
                "\"sign_manifest\"",
                "\"create_device_key\"",
                "\"enrol\"",
                "\"deferred\""
            ]
        );
        let lines: Vec<String> = plan.iter().map(ToString::to_string).collect();
        assert!(
            lines[2].contains("does not wait for IT to approve it"),
            "{}",
            lines[2]
        );
        assert!(
            lines[3].contains("After IT approves the device, run"),
            "{}",
            lines[3]
        );
        assert!(lines[3].contains("send the first claim"), "{}", lines[3]);
        // A run that waits for IT but has no terminal to ask on also leaves the rest for later.
        inputs.waits = true;
        let plan = join_plan(&inputs).unwrap();
        assert!(plan[2].to_string().contains("wait until IT approves it"));
        assert!(matches!(plan[3], JoinAction::Deferred { .. }));
    }

    #[tokio::test]
    async fn the_preview_lists_what_the_flags_it_gets_would_do() {
        let company = Company::new();
        let toml = DEMO_MANIFEST.to_string();
        let (_gateway, invitation) = preview_gateway(&company, &toml).await;
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        let (capture, json) = json_capture();

        let code = join_preview_json(
            &home,
            &invitation.encode(),
            false,
            &PreviewChoices {
                software_key: true,
                auto_send: false,
                no_wait: true,
                unattended: false,
            },
            json,
        )
        .await;

        assert_eq!(code, ExitCode::SUCCESS);
        let preview: Value = serde_json::from_str(&capture.text()).unwrap();
        let names: Vec<&str> = preview["plan"]
            .as_array()
            .unwrap()
            .iter()
            .map(|action| action["action"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            ["sign_manifest", "create_device_key", "enrol", "deferred"]
        );
        assert_eq!(preview["plan"][1]["store"], "file");
        assert_eq!(preview["plan"][2]["waits"], false);
        let later = preview["plan"][3]["actions"].as_array().unwrap();
        assert!(!later.iter().any(|action| action["action"] == "turn_on_job"));
    }

    #[tokio::test]
    async fn join_preview_names_a_gateway_that_is_not_the_one_in_the_invitation() {
        let company = Company::new();
        let (gateway, invitation) = preview_gateway(&company, DEMO_MANIFEST).await;
        let other = Company::new();
        let wrong = Invitation::new(
            &gateway.url,
            &PublicKey::from(&other.key),
            &company.log,
            open_pact_core::InvitationCode::from_bytes([7; 32]),
        );
        assert_ne!(wrong.company, invitation.company);
        let dir = tempfile::tempdir().unwrap();
        let (capture, json) = json_capture();

        let code = join_preview_json(
            &Home(dir.path().to_path_buf()),
            &wrong.encode(),
            false,
            &PreviewChoices::default(),
            json,
        )
        .await;

        assert_eq!(code, ExitCode::FAILURE);
        let preview: Value = serde_json::from_str(&capture.text()).unwrap();
        assert_eq!(preview["company"]["matches_invitation"], false);
        assert!(gateway.posts().is_empty());
        assert!(snapshot(dir.path()).is_empty());
    }

    #[tokio::test]
    async fn join_preview_reports_a_bad_invitation_as_an_error_document() {
        let dir = tempfile::tempdir().unwrap();
        let (capture, json) = json_capture();

        let code = join_preview_json(
            &Home(dir.path().to_path_buf()),
            "not an invitation",
            false,
            &PreviewChoices::default(),
            json,
        )
        .await;

        assert_eq!(code, ExitCode::FAILURE);
        let report: Value = serde_json::from_str(&capture.text()).unwrap();
        assert!(
            report["error"].as_str().unwrap().contains("opi1:"),
            "{report}"
        );
    }

    #[tokio::test]
    async fn join_json_prints_the_wizard_events_until_it_waits_for_it() {
        let (gateway, invitation) = witnessed_join_fixture().await;
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        let (capture, json) = json_capture();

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
            json,
        )
        .await;

        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(gateway.posts(), vec!["POST /v1/enroll"]);
        let lines = capture.lines();
        let steps: Vec<(u64, &str)> = lines
            .iter()
            .filter_map(|line| Some((line["step"].as_u64()?, line["state"].as_str()?)))
            .collect();
        assert_eq!(
            steps,
            [
                (1, "started"),
                (1, "done"),
                (2, "started"),
                (2, "done"),
                (3, "started"),
                (3, "done"),
                (4, "started"),
                (4, "waiting"),
            ],
            "{lines:?}"
        );
        assert_eq!(lines[0]["title"], "Check the invitation");
        assert_eq!(lines[1]["detail"]["gateway"], gateway.url);
        let waiting = &lines[lines.len() - 2];
        let code = waiting["detail"]["device_code"].as_str().unwrap();
        assert_eq!(code.len(), 12);
        assert!(code.bytes().all(|byte| byte.is_ascii_hexdigit()));
        let enrolment = home.enrolment().unwrap();
        assert_eq!(code, device_code(&enrolment.device));
        let last = lines.last().unwrap();
        assert_eq!(last["result"], "enrolled");
        assert_eq!(last["device"], enrolment.device.as_str());
        assert_eq!(last["manifest_hash"], enrolment.manifest.as_str());
    }

    #[test]
    fn a_refused_invitation_reads_as_one_plain_sentence_whatever_the_cause() {
        use reqwest::StatusCode;
        let refused = json!({"status":"denied","reasons":["invalid or used invitation"]});
        assert!(invitation_refused(StatusCode::FORBIDDEN, &refused));
        assert!(!invitation_refused(StatusCode::BAD_REQUEST, &refused));
        assert!(!invitation_refused(
            StatusCode::FORBIDDEN,
            &json!({"status":"denied","reasons":["manifest not accepted"]})
        ));
        assert!(!invitation_refused(
            StatusCode::FORBIDDEN,
            &json!({"status":"denied"})
        ));
        assert!(!INVITATION_REFUSED.contains('{'));
        assert!(INVITATION_REFUSED.contains("join page"));
    }

    #[tokio::test]
    async fn join_json_reports_a_refused_enrolment_as_an_error_line() {
        let witness = Witness::new();
        let toml = witnessed_manifest(&witness);
        let company = Company::new();
        let published = Company::published(&toml, &company.key);
        let log = company.log.vkey();
        let mut checkpoint = company.sign(&Checkpoint {
            origin: company.log.origin().into(),
            size: 1,
            root: LogHash([3; 32]),
        });
        witness.cosign(
            &mut checkpoint,
            u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap(),
        );
        let checkpoint = checkpoint.to_string();
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => (200, published.clone()),
            "GET /v1/log/key" => (200, format!("{log}\n")),
            "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
            "POST /v1/enroll" => (403, json!({"status":"denied"}).to_string()),
            _ => not_found(),
        })
        .await;
        let invitation = Invitation::new(
            &gateway.url,
            &PublicKey::from(&company.key),
            &company.log,
            open_pact_core::InvitationCode::from_bytes([7; 32]),
        )
        .encode();
        let dir = tempfile::tempdir().unwrap();
        let (capture, json) = json_capture();

        let code = join_json(
            &Home(dir.path().to_path_buf()),
            Some(&invitation),
            true,
            JoinOptions {
                insecure_dev: false,
                executable: &std::env::current_exe().unwrap(),
                no_wait: false,
                poll_interval: Duration::from_millis(1),
            },
            json,
        )
        .await;

        assert_eq!(code, ExitCode::FAILURE);
        let lines = capture.lines();
        let last = lines.last().unwrap();
        assert!(
            last["error"]
                .as_str()
                .unwrap()
                .contains("Enrolment refused"),
            "{lines:?}"
        );
        assert!(lines.iter().all(|line| line.get("result").is_none()));
    }

    /// A join with a software key that the gateway refuses with `body`. Gives the home folder.
    async fn refused_join(body: Value) -> tempfile::TempDir {
        refused_join_with(403, body.to_string()).await.0
    }

    /// As `refused_join`, with the raw body of the refusal, and the JSON lines the join wrote.
    async fn refused_join_with(
        status: u16,
        body: String,
    ) -> (tempfile::TempDir, json_out::testing::Capture) {
        let witness = Witness::new();
        let toml = witnessed_manifest(&witness);
        let company = Company::new();
        let published = Company::published(&toml, &company.key);
        let log = company.log.vkey();
        let mut checkpoint = company.sign(&Checkpoint {
            origin: company.log.origin().into(),
            size: 1,
            root: LogHash([3; 32]),
        });
        witness.cosign(
            &mut checkpoint,
            u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap(),
        );
        let checkpoint = checkpoint.to_string();
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => (200, published.clone()),
            "GET /v1/log/key" => (200, format!("{log}\n")),
            "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
            "POST /v1/enroll" => (status, body.clone()),
            _ => not_found(),
        })
        .await;
        let invitation = Invitation::new(
            &gateway.url,
            &PublicKey::from(&company.key),
            &company.log,
            open_pact_core::InvitationCode::from_bytes([7; 32]),
        )
        .encode();
        let dir = tempfile::tempdir().unwrap();
        let (capture, json) = json_capture();
        let code = join_json(
            &Home(dir.path().to_path_buf()),
            Some(&invitation),
            true,
            JoinOptions {
                insecure_dev: false,
                executable: &std::env::current_exe().unwrap(),
                no_wait: false,
                poll_interval: Duration::from_millis(1),
            },
            json,
        )
        .await;
        assert_eq!(code, ExitCode::FAILURE);
        (dir, capture)
    }

    #[tokio::test]
    async fn a_refusal_without_json_still_says_that_the_keys_stay() {
        let (dir, capture) = refused_join_with(403, "Forbidden".into()).await;

        assert!(dir.path().join("owner-dev.pem").exists());
        assert!(dir.path().join("device-dev.pem").exists());
        let lines = capture.lines();
        let error = lines.last().unwrap()["error"].as_str().unwrap().to_string();
        assert!(
            error.contains("Enrolment refused")
                && error.contains("Forbidden")
                && error.contains("Nothing was registered")
                && error.contains("the next join uses them"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn a_refusal_whose_body_breaks_off_still_says_that_the_keys_stay() {
        // 599: the gateway sends 403 and a length of 100, then closes after 9 bytes.
        let (dir, capture) = refused_join_with(599, "Forbidden".into()).await;

        assert!(dir.path().join("owner-dev.pem").exists());
        assert!(dir.path().join("device-dev.pem").exists());
        let lines = capture.lines();
        let error = lines.last().unwrap()["error"].as_str().unwrap().to_string();
        assert!(
            error.contains("Enrolment refused")
                && error.contains("403")
                && error.contains("the next join uses them"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn a_refused_join_keeps_the_keys_for_the_next_join() {
        let dir = refused_join(json!({"status":"denied","reasons":["invalid invitation"]})).await;

        assert!(dir.path().join("owner-dev.pem").exists());
        assert!(dir.path().join("device-dev.pem").exists());
        let line = keys_stay_line(dir.path());
        assert!(
            line.contains("Nothing was registered") && line.contains("the next join uses them"),
            "{line}"
        );
    }

    #[tokio::test]
    async fn a_join_for_a_revoked_device_deletes_the_device_key_and_keeps_the_owner_key() {
        let dir = refused_join(json!({"status":"denied","reasons":["device revoked"]})).await;

        assert!(
            !dir.path().join("device-dev.pem").exists(),
            "the revoked key is useless"
        );
        assert!(dir.path().join("owner-dev.pem").exists());
    }

    #[test]
    fn only_the_reason_device_revoked_counts_as_a_revoked_refusal() {
        assert!(refused_as_revoked(&json!({"reasons":["device revoked"]})));
        assert!(!refused_as_revoked(
            &json!({"reasons":["invalid invitation"]})
        ));
        assert!(!refused_as_revoked(&json!({"status":"denied"})));
    }

    /// Runs `join --json` on a refused invitation and gives every line it printed.
    async fn refused_join_lines() -> Vec<serde_json::Value> {
        let witness = Witness::new();
        let toml = witnessed_manifest(&witness);
        let company = Company::new();
        let published = Company::published(&toml, &company.key);
        let log = company.log.vkey();
        let mut checkpoint = company.sign(&Checkpoint {
            origin: company.log.origin().into(),
            size: 1,
            root: LogHash([3; 32]),
        });
        witness.cosign(
            &mut checkpoint,
            u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap(),
        );
        let checkpoint = checkpoint.to_string();
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => (200, published.clone()),
            "GET /v1/log/key" => (200, format!("{log}\n")),
            "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
            "POST /v1/enroll" => (
                403,
                json!({"status":"denied","reasons":["invalid or used invitation"]}).to_string(),
            ),
            _ => not_found(),
        })
        .await;
        let invitation = Invitation::new(
            &gateway.url,
            &PublicKey::from(&company.key),
            &company.log,
            open_pact_core::InvitationCode::from_bytes([7; 32]),
        )
        .encode();
        let dir = tempfile::tempdir().unwrap();
        let (capture, json) = json_capture();

        let code = join_json(
            &Home(dir.path().to_path_buf()),
            Some(&invitation),
            true,
            JoinOptions {
                insecure_dev: false,
                executable: &std::env::current_exe().unwrap(),
                no_wait: false,
                poll_interval: Duration::from_millis(1),
            },
            json,
        )
        .await;

        assert_eq!(code, ExitCode::FAILURE);
        capture.lines()
    }

    #[tokio::test]
    async fn join_json_shows_the_advice_for_a_refused_invitation_and_keeps_the_raw_answer_for_it() {
        let lines = refused_join_lines().await;
        let last = lines.last().unwrap();
        // The app shows the last line of the run: the advice, not the raw gateway answer.
        assert!(
            last["error"]
                .as_str()
                .unwrap()
                .starts_with(INVITATION_REFUSED),
            "{lines:?}"
        );
        assert!(lines.iter().all(|line| line.get("result").is_none()));
    }

    #[tokio::test]
    async fn a_refused_invitation_in_json_keeps_the_retained_keys_note() {
        let lines = refused_join_lines().await;
        let error = lines.last().unwrap()["error"].as_str().unwrap().to_owned();
        // The note tells the owner that the keys stay on disk and how to remove them.
        assert!(error.contains("Nothing was registered"), "{lines:?}");
        assert!(error.contains("uninstall"), "{lines:?}");
    }

    #[tokio::test]
    async fn session_join_gives_the_raw_refusal_to_it_and_the_advice_as_the_cause() {
        let witness = Witness::new();
        let toml = witnessed_manifest(&witness);
        let company = Company::new();
        let published = Company::published(&toml, &company.key);
        let log = company.log.vkey();
        let mut checkpoint = company.sign(&Checkpoint {
            origin: company.log.origin().into(),
            size: 1,
            root: LogHash([3; 32]),
        });
        witness.cosign(
            &mut checkpoint,
            u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap(),
        );
        let checkpoint = checkpoint.to_string();
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => (200, published.clone()),
            "GET /v1/log/key" => (200, format!("{log}\n")),
            "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
            "POST /v1/enroll" => (
                403,
                json!({"status":"denied","reasons":["invalid or used invitation"]}).to_string(),
            ),
            _ => not_found(),
        })
        .await;
        let invitation = Invitation::new(
            &gateway.url,
            &PublicKey::from(&company.key),
            &company.log,
            open_pact_core::InvitationCode::from_bytes([7; 32]),
        )
        .encode();
        let dir = tempfile::tempdir().unwrap();
        let session = crate::Session::open(
            Some(dir.path().to_path_buf()),
            std::env::current_exe().unwrap(),
        )
        .unwrap();
        let choices = crate::JoinChoices {
            software_key: true,
            no_wait: false,
            auto_send: false,
            manifest_hash: None,
            approved: None,
            key_store: None,
            key_reuse: false,
        };

        let error = session
            .join(&invitation, choices, std::future::pending(), |_| {})
            .await
            .unwrap_err();

        let failure = failure_of(&error);
        assert_eq!(failure.cause, INVITATION_REFUSED);
        // IT gets the raw answer of the gateway, and the owner never sees it in the cause.
        assert!(
            failure.scripts.iter().any(|script| {
                script.contains("Gateway answer (403 Forbidden)")
                    && script.contains("invalid or used invitation")
            }),
            "{failure:?}"
        );
    }

    #[tokio::test]
    async fn a_refusal_for_lack_of_elevation_is_an_error_line_with_a_fixed_code() {
        let (capture, json) = json_capture();
        let code = json_out::scope(json, async {
            json_out::failed_error(&anyhow::Error::new(NeedsElevation))
        })
        .await;

        assert_eq!(code, ExitCode::FAILURE);
        let lines = capture.lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0]["code"], NEEDS_ELEVATION_CODE);
        assert_eq!(lines[0]["code"], "needs_elevation");
        assert!(
            lines[0]["error"]
                .as_str()
                .unwrap()
                .contains("Run as administrator"),
            "{lines:?}"
        );

        let (capture, json) = json_capture();
        let other = json_out::scope(json, async {
            json_out::failed_error(&anyhow::anyhow!("fictional failure"))
        })
        .await;
        assert_eq!(other, ExitCode::FAILURE);
        assert_eq!(
            capture.lines(),
            vec![serde_json::json!({"error": "fictional failure"})]
        );
    }

    #[tokio::test]
    async fn join_json_runs_setup_and_the_first_claim_from_its_flags() {
        let fixture = claim_fixture_replying(
            None,
            |signed| signed.to_string(),
            grown_checkpoint,
            valid_pair,
            None,
            None,
        )
        .await;
        let capture = json_out::testing::Capture::default();
        let json = json_out::Json::new(
            capture.clone(),
            json_out::Answers {
                auto_send: false,
                // The flags of `join --json` are the answers: they approve the list.
                approved: json_out::Approval::Flags,
                ..json_out::Answers::default()
            },
        );

        let code = json_out::scope(json, async {
            after_approval(
                &fixture.home,
                false,
                &std::env::current_exe().unwrap(),
                true,
            )
            .await
            .unwrap()
        })
        .await;

        assert_eq!(code, ExitCode::SUCCESS);
        let lines = capture.lines();
        let steps: Vec<(u64, &str)> = lines
            .iter()
            .filter_map(|line| Some((line["step"].as_u64()?, line["state"].as_str()?)))
            .collect();
        assert_eq!(
            steps,
            [(5, "started"), (5, "done"), (6, "started"), (6, "done")]
        );
        assert_eq!(lines[1]["detail"]["auto_send"], false);
        assert_eq!(lines[3]["detail"]["accepted"], true);
        assert_eq!(lines[3]["detail"]["controls"][0]["id"], "os_supported");
        assert!(DeviceConfig::load(&fixture.home).unwrap().setup_answered);
        assert!(
            fixture
                .gateway
                .posts()
                .contains(&"POST /v1/claim".to_string())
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

    fn key_step(steps: &std::sync::Mutex<Vec<JoinStep>>) -> JoinStep {
        steps
            .lock()
            .unwrap()
            .iter()
            .find(|step| step.step == 3 && step.detail.is_some())
            .cloned()
            .expect("a step 3 event with a detail")
    }

    #[tokio::test]
    async fn the_join_keeps_the_key_store_that_the_preview_showed() {
        let (gateway, invitation) = witnessed_join_fixture().await;
        let dir = tempfile::tempdir().unwrap();
        let session = session_of(&Home(dir.path().to_path_buf()));
        // The preview says TPM. A later probe would say file.
        device_key::seam::set_store(dir.path(), KeyStore::Tpm);
        let preview = session.join_preview(&invitation).await.unwrap();
        assert_eq!(preview.key_store(), Some(KeyStore::Tpm));
        device_key::seam::set_store(dir.path(), KeyStore::File);

        let error = session
            .join(
                &invitation,
                JoinChoices {
                    no_wait: true,
                    key_store: preview.key_store(),
                    ..JoinChoices::default()
                },
                std::future::pending(),
                |_| {},
            )
            .await
            .unwrap_err();

        let text = format!("{error:#}");
        assert!(text.contains("start join again"), "{text}");
        assert_eq!(
            DeviceKey::key_file(dir.path()),
            None,
            "no key file was made"
        );
        assert!(gateway.posts().is_empty(), "nothing was registered");
    }

    #[tokio::test]
    async fn a_key_file_that_appears_after_a_tpm_review_stops_the_join_before_it_sends_anything() {
        let (gateway, invitation) = witnessed_join_fixture().await;
        let dir = tempfile::tempdir().unwrap();
        let session = session_of(&Home(dir.path().to_path_buf()));
        device_key::seam::set_store(dir.path(), KeyStore::Tpm);
        let preview = session.join_preview(&invitation).await.unwrap();
        assert_eq!(preview.key_store(), Some(KeyStore::Tpm));
        // Another join leaves a key file before the owner confirms.
        let file = DeviceKey::key_file_path(dir.path());
        dev_key::load_or_create(&file).unwrap();
        let before = std::fs::read(&file).unwrap();

        let error = session
            .join(
                &invitation,
                JoinChoices {
                    no_wait: true,
                    key_store: preview.key_store(),
                    ..JoinChoices::default()
                },
                std::future::pending(),
                |_| {},
            )
            .await
            .unwrap_err();

        let text = format!("{error:#}");
        assert!(text.contains("review the join again"), "{text}");
        assert!(gateway.posts().is_empty(), "no enrol request");
        assert_eq!(
            std::fs::read(&file).unwrap(),
            before,
            "the key file is untouched"
        );
        assert!(!dir.path().join("enrolment.json").exists());
    }

    #[tokio::test]
    async fn a_key_that_is_gone_after_a_reuse_review_stops_the_join_before_it_makes_another() {
        let (gateway, invitation) = witnessed_join_fixture().await;
        let dir = tempfile::tempdir().unwrap();
        let session = session_of(&Home(dir.path().to_path_buf()));
        let file = DeviceKey::key_file_path(dir.path());
        dev_key::load_or_create(&file).unwrap();
        let preview = session.join_preview(&invitation).await.unwrap();
        assert!(preview.key_reuse());
        std::fs::remove_file(&file).unwrap();

        let error = session
            .join(
                &invitation,
                JoinChoices {
                    no_wait: true,
                    key_reuse: preview.key_reuse(),
                    ..JoinChoices::default()
                },
                std::future::pending(),
                |_| {},
            )
            .await
            .unwrap_err();

        let text = format!("{error:#}");
        assert!(text.contains("review the join again"), "{text}");
        assert!(gateway.posts().is_empty(), "no enrol request");
        assert_eq!(DeviceKey::key_file(dir.path()), None, "no key was made");
    }

    #[tokio::test]
    async fn an_enrolment_that_appears_after_a_review_stops_the_join_before_the_saved_branch() {
        let (gateway, invitation) = witnessed_join_fixture().await;
        let dir = tempfile::tempdir().unwrap();
        let session = session_of(&Home(dir.path().to_path_buf()));
        device_key::seam::set_store(dir.path(), KeyStore::File);
        let preview = session.join_preview(&invitation).await.unwrap();
        assert_eq!(preview.key_store(), Some(KeyStore::File));
        // Another join enrols the device with a key file before the owner confirms.
        session
            .join(
                &invitation,
                JoinChoices {
                    software_key: true,
                    no_wait: true,
                    ..JoinChoices::default()
                },
                std::future::pending(),
                |_| {},
            )
            .await
            .unwrap();
        let posts = gateway.posts();
        let (steps, on_step) = step_log();

        let error = session
            .join(
                &invitation,
                JoinChoices {
                    no_wait: true,
                    key_store: preview.key_store(),
                    ..JoinChoices::default()
                },
                std::future::pending(),
                on_step,
            )
            .await
            .unwrap_err();

        let text = format!("{error:#}");
        assert!(text.contains("review the join again"), "{text}");
        assert_eq!(gateway.posts(), posts, "nothing more was sent");
        assert!(
            steps.lock().unwrap().is_empty(),
            "the saved branch did not run"
        );
    }

    #[tokio::test]
    async fn a_resume_with_no_wait_fails_when_the_key_of_the_enrolment_is_gone() {
        let (_gateway, invitation) = witnessed_join_fixture().await;
        let dir = tempfile::tempdir().unwrap();
        let session = session_of(&Home(dir.path().to_path_buf()));
        let choices = || JoinChoices {
            software_key: true,
            no_wait: true,
            ..JoinChoices::default()
        };
        session
            .join(&invitation, choices(), std::future::pending(), |_| {})
            .await
            .unwrap();
        std::fs::remove_file(DeviceKey::key_file_path(dir.path())).unwrap();

        let error = session
            .resume_join(choices(), std::future::pending(), |_| {})
            .await
            .unwrap_err();

        assert!(format!("{error:#}").contains("no device key"), "{error:#}");
    }

    #[tokio::test]
    async fn contradicting_join_choices_end_with_an_error_before_any_work() {
        let (gateway, invitation) = witnessed_join_fixture().await;
        let dir = tempfile::tempdir().unwrap();
        let session = session_of(&Home(dir.path().to_path_buf()));
        for choices in [
            JoinChoices {
                software_key: true,
                key_store: Some(KeyStore::Tpm),
                ..JoinChoices::default()
            },
            JoinChoices {
                key_reuse: true,
                key_store: Some(KeyStore::File),
                ..JoinChoices::default()
            },
        ] {
            let error = session
                .join(&invitation, choices, std::future::pending(), |_| {})
                .await
                .unwrap_err();
            let text = format!("{error:#}");
            assert!(text.contains("review the join again"), "{text}");
        }
        assert!(gateway.posts().is_empty(), "nothing was sent");
        assert_eq!(DeviceKey::key_file(dir.path()), None, "no key was made");
    }

    #[cfg(unix)]
    #[test]
    fn a_preview_path_that_is_not_utf8_serialises_with_replacement_characters() {
        use std::os::unix::ffi::OsStrExt;
        let path = PathBuf::from(std::ffi::OsStr::from_bytes(b"/home/\xff/device-dev.pem"));
        let plan = vec![
            JoinAction::SignManifest {
                owner_key: path.clone(),
                manifest_hash: ManifestHash::of(b"fictional"),
            },
            JoinAction::CreateDeviceKey {
                store: KeyStore::File,
                path,
            },
        ];
        let json = serde_json::to_value(&plan).expect("the plan serialises");
        assert_eq!(json[0]["owner_key"], "/home/\u{fffd}/device-dev.pem");
        assert_eq!(json[1]["path"], "/home/\u{fffd}/device-dev.pem");
    }

    #[tokio::test]
    async fn a_file_store_that_the_preview_showed_makes_a_key_file_whatever_a_later_probe_says() {
        let (gateway, invitation) = witnessed_join_fixture().await;
        let dir = tempfile::tempdir().unwrap();
        let session = session_of(&Home(dir.path().to_path_buf()));
        device_key::seam::set_store(dir.path(), KeyStore::File);
        let preview = session.join_preview(&invitation).await.unwrap();
        assert_eq!(preview.key_store(), Some(KeyStore::File));
        device_key::seam::set_store(dir.path(), KeyStore::Tpm);
        let (steps, on_step) = step_log();

        session
            .join(
                &invitation,
                JoinChoices {
                    no_wait: true,
                    key_store: preview.key_store(),
                    ..JoinChoices::default()
                },
                std::future::pending(),
                on_step,
            )
            .await
            .unwrap();

        let file = DeviceKey::key_file_path(dir.path());
        assert!(file.exists());
        assert_eq!(gateway.posts(), vec!["POST /v1/enroll"]);
        let detail = key_step(&steps).detail.unwrap();
        assert_eq!(detail["key_store"], "file");
        assert_eq!(detail["key_file"], file.to_string_lossy().into_owned());
        assert_eq!(detail["key_file_reason"], "no_usable_tpm");
    }

    #[tokio::test]
    async fn a_resume_without_an_invitation_names_its_key_file_and_refuses_another_one() {
        let (_gateway, invitation) = witnessed_join_fixture().await;
        let dir = tempfile::tempdir().unwrap();
        let session = session_of(&Home(dir.path().to_path_buf()));
        let choices = || JoinChoices {
            software_key: true,
            no_wait: true,
            ..JoinChoices::default()
        };
        session
            .join(&invitation, choices(), std::future::pending(), |_| {})
            .await
            .unwrap();
        let file = DeviceKey::key_file_path(dir.path());

        let (steps, on_step) = step_log();
        session
            .resume_join(choices(), std::future::pending(), on_step)
            .await
            .unwrap();
        let step = key_step(&steps);
        assert_eq!(step.state, StepState::Skipped);
        let detail = step.detail.unwrap();
        assert_eq!(detail["key_file"], file.to_string_lossy().into_owned());
        assert_eq!(detail["key_file_reason"], "existing_file");

        // Another key file with the same name is not the key of this enrolment.
        let other = tempfile::tempdir().unwrap();
        DeviceKey::load_or_create(other.path(), true).unwrap();
        std::fs::copy(DeviceKey::key_file_path(other.path()), &file).unwrap();
        let (steps, on_step) = step_log();
        let error = session
            .resume_join(choices(), std::future::pending(), on_step)
            .await
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("different device key"),
            "{error:#}"
        );
        assert!(
            !steps.lock().unwrap().iter().any(|step| step.step == 3),
            "the resume names no key file that it refuses"
        );
    }

    fn assert_send<T: Send>(_: &T) {}

    #[tokio::test]
    async fn a_session_joins_without_a_terminal_and_reports_each_step() {
        let (gateway, invitation) = witnessed_join_fixture().await;
        let dir = tempfile::tempdir().unwrap();
        let session = session_of(&Home(dir.path().to_path_buf()));
        let (steps, on_step) = step_log();

        let call = session.join(
            &invitation,
            JoinChoices {
                software_key: true,
                no_wait: true,
                ..JoinChoices::default()
            },
            std::future::pending(),
            on_step,
        );
        assert_send(&call);
        let result = call.await.unwrap();

        assert_eq!(result.result, JoinStage::Enrolled);
        let enrolment = Home(dir.path().to_path_buf()).enrolment().unwrap();
        assert_eq!(result.device, enrolment.device);
        assert_eq!(result.manifest_hash, enrolment.manifest);
        assert_eq!(gateway.posts(), vec!["POST /v1/enroll"]);
        let steps = steps.lock().unwrap();
        let states: Vec<(u8, StepState)> = steps.iter().map(|s| (s.step, s.state)).collect();
        assert_eq!(
            states,
            [
                (1, StepState::Started),
                (1, StepState::Done),
                (2, StepState::Started),
                (2, StepState::Done),
                (3, StepState::Started),
                (3, StepState::Done),
                (4, StepState::Started),
                (4, StepState::Waiting),
            ],
            "the open step waits for IT, so the run does not finish it: {steps:?}"
        );
        assert_eq!(steps[0].title, "Check the invitation");
        assert_eq!(
            steps[7].detail.as_ref().unwrap()["device_code"],
            device_code(&enrolment.device)
        );
    }

    #[tokio::test]
    async fn a_session_resumes_an_enrolled_join_without_an_invitation() {
        let (gateway, invitation) = witnessed_join_fixture().await;
        let dir = tempfile::tempdir().unwrap();
        let session = session_of(&Home(dir.path().to_path_buf()));
        let choices = || JoinChoices {
            software_key: true,
            no_wait: true,
            ..JoinChoices::default()
        };
        session
            .join(&invitation, choices(), std::future::pending(), |_| {})
            .await
            .unwrap();

        let (steps, on_step) = step_log();
        let call = session.resume_join(choices(), std::future::pending(), on_step);
        assert_send(&call);
        let result = call.await.unwrap();

        assert_eq!(result.result, JoinStage::Enrolled);
        assert_eq!(
            gateway.posts(),
            vec!["POST /v1/enroll"],
            "the resume enrols nothing again"
        );
        let steps = steps.lock().unwrap();
        assert!(
            steps
                .iter()
                .any(|s| s.step == 4 && s.state == StepState::Waiting),
            "the resume waits for IT again: {steps:?}"
        );
    }

    #[tokio::test]
    async fn a_session_join_ends_with_cancelled_when_its_cancel_future_completes() {
        let witness = Witness::new();
        let toml = witnessed_manifest(&witness);
        let company = Company::new();
        let published = Company::published(&toml, &company.key);
        let log = company.log.vkey();
        let mut checkpoint = company.sign(&Checkpoint {
            origin: company.log.origin().into(),
            size: 1,
            root: LogHash([3; 32]),
        });
        witness.cosign(
            &mut checkpoint,
            u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap(),
        );
        let checkpoint = checkpoint.to_string();
        let status_requested = std::sync::Arc::new(tokio::sync::Notify::new());
        let requested = status_requested.clone();
        let gateway = FakeGateway::start(move |line, nth| match line {
            "GET /v1/manifest" => (200, published.clone()),
            "GET /v1/log/key" => (200, format!("{log}\n")),
            "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
            "POST /v1/enroll" => (
                200,
                json!({"salt":"11".repeat(32),"state":"pending"}).to_string(),
            ),
            "POST /v1/nonce" => (200, json!({"nonce":format!("wait-{nth}")}).to_string()),
            "POST /v1/device/status" => {
                // The first status is read before the join shows step 4 as waiting. The second
                // request comes after that status, so the cancel arrives while the join waits.
                if nth >= 1 {
                    requested.notify_one();
                }
                (200, r#"{"state":"pending"}"#.into())
            }
            _ => not_found(),
        })
        .await;
        let invitation = Invitation::new(
            &gateway.url,
            &PublicKey::from(&company.key),
            &company.log,
            open_pact_core::InvitationCode::from_bytes([7; 32]),
        )
        .encode();
        let dir = tempfile::tempdir().unwrap();
        let session = session_of(&Home(dir.path().to_path_buf()));
        let (steps, on_step) = step_log();

        // Cancels at the second status request. The join logs step 4 Waiting before it sends it.
        let error = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            session.join(
                &invitation,
                JoinChoices {
                    software_key: true,
                    ..JoinChoices::default()
                },
                async move { status_requested.notified().await },
                on_step,
            ),
        )
        .await
        .expect("the join did not end within 30 seconds after its cancel future completed")
        .unwrap_err();

        assert!(error.is::<Cancelled>(), "{error:#}");
        assert!(
            gateway
                .requests()
                .contains(&"POST /v1/device/status".to_string()),
            "the join was waiting for IT when it was cancelled"
        );
        let steps = steps.lock().unwrap();
        assert!(
            steps
                .iter()
                .any(|step| step.step == 4 && step.state == StepState::Waiting),
            "{steps:?}"
        );
    }

    #[tokio::test]
    async fn a_session_join_is_cancelled_at_once_when_its_cancel_future_is_ready_without_a_terminal()
     {
        let (gateway, invitation) = witnessed_join_fixture().await;
        let dir = tempfile::tempdir().unwrap();
        let session = session_of(&Home(dir.path().to_path_buf()));

        let error = session
            .join(
                &invitation,
                JoinChoices {
                    software_key: true,
                    no_wait: true,
                    ..JoinChoices::default()
                },
                std::future::ready(()),
                |_| {},
            )
            .await
            .unwrap_err();

        assert!(error.is::<Cancelled>(), "{error:#}");
        assert!(gateway.posts().is_empty(), "{:?}", gateway.posts());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_session_join_is_cancelled_while_its_manifest_request_is_pending() {
        let company = Company::new();
        let toml = witnessed_manifest(&Witness::new());
        let published = Company::published(&toml, &company.key);
        let started = std::sync::Arc::new(tokio::sync::Notify::new());
        let (release, held) = std::sync::mpsc::channel::<()>();
        let held = std::sync::Mutex::new(held);
        let seen = started.clone();
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => {
                seen.notify_one();
                // The reply waits for the test, or gives up after ten seconds.
                let _ = held.lock().unwrap().recv_timeout(Duration::from_secs(10));
                (200, published.clone())
            }
            _ => not_found(),
        })
        .await;
        let invitation = Invitation::new(
            &gateway.url,
            &PublicKey::from(&company.key),
            &company.log,
            open_pact_core::InvitationCode::from_bytes([7; 32]),
        )
        .encode();
        let dir = tempfile::tempdir().unwrap();
        let session = session_of(&Home(dir.path().to_path_buf()));
        let cancel_after = started.clone();

        let call = session.join(
            &invitation,
            JoinChoices {
                software_key: true,
                no_wait: true,
                ..JoinChoices::default()
            },
            async move { cancel_after.notified().await },
            |_| {},
        );
        let outcome = tokio::time::timeout(Duration::from_secs(5), call).await;
        // Release the gateway whatever the outcome, so that no thread waits on it after this test.
        let _ = release.send(());

        let error = outcome
            .expect("the cancelled join returns while the manifest reply is still held")
            .unwrap_err();
        assert!(error.is::<Cancelled>(), "{error:#}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_session_works_while_a_join_waits_for_it() {
        let (gateway, invitation) = join_fixture(true).await;
        let dir = tempfile::tempdir().unwrap();
        let session = session_of(&Home(dir.path().join("client")));
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let join = session.join(
            &invitation,
            JoinChoices {
                software_key: true,
                ..JoinChoices::default()
            },
            async move {
                let _ = stopped.await;
            },
            |_| {},
        );
        tokio::pin!(join);
        // Once the join polled for the approval, it waits ten seconds before the next poll. The
        // lock is down for that wait: the other calls of the app do not wait for IT.
        let other = async {
            loop {
                if gateway
                    .posts()
                    .iter()
                    .any(|post| post == "POST /v1/device/status")
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let started = std::time::Instant::now();
            // The uninstall does not wait for the join. (On Windows it asks
            // the task scheduler, which takes longer than the wait of the join between two polls:
            // the join then polls without the lock, and its write waits for the uninstall.)
            let plan = session.uninstall_plan().unwrap();
            let run = session.uninstall(&plan).await.map(|run| run.done.len());
            (run, started.elapsed())
        };
        // The task scheduler of Windows is slow: its time limit is longer.
        let limit = Duration::from_secs(if cfg!(windows) { 120 } else { 9 });
        // The join runs on while the other calls work; the stop reaches it when they are done. A
        // slow uninstall can outlast the 10 seconds between two polls: the poll that finds the
        // home removed ends the join with its clear message, which is no failure of the test.
        let calls = async {
            let done = tokio::time::timeout(limit, other).await;
            let _ = stop.send(());
            done
        };
        let (done, joined) = tokio::join!(calls, &mut join);
        let (run, took) = done.expect("the calls of the app do not wait for the join");
        assert!(took < limit, "{took:?}");
        // The uninstall is not refused because of the lock. (It removes the home of the join.)
        assert!(run.is_ok(), "{run:?}");
        // It did remove it, and the join did not make it again: no enrolment, no home.
        let client = dir.path().join("client");
        assert!(
            !client.join("enrolment.json").exists(),
            "enrolment.json is left"
        );
        assert!(!client.exists(), "the home is left");
        let error = joined.unwrap_err();
        assert!(
            error.is::<Cancelled>() || format!("{error:#}").contains("enrol"),
            "{error:#}"
        );
    }

    #[tokio::test]
    async fn a_session_check_and_accept_say_when_they_wait_for_the_home_lock() {
        let fixture = claim_fixture_replying(
            None,
            |signed| signed.to_string(),
            grown_checkpoint,
            valid_pair,
            None,
            None,
        )
        .await;
        let session = session_of(&fixture.home);
        home_lock::set_wait_for_tests(Duration::from_secs(10));
        // Another command holds the home lock.
        let held = home_lock::exclusive(&fixture.home.0).unwrap();
        let says_waiting = |notify: std::sync::Arc<tokio::sync::Notify>| {
            move |step: JoinStep| {
                if step.title == json_out::WAITING_FOR_JOB {
                    notify.notify_one();
                }
            }
        };
        let waiting = std::sync::Arc::new(tokio::sync::Notify::new());
        {
            let call = session.check_with(says_waiting(waiting.clone()));
            tokio::pin!(call);
            tokio::select! {
                _ = &mut call => panic!("check waits for the home lock"),
                waited = tokio::time::timeout(Duration::from_secs(5), waiting.notified()) => {
                    waited.expect("check tells the app that it waits");
                }
            }
        }
        {
            let call = session.accept_with(None, says_waiting(waiting.clone()));
            tokio::pin!(call);
            tokio::select! {
                _ = &mut call => panic!("accept waits for the home lock"),
                waited = tokio::time::timeout(Duration::from_secs(5), waiting.notified()) => {
                    waited.expect("accept tells the app that it waits");
                }
            }
        }
        drop(held);
        assert!(
            !fixture
                .gateway
                .posts()
                .contains(&"POST /v1/claim".to_string()),
            "nothing ran while the lock was held"
        );
    }

    #[tokio::test]
    async fn a_session_check_sends_the_claim_and_says_when_it_waits_for_the_job() {
        let fixture = claim_fixture_replying(
            None,
            |signed| signed.to_string(),
            grown_checkpoint,
            valid_pair,
            None,
            None,
        )
        .await;
        let session = session_of(&fixture.home);
        let (steps, mut on_step) = step_log();
        let job = claim::try_lock(&fixture.home).unwrap().unwrap();
        let waiting = std::sync::Arc::new(tokio::sync::Notify::new());
        let says_waiting = waiting.clone();

        let call = session.check_with(move |step| {
            if step.title == json_out::WAITING_FOR_JOB {
                says_waiting.notify_one();
            }
            on_step(step);
        });
        assert_send(&call);
        tokio::pin!(call);
        tokio::select! {
            _ = &mut call => panic!("check must wait while the job holds the lock"),
            waited = tokio::time::timeout(Duration::from_secs(10), waiting.notified()) => {
                waited.expect("check says when it waits for the job");
            }
        }
        tokio::select! {
            _ = &mut call => panic!("check must wait while the job holds the lock"),
            () = tokio::time::sleep(Duration::from_millis(600)) => {}
        }
        assert!(steps.lock().unwrap().iter().any(
            |step| step.title == json_out::WAITING_FOR_JOB && step.state == StepState::Waiting
        ));
        assert!(
            !fixture
                .gateway
                .posts()
                .contains(&"POST /v1/claim".to_string())
        );
        drop(job);

        let report = call.await.unwrap();

        assert!(report.accepted);
        assert!(report.sent_at.ends_with('Z'));
        assert_eq!(report.controls[0].id, "os_supported");
        assert!(
            fixture
                .gateway
                .posts()
                .contains(&"POST /v1/claim".to_string())
        );
    }

    #[tokio::test]
    async fn a_session_previews_and_accepts_the_manifest_the_gateway_enforces() {
        // The job step stands in for the OS: no test installs a real LaunchAgent.
        PRETEND_JOB_ON.set(true);
        let company = Company::new();
        let witness = Witness::new();
        let old = witnessed_manifest(&witness);
        let new_toml = with_password_rule(&old);
        let published = Company::published(&new_toml, &company.key);
        let new = Manifest::parse(new_toml.as_bytes()).unwrap();
        let log = company.log.vkey();
        let checkpoint = cosigned_empty_checkpoint(&company, &witness);
        let reply =
            json!({"status":"accepted","state":"approved","manifest": new.hash()}).to_string();
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => (200, published.clone()),
            "GET /v1/log/key" => (200, format!("{log}\n")),
            "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
            "POST /v1/nonce" => (200, json!({"nonce":"accept-nonce"}).to_string()),
            "POST /v1/device/accept" => (200, reply.clone()),
            _ => not_found(),
        })
        .await;
        let (dir, _) = accept_home(&gateway.url, &company, &old);
        let home = Home(dir.path().to_path_buf());
        let session = session_of(&home);

        let preview = session.accept_preview().await.unwrap();
        assert_eq!(preview.signed_hash, ManifestHash::of(old.as_bytes()));
        assert_eq!(&preview.published_hash, new.hash());
        assert!(!preview.changes.is_empty());
        assert!(gateway.posts().is_empty(), "a preview sends nothing");

        let call = session.accept(Some(new.hash().clone()));
        assert_send(&call);
        call.await.unwrap();

        assert_eq!(
            gateway.posts(),
            ["POST /v1/nonce", "POST /v1/device/accept"]
        );
        assert_eq!(&home.enrolment().unwrap().manifest, new.hash());
        session.accept(None).await.unwrap();
        assert_eq!(gateway.posts().len(), 2, "nothing is left to accept");
    }
}
