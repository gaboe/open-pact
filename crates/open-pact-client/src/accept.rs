//! The accept command and its preview.

use crate::ManifestChange;
use crate::claim;
use crate::claim::current_os;
use crate::command::client_command;
use crate::device_config;
use crate::device_key::DeviceKey;
use crate::gateway::{
    Nonce, PublishedManifest, base, check_scheme, get_json, get_text, http_client,
};
use crate::home::{Home, ReadingCopy};
use crate::home_fs;
use crate::join::setup::turn_job_on;
use crate::json_out;
use crate::log_sync::{Pins, alarm, report_log, sync_checkpoint, sync_checkpoint_with};
use crate::manifest::{manifest_change_list, manifest_changes, print_summary};
use crate::schedule;
use crate::ui::confirm;
use anyhow::Result;
use anyhow::bail;
use open_pact_core::{AcceptRequest, Manifest, ManifestHash, dev_key, schedule_widened};
use serde::Serialize;
use serde_json::Value;
#[cfg(test)]
use serde_json::json;
use std::path::Path;
use std::process::ExitCode;

/// Shows the manifest the gateway enforces and what it changes, asks the owner, and sends the
/// owner's and the device's signatures. The device keeps its approval; no invitation is needed.
#[cfg(test)]
pub(crate) async fn accept(
    home: &Home,
    yes: bool,
    insecure_dev: bool,
    executable: &Path,
) -> Result<ExitCode> {
    accept_expecting(home, yes, insecure_dev, executable, None).await
}

/// What `accept` says when the manifest it was asked to sign is not the one the owner read.
pub const MANIFEST_CHANGED: &str =
    "The manifest changed since you read it. Nothing was signed or sent. Read it again.";

/// Whether signing the manifest `new` turns automatic sending on. One rule for the fresh sign,
/// the resumed sign, the already-signed retry and the review screens, so a retry after a crash or
/// a failed install finishes the job.
fn sending_turns_on(home: &Home, new: &Manifest) -> bool {
    let config = device_config::DeviceConfig::load(home).unwrap_or_default();
    signing_turns_sending_on(&config, new.body().schedule.is_some())
}

/// The one rule: a schedule is defined, sending is off, and no join is unfinished
/// (`join_unfinished`, which only step 5 clears; or an approval that an older client stored and no
/// answered step 5). A join that waits for IT or has a SYSTEM job pending finishes those by itself.
/// The company sets the schedule and accepting the rules is the owner's consent to it (decision
/// C1), so an earlier `schedule off` does not hold: `owner_chose_off` is the same flag whether the
/// owner or IT ran the command, so it cannot be told apart and is not read here.
fn signing_turns_sending_on(config: &device_config::DeviceConfig, schedule_defined: bool) -> bool {
    schedule_defined
        && !config.auto_send
        && !config.system_job_pending
        && !config.join_is_unfinished()
}

/// What `accept` says when only an unfinished join stops it from turning sending on: the owner
/// finishes the join first.
fn finish_join_first(
    config: &device_config::DeviceConfig,
    schedule_defined: bool,
    command: &str,
) -> Option<String> {
    (config.join_is_unfinished()
        && signing_turns_sending_on(
            &device_config::DeviceConfig {
                join_approval: None,
                join_unfinished: false,
                setup_answered: true,
                ..config.clone()
            },
            schedule_defined,
        ))
    .then(|| format!("Finish joining first: run {command} join."))
}

/// Forgets the owner's earlier no: the choice that signing the schedule replaces.
async fn forget_owner_off(home: &Home) -> Result<()> {
    let _claim_lock = claim::lock(home).await?;
    let mut config = device_config::DeviceConfig::load_or_migrate(home, true)?;
    if config.owner_chose_off {
        config.owner_chose_off = false;
        config.save(home)?;
    }
    Ok(())
}

/// Turns sending on when `sending_turns_on` says so. A failure is printed with the command to
/// run again, and kept as a warning for a caller that shows it. Gives whether it tried.
async fn turn_sending_on_after_accept(
    home: &Home,
    new: &Manifest,
    command: &str,
    executable: &Path,
) -> bool {
    if !sending_turns_on(home, new) {
        let config = device_config::DeviceConfig::load(home).unwrap_or_default();
        if let Some(text) = finish_join_first(&config, new.body().schedule.is_some(), command) {
            println!("{text}");
        }
        return false;
    }
    // Signing the schedule overrules an earlier `schedule off` (decision C1). Save that before the
    // install, so an install that fails is a setup to finish, not the owner's off.
    if let Err(error) = forget_owner_off(home).await {
        println!("warning: could not save your choice: {error:#}");
    }
    if let Err(error) = turn_job_on(home, None, executable).await {
        let retry = match device_config::DeviceConfig::load(home).map(|config| config.run_as) {
            Ok(device_config::RunAs::System) => format!(
                "Run this from an elevated PowerShell prompt:\n{}",
                schedule::system_on_text(&home.0)
            ),
            _ => format!("Run `{command} schedule on` to try again."),
        };
        let text = format!(
            "Automatic sending is not on: {error:#}\nThe signed manifest is stored. {retry}"
        );
        println!("{text}");
        json_out::set_warning(text);
    }
    true
}

/// `accept`, refusing before any write or request when `expected` is not the manifest that the
/// gateway enforces now.
pub(crate) async fn accept_expecting(
    home: &Home,
    yes: bool,
    insecure_dev: bool,
    executable: &Path,
    expected: Option<&ManifestHash>,
) -> Result<ExitCode> {
    let claim_lock = claim::lock(home).await?;
    let mut enrolment = home.enrolment()?;
    check_scheme(&enrolment.gateway, insecure_dev)?;
    let gateway = base(&enrolment.gateway).to_string();
    let command = client_command(&home.0);
    let http = http_client()?;
    let published: PublishedManifest = get_json(&http, format!("{gateway}/v1/manifest")).await?;
    let new = Manifest::parse(published.toml.as_bytes())?;
    if !published.company.verify(new.hash()) {
        bail!("the company signature does not match this manifest; refusing to show it");
    }
    if expected.is_some_and(|hash| hash != new.hash()) {
        println!("{MANIFEST_CHANGED}");
        return Ok(ExitCode::FAILURE);
    }
    let log = get_text(&http, format!("{gateway}/v1/log/key")).await?;
    let company = published.company.key.fingerprint();
    if let Some(changed) = Pins::load(home)?.differs(&company, &log) {
        report_log(alarm(changed), home);
        return Ok(ExitCode::from(2));
    }
    if new.hash() == &enrolment.manifest {
        if home_fs::read(&home.file("manifest.toml"))
            .map_or(true, |bytes| ManifestHash::of(&bytes) != enrolment.manifest)
        {
            home.write("manifest.toml", published.toml.as_bytes())?;
            println!("Restored manifest.toml from the gateway ({}).", new.hash());
            // A restore after a failed install ends the retry here without the same rule.
            drop(claim_lock);
            turn_sending_on_after_accept(home, &new, &command, executable).await;
            return Ok(ExitCode::SUCCESS);
        }
        println!(
            "This device already signed the manifest the gateway enforces ({}). Nothing to accept.",
            new.hash()
        );
        // An accept that stopped after the manifest was stored, or a failed install, ends here.
        drop(claim_lock);
        turn_sending_on_after_accept(home, &new, &command, executable).await;
        return Ok(ExitCode::SUCCESS);
    }
    let old = Manifest::parse(&home.read_file("manifest.toml")?)?;
    // A stored new manifest means an earlier accept stopped after the gateway confirmed it.
    let resumed = old.hash() == new.hash();
    if old.hash() != &enrolment.manifest && !resumed {
        bail!("manifest.toml no longer matches the hash you signed");
    }
    open_pact_core::check_supported(&new).map_err(|e| {
        anyhow::anyhow!("{e}; refusing to show or sign this manifest. Nothing was sent")
    })?;
    let checkpoint =
        sync_checkpoint(&http, home, &enrolment.gateway, new.body().log.as_ref()).await?;
    if let Err(error) = checkpoint {
        report_log(alarm(error), home);
        return Ok(ExitCode::from(2));
    }
    let widened = schedule_widened(old.body().schedule.as_ref(), new.body().schedule.as_ref());
    // Agreeing to a manifest with a schedule turns sending on, also after a `schedule off`: the
    // company sets the schedule and the signature agrees to it. Sending that is on stays on and
    // follows the new manifest.
    let config_now = device_config::DeviceConfig::load(home).unwrap_or_default();
    let turn_on_sending = signing_turns_sending_on(&config_now, new.body().schedule.is_some());
    let sending_was_on = config_now.auto_send;
    let _reading;
    if !resumed {
        let os = current_os()?;
        let reading = ReadingCopy::write(home, &published.toml)?;
        println!("The gateway now enforces a new manifest:\n");
        print_summary(&new, &company, os)?;
        println!("Changes against the manifest you signed ({}):", old.hash());
        let changes = manifest_changes(&old, &new);
        if changes.is_empty() {
            println!(
                "  none in controls, disclosed metadata, retention, recipients, controller or automatic claims"
            );
        }
        for change in changes {
            println!("  {change}");
        }
        println!(
            "Read the whole new manifest before you sign: {}\n",
            reading.0.display()
        );
        if turn_on_sending && let Some(schedule) = &new.body().schedule {
            // The schedule is shown whether or not it changed: the signature turns it on.
            println!("{schedule}");
            println!(
                "Signing turns automatic sending on with this schedule. `{command} schedule off` turns it off. The next `accept` of a manifest with a schedule turns it on again."
            );
        } else if let Some(text) =
            finish_join_first(&config_now, new.body().schedule.is_some(), &command)
        {
            println!("{text}");
        } else if widened && sending_was_on {
            println!("The new schedule takes effect when you sign. Automatic sending stays on.");
        } else if widened {
            println!(
                "The new schedule takes effect when you sign. Automatic sending is off. Run `{command} schedule on` to turn it on."
            );
        }
        _reading = reading;
        if !yes && !confirm("Sign the new manifest as the device owner?").await? {
            println!("Not signed. Nothing was sent. Run {command} accept when you are ready.");
            return Ok(ExitCode::FAILURE);
        }
    }
    let owner = dev_key::load(&home.file("owner-dev.pem"))?;
    let device = DeviceKey::load(&home.0)?;
    let nonce: Nonce = http
        .post(format!("{gateway}/v1/nonce"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let request = AcceptRequest::sign_with(
        enrolment.manifest.clone(),
        new.hash().clone(),
        nonce.nonce,
        &owner,
        &device.public_key(),
        |statement| device.sign(statement),
    )?;
    let response = http
        .post(format!("{gateway}/v1/device/accept"))
        .json(&request)
        .send()
        .await?;
    let status = response.status();
    let body: Value = response.json().await.unwrap_or(Value::Null);
    if !status.is_success() {
        println!("Acceptance refused ({status}): {body}");
        return Ok(ExitCode::FAILURE);
    }
    home.write("manifest.toml", published.toml.as_bytes())?;
    enrolment.manifest = new.hash().clone();
    enrolment.log_entries = None;
    home.write("enrolment.json", &serde_json::to_vec_pretty(&enrolment)?)?;
    println!("  Signed       {}  (the manifest above)", new.hash());
    if let Some(state) = body["state"].as_str() {
        println!("  Device       {state}");
    }
    // The job install takes the claim lock itself.
    drop(claim_lock);
    let schedule_printed = turn_sending_on_after_accept(home, &new, &command, executable).await;
    if let Some(schedule) = &new.body().schedule
        && let Ok(config) = device_config::DeviceConfig::load(home)
        && config.auto_send
    {
        if !schedule_printed {
            println!("{schedule}");
        }
        for line in schedule::next_due_text(home, config.run_as, schedule, executable) {
            println!("{line}");
        }
    }
    println!("Next: run {command} check to send a claim under the new manifest.");
    Ok(ExitCode::SUCCESS)
}

/// What `accept --preview` prints.
#[derive(Debug, Serialize)]
pub struct AcceptPreview {
    pub signed_hash: ManifestHash,
    pub published_hash: ManifestHash,
    pub changes: Vec<ManifestChange>,
    pub schedule_widened: bool,
    /// The schedule of the published manifest in words, none when it defines no schedule. The
    /// review shows it whenever agreeing turns sending on. Not part of the JSON document.
    #[serde(skip)]
    pub schedule: Option<String>,
}

/// The schedule of a manifest in words, without its first words ("Automatic claims: ").
pub(crate) fn schedule_policy(manifest: &open_pact_core::ManifestBody) -> Option<String> {
    manifest.schedule.as_ref().map(|schedule| {
        let line = schedule.to_string();
        line.strip_prefix("Automatic claims: ")
            .unwrap_or(&line)
            .to_owned()
    })
}

/// Whether agreeing to this change turns automatic sending on, by the rule of `accept`: the new
/// manifest has a schedule and sending is off, whatever the owner chose before.
pub(crate) fn agreeing_turns_sending_on(home: &Home, preview: &AcceptPreview) -> bool {
    let config = device_config::DeviceConfig::load(home).unwrap_or_default();
    signing_turns_sending_on(&config, preview.schedule.is_some())
}

/// `accept --preview`: the changes of the manifest the gateway enforces against the one this
/// device signed. It makes GET requests only, signs nothing and writes no file.
pub(crate) async fn accept_preview(home: &Home, insecure_dev: bool) -> Result<AcceptPreview> {
    let enrolment = home.enrolment()?;
    check_scheme(&enrolment.gateway, insecure_dev)?;
    let gateway = base(&enrolment.gateway).to_string();
    let http = http_client()?;
    let published: PublishedManifest = get_json(&http, format!("{gateway}/v1/manifest")).await?;
    let new = Manifest::parse(published.toml.as_bytes())?;
    if !published.company.verify(new.hash()) {
        bail!("the company signature does not match this manifest; refusing to show it");
    }
    let log = get_text(&http, format!("{gateway}/v1/log/key")).await?;
    if let Some(changed) = Pins::load(home)?.differs(&published.company.key.fingerprint(), &log) {
        bail!("{changed}");
    }
    let unchanged = |changes| AcceptPreview {
        signed_hash: enrolment.manifest.clone(),
        published_hash: new.hash().clone(),
        changes,
        schedule_widened: false,
        schedule: schedule_policy(new.body()),
    };
    if new.hash() == &enrolment.manifest {
        return Ok(unchanged(Vec::new()));
    }
    let old = Manifest::parse(&home.read_file("manifest.toml")?)?;
    if old.hash() == new.hash() {
        // An earlier accept stopped after the gateway confirmed it. Nothing is left to compare.
        return Ok(unchanged(Vec::new()));
    }
    if old.hash() != &enrolment.manifest {
        bail!("manifest.toml no longer matches the hash you signed");
    }
    open_pact_core::check_supported(&new).map_err(|e| {
        anyhow::anyhow!("{e}; refusing to show or sign this manifest. Nothing was sent")
    })?;
    if let Err(error) = sync_checkpoint_with(
        &http,
        home,
        &enrolment.gateway,
        new.body().log.as_ref(),
        false,
    )
    .await?
    {
        bail!("{error}");
    }
    let widened = schedule_widened(old.body().schedule.as_ref(), new.body().schedule.as_ref());
    Ok(AcceptPreview {
        signed_hash: enrolment.manifest.clone(),
        published_hash: new.hash().clone(),
        changes: manifest_change_list(&old, &new),
        schedule_widened: widened,
        schedule: schedule_policy(new.body()),
    })
}

/// Runs `accept --preview` and prints its document, or its error.
pub(crate) async fn accept_preview_json(
    home: &Home,
    insecure_dev: bool,
    json: std::sync::Arc<json_out::Json>,
) -> ExitCode {
    json_out::scope(json, async {
        match accept_preview(home, insecure_dev).await {
            Ok(preview) => {
                json_out::document(&preview);
                json_out::settle(ExitCode::SUCCESS)
            }
            Err(error) => json_out::settle(json_out::failed(&format!("{error:#}"))),
        }
    })
    .await
}

#[cfg(test)]
mod tests;
