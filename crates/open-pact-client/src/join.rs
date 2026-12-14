//! The join command and its resume.

pub(crate) mod plan;
pub(crate) mod preview;
pub(crate) mod run;
pub(crate) mod setup;
pub(crate) mod wizard;

use crate::ManifestChanged;
#[cfg(windows)]
use crate::NeedsElevation;
use crate::approval::wait_after_join;
use crate::bail;
use crate::claim;
use crate::claim::{current_os, print_claim_log_status};
use crate::command::client_command;
use crate::device_config;
use crate::device_key::{DeviceKey, KeyStore};
use crate::gateway::{PublishedManifest, base, check_scheme, get_json, get_text, http_client};
use crate::home::{Enrolment, Home, LEGACY_LOG_HEAD, ReadingCopy};
use crate::join::plan::{PlanInputs, join_approval, join_plan};
use crate::join::setup::{interactive_answers, stop_for_join};
use crate::join::wizard::{wizard_enabled, wizard_step};
use crate::json_out;
use crate::log_sync::{OwnEntries, Pins, alarm, report_log, sync_checkpoint};
use crate::manifest::print_summary;
use crate::ui::confirm;
use crate::uninstall;
use anyhow::Context;
use anyhow::Result;
use open_pact_core::{
    DeviceStatus, Endorsement, EnrolRequest, Invitation, Manifest, Os, Pseudonym, SignedManifest,
    dev_key,
};
use serde_json::Value;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

#[derive(Clone, Copy)]
pub(crate) struct JoinOptions<'a> {
    pub(crate) insecure_dev: bool,
    /// The installed program the OS job runs.
    pub(crate) executable: &'a Path,
    pub(crate) no_wait: bool,
    pub(crate) poll_interval: Duration,
}

/// What the gateway says for an unknown, an expired, a used and someone else's invitation.
const INVALID_INVITATION_REASON: &str = "invalid or used invitation";

/// The last line of a refused invitation, the one an app shows. It does not tell the causes apart.
pub const INVITATION_REFUSED: &str = "The invitation was refused. It has expired or it was already used. Get a new invitation from the join page and try again.";

/// Whether the gateway refused the enrolment because of the invitation.
pub(crate) fn invitation_refused(status: reqwest::StatusCode, body: &Value) -> bool {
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

pub(crate) async fn resume_join(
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
pub(crate) fn owner_flag_says_off() -> bool {
    !if json_out::active() {
        json_out::answers().unwrap_or_default().auto_send
    } else {
        interactive_answers().auto_send
    }
}

/// Keeps what the owner approved when they signed, so that a join that waits for IT and resumes
/// later does exactly that.
pub(crate) async fn save_join_approval(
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

pub(crate) async fn join(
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

pub(crate) fn device_code(device: &Pseudonym) -> String {
    device.as_str().trim_start_matches("pseudonym:")[..12].to_string()
}

/// Whether the gateway refused an enrolment because the device is revoked.
pub(crate) fn refused_as_revoked(body: &Value) -> bool {
    body["reasons"]
        .as_array()
        .is_some_and(|reasons| reasons.iter().any(|reason| reason == "device revoked"))
}

/// The line after a refused enrolment that keeps the keys: nothing was registered, and the next
/// join uses the keys that are in the home.
pub(crate) fn keys_stay_line(home: &Path) -> String {
    format!(
        "Nothing was registered. The keys stay in {}; the next join uses them again. To remove them, run `{} uninstall`.",
        uninstall::shown(home),
        client_command(home)
    )
}

#[cfg(test)]
mod tests;
