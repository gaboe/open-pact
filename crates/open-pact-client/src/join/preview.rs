//! The join preview: what a join would do, without doing it.

use crate::JoinAction;
use crate::bail;
use crate::claim::current_os;
use crate::device_config;
use crate::device_key::{DeviceKey, KeyStore};
use crate::gateway::{PublishedManifest, base, check_scheme, get_json, get_text, http_client};
use crate::home::Home;
use crate::join::plan::{PlanInputs, join_plan};
use crate::join::setup::stop_for_join;
use crate::json_out;
use crate::log_sync::Pins;
use anyhow::Result;
use open_pact_core::{Invitation, Manifest, ManifestHash, Os};
use serde::Serialize;
use std::process::ExitCode;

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
pub(crate) fn preview_controls(body: &open_pact_core::ManifestBody, os: Os) -> Vec<PreviewControl> {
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

pub(crate) fn control_title(id: &str) -> String {
    let mut words = id.replace('_', " ");
    if let Some(first) = words.get_mut(..1) {
        first.make_ascii_uppercase();
    }
    words
}

/// What a control asks of this system: its rule, `n/a`, or `report only`.
pub(crate) fn requirement_text(control: &open_pact_core::Control, os: Os) -> String {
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

pub(crate) async fn join_preview(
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

pub(crate) async fn join_preview_json(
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

#[cfg(test)]
mod tests;
