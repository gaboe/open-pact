//! The company rules and their history: the signed manifest, and each version the gateway stored,
//! checked against the transparency log. The checks here are pure; the network part is in lib.rs.
#![cfg_attr(
    dylint_lib = "gmac_lints",
    allow(large_file, reason = "split pending; tracked by the 800-line cap")
)]

use crate::json_out;
use crate::rules;
use anyhow::Result;
use anyhow::bail;
use std::collections::BTreeMap;

use open_pact_core::{
    Checkpoint, EntryKind, Manifest, ManifestHash, ManifestHistory, StoredManifest,
    timestamp::rfc3339_auto, verify_inclusion,
};
use serde::Serialize;
use serde_json::Value;

use crate::claim::current_os;
use crate::device_key::DeviceKey;
use crate::gateway::{Nonce, base, check_scheme, http_client, read_limited};
use crate::home::{Enrolment, Home};
use crate::join::preview::preview_controls;
use crate::join::preview::requirement_text;
use crate::log_command::commitment;
use crate::log_sync::{
    Pins, alarm, policy_query, report_log, retry_delay, sync_checkpoint_quiet,
    verify_checkpoint_unstored,
};
use crate::manifest::manifest_change_list;
use crate::{ManifestChange, PreviewControl};
use anyhow::Context;
use open_pact_core::{DeviceAuthPurpose, LogPolicy, MyEntriesRequest, device_auth_statement};
use std::process::ExitCode;
use std::time::Duration;

/// What the Company rules screen and `manifest history` show.
#[derive(Debug, Serialize)]
pub struct CompanyRules {
    /// The manifest this device signed: enrolment.json, matched by the local manifest.toml.
    pub signed_hash: ManifestHash,
    /// Its controls, built as `join --preview` builds them.
    pub current: Vec<PreviewControl>,
    /// What it promises besides its controls, and its controls system by system.
    pub terms: RulesTerms,
    pub history: History,
    /// The signed manifest's log policy allows split views: it needs no witness cosignature, so
    /// the log proof cannot show that other devices see the same history. A screen says so.
    pub split_views_allowed: bool,
}

/// The signed manifest as a page of terms: who issued it, who gets the claims and what they
/// hold, and the controls of every system.
#[derive(Debug, Serialize)]
pub struct RulesTerms {
    pub issuer: String,
    /// The gateway address of the enrolment.
    pub gateway: String,
    /// Who receives the claims.
    pub recipients: Vec<String>,
    /// The metadata every claim carries.
    pub disclosed_metadata: Vec<String>,
    /// How long the company keeps a claim, as the manifest writes it (`12mo`).
    pub retention: String,
    pub schedule: Option<open_pact_core::Schedule>,
    /// One entry for each system the manifest has a control for, this system first.
    pub systems: Vec<SystemRules>,
}

#[derive(Debug, Serialize)]
pub struct SystemRules {
    /// The system of this section.
    pub os: open_pact_core::Os,
    /// This computer runs this system.
    pub here: bool,
    pub controls: Vec<SystemControl>,
}

#[derive(Debug, Serialize)]
pub struct SystemControl {
    pub id: String,
    pub title: String,
    /// What the control asks of this system, as in `current`.
    pub requirement: String,
    /// The time to fix, as the manifest writes it (`3d`).
    pub grace: String,
    /// What the control protects, as the manifest writes it. None when the manifest gives no text:
    /// the apps then say the built-in check in their own language, by the id of the control.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Where the rule comes from, such as a contract clause, when the manifest names it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    /// The manifest says `n/a` for this system: the check does not apply to it.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub not_applicable: bool,
}

impl SystemRules {
    /// The controls that the Company rules screen lists, each with its place in `controls`. This
    /// computer leaves out the checks that do not apply to it; every other system lists all of its
    /// controls.
    pub fn listed(&self) -> impl Iterator<Item = (usize, &SystemControl)> {
        self.controls
            .iter()
            .enumerate()
            .filter(|(_, control)| !(self.here && control.not_applicable))
    }
}

/// The text of an optional manifest field, or None when it is missing or only blanks.
fn non_blank(text: Option<&str>) -> Option<&str> {
    text.map(str::trim).filter(|text| !text.is_empty())
}

/// The terms of `body` for the computer that runs `here`. The systems come in the order of
/// `Os::ALL`, with `here` first.
pub(crate) fn terms_of(
    body: &open_pact_core::ManifestBody,
    gateway: &str,
    here: open_pact_core::Os,
) -> RulesTerms {
    let mut order = open_pact_core::Os::ALL.to_vec();
    order.sort_by_key(|os| *os != here);
    RulesTerms {
        issuer: body.issuer.clone(),
        gateway: gateway.to_owned(),
        recipients: body.claim_recipients.iter().cloned().collect(),
        disclosed_metadata: body
            .disclosed_metadata
            .iter()
            .map(ToString::to_string)
            .collect(),
        retention: body.claim_retention.to_string(),
        schedule: body.schedule.clone(),
        systems: order
            .into_iter()
            .map(|os| SystemRules {
                os,
                here: os == here,
                controls: body
                    .controls
                    .iter()
                    .map(|control| SystemControl {
                        id: control.id.clone(),
                        title: crate::join::preview::control_title(&control.id),
                        requirement: requirement_text(control, os),
                        grace: control.grace.to_string(),
                        description: non_blank(control.description.as_deref()).map(str::to_owned),
                        reference: non_blank(control.reference.as_deref()).map(str::to_owned),
                        not_applicable: matches!(
                            control.required.get(&os),
                            Some(open_pact_core::Accepted::Values(values))
                                if values.0.len() == 1 && values.0.contains("n/a")
                        ),
                    })
                    .collect(),
            })
            .collect(),
    }
}

#[derive(Debug, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum History {
    /// Every check ran. The rows are newest first.
    Checked {
        versions: Vec<CheckedVersion>,
        more: bool,
        /// The manifest the gateway says it enforces now. The log does not prove this.
        enforced: ManifestHash,
        /// The version number of the row the gateway loaded as that manifest. None when an older
        /// gateway sends no number, or the gateway does not know it.
        #[serde(skip_serializing_if = "Option::is_none")]
        enforced_version: Option<i64>,
    },
    /// The gateway has no history route (404): an older gateway.
    Unavailable,
    /// The checkpoint or an entry proof failed. No version is shown.
    Alarm { reason: String },
    /// The history could not be read: network, refused (403), too large, unreadable JSON.
    NotChecked { reason: String },
}

#[derive(Debug, Serialize)]
pub struct CheckedVersion {
    /// None for a row that only the log or this device knows (NotStored).
    pub version: Option<i64>,
    pub manifest_hash: ManifestHash,
    /// As the gateway reports it (RFC 3339). The log confirms no date.
    pub created_at: Option<String>,
    /// The database flag of the gateway: stored as active. It can lag what the gateway enforces.
    pub stored_active: bool,
    /// The hash is the manifest that the gateway says it enforces now (`History::Checked::enforced`).
    /// A row whose text failed its check is never marked.
    pub in_force: bool,
    pub check: VersionCheck,
    pub comparison: Comparison,
}

/// What a row was compared with. Only a row whose text matched its hash is compared, and only
/// with an older row of the same kind.
#[derive(Debug, PartialEq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Comparison {
    /// The row is not compared: its text failed the check, or it has no text (NotStored).
    NotCompared,
    /// The changes against `version`, the next older row whose text matched its hash.
    Against {
        version: i64,
        changes: Vec<ManifestChange>,
    },
    /// No older row of the answer matched its hash. Older versions may exist.
    NoEarlierVerified,
    /// The oldest version: no older row exists and the gateway holds no older version.
    First,
}

#[derive(Debug, PartialEq, Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum VersionCheck {
    /// The hash is the local signed manifest.toml.
    SignedHere,
    /// A proved manifest_accepted entry with this device's commitment names the hash.
    AcceptedInLog {
        log_index: u64,
    },
    /// A proved manifest_published entry names the hash. The log shows no acceptance of it by
    /// this device. That does not mean the owner did not agree: the entry of the enrolment names
    /// no manifest, so the version the device joined under looks like this too.
    Published {
        log_index: u64,
    },
    /// The text parses and matches its hash, but the answer carries no proof of a log entry for
    /// it. That is a statement about the answer, not about the log.
    NotInLog,
    /// The log or this device names the hash, but the gateway history does not hold it.
    NotStored,
    Failed {
        reason: FailReason,
    },
}

#[derive(Debug, PartialEq, Serialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum FailReason {
    /// Manifest::parse refused the text.
    Unreadable { error: String },
    /// The text hashes to another value than the gateway named.
    HashMismatch { computed: ManifestHash },
}

/// Grades every version of the answer. `cp` is the checkpoint already verified against the stored
/// one; `local` is the parsed local manifest.toml. Pure: no I/O.
pub(crate) fn verify_history(
    response: &ManifestHistory,
    local: &Manifest,
    commitment: &str,
    cp: &Checkpoint,
) -> History {
    match grade(response, local, commitment, cp) {
        Ok(history) => history,
        Err(reason) => History::Alarm { reason },
    }
}

fn grade(
    response: &ManifestHistory,
    local: &Manifest,
    commitment: &str,
    cp: &Checkpoint,
) -> Result<History, String> {
    for item in response.published.iter().chain(&response.device) {
        if item.entry.index >= cp.size {
            return Err("the gateway returned an entry outside the checkpoint".into());
        }
        verify_inclusion(
            &item.entry.leaf_hash(),
            item.entry.index,
            cp.size,
            &item.proof,
            &cp.root,
        )
        .map_err(|error| error.to_string())?;
    }
    if response
        .published
        .iter()
        .any(|item| item.entry.kind != EntryKind::ManifestPublished)
    {
        return Err("the gateway returned an entry that is not a published manifest".into());
    }
    if response.device.iter().any(|item| {
        !matches!(
            item.entry.kind,
            EntryKind::DeviceEnrolled
                | EntryKind::DeviceApproved
                | EntryKind::DeviceRevoked
                | EntryKind::ManifestAccepted
        ) || item.entry.data["commitment"] != commitment
    }) {
        return Err("the gateway returned another device's entry".into());
    }
    let mut accepted = BTreeMap::new();
    for item in &response.device {
        if item.entry.kind == EntryKind::ManifestAccepted {
            remember(
                &mut accepted,
                &item.entry.data["manifest"],
                item.entry.index,
            );
        }
    }
    let mut published = BTreeMap::new();
    for item in &response.published {
        remember(
            &mut published,
            &item.entry.data["manifest"],
            item.entry.index,
        );
    }

    let mut rows = Vec::with_capacity(response.versions.len());
    let mut verified = Vec::with_capacity(response.versions.len());
    for stored in &response.versions {
        let (check, manifest) = check_text(stored, local, &accepted, &published);
        rows.push(CheckedVersion {
            version: Some(stored.version),
            manifest_hash: stored.manifest_hash.clone(),
            created_at: Some(rfc3339_auto(stored.created_at)),
            stored_active: stored.active,
            in_force: manifest.is_some() && stored.manifest_hash == response.enforced,
            check,
            comparison: Comparison::NotCompared,
        });
        verified.push(manifest);
    }
    // Only a row whose text matched its hash is compared, and only with the next older row that
    // matched its hash: a failed row never feeds a comparison.
    let mut older: Option<(i64, &Manifest)> = None;
    for (index, (row, manifest)) in rows.iter_mut().zip(&verified).enumerate().rev() {
        let Some(manifest) = manifest else { continue };
        let version = response.versions[index].version;
        row.comparison = match older {
            Some((against, old)) => Comparison::Against {
                version: against,
                changes: manifest_change_list(old, manifest),
            },
            None if index + 1 == response.versions.len() && !response.more => Comparison::First,
            None => Comparison::NoEarlierVerified,
        };
        older = Some((version, manifest));
    }

    if !response.more {
        let listed: Vec<&ManifestHash> =
            response.versions.iter().map(|v| &v.manifest_hash).collect();
        let local_hash = local.hash();
        let mut missing: Vec<(u64, ManifestHash)> = accepted
            .iter()
            .filter(|(hash, _)| !listed.contains(hash) && *hash != local_hash)
            .map(|(hash, index)| (*index, hash.clone()))
            .collect();
        missing.sort();
        let mut hashes: Vec<ManifestHash> = missing.into_iter().map(|(_, hash)| hash).collect();
        if !listed.contains(&local_hash) {
            hashes.push(local_hash.clone());
        }
        for hash in hashes {
            rows.push(CheckedVersion {
                version: None,
                manifest_hash: hash,
                created_at: None,
                stored_active: false,
                in_force: false,
                check: VersionCheck::NotStored,
                comparison: Comparison::NotCompared,
            });
        }
    }
    Ok(History::Checked {
        versions: rows,
        more: response.more,
        enforced: response.enforced.clone(),
        enforced_version: response.enforced_version,
    })
}

/// Parses one stored text and grades it against its hash, the local manifest and the log. The
/// manifest comes back only when the text matched its hash: only then may it be compared.
fn check_text(
    stored: &StoredManifest,
    local: &Manifest,
    accepted: &BTreeMap<ManifestHash, u64>,
    published: &BTreeMap<ManifestHash, u64>,
) -> (VersionCheck, Option<Manifest>) {
    let manifest = match Manifest::parse(stored.toml.as_bytes()) {
        Ok(manifest) => manifest,
        Err(error) => {
            let reason = FailReason::Unreadable {
                error: error.to_string(),
            };
            return (VersionCheck::Failed { reason }, None);
        }
    };
    let hash = &stored.manifest_hash;
    if manifest.hash() != hash {
        let computed = manifest.hash().clone();
        let reason = FailReason::HashMismatch { computed };
        return (VersionCheck::Failed { reason }, None);
    }
    let check = if hash == local.hash() {
        VersionCheck::SignedHere
    } else if let Some(&log_index) = accepted.get(hash) {
        VersionCheck::AcceptedInLog { log_index }
    } else if let Some(&log_index) = published.get(hash) {
        VersionCheck::Published { log_index }
    } else {
        VersionCheck::NotInLog
    };
    (check, Some(manifest))
}

/// Records the lowest log index of a manifest hash. A value that is not a hash is left out.
fn remember(map: &mut BTreeMap<ManifestHash, u64>, value: &Value, index: u64) {
    let Some(hash) = value
        .as_str()
        .and_then(|text| ManifestHash::try_from(text.to_owned()).ok())
    else {
        return;
    };
    map.entry(hash)
        .and_modify(|kept| *kept = (*kept).min(index))
        .or_insert(index);
}

/// Whether the log policy lets the gateway show this device another history than other devices:
/// no policy, or one that sets `allow_split_views`. It needs no witness cosignature.
pub(crate) fn split_views_allowed(policy: Option<&open_pact_core::LogPolicy>) -> bool {
    policy.is_none_or(|policy| policy.allow_split_views)
}

/// The label of one check, as `manifest history` prints it.
fn check_label(check: &VersionCheck) -> &'static str {
    match check {
        VersionCheck::SignedHere => "you signed this",
        VersionCheck::AcceptedInLog { .. } => "your agreement is in the log",
        VersionCheck::Published { .. } => {
            "published by the company; this device's agreement is not shown in the log"
        }
        VersionCheck::NotInLog => "the gateway's answer carries no log proof for this version",
        VersionCheck::NotStored => "not shown by the gateway",
        VersionCheck::Failed {
            reason: FailReason::Unreadable { .. },
        } => "check failed: the text cannot be read",
        VersionCheck::Failed {
            reason: FailReason::HashMismatch { .. },
        } => "check failed: the text does not match its fingerprint",
    }
}

/// The fixed line under every `manifest history` answer.
pub(crate) const DATES_NOTE: &str = "Dates, version numbers and the version in force come from the company's server. The log confirms the text, not these.";

/// The line under a `manifest history` answer when the signed manifest allows split views.
pub(crate) const SPLIT_VIEWS_NOTE: &str = "Your manifest allows split views: no witness has to cosign the log, so these proofs cannot show that other devices see the same history.";

/// The text `manifest history` prints for a checked answer, one line per string.
pub(crate) fn history_lines(rules: &CompanyRules) -> Vec<String> {
    let mut lines = vec![format!("Signed: {}", rules.signed_hash)];
    if let History::Checked { versions, more, .. } = &rules.history {
        for row in versions {
            let version = row
                .version
                .map_or_else(|| "v-".to_owned(), |version| format!("v{version}"));
            let created = row.created_at.as_deref().unwrap_or("-");
            let in_force = if row.in_force { "  (in force)" } else { "" };
            lines.push(format!(
                "{version}  {created}  {}  {}{in_force}",
                row.manifest_hash,
                check_label(&row.check)
            ));
            match &row.comparison {
                Comparison::NotCompared => {}
                Comparison::Against { version, changes } if changes.is_empty() => {
                    lines.push(format!("    no change against v{version}"));
                }
                Comparison::Against { version, changes } => {
                    lines.push(format!("    against v{version}:"));
                    lines.extend(changes.iter().map(|change| format!("    {}", change.line)));
                }
                Comparison::NoEarlierVerified => {
                    lines.push("    no earlier verified version shown".into());
                }
                Comparison::First => lines.push("    first version".into()),
            }
        }
        if *more {
            lines.push("Older versions are not shown.".into());
        }
    }
    if rules.split_views_allowed {
        lines.push(SPLIT_VIEWS_NOTE.into());
    }
    lines.push(DATES_NOTE.into());
    lines
}

/// The text `manifest history` prints when the gateway keeps no history for this device. The
/// split-views line stays when the signed manifest allows split views, as it does for a checked
/// history.
pub(crate) fn unavailable_lines(split_views_allowed: bool) -> Vec<String> {
    let mut lines = vec![
        "The gateway does not keep a history for devices. Ask IT to update the gateway.".to_owned(),
    ];
    if split_views_allowed {
        lines.push(SPLIT_VIEWS_NOTE.into());
    }
    lines
}

/// The text `manifest history` prints when the history could not be read after the checkpoint
/// passed. The split-views line stays when the signed manifest allows split views.
pub(crate) fn not_checked_lines(split_views_allowed: bool) -> Vec<String> {
    if split_views_allowed {
        vec![SPLIT_VIEWS_NOTE.into()]
    } else {
        Vec::new()
    }
}

/// `manifest history`: the signed manifest and the company's stored versions, each checked against
/// the log. Writes no file.
pub(crate) async fn company_rules(home: &Home, insecure_dev: bool) -> Result<CompanyRules> {
    let enrolment = home.enrolment()?;
    check_scheme(&enrolment.gateway, insecure_dev)?;
    let local = Manifest::parse(&home.read_file("manifest.toml")?)?;
    if local.hash() != &enrolment.manifest {
        bail!("manifest.toml no longer matches the hash you signed");
    }
    let os = current_os()?;
    let current = preview_controls(local.body(), os);
    let terms = rules::terms_of(local.body(), &enrolment.gateway, os);
    let history = match fetch_history(home, &enrolment, &local).await {
        Ok(history) => history,
        Err(error) => History::NotChecked {
            reason: format!("{error:#}"),
        },
    };
    Ok(CompanyRules {
        signed_hash: enrolment.manifest.clone(),
        current,
        terms,
        history,
        split_views_allowed: rules::split_views_allowed(local.body().log.as_ref()),
    })
}

/// The network part of `company_rules`: one checkpoint, one history fetch, and the grading. A
/// failed check of the log is an alarm; any other failure returns as an error. The route is
/// probed by the fetch itself, after the checkpoint: an older gateway that cannot give a
/// checkpoint (503) ends as `NotChecked` before its 404 is seen.
async fn fetch_history(home: &Home, enrolment: &Enrolment, local: &Manifest) -> Result<History> {
    let http = http_client()?;
    let policy = local.body().log.as_ref();
    let verified =
        match sync_checkpoint_quiet(&http, home, &enrolment.gateway, policy, false).await? {
            Ok(checkpoint) => checkpoint,
            Err(changed) => return Ok(History::Alarm { reason: changed }),
        };
    let body = match history_once(&http, home, enrolment, policy).await? {
        HistoryReply::Body(body) => body,
        HistoryReply::Missing => return Ok(History::Unavailable),
        HistoryReply::Busy(delay) => {
            tokio::time::sleep(delay).await;
            match history_once(&http, home, enrolment, policy).await? {
                HistoryReply::Body(body) => body,
                HistoryReply::Missing => return Ok(History::Unavailable),
                HistoryReply::Busy(_) => bail!(
                    "The gateway could not give a checkpoint your policy accepts (503). Try again shortly."
                ),
            }
        }
    };
    let response: ManifestHistory =
        serde_json::from_slice(&body).context("the history is not readable JSON")?;
    let pins = Pins::load(home)?;
    let checkpoint = match verify_checkpoint_unstored(
        &http,
        &enrolment.gateway,
        &pins.log,
        policy,
        Some(&verified),
        &response.checkpoint,
    )
    .await?
    {
        Ok(checkpoint) => checkpoint,
        Err(error) => {
            return Ok(History::Alarm {
                reason: error.alarm_text(),
            });
        }
    };
    let commitment_text = commitment(enrolment)?;
    Ok(rules::verify_history(
        &response,
        local,
        &commitment_text,
        &checkpoint,
    ))
}

/// The largest `/v1/manifest/history` body the client reads.
const MAX_HISTORY_BYTES: usize = 8 * 1024 * 1024;

/// What one POST to `/v1/manifest/history` answered.
enum HistoryReply {
    Body(Vec<u8>),
    /// 404: a gateway that has no history route.
    Missing,
    /// 503: the wait to use before one more try.
    Busy(Duration),
}

/// One fetch with a new nonce, as `fetch_my_entries_once` makes it.
async fn history_once(
    http: &reqwest::Client,
    home: &Home,
    enrolment: &Enrolment,
    policy: Option<&LogPolicy>,
) -> Result<HistoryReply> {
    let device = DeviceKey::load(&home.0)?;
    let gateway = base(&enrolment.gateway);
    let nonce: Nonce = http
        .post(format!("{gateway}/v1/nonce"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let statement = device_auth_statement(
        DeviceAuthPurpose::ManifestHistory,
        &enrolment.device,
        &nonce.nonce,
    );
    let request = MyEntriesRequest {
        pseudonym: enrolment.device.clone(),
        nonce: nonce.nonce,
        device_key: device.public_key(),
        signature: device.sign(&statement)?,
    };
    let response = http
        .post(format!(
            "{gateway}/v1/manifest/history{}",
            policy_query(policy)
        ))
        .json(&request)
        .send()
        .await?;
    match response.status() {
        reqwest::StatusCode::NOT_FOUND => Ok(HistoryReply::Missing),
        reqwest::StatusCode::SERVICE_UNAVAILABLE => Ok(HistoryReply::Busy(retry_delay(&response))),
        _ => {
            let body = read_limited(response.error_for_status()?, MAX_HISTORY_BYTES).await?;
            Ok(HistoryReply::Body(body))
        }
    }
}

/// Runs `manifest history --json` and prints its document, or its error.
pub(crate) async fn company_rules_json(
    home: &Home,
    insecure_dev: bool,
    json: std::sync::Arc<json_out::Json>,
) -> ExitCode {
    json_out::scope(json, async {
        match company_rules(home, insecure_dev).await {
            Ok(rules) => {
                json_out::document(&rules);
                json_out::settle(ExitCode::SUCCESS)
            }
            Err(error) => json_out::settle(json_out::failed(&format!("{error:#}"))),
        }
    })
    .await
}

/// Runs `manifest history` and prints its text. An alarm is reported as the log check reports
/// one, and exits 2; a history that could not be checked is an error.
pub(crate) async fn company_rules_text(home: &Home, insecure_dev: bool) -> Result<ExitCode> {
    let rules = company_rules(home, insecure_dev).await?;
    match &rules.history {
        History::Unavailable => {
            for line in rules::unavailable_lines(rules.split_views_allowed) {
                println!("{line}");
            }
            Ok(ExitCode::SUCCESS)
        }
        History::Alarm { reason } => {
            report_log(alarm(reason), home);
            Ok(ExitCode::from(2))
        }
        History::NotChecked { reason } => {
            for line in rules::not_checked_lines(rules.split_views_allowed) {
                println!("{line}");
            }
            bail!("{reason}")
        }
        History::Checked { .. } => {
            for line in rules::history_lines(&rules) {
                println!("{line}");
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake_gateway::checkpoint_of;
    use crate::fake_gateway::{Company, FakeGateway, Witness, not_found};
    use crate::test_support::{enrolled_home_with, home_files, witnessed_manifest};
    use crate::{Command, ManifestCommand, prints_json};
    use open_pact_core::{Entry, EntryWithProof, LogHash, inclusion_proof};
    use serde_json::json;

    const MINE: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    const OTHER: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";

    fn base_text() -> String {
        include_str!("../../../examples/manifest.toml").to_owned()
    }

    fn revision(number: u32) -> String {
        format!("{}\n# FICTIONAL revision {number}\n", base_text())
    }

    fn parse(text: &str) -> Manifest {
        Manifest::parse(text.as_bytes()).unwrap()
    }

    fn stored(version: i64, hash: ManifestHash, toml: String, active: bool) -> StoredManifest {
        StoredManifest {
            version,
            created_at: time::OffsetDateTime::UNIX_EPOCH,
            active,
            manifest_hash: hash,
            toml,
        }
    }

    fn entry(index: u64, kind: EntryKind, data: serde_json::Value) -> Entry {
        Entry { index, kind, data }
    }

    /// The checkpoint over `entries`, and each entry with its inclusion proof.
    fn log(entries: &[Entry]) -> (Checkpoint, Vec<EntryWithProof>) {
        let cp = checkpoint_of("log.example.org/test", entries, entries.len() as u64);
        let leaves: Vec<LogHash> = entries.iter().map(Entry::leaf_hash).collect();
        let proven = entries
            .iter()
            .map(|entry| EntryWithProof {
                entry: entry.clone(),
                proof: inclusion_proof(&leaves, entry.index).unwrap(),
            })
            .collect();
        (cp, proven)
    }

    /// The gateway enforces nothing the tests list, unless a test says otherwise.
    fn answer(
        versions: Vec<StoredManifest>,
        more: bool,
        published: Vec<EntryWithProof>,
        device: Vec<EntryWithProof>,
    ) -> ManifestHistory {
        ManifestHistory {
            checkpoint: String::new(),
            enforced: ManifestHash::try_from(OTHER.to_owned()).unwrap(),
            enforced_version: None,
            versions,
            more,
            published,
            device,
        }
    }

    fn rows(history: History) -> (Vec<CheckedVersion>, bool) {
        match history {
            History::Checked { versions, more, .. } => (versions, more),
            other => panic!("expected checked rows, got {other:?}"),
        }
    }

    #[test]
    fn tampered_toml_fails_with_hash_mismatch() {
        let signed = parse(&base_text());
        let (cp, published) = log(&[entry(
            0,
            EntryKind::ManifestPublished,
            json!({"manifest": signed.hash()}),
        )]);
        let tampered = format!("{}\n# changed after the gateway stored it\n", base_text());
        let response = answer(
            vec![stored(1, signed.hash().clone(), tampered.clone(), true)],
            false,
            published,
            Vec::new(),
        );
        let (versions, _) = rows(verify_history(&response, &signed, MINE, &cp));
        let computed = parse(&tampered).hash().clone();
        assert_eq!(
            versions[0].check,
            VersionCheck::Failed {
                reason: FailReason::HashMismatch { computed }
            }
        );
        assert_eq!(versions[0].comparison, Comparison::NotCompared);
        assert!(!versions[0].in_force);
    }

    #[test]
    fn unreadable_toml_fails() {
        let signed = parse(&base_text());
        let (cp, published) = log(&[entry(
            0,
            EntryKind::ManifestPublished,
            json!({"manifest": signed.hash()}),
        )]);
        let response = answer(
            vec![stored(
                1,
                signed.hash().clone(),
                "not a manifest".into(),
                true,
            )],
            false,
            published,
            Vec::new(),
        );
        let (versions, _) = rows(verify_history(&response, &signed, MINE, &cp));
        assert!(matches!(
            versions[0].check,
            VersionCheck::Failed {
                reason: FailReason::Unreadable { .. }
            }
        ));
    }

    #[test]
    fn hash_not_in_log_is_not_in_log() {
        let older = parse(&revision(1));
        let local = parse(&base_text());
        let (cp, published) = log(&[entry(
            0,
            EntryKind::ManifestPublished,
            json!({"manifest": local.hash()}),
        )]);
        let response = answer(
            vec![stored(1, older.hash().clone(), revision(1), false)],
            true,
            published,
            Vec::new(),
        );
        let (versions, more) = rows(verify_history(&response, &local, MINE, &cp));
        assert!(more);
        assert_eq!(versions[0].check, VersionCheck::NotInLog);
    }

    #[test]
    fn accepted_and_published_labels() {
        let (a, b, c) = (
            parse(&base_text()),
            parse(&revision(1)),
            parse(&revision(2)),
        );
        let (cp, proven) = log(&[
            entry(
                0,
                EntryKind::ManifestPublished,
                json!({"manifest": b.hash()}),
            ),
            entry(1, EntryKind::DeviceEnrolled, json!({"commitment": MINE})),
            entry(
                2,
                EntryKind::ManifestAccepted,
                json!({"commitment": MINE, "manifest": b.hash()}),
            ),
            entry(
                3,
                EntryKind::ManifestPublished,
                json!({"manifest": c.hash()}),
            ),
        ]);
        let published = vec![proven[0].clone(), proven[3].clone()];
        let device = vec![proven[1].clone(), proven[2].clone()];
        let response = answer(
            vec![
                stored(3, c.hash().clone(), revision(2), true),
                stored(2, b.hash().clone(), revision(1), false),
            ],
            false,
            published,
            device,
        );
        let (versions, _) = rows(verify_history(&response, &a, MINE, &cp));
        assert_eq!(versions[0].check, VersionCheck::Published { log_index: 3 });
        assert_eq!(
            versions[1].check,
            VersionCheck::AcceptedInLog { log_index: 2 }
        );
        assert_eq!(versions[2].version, None);
        assert_eq!(versions[2].check, VersionCheck::NotStored);
    }

    #[test]
    fn another_commitment_is_an_alarm() {
        let a = parse(&base_text());
        let (cp, proven) = log(&[
            entry(
                0,
                EntryKind::ManifestPublished,
                json!({"manifest": a.hash()}),
            ),
            entry(1, EntryKind::DeviceEnrolled, json!({"commitment": OTHER})),
        ]);
        let response = answer(
            Vec::new(),
            false,
            vec![proven[0].clone()],
            vec![proven[1].clone()],
        );
        let History::Alarm { reason } = verify_history(&response, &a, MINE, &cp) else {
            panic!("expected an alarm");
        };
        assert_eq!(reason, "the gateway returned another device's entry");
    }

    #[test]
    fn bad_proof_is_an_alarm() {
        let a = parse(&base_text());
        let (cp, mut proven) = log(&[
            entry(
                0,
                EntryKind::ManifestPublished,
                json!({"manifest": a.hash()}),
            ),
            entry(1, EntryKind::ManifestPublished, json!({"manifest": OTHER})),
        ]);
        proven[0].proof[0] = LogHash([0; 32]);
        let response = answer(
            Vec::new(),
            false,
            vec![proven[0].clone(), proven[1].clone()],
            Vec::new(),
        );
        assert!(matches!(
            verify_history(&response, &a, MINE, &cp),
            History::Alarm { .. }
        ));
    }

    #[test]
    fn index_outside_checkpoint_is_an_alarm() {
        let a = parse(&base_text());
        let (cp, mut proven) = log(&[entry(
            0,
            EntryKind::ManifestPublished,
            json!({"manifest": a.hash()}),
        )]);
        proven[0].entry.index = cp.size;
        let response = answer(Vec::new(), false, proven, Vec::new());
        let History::Alarm { reason } = verify_history(&response, &a, MINE, &cp) else {
            panic!("expected an alarm");
        };
        assert_eq!(
            reason,
            "the gateway returned an entry outside the checkpoint"
        );
    }

    #[test]
    fn current_mismatch_adds_a_row_unless_more_versions_exist() {
        let local = parse(&base_text());
        let (cp, _) = log(&[]);
        let newer = parse(&revision(1));
        let signed = answer(
            vec![stored(1, local.hash().clone(), base_text(), true)],
            false,
            Vec::new(),
            Vec::new(),
        );
        let (versions, _) = rows(verify_history(&signed, &local, MINE, &cp));
        assert_eq!(versions[0].check, VersionCheck::SignedHere);
        assert_eq!(versions.len(), 1);

        let hidden = answer(
            vec![stored(2, newer.hash().clone(), revision(1), true)],
            false,
            Vec::new(),
            Vec::new(),
        );
        let (versions, _) = rows(verify_history(&hidden, &local, MINE, &cp));
        assert_eq!(versions.len(), 2);
        assert_eq!(versions[1].version, None);
        assert_eq!(versions[1].check, VersionCheck::NotStored);
        assert_eq!(&versions[1].manifest_hash, local.hash());

        let partial = answer(
            vec![stored(2, newer.hash().clone(), revision(1), true)],
            true,
            Vec::new(),
            Vec::new(),
        );
        let (versions, more) = rows(verify_history(&partial, &local, MINE, &cp));
        assert!(more);
        assert_eq!(versions.len(), 1);
    }

    /// The demo text with another longest age of a claim: a change the lists can show.
    fn with_max_age(age: &str) -> String {
        let text = base_text().replace(
            "claim_max_age = \"24h\"",
            &format!("claim_max_age = \"{age}\""),
        );
        assert_ne!(text, base_text());
        text
    }

    #[test]
    fn changes_name_the_older_version_that_they_were_compared_with() {
        let (a, c) = (parse(&base_text()), parse(&with_max_age("12h")));
        let (cp, _) = log(&[]);
        let response = answer(
            vec![
                stored(3, c.hash().clone(), with_max_age("12h"), true),
                stored(
                    2,
                    ManifestHash::try_from(OTHER.to_owned()).unwrap(),
                    "not a manifest".into(),
                    false,
                ),
                stored(1, a.hash().clone(), base_text(), false),
            ],
            false,
            Vec::new(),
            Vec::new(),
        );
        let (versions, _) = rows(verify_history(&response, &a, MINE, &cp));
        assert_eq!(
            versions[0].comparison,
            Comparison::Against {
                version: 1,
                changes: manifest_change_list(&a, &c)
            }
        );
        assert_eq!(versions[1].comparison, Comparison::NotCompared);
        assert_eq!(versions[2].comparison, Comparison::First);
    }

    #[test]
    fn a_row_that_failed_its_hash_check_feeds_no_comparison() {
        // Version 2 keeps its old fingerprint, but its text has another longest age.
        let (a, c) = (parse(&base_text()), parse(&with_max_age("12h")));
        let (cp, _) = log(&[]);
        let response = answer(
            vec![
                stored(3, c.hash().clone(), with_max_age("12h"), true),
                stored(2, a.hash().clone(), with_max_age("6h"), false),
                stored(1, a.hash().clone(), base_text(), false),
            ],
            false,
            Vec::new(),
            Vec::new(),
        );
        let (versions, _) = rows(verify_history(&response, &a, MINE, &cp));
        assert!(matches!(versions[1].check, VersionCheck::Failed { .. }));
        assert_eq!(versions[1].comparison, Comparison::NotCompared);
        // Version 3 shows its change against version 1, not the failed text of version 2.
        assert_eq!(
            versions[0].comparison,
            Comparison::Against {
                version: 1,
                changes: manifest_change_list(&a, &c)
            }
        );
    }

    #[test]
    fn first_version_only_when_no_older_row_exists_and_the_gateway_holds_no_more() {
        let (a, b) = (parse(&base_text()), parse(&with_max_age("12h")));
        let (cp, _) = log(&[]);
        let listed = |more: bool, oldest_text: String| {
            answer(
                vec![
                    stored(2, b.hash().clone(), with_max_age("12h"), true),
                    stored(1, a.hash().clone(), oldest_text, false),
                ],
                more,
                Vec::new(),
                Vec::new(),
            )
        };
        // The oldest row is the last one and nothing older is stored.
        let (versions, _) = rows(verify_history(&listed(false, base_text()), &a, MINE, &cp));
        assert_eq!(versions[1].comparison, Comparison::First);
        // The gateway holds older versions than the list.
        let (versions, _) = rows(verify_history(&listed(true, base_text()), &a, MINE, &cp));
        assert_eq!(versions[1].comparison, Comparison::NoEarlierVerified);
        // The only older row failed its hash check.
        let (versions, _) = rows(verify_history(
            &listed(false, with_max_age("6h")),
            &a,
            MINE,
            &cp,
        ));
        assert_eq!(versions[0].comparison, Comparison::NoEarlierVerified);
    }

    #[test]
    fn a_row_is_in_force_by_the_hash_the_gateway_enforces_not_by_the_stored_flag() {
        let (a, b) = (parse(&base_text()), parse(&with_max_age("12h")));
        let (cp, _) = log(&[]);
        let mut response = answer(
            vec![
                stored(2, b.hash().clone(), with_max_age("12h"), true),
                stored(1, a.hash().clone(), base_text(), false),
            ],
            false,
            Vec::new(),
            Vec::new(),
        );
        // The database says version 2 is active. This gateway instance still enforces version 1.
        response.enforced = a.hash().clone();
        let (versions, _) = rows(verify_history(&response, &a, MINE, &cp));
        assert!(versions[0].stored_active && !versions[0].in_force);
        assert!(!versions[1].stored_active && versions[1].in_force);
        // A row whose text failed its check is not marked, whatever its fingerprint says.
        response.versions[1].toml = with_max_age("6h");
        let (versions, _) = rows(verify_history(&response, &a, MINE, &cp));
        assert!(versions.iter().all(|row| !row.in_force));
    }

    #[test]
    fn the_checked_answer_keeps_the_hash_the_gateway_enforces() {
        let a = parse(&base_text());
        let (cp, _) = log(&[]);
        let mut response = answer(
            vec![stored(1, a.hash().clone(), base_text(), true)],
            false,
            Vec::new(),
            Vec::new(),
        );
        response.enforced = a.hash().clone();
        let History::Checked { enforced, .. } = verify_history(&response, &a, MINE, &cp) else {
            panic!("expected checked rows");
        };
        assert_eq!(&enforced, a.hash());
    }

    #[test]
    fn the_text_claims_no_more_than_the_log_showed() {
        let (a, b, c) = (
            parse(&base_text()),
            parse(&revision(1)),
            parse(&revision(2)),
        );
        let (cp, proven) = log(&[
            entry(
                0,
                EntryKind::ManifestPublished,
                json!({"manifest": b.hash()}),
            ),
            entry(
                1,
                EntryKind::ManifestPublished,
                json!({"manifest": c.hash()}),
            ),
        ]);
        let response = answer(
            vec![
                stored(3, c.hash().clone(), revision(2), true),
                stored(2, b.hash().clone(), revision(1), false),
                stored(1, a.hash().clone(), base_text(), false),
            ],
            false,
            proven,
            Vec::new(),
        );
        let history = verify_history(&response, &a, MINE, &cp);
        let rules = CompanyRules {
            signed_hash: a.hash().clone(),
            current: Vec::new(),
            terms: terms_of(
                a.body(),
                "https://pact.example.com",
                open_pact_core::Os::Linux,
            ),
            history,
            split_views_allowed: false,
        };
        let text = history_lines(&rules).join("\n");
        assert!(
            text.contains(
                "published by the company; this device's agreement is not shown in the log"
            ),
            "{text}"
        );
        assert!(!text.contains("not agreed"), "{text}");
        assert!(!text.contains("split views"), "{text}");
        // A published hash that no log entry lists says only what the answer lacks.
        let unlisted = answer(
            vec![stored(1, b.hash().clone(), revision(1), false)],
            true,
            Vec::new(),
            Vec::new(),
        );
        let rules = CompanyRules {
            history: verify_history(&unlisted, &a, MINE, &cp),
            ..rules
        };
        let text = history_lines(&rules).join("\n");
        assert!(
            text.contains("the gateway's answer carries no log proof for this version"),
            "{text}"
        );
        assert!(!text.contains("not in the log"), "{text}");
    }

    #[test]
    fn the_text_says_when_the_manifest_allows_split_views() {
        let a = parse(&base_text());
        let (cp, _) = log(&[]);
        let response = answer(Vec::new(), false, Vec::new(), Vec::new());
        let rules = CompanyRules {
            signed_hash: a.hash().clone(),
            current: Vec::new(),
            terms: terms_of(
                a.body(),
                "https://pact.example.com",
                open_pact_core::Os::Linux,
            ),
            history: verify_history(&response, &a, MINE, &cp),
            split_views_allowed: true,
        };
        assert!(history_lines(&rules).contains(&SPLIT_VIEWS_NOTE.to_string()));
    }

    #[test]
    fn a_history_that_could_not_be_read_keeps_the_split_views_line_when_the_manifest_allows_it() {
        assert_eq!(not_checked_lines(true), vec![SPLIT_VIEWS_NOTE.to_string()]);
        assert!(not_checked_lines(false).is_empty());
    }

    #[test]
    fn an_unavailable_history_keeps_the_split_views_line_when_the_manifest_allows_it() {
        assert!(unavailable_lines(true).contains(&SPLIT_VIEWS_NOTE.to_string()));
        assert!(!unavailable_lines(false).contains(&SPLIT_VIEWS_NOTE.to_string()));
    }

    #[test]
    fn a_manifest_without_witnesses_that_allows_split_views_says_so() {
        let witnessed = parse(&base_text());
        assert!(!split_views_allowed(witnessed.body().log.as_ref()));
        let open = base_text()
            .lines()
            .filter(|line| !line.starts_with("witness"))
            .collect::<Vec<_>>()
            .join("\n")
            .replace(
                "[log]",
                "[log]\nallow_split_views = true\nwitnesses = []\nwitness_quorum = 0",
            );
        let open = parse(&open);
        assert!(split_views_allowed(open.body().log.as_ref()));
        // No log policy at all allows it too, as the warning of the log checks says.
        assert!(split_views_allowed(None));
    }

    #[test]
    fn the_terms_list_this_system_first_and_every_system_with_its_grace() {
        let manifest = parse(&base_text());
        let terms = terms_of(
            manifest.body(),
            "https://pact.example.com",
            open_pact_core::Os::Windows,
        );
        assert_eq!(terms.issuer, manifest.body().issuer);
        assert_eq!(terms.gateway, "https://pact.example.com");
        assert_eq!(terms.retention, manifest.body().claim_retention.to_string());
        let systems: Vec<(open_pact_core::Os, bool)> = terms
            .systems
            .iter()
            .map(|system| (system.os, system.here))
            .collect();
        assert_eq!(
            systems,
            [
                (open_pact_core::Os::Windows, true),
                (open_pact_core::Os::Macos, false),
                (open_pact_core::Os::Linux, false),
            ]
        );
        for system in &terms.systems {
            assert_eq!(system.controls.len(), manifest.body().controls.len());
        }
        let first = &manifest.body().controls[0];
        assert_eq!(terms.systems[0].controls[0].id, first.id);
        assert_eq!(terms.systems[0].controls[0].grace, first.grace.to_string());
    }

    #[test]
    fn a_control_explains_itself_and_this_computer_lists_only_what_applies_to_it() {
        let manifest = parse(&base_text());
        let terms = terms_of(
            manifest.body(),
            "https://pact.example.com",
            open_pact_core::Os::Macos,
        );
        let control = |id: &str| {
            terms.systems[0]
                .controls
                .iter()
                .find(|control| control.id == id)
                .unwrap()
        };
        // The manifest's own text and reference win over the default text of the check.
        assert_eq!(
            control("disk_encryption").description.as_deref(),
            Some("A lost laptop must not expose client data.")
        );
        assert_eq!(
            control("disk_encryption").reference.as_deref(),
            Some("Client contract, security annex, 4.2")
        );
        // Without a text of its own, the control carries none: the apps say its built-in check.
        assert_eq!(control("firewall").description, None);
        assert_eq!(control("firewall").reference, None);
        // The example manifest says n/a on macOS for some controls, and the flag follows it.
        let not_applicable: Vec<&str> = terms.systems[0]
            .controls
            .iter()
            .filter(|control| control.not_applicable)
            .map(|control| control.id.as_str())
            .collect();
        assert!(!not_applicable.is_empty());
        for (index, control) in terms.systems[0].controls.iter().enumerate() {
            assert_eq!(
                control.not_applicable,
                manifest.body().controls[index]
                    .required
                    .get(&open_pact_core::Os::Macos)
                    .is_some_and(|accepted| accepted.to_string() == "n/a"),
                "{}",
                control.id
            );
        }
        // This computer drops them from its list, with their places kept; another system lists all.
        let here: Vec<&str> = terms.systems[0]
            .listed()
            .map(|(_, control)| control.id.as_str())
            .collect();
        assert_eq!(
            here.len(),
            terms.systems[0].controls.len() - not_applicable.len()
        );
        assert!(not_applicable.iter().all(|id| !here.contains(id)));
        for (index, control) in terms.systems[0].listed() {
            assert_eq!(terms.systems[0].controls[index].id, control.id);
        }
        assert_eq!(
            terms.systems[1].listed().count(),
            terms.systems[1].controls.len()
        );
    }

    #[test]
    fn a_blank_description_counts_as_none() {
        let text = base_text().replace(
            "rationale = \"A lost laptop must not expose client data.\"",
            "rationale = \"   \"",
        );
        let manifest = parse(&text);
        let terms = terms_of(
            manifest.body(),
            "https://pact.example.com",
            open_pact_core::Os::Linux,
        );
        let disk = &terms.systems[0].controls[0];
        assert_eq!(disk.id, "disk_encryption");
        assert_eq!(disk.description, None);
    }

    /// The rules that `company_rules` returns when the gateway answers `/v1/manifest/history` with
    /// `status` and `body`, after a good checkpoint. The call writes no file.
    async fn rules_from_history_answer(status: u16, body: String) -> (CompanyRules, ManifestHash) {
        let company = Company::new();
        let witness = Witness::new();
        let toml = witnessed_manifest(&witness);
        let manifest = Manifest::parse(toml.as_bytes()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), "", &company, &toml);
        let cp = checkpoint_of(
            company.log.origin(),
            &[Entry {
                index: 0,
                kind: EntryKind::ManifestPublished,
                data: json!({"manifest": manifest.hash()}),
            }],
            1,
        );
        let mut note = company.sign(&cp);
        witness.cosign(
            &mut note,
            u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap(),
        );
        let published = Company::published(&toml, &company.key);
        let log = company.log.vkey();
        let note = note.to_string();
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => (200, published.clone()),
            "GET /v1/log/key" => (200, log.clone()),
            "GET /v1/log/checkpoint" => (200, note.clone()),
            "POST /v1/nonce" => (200, json!({"nonce": "history-nonce"}).to_string()),
            "POST /v1/manifest/history" => (status, body.clone()),
            _ => not_found(),
        })
        .await;
        let mut enrolment = home.enrolment().unwrap();
        enrolment.gateway = gateway.url.clone();
        home.write("enrolment.json", &serde_json::to_vec(&enrolment).unwrap())
            .unwrap();
        let before = home_files(&home);

        let rules = company_rules(&home, true).await.unwrap();

        assert_eq!(home_files(&home), before, "the history writes no file");
        assert_eq!(rules.signed_hash, enrolment.manifest);
        (rules, enrolment.manifest)
    }

    #[tokio::test]
    async fn manifest_history_is_unavailable_on_an_older_gateway_and_writes_nothing() {
        let (rules, _) = rules_from_history_answer(404, String::new()).await;

        assert!(
            matches!(rules.history, History::Unavailable),
            "{:?}",
            rules.history
        );
        // The witnessed manifest of the test needs a cosignature, so it allows no split view.
        assert!(!rules.split_views_allowed);
    }

    #[tokio::test]
    async fn a_history_larger_than_the_limit_is_not_checked() {
        let body = "x".repeat(MAX_HISTORY_BYTES + 1);

        let (rules, _) = rules_from_history_answer(200, body).await;

        let History::NotChecked { reason } = rules.history else {
            panic!("expected an unchecked history, got {:?}", rules.history);
        };
        assert!(reason.contains("larger than 8 MiB"), "{reason}");
    }

    #[test]
    fn manifest_history_json_prints_json_and_the_text_form_does_not() {
        assert!(prints_json(&Command::Manifest {
            command: ManifestCommand::History { json: true }
        }));
        assert!(!prints_json(&Command::Manifest {
            command: ManifestCommand::History { json: false }
        }));
    }
}
