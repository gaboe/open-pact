//! The transparency log: pins, checkpoint checks, the device entries, and log alarms.

use crate::approval::WaitError;
use crate::command::client_command;
use crate::device_key::DeviceKey;
use crate::gateway::{Nonce, PublishedManifest, base, get_json, get_text, is_retryable_http_error};
use crate::home::{COMPANY_KEY, Enrolment, Home, LEGACY_LOG_HEAD, LOG_CHECKPOINT, LOG_KEY};
use crate::log_command::commitment;
use crate::manifest::manifest_change_notice;
use crate::rules;
use anyhow::Context;
use anyhow::Result;
use anyhow::bail;
use open_pact_core::{
    Checkpoint, DeviceAuthPurpose, DeviceStatus, Entry, EntryKind, LogHash, LogKey, LogPolicy,
    Manifest, ManifestHash, MyEntries, MyEntriesRequest, Note, device_auth_statement,
    verify_consistency, verify_cosignatures, verify_inclusion,
};
use serde::{Deserialize, Serialize};
#[cfg(test)]
use serde_json::json;
use std::time::Duration;

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub(crate) struct OwnEntries {
    pub(crate) manifest: u64,
    pub(crate) enrolment: u64,
}

#[derive(Deserialize)]
pub(crate) struct Proof {
    pub(crate) proof: Vec<LogHash>,
}

#[derive(Debug)]
pub(crate) enum CheckpointVerifyError {
    Network(anyhow::Error),
    Alarm(String),
}

impl CheckpointVerifyError {
    pub(crate) fn alarm_text(self) -> String {
        match self {
            Self::Network(error) => {
                format!("no consistency proof from the gateway: {error:#}")
            }
            Self::Alarm(message) => message,
        }
    }
}

pub(crate) enum LogSync {
    Verified(Checkpoint, OwnEntries),
    /// The gateway holds the acceptance of the manifest it enforces, which this device has not
    /// signed yet. The owner runs `accept`; nothing is wrong with the log.
    AcceptPending(ManifestHash),
    Alarm(String),
}

pub(crate) fn alarm(e: impl std::fmt::Display) -> LogSync {
    LogSync::Alarm(e.to_string())
}

pub(crate) struct Pins {
    pub(crate) company: String,
    pub(crate) log: LogKey,
}

impl Pins {
    pub(crate) fn load(home: &Home) -> Result<Pins> {
        let (Some(company), Some(log)) = (home.read_text(COMPANY_KEY)?, home.read_text(LOG_KEY)?)
        else {
            bail!(
                "this device has no pinned company key and log key; run `open-pact-client join <invitation from IT>`"
            );
        };
        Ok(Pins {
            company: company.trim().to_string(),
            log: LogKey::parse(log.trim())?,
        })
    }

    pub(crate) fn save(&self, home: &Home) -> Result<()> {
        home.write(COMPANY_KEY, format!("{}\n", self.company).as_bytes())?;
        home.write(LOG_KEY, format!("{}\n", self.log.vkey()).as_bytes())?;
        Ok(())
    }

    /// What differs between the pinned keys and the ones a gateway serves, if anything.
    pub(crate) fn differs(&self, company: &str, log: &str) -> Option<String> {
        if company != self.company {
            return Some(format!(
                "the company key changed: pinned {}, gateway now shows {company}",
                self.company
            ));
        }
        if log.trim() != self.log.vkey() {
            return Some(format!(
                "the log key changed: pinned {}, gateway now shows {}",
                self.log.vkey(),
                log.trim()
            ));
        }
        None
    }

    async fn compare(&self, http: &reqwest::Client, gateway: &str) -> Result<Option<String>> {
        let published: PublishedManifest =
            get_json(http, format!("{}/v1/manifest", base(gateway))).await?;
        let log = get_text(http, format!("{}/v1/log/key", base(gateway))).await?;
        Ok(self.differs(&published.company.key.fingerprint(), &log))
    }
}

/// Fetches the gateway's checkpoint and verifies it against the one stored on this device.
pub(crate) async fn sync_checkpoint(
    http: &reqwest::Client,
    home: &Home,
    gateway: &str,
    policy: Option<&LogPolicy>,
) -> Result<Result<Checkpoint, String>> {
    sync_checkpoint_with(http, home, gateway, policy, true).await
}

/// `sync_checkpoint`, which with `store` false verifies the checkpoint and keeps nothing. It
/// warns on stderr when the policy allows split views.
pub(crate) async fn sync_checkpoint_with(
    http: &reqwest::Client,
    home: &Home,
    gateway: &str,
    policy: Option<&LogPolicy>,
    store: bool,
) -> Result<Result<Checkpoint, String>> {
    let checked = sync_checkpoint_quiet(http, home, gateway, policy, store).await?;
    if checked.is_ok() && rules::split_views_allowed(policy) {
        eprintln!(
            "\n!!! WARNING: SPLIT VIEWS ALLOWED !!!\n\
             The signed manifest sets allow_split_views = true and lists no witnesses. The gateway \
             could show this device another log history than other devices (a split view) and \
             nothing here would notice.\n"
        );
    }
    Ok(checked)
}

/// `sync_checkpoint_with` without the split-views warning, for a caller that says it in its own
/// output: the rules history adds its note to the text it prints.
pub(crate) async fn sync_checkpoint_quiet(
    http: &reqwest::Client,
    home: &Home,
    gateway: &str,
    policy: Option<&LogPolicy>,
    store: bool,
) -> Result<Result<Checkpoint, String>> {
    let pins = Pins::load(home)?;
    if let Some(changed) = pins.compare(http, gateway).await? {
        return Ok(Err(changed));
    }
    let prev = home.checkpoint()?;
    let text = get_checkpoint(http, gateway, policy).await?;
    let checked = if store {
        verify_checkpoint(http, home, gateway, &pins.log, policy, prev.as_ref(), &text).await?
    } else {
        verify_checkpoint_unstored(http, gateway, &pins.log, policy, prev.as_ref(), &text).await?
    };
    Ok(match checked {
        Ok(new) => Ok(new),
        Err(e) => Err(e.alarm_text()),
    })
}

/// Verifies a checkpoint note from the gateway: the pinned log key, the manifest's witness policy,
/// and that it extends `prev`, the last checkpoint this device verified. The first checkpoint
/// trusts the same signature and witness policy. Stores the note only if all hold.
pub(crate) async fn verify_checkpoint(
    http: &reqwest::Client,
    home: &Home,
    gateway: &str,
    key: &LogKey,
    policy: Option<&LogPolicy>,
    prev: Option<&Checkpoint>,
    text: &str,
) -> Result<Result<Checkpoint, CheckpointVerifyError>> {
    let checked = verify_checkpoint_unstored(http, gateway, key, policy, prev, text).await?;
    if checked.is_ok() {
        home.write(LOG_CHECKPOINT, text.as_bytes())?;
    }
    Ok(checked)
}

/// The checks of `verify_checkpoint` without storing the note.
pub(crate) async fn verify_checkpoint_unstored(
    http: &reqwest::Client,
    gateway: &str,
    key: &LogKey,
    policy: Option<&LogPolicy>,
    prev: Option<&Checkpoint>,
    text: &str,
) -> Result<Result<Checkpoint, CheckpointVerifyError>> {
    let now = u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).context("clock")?;
    let new = match Note::parse(text).and_then(|note| {
        let checkpoint = key.verify(&note)?;
        verify_cosignatures(policy, &checkpoint, &note, now)?;
        Ok(checkpoint)
    }) {
        Ok(checkpoint) => checkpoint,
        Err(e) => return Ok(Err(CheckpointVerifyError::Alarm(e.to_string()))),
    };
    let checked = match prev {
        None => Ok(()),
        Some(old) if old.size == new.size => {
            verify_consistency(old.size, new.size, &old.root, &new.root, &[])
                .map_err(|e| CheckpointVerifyError::Alarm(e.to_string()))
        }
        Some(old) => {
            let url = format!(
                "{}/v1/log/proof/consistency?from={}&to={}",
                base(gateway),
                old.size,
                new.size
            );
            let proof = async {
                let response = http.get(&url).send().await.map_err(|error| {
                    let error = anyhow::Error::from(error);
                    if error.chain().any(|cause| {
                        cause
                            .downcast_ref::<reqwest::Error>()
                            .is_some_and(is_retryable_http_error)
                    }) {
                        CheckpointVerifyError::Network(error)
                    } else {
                        CheckpointVerifyError::Alarm(error.to_string())
                    }
                })?;
                let response = response.error_for_status().map_err(|error| {
                    let error = anyhow::Error::from(error);
                    if error.chain().any(|cause| {
                        cause
                            .downcast_ref::<reqwest::Error>()
                            .is_some_and(is_retryable_http_error)
                    }) {
                        CheckpointVerifyError::Network(error)
                    } else {
                        CheckpointVerifyError::Alarm(error.to_string())
                    }
                })?;
                let bytes = response
                    .bytes()
                    .await
                    .map_err(|error| CheckpointVerifyError::Network(error.into()))?;
                serde_json::from_slice::<Proof>(&bytes).map_err(|error| {
                    CheckpointVerifyError::Alarm(format!(
                        "GET {url}: error decoding response body: {error}"
                    ))
                })
            }
            .await;
            match proof {
                Ok(p) => verify_consistency(old.size, new.size, &old.root, &new.root, &p.proof)
                    .map_err(|e| CheckpointVerifyError::Alarm(e.to_string())),
                Err(CheckpointVerifyError::Network(error)) => {
                    Err(CheckpointVerifyError::Network(error))
                }
                Err(CheckpointVerifyError::Alarm(message)) => Err(CheckpointVerifyError::Alarm(
                    format!("no consistency proof from the gateway: {message}"),
                )),
            }
        }
    };
    if let Err(e) = checked {
        return Ok(Err(e));
    }
    Ok(Ok(new))
}

fn signed_manifest_entry(enrolment: &Enrolment) -> impl Fn(&Entry) -> bool + '_ {
    |e: &Entry| {
        e.kind == EntryKind::ManifestPublished && e.data["manifest"] == enrolment.manifest.as_str()
    }
}

fn own_enrolment_entry(commitment: &str) -> impl Fn(&Entry) -> bool + '_ {
    move |e: &Entry| e.kind == EntryKind::DeviceEnrolled && e.data["commitment"] == commitment
}

/// The gateway answers 503 with Retry-After when it cannot give a note the client's policy would
/// accept. The wait is the header's whole seconds from 1 to 10, else 5 seconds.
pub(crate) fn retry_delay(response: &reqwest::Response) -> Duration {
    parse_retry_after(
        response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
    )
}

fn parse_retry_after(value: Option<&str>) -> Duration {
    value
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|s| (1..=10).contains(s))
        .map_or(Duration::from_secs(5), Duration::from_secs)
}

/// The `?policy=` query that tells the gateway which witness policy this client verifies with:
/// the policy as JSON in base64url, at most 4 KiB. A larger or missing policy sends no query.
pub(crate) fn policy_query(policy: Option<&LogPolicy>) -> String {
    use base64::Engine as _;
    let Some(policy) = policy else {
        return String::new();
    };
    let Ok(json) = serde_json::to_vec(policy) else {
        return String::new();
    };
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json);
    if encoded.len() > 4096 {
        return String::new();
    }
    format!("?policy={encoded}")
}

/// Fetches the checkpoint note. On 503 it waits as the gateway says and asks once more.
pub(crate) async fn get_checkpoint(
    http: &reqwest::Client,
    gateway: &str,
    policy: Option<&LogPolicy>,
) -> Result<String> {
    let url = format!(
        "{}/v1/log/checkpoint{}",
        base(gateway),
        policy_query(policy)
    );
    for attempt in 0..2 {
        let response = http
            .get(&url)
            .send()
            .await
            .with_context(|| format!("GET {url}"))?;
        if response.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE && attempt == 0 {
            tokio::time::sleep(retry_delay(&response)).await;
            continue;
        }
        return response
            .error_for_status()?
            .text()
            .await
            .with_context(|| format!("GET {url}"));
    }
    unreachable!("the second attempt returns")
}

/// `POST /v1/log/mine`. On 503 it waits as the gateway says and repeats the whole fetch with a
/// new nonce, once.
pub(crate) async fn fetch_my_entries(
    http: &reqwest::Client,
    home: &Home,
    enrolment: &Enrolment,
    policy: Option<&LogPolicy>,
) -> Result<MyEntries> {
    match fetch_my_entries_once(http, home, enrolment, policy).await? {
        Ok(entries) => Ok(entries),
        Err(delay) => {
            tokio::time::sleep(delay).await;
            fetch_my_entries_once(http, home, enrolment, policy)
                .await?
                .map_err(|_| anyhow::anyhow!("The gateway could not give a checkpoint your policy accepts (503). Try again shortly."))
        }
    }
}

/// One fetch; `Ok(Err(delay))` is a 503 with the wait to use.
async fn fetch_my_entries_once(
    http: &reqwest::Client,
    home: &Home,
    enrolment: &Enrolment,
    policy: Option<&LogPolicy>,
) -> Result<std::result::Result<MyEntries, Duration>> {
    let device = DeviceKey::load(&home.0)?;
    let gateway = base(&enrolment.gateway);
    let nonce: Nonce = http
        .post(format!("{gateway}/v1/nonce"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let statement =
        device_auth_statement(DeviceAuthPurpose::LogMine, &enrolment.device, &nonce.nonce);
    let request = MyEntriesRequest {
        pseudonym: enrolment.device.clone(),
        nonce: nonce.nonce,
        device_key: device.public_key(),
        signature: device.sign(&statement)?,
    };
    let response = http
        .post(format!("{gateway}/v1/log/mine{}", policy_query(policy)))
        .json(&request)
        .send()
        .await?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Err(anyhow::anyhow!(
            "The gateway does not support this client version. Ask IT to update the gateway to 0.4.0 or later."
        ));
    }
    if response.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE {
        return Ok(Err(retry_delay(&response)));
    }
    Ok(Ok(response.error_for_status()?.json().await?))
}

/// What the gateway owes the owner of a device under an older manifest: consent to the manifest it
/// enforces now. `deadline` is when access ends without it, as the gateway computed it, in RFC 3339;
/// it is None while no claim has started a grace.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct Consent {
    pub(crate) manifest: ManifestHash,
    pub(crate) deadline: Option<String>,
}

/// The answer of `/v1/device/status`. An old gateway sends no `consent`.
#[derive(Deserialize)]
pub(crate) struct DeviceAnswer {
    pub(crate) state: DeviceStatus,
    #[serde(default)]
    pub(crate) consent: Option<Consent>,
}

pub(crate) async fn status_after_log_denial(
    http: &reqwest::Client,
    home: &Home,
    enrolment: &Enrolment,
) -> Result<DeviceStatus> {
    Ok(device_answer(http, home, enrolment).await?.state)
}

pub(crate) async fn device_answer(
    http: &reqwest::Client,
    home: &Home,
    enrolment: &Enrolment,
) -> Result<DeviceAnswer> {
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
        DeviceAuthPurpose::DeviceStatus,
        &enrolment.device,
        &nonce.nonce,
    );
    let request = MyEntriesRequest {
        pseudonym: enrolment.device.clone(),
        nonce: nonce.nonce,
        device_key: device.public_key(),
        signature: device.sign(&statement)?,
    };
    Ok(http
        .post(format!("{gateway}/v1/device/status"))
        .json(&request)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?)
}

pub(crate) async fn fetch_my_entries_for_wait(
    http: &reqwest::Client,
    home: &Home,
    enrolment: &Enrolment,
    policy: Option<&LogPolicy>,
) -> std::result::Result<MyEntries, WaitError> {
    match fetch_my_entries_for_wait_once(http, home, enrolment, policy).await? {
        Ok(entries) => Ok(entries),
        Err(delay) => {
            tokio::time::sleep(delay).await;
            fetch_my_entries_for_wait_once(http, home, enrolment, policy)
                .await?
                .map_err(|_| WaitError::Network)
        }
    }
}

async fn fetch_my_entries_for_wait_once(
    http: &reqwest::Client,
    home: &Home,
    enrolment: &Enrolment,
    policy: Option<&LogPolicy>,
) -> std::result::Result<std::result::Result<MyEntries, Duration>, WaitError> {
    let device = DeviceKey::load(&home.0).map_err(WaitError::Fatal)?;
    let gateway = base(&enrolment.gateway);
    let nonce_bytes = http
        .post(format!("{gateway}/v1/nonce"))
        .send()
        .await
        .map_err(|error| WaitError::from_error(error.into()))?
        .error_for_status()
        .map_err(|error| WaitError::from_error(error.into()))?
        .bytes()
        .await
        .map_err(WaitError::body_error)?;
    let nonce: Nonce =
        serde_json::from_slice(&nonce_bytes).map_err(|error| WaitError::Fatal(error.into()))?;
    let statement =
        device_auth_statement(DeviceAuthPurpose::LogMine, &enrolment.device, &nonce.nonce);
    let request = MyEntriesRequest {
        pseudonym: enrolment.device.clone(),
        nonce: nonce.nonce,
        device_key: device.public_key(),
        signature: device.sign(&statement).map_err(WaitError::Fatal)?,
    };
    let response = http
        .post(format!("{gateway}/v1/log/mine{}", policy_query(policy)))
        .json(&request)
        .send()
        .await
        .map_err(|error| WaitError::from_error(error.into()))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Err(WaitError::Fatal(anyhow::anyhow!(
            "The gateway does not support this client version. Ask IT to update the gateway to 0.4.0 or later."
        )));
    }
    if response.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE {
        return Ok(Err(retry_delay(&response)));
    }
    let bytes = response
        .error_for_status()
        .map_err(|error| WaitError::from_error(error.into()))?
        .bytes()
        .await
        .map_err(WaitError::body_error)?;
    serde_json::from_slice(&bytes)
        .map(Ok)
        .map_err(|error| WaitError::Fatal(error.into()))
}

pub(crate) fn verify_my_entries(
    response: &MyEntries,
    enrolment: &Enrolment,
    commitment: &str,
    cp: &Checkpoint,
    enforced: &ManifestHash,
) -> Result<OwnEntries, OwnEntriesError> {
    let alarm = |error: String| OwnEntriesError::Alarm(error);
    for item in std::iter::once(&response.manifest).chain(&response.device) {
        if item.entry.index >= cp.size {
            return Err(alarm("own entry is outside the checkpoint".into()));
        }
        verify_inclusion(
            &item.entry.leaf_hash(),
            item.entry.index,
            cp.size,
            &item.proof,
            &cp.root,
        )
        .map_err(|e| alarm(e.to_string()))?;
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
        return Err(alarm("the gateway returned another device's entry".into()));
    }
    if !signed_manifest_entry(enrolment)(&response.manifest.entry) {
        // The operator's publish alone does not show an owner signed the enforced manifest. Only
        // this device's acceptance in the log does.
        let accepted_for_this_device = response.device.iter().any(|item| {
            item.entry.kind == EntryKind::ManifestAccepted
                && item.entry.data["commitment"] == commitment
                && item.entry.data["manifest"] == enforced.as_str()
        });
        let accepted_elsewhere = accepted_for_this_device
            && response.manifest.entry.kind == EntryKind::ManifestPublished
            && response.manifest.entry.data["manifest"] == enforced.as_str();
        return Err(if accepted_elsewhere {
            OwnEntriesError::AcceptPending
        } else {
            alarm("the gateway returned a different manifest entry".into())
        });
    }
    let enrolled = response
        .device
        .iter()
        .find(|item| own_enrolment_entry(commitment)(&item.entry))
        .ok_or_else(|| alarm("the log has no entry for this device's enrolment".into()))?;
    Ok(OwnEntries {
        manifest: response.manifest.entry.index,
        enrolment: enrolled.entry.index,
    })
}

/// Why this device's own log entries did not verify.
#[derive(Debug)]
pub(crate) enum OwnEntriesError {
    /// A fault the owner must see as a transparency log alarm.
    Alarm(String),
    /// The log holds an owner's acceptance of the manifest the gateway enforces, and this device has
    /// not signed it. The log is intact; the device is behind.
    AcceptPending,
}

impl std::fmt::Display for OwnEntriesError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OwnEntriesError::Alarm(error) => f.write_str(error),
            OwnEntriesError::AcceptPending => {
                f.write_str("the gateway holds an acceptance of the manifest it enforces")
            }
        }
    }
}

/// Verifies this device's entries against an authenticated checkpoint. `enforced` is the manifest
/// the gateway enforces; it differs from the signed one while an owner has not accepted it yet.
#[cfg(test)]
async fn check_own_entries(
    http: &reqwest::Client,
    home: &Home,
    enrolment: &mut Enrolment,
    enforced: &ManifestHash,
    cp: &mut Checkpoint,
) -> Result<Result<OwnEntries, OwnEntriesError>> {
    check_own_entries_with(http, home, enrolment, enforced, cp, true).await
}

/// `check_own_entries`. With `store` false it writes no file: the checkpoint and the enrolment
/// change only in memory.
async fn check_own_entries_with(
    http: &reqwest::Client,
    home: &Home,
    enrolment: &mut Enrolment,
    enforced: &ManifestHash,
    cp: &mut Checkpoint,
    store: bool,
) -> Result<Result<OwnEntries, OwnEntriesError>> {
    let manifest = Manifest::parse(&home.read_file("manifest.toml")?)?;
    let response = fetch_my_entries(http, home, enrolment, manifest.body().log.as_ref()).await?;
    let pins = Pins::load(home)?;
    let checked = if store {
        verify_checkpoint(
            http,
            home,
            &enrolment.gateway,
            &pins.log,
            manifest.body().log.as_ref(),
            Some(cp),
            &response.checkpoint,
        )
        .await?
    } else {
        verify_checkpoint_unstored(
            http,
            &enrolment.gateway,
            &pins.log,
            manifest.body().log.as_ref(),
            Some(cp),
            &response.checkpoint,
        )
        .await?
    };
    let next = match checked {
        Ok(next) => next,
        Err(error) => return Ok(Err(OwnEntriesError::Alarm(error.alarm_text()))),
    };
    let own = match verify_my_entries(
        &response,
        enrolment,
        &commitment(enrolment)?,
        &next,
        enforced,
    ) {
        Ok(own) => own,
        Err(error) => return Ok(Err(error)),
    };
    if enrolment
        .log_entries
        .is_some_and(|stored| stored.manifest != own.manifest || stored.enrolment != own.enrolment)
    {
        return Ok(Err(OwnEntriesError::Alarm(
            "the gateway changed this device's log entry indexes".into(),
        )));
    }
    *cp = next;
    enrolment.log_entries = Some(own);
    if store {
        home.write("enrolment.json", &serde_json::to_vec_pretty(&enrolment)?)?;
    }
    Ok(Ok(own))
}

/// Verifies the new checkpoint against the stored one, then this enrolment's entries in it.
/// `enforced` is the manifest the gateway enforces now.
pub(crate) async fn sync_log(
    http: &reqwest::Client,
    home: &Home,
    manifest: &Manifest,
    enforced: &ManifestHash,
    enrolment: &mut Enrolment,
) -> Result<LogSync> {
    sync_log_with(http, home, manifest, enforced, enrolment, true).await
}

/// `sync_log`. With `store` false the checkpoint and the enrolment stay as they are on disk.
pub(crate) async fn sync_log_with(
    http: &reqwest::Client,
    home: &Home,
    manifest: &Manifest,
    enforced: &ManifestHash,
    enrolment: &mut Enrolment,
    store: bool,
) -> Result<LogSync> {
    let gateway = enrolment.gateway.clone();
    let policy = manifest.body().log.as_ref();
    let mut cp = match sync_checkpoint_with(http, home, &gateway, policy, store).await? {
        Ok(cp) => cp,
        Err(e) => return Ok(alarm(e)),
    };
    Ok(
        match check_own_entries_with(http, home, enrolment, enforced, &mut cp, store).await? {
            Ok(own) => LogSync::Verified(cp, own),
            Err(OwnEntriesError::Alarm(e)) => alarm(e),
            Err(OwnEntriesError::AcceptPending) => LogSync::AcceptPending(enforced.clone()),
        },
    )
}

/// A root as the checkpoint text shows it.
pub(crate) fn b64(root: &LogHash) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(root.0)
}

pub(crate) fn report_log(sync: LogSync, home: &Home) -> bool {
    match sync {
        LogSync::Verified(cp, own) => {
            println!(
                "Transparency log verified: checkpoint size {} root {}",
                cp.size,
                b64(&cp.root)
            );
            println!(
                "Inclusion proofs verified: the manifest you signed (#{}) and your enrolment (#{})",
                own.manifest, own.enrolment
            );
            true
        }
        LogSync::AcceptPending(enforced) => {
            println!(
                "{}",
                manifest_change_notice(&enforced, &client_command(&home.0))
            );
            false
        }
        LogSync::Alarm(e) => {
            let bar = "!".repeat(72);
            eprintln!(
                "\n{bar}\n!! TRANSPARENCY LOG ALARM\n!! The gateway's keys or history do not match the copy on this device.\n!! {e}"
            );
            eprintln!(
                "!! Keep {}: it is the last checkpoint the gateway signed for you.\n!! Compare it with colleagues: open-pact-client log head\n{bar}\n",
                home.file(LOG_CHECKPOINT).display()
            );
            false
        }
    }
}

pub(crate) fn print_log_upgrade(home: &Home) {
    eprintln!(
        "The transparency log format was upgraded: it is now a Merkle tree with signed checkpoints.\n\
         {} holds a head in the old hash-chain format, which cannot be compared with a checkpoint.\n\
         This is not a log alarm. Run `open-pact-client join <invitation>` again to review the\n\
         manifest and pin the new log.",
        home.file(LEGACY_LOG_HEAD).display()
    );
}

#[cfg(test)]
mod tests;
