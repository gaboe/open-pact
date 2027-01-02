#![cfg_attr(
    dylint_lib = "gmac_lints",
    allow(large_file, reason = "split pending; tracked by the 800-line cap")
)]
use crate::checks;
use std::collections::BTreeMap;
use std::fs::File;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use open_pact_core::{
    Checkpoint, Claim, ControlValue, CsrHash, DeviceStatus, LogCheckpoint, Manifest, ManifestHash,
    Os, Pseudonym, Virtualized,
};
use rcgen::KeyPair;
use serde_json::{Value, json};

use crate::DeviceKey;
use crate::command::client_command;
use crate::device_config::{self, DeviceConfig};
use crate::gateway::{Nonce, Response, base};
use crate::home::{Enrolment, Home};
use crate::log_sync::{CheckpointVerifyError, LogSync, OwnEntries, Pins};
use open_pact_core::Metadata;

const LOCK: &str = "claim.lock";
const WAIT: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(200);

/// Held while one command reads and writes the enrolment, the stored manifest, the log checkpoint,
/// the claim log or the VPN pair. `check`, `accept` and the scheduled job take it, so none of them
/// can write back a file that another one changed in the meantime.
pub(crate) struct ClaimLock(Option<File>);

impl Drop for ClaimLock {
    fn drop(&mut self) {
        if let Some(file) = &self.0 {
            let _ = file.unlock();
        }
    }
}

fn open(home: &Home) -> Result<Option<File>> {
    // Without a home there is nothing to protect. The command reports the missing home itself.
    if !home.0.is_dir() {
        return Ok(None);
    }
    let path = home.file(LOCK);
    Ok(Some(
        crate::home_fs::open(&path, crate::home_fs::Open::Lock)
            .with_context(|| path.display().to_string())?,
    ))
}

/// Takes the lock for a command the owner started. Waits while another command holds it, and says
/// so once: the holder is usually the scheduled job.
pub(crate) async fn lock(home: &Home) -> Result<ClaimLock> {
    lock_for(home, WAIT, || {
        // An app that follows the steps shows this itself; the CLI prints it.
        if !crate::json_out::waiting_for_job() {
            eprintln!(
                "Waiting for the scheduled job, which holds {}. It releases the lock when its claim is done.",
                home.file(LOCK).display()
            );
        }
    })
    .await
}

async fn lock_for(home: &Home, wait: Duration, on_wait: impl FnOnce()) -> Result<ClaimLock> {
    let Some(file) = open(home)? else {
        return Ok(ClaimLock(None));
    };
    let deadline = tokio::time::Instant::now() + wait;
    let mut on_wait = Some(on_wait);
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(ClaimLock(Some(file))),
            Err(std::fs::TryLockError::WouldBlock) => {
                if let Some(announce) = on_wait.take() {
                    announce();
                }
                if tokio::time::Instant::now() >= deadline {
                    bail!(
                        "another open-pact command has held {} for {} seconds; wait for it to finish and run this command again",
                        home.file(LOCK).display(),
                        wait.as_secs()
                    );
                }
                tokio::time::sleep(POLL).await;
            }
            Err(std::fs::TryLockError::Error(error)) => {
                return Err(error).context("lock the claim lock");
            }
        }
    }
}

/// Takes the lock for the scheduled job, which skips its tick instead of waiting.
pub(crate) fn try_lock(home: &Home) -> Result<Option<ClaimLock>> {
    let Some(file) = open(home)? else {
        return Ok(Some(ClaimLock(None)));
    };
    match file.try_lock() {
        Ok(()) => Ok(Some(ClaimLock(Some(file)))),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(error)) => Err(error).context("lock the claim lock"),
    }
}

/// The home holds a transparency log head in the format that came before checkpoints.
#[derive(Debug)]
pub(crate) struct LegacyLogHead;

impl std::fmt::Display for LegacyLogHead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "the transparency log head is in the old hash-chain format; run `open-pact-client join` again to pin the new log",
        )
    }
}

impl std::error::Error for LegacyLogHead {}

/// What this device would claim, collected locally. Nothing has left the device yet.
pub(crate) struct Prepared {
    enrolment: Enrolment,
    manifest: Manifest,
    manifest_toml: String,
    device: DeviceKey,
    os: Os,
    results: BTreeMap<String, ControlValue>,
    /// What the checks found behind a value that fails. Never signed and never sent.
    causes: BTreeMap<String, Vec<checks::Cause>>,
    virtualized: Option<Virtualized>,
    compliance: BTreeMap<String, bool>,
    /// Where the checks ran.
    surface: device_config::Surface,
    /// When the checks ran, in seconds since 1970. A value kept for the job ages from here, not
    /// from the send: the gateway can make the send wait.
    measured_at: i64,
}

/// Runs the manifest's checks. A `preview` writes nothing to the home. `surface` tells where the
/// run happens: the scheduled job must not read the data of other apps (see `foreground_value`),
/// and a run in the foreground keeps what it measured for the job when it sends its claim.
pub(crate) async fn prepare(
    home: &Home,
    preview: bool,
    insecure_dev: bool,
    surface: device_config::Surface,
) -> Result<Prepared> {
    let device_config = match DeviceConfig::load_or_migrate(home, !preview) {
        Ok(config) => Some(config),
        Err(error) => {
            eprintln!(
                "{error:#}\nThis file holds your choices and is not meant for hand editing. Delete it and answer again with `schedule on`. Other controls will still run."
            );
            None
        }
    };
    let enrolment = home.enrolment()?;
    crate::gateway::check_scheme(&enrolment.gateway, insecure_dev)?;
    if home.has_legacy_log_head() {
        return Err(LegacyLogHead.into());
    }
    let manifest_toml = String::from_utf8(home.read_file("manifest.toml")?)
        .context("manifest.toml is not UTF-8")?;
    let manifest = Manifest::parse(manifest_toml.as_bytes())?;
    if manifest.hash() != &enrolment.manifest {
        return Err(crate::manifest::stored_manifest_mismatch(
            home,
            manifest.hash(),
            &enrolment.manifest,
        ));
    }
    open_pact_core::check_supported(&manifest)
        .map_err(|e| anyhow::anyhow!("{e}; nothing was run or sent"))?;
    let device = DeviceKey::load(&home.0)?;
    if enrolment.device != Pseudonym::of(&device.public_key()) {
        bail!("device key does not match enrolment");
    }
    let os = crate::claim::current_os()?;
    let remembered = remembered_for_job(
        home,
        surface,
        os,
        &manifest,
        time::OffsetDateTime::now_utc().unix_timestamp(),
    );
    let (found, virtualized) = {
        let manifest = manifest.clone();
        let config = device_config;
        let run_home = home_for_checks(home, preview);
        tokio::task::spawn_blocking(move || {
            let run = match surface {
                device_config::Surface::Check => crate::checks::Run::Foreground,
                device_config::Surface::Job => crate::checks::Run::Background {
                    web_protection: remembered.as_deref(),
                },
            };
            let found = crate::claim::collect_results(
                &manifest,
                os,
                config.as_ref(),
                run,
                run_home.as_ref(),
            );
            let virtualized =
                crate::claim::disclosable_virtualized(&manifest, crate::claim::virtualized);
            (found, virtualized)
        })
        .await
        .context("control collection task stopped")?
    };
    let measured_at = time::OffsetDateTime::now_utc().unix_timestamp();
    let checks::Found { results, causes } = found;
    let compliance = open_pact_core::control_compliance(&manifest, os, &results);
    Ok(Prepared {
        enrolment,
        manifest,
        manifest_toml,
        device,
        os,
        results,
        causes,
        virtualized,
        compliance,
        surface,
        measured_at,
    })
}

fn home_for_checks(home: &Home, preview: bool) -> Option<Home> {
    (!preview).then(|| home.clone())
}

/// What the scheduled job reports for `web_protection` where macOS blocks its own read: the value
/// of the last foreground run, while it is younger than the manifest's `claim_max_age`. Only the
/// job on macOS reuses a value.
fn remembered_for_job(
    home: &Home,
    surface: device_config::Surface,
    os: Os,
    manifest: &Manifest,
    now: i64,
) -> Option<String> {
    match surface {
        device_config::Surface::Job if os == Os::Macos => {
            crate::foreground_value::recent(home, manifest.body().claim_max_age.min_duration(), now)
        }
        _ => None,
    }
}

/// Keeps the `web_protection` value of a foreground run on macOS for the scheduled job, with the
/// time `measured_at` of the checks. The caller keeps it only for a claim that the gateway
/// accepted. A failed write only costs the job its value, so it does not fail the run.
fn keep_for_job(
    home: &Home,
    surface: device_config::Surface,
    os: Os,
    results: &BTreeMap<String, ControlValue>,
    now: i64,
) {
    if !matches!(surface, device_config::Surface::Check) || os != Os::Macos {
        return;
    }
    if let Some(ControlValue::Text(value)) = results.get("web_protection")
        && let Err(error) = crate::foreground_value::store(home, value, now)
    {
        eprintln!(
            "warning: could not keep the web_protection value for the scheduled job: {error:#}"
        );
    }
}

/// How a claim went, after the pipeline printed what happened.
pub(crate) enum Outcome {
    Accepted {
        changed: Option<ManifestHash>,
    },
    Denied {
        reasons: Vec<String>,
        changed: Option<ManifestHash>,
    },
    NotSent(NotSent),
    /// A log alarm, or an accepted response that failed log verification.
    Alarm(String),
}

pub(crate) enum NotSent {
    Pending,
    Revoked,
    /// The gateway enforces a manifest this device has not signed.
    AcceptPending(ManifestHash),
    /// The caller's last check before the claim said the device is off the VPN.
    OffVpn,
}

impl NotSent {
    /// Why `check` sends nothing, for the end of a dry run.
    fn reason(&self) -> &'static str {
        match self {
            NotSent::Pending => "this device waits for IT approval",
            NotSent::Revoked => "IT revoked this device",
            NotSent::AcceptPending(_) => {
                "the gateway enforces a manifest this device has not signed yet"
            }
            NotSent::OffVpn => "the VPN probe failed",
        }
    }
}

impl Outcome {
    /// One sentence on why `check` sends nothing. `None` when it sends.
    pub(crate) fn why_nothing_is_sent(&self) -> Option<String> {
        match self {
            Outcome::NotSent(reason) => Some(reason.reason().to_owned()),
            Outcome::Alarm(_) => Some("the transparency log did not verify".to_owned()),
            Outcome::Accepted { .. } | Outcome::Denied { .. } => None,
        }
    }

    /// What went wrong, for a claim that was not delivered. An alarm names its own text.
    pub(crate) fn failure_text(&self) -> String {
        match self {
            Outcome::Alarm(text) => text.clone(),
            Outcome::NotSent(NotSent::AcceptPending(hash)) => format!(
                "the gateway enforces manifest {hash}, which this device has not signed; run `accept`"
            ),
            Outcome::NotSent(reason) => reason.reason().to_owned(),
            Outcome::Denied { reasons, .. } => reasons.join("; "),
            Outcome::Accepted { .. } => "the claim was accepted".to_owned(),
        }
    }

    /// The gateway received the claim and answered, whatever its verdict.
    pub(crate) fn delivered(&self) -> bool {
        matches!(self, Outcome::Accepted { .. } | Outcome::Denied { .. })
    }

    pub(crate) fn exit_code(&self) -> ExitCode {
        match self {
            Outcome::Accepted { .. } => ExitCode::SUCCESS,
            Outcome::Denied { .. } | Outcome::NotSent(_) => ExitCode::FAILURE,
            Outcome::Alarm(_) => ExitCode::from(2),
        }
    }
}

/// What `check --dry-run` found.
pub(crate) enum Preview {
    /// The request `send` would post, with a placeholder for each field only the gateway or the
    /// clock can fill. `last_status` is the saved device status when it is pending or revoked.
    Request {
        request: Value,
        last_status: Option<&'static str>,
    },
    /// `check` would send nothing. The pipeline already printed why.
    NotSent(Outcome),
}

const NONCE_PLACEHOLDER: &str = "<nonce from POST /v1/nonce>";
const TIME_PLACEHOLDER: &str = "<time of sending>";
const CSR_PLACEHOLDER: &str = "<certificate request for the VPN key>";

impl Prepared {
    pub(crate) fn compliance(&self) -> &BTreeMap<String, bool> {
        &self.compliance
    }

    /// What each check found.
    pub(crate) fn results(&self) -> &BTreeMap<String, ControlValue> {
        &self.results
    }

    /// The causes behind the values that fail, for the controls that have some.
    pub(crate) fn causes(&self) -> &BTreeMap<String, Vec<checks::Cause>> {
        &self.causes
    }

    /// The table of results.
    pub(crate) fn print_local_report(&self) {
        device_config::print_table(&self.manifest, self.os, &self.results);
    }

    fn claim(
        &self,
        nonce: String,
        time: time::OffsetDateTime,
        csr_sha256: CsrHash,
        log_checkpoint: Option<LogCheckpoint>,
    ) -> Claim {
        let device_key = self.device.public_key();
        Claim {
            manifest: self.manifest.hash().clone(),
            device: Pseudonym::of(&device_key),
            device_key,
            nonce,
            time,
            client: concat!("open-pact-client ", env!("CARGO_PKG_VERSION")).into(),
            os: self.os,
            trust_level: self.device.trust_level(),
            virtualized: self.virtualized,
            results: self.results.clone(),
            csr_sha256: Some(csr_sha256),
            log_checkpoint,
        }
    }

    /// Shows the request `send` would post, after GET checks. A saved pending or revoked status is
    /// returned with the request, never used to hide it. Own-entry admission needs a signed
    /// request, so the dry run reports that result as unknown.
    pub(crate) async fn dry_run(self, home: &Home) -> Result<Preview> {
        let http = crate::gateway::http_client()?;
        let enrolment = self.enrolment.clone();
        let enforced = crate::manifest::enforced_manifest(&http, &enrolment.gateway).await?;
        let changed = (enforced != enrolment.manifest).then(|| enforced.clone());
        let verified = match crate::log_sync::sync_checkpoint_with(
            &http,
            home,
            &enrolment.gateway,
            self.manifest.body().log.as_ref(),
            false,
        )
        .await?
        {
            Ok(checkpoint) => checkpoint,
            Err(text) => {
                crate::log_sync::report_log(LogSync::Alarm(text.clone()), home);
                return Ok(Preview::NotSent(Outcome::Alarm(text)));
            }
        };
        if let Some(changed) = &changed {
            let command = crate::command::client_command(&home.0);
            println!(
                "{}",
                crate::manifest::manifest_change_notice(changed, &command)
            );
        }
        let last_status = match enrolment.last_status {
            Some(DeviceStatus::Pending) => Some("pending"),
            Some(DeviceStatus::Revoked) => Some("revoked"),
            Some(DeviceStatus::Approved) | None => None,
        };
        println!(
            "check also asks the gateway whether this device may send; the dry run skips that signed request."
        );
        let log_checkpoint = crate::claim::disclosable_checkpoint(&self.manifest, Some(verified));
        let claim = self.claim(
            String::new(),
            time::OffsetDateTime::UNIX_EPOCH,
            CsrHash::of(b""),
            log_checkpoint,
        );
        let mut shown = serde_json::to_value(&claim)?;
        shown["nonce"] = NONCE_PLACEHOLDER.into();
        shown["time"] = TIME_PLACEHOLDER.into();
        shown["csr_sha256"] = CSR_PLACEHOLDER.into();
        let mut request = json!({ "claim": shown, "csr_pem": CSR_PLACEHOLDER });
        if changed.is_some() {
            request["manifest_toml"] = self.manifest_toml.clone().into();
        }
        Ok(Preview::Request {
            request,
            last_status,
        })
    }

    /// Verifies the log, signs the claim, posts it and installs the VPN pair the gateway answers
    /// with. `probe` runs before the first gateway request and again once the claim is ready,
    /// before the first POST; when it returns false, nothing more is sent.
    ///
    /// `answered` gets the warnings and the denial reasons of a verified answer, as soon as the
    /// gateway's verdict is known and before the VPN certificate is handled, so a failure of that
    /// step cannot lose them.
    pub(crate) async fn send<Probe, Probing>(
        self,
        home: &Home,
        probe: Probe,
        answered: impl FnOnce(&[String], &[String]),
    ) -> Result<Outcome>
    where
        Probe: Fn() -> Probing,
        Probing: Future<Output = bool>,
    {
        if !probe().await {
            println!("The VPN probe failed before the gateway was contacted. Nothing was sent.");
            return Ok(Outcome::NotSent(NotSent::OffVpn));
        }
        let mut enrolment = self.enrolment.clone();
        let manifest = &self.manifest;
        let os = self.os;
        // A removal that cannot finish must not keep the gateway from hearing of this device:
        // the claim goes out while the certificate stays blocked.
        if let Err(error) = home.recover_vpn() {
            crate::schedule::job_log(
                home,
                &format!(
                    "Could not finish the VPN certificate removal: {error:#}. The claim goes on."
                ),
            );
        }
        let command = crate::command::client_command(&home.0);
        let http = crate::gateway::http_client()?;
        let enforced = crate::manifest::enforced_manifest(&http, &enrolment.gateway).await?;
        let changed = (enforced != enrolment.manifest).then(|| enforced.clone());
        let notice = || crate::manifest::manifest_change_notice(&enforced, &command);
        let (mut verified, own) = match admit(
            &http,
            home,
            manifest,
            &enforced,
            &mut enrolment,
            changed.as_ref(),
            true,
        )
        .await?
        {
            Ok(admitted) => admitted,
            Err(outcome) => return Ok(outcome),
        };
        let gateway = base(&enrolment.gateway);
        let log_checkpoint = crate::claim::disclosable_checkpoint(manifest, home.checkpoint()?);
        if !probe().await {
            println!("The VPN probe failed before the claim was sent. Nothing was sent.");
            return Ok(Outcome::NotSent(NotSent::OffVpn));
        }
        let nonce: Nonce = http
            .post(format!("{gateway}/v1/nonce"))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let (csr_pem, csr_der) = crate::vpn::vpn_csr(home)?;
        // The claim keeps whole seconds. The report keeps the fraction, so that a reader of the
        // device can order a check against another reading made in the same second.
        let claimed_at = time::OffsetDateTime::now_utc();
        let claim = self.claim(
            nonce.nonce,
            time::OffsetDateTime::from_unix_timestamp(claimed_at.unix_timestamp())
                .ok()
                .context("clock")?,
            CsrHash::of(&csr_der),
            log_checkpoint,
        );
        let mut request = json!({ "jws": self.device.sign_claim(&claim)?, "csr_pem": csr_pem });
        if changed.is_some() {
            request["manifest_toml"] = self.manifest_toml.clone().into();
        }
        let sent = serde_json::to_vec(&request)?;
        let resp = http
            .post(format!("{gateway}/v1/claim"))
            .header("content-type", "application/json")
            .body(sent.clone())
            .send()
            .await?;
        let status = resp.status();
        let received = resp.bytes().await?;
        // The log keeps where this send went: the gateway of this enrolment, as an origin, with no
        // path and no credentials. It also keeps the pseudonym that signed the claim, so a re-join
        // later does not make this send look foreign.
        let record = crate::locallog::make_record(
            &sent,
            &received,
            Some(status.as_u16()),
            crate::sent_data::origin_of(&enrolment.gateway),
            Some(claim.device.to_string()),
        );
        let response = serde_json::from_slice::<Response>(&received);
        // Every answer is kept at once, before anything else can fail or be cut off: this is the
        // proof of the send. An acceptance whose log then fails to verify gets a second record
        // below, which takes it back as a successful send.
        let claims_path = home.file("claims.jsonl");
        crate::locallog::append_record(&claims_path, &record)?;

        println!(
            "Sent {} results for {}:",
            claim.results.len(),
            manifest.hash()
        );
        for (id, value) in &claim.results {
            println!("  {id} = {value}");
        }
        let sent_at = open_pact_core::timestamp::rfc3339_secs(claim.time);
        let (result, reasons, warnings) = match response
            .with_context(|| String::from_utf8_lossy(&received).into_owned())?
        {
            Response::Accepted {
                warnings,
                certificate_pem,
                ca_pem,
                log_checkpoint,
            } => {
                if !status.is_success() {
                    bail!("claim request failed with HTTP {status}");
                }
                let checked = match log_checkpoint {
                    None => Ok(Err(CheckpointVerifyError::Alarm(
                        "the accepted claim response has no log checkpoint".into(),
                    ))),
                    Some(text) => match Pins::load(home) {
                        Ok(pins) => {
                            let policy = manifest.body().log.as_ref();
                            crate::log_sync::verify_checkpoint(
                                &http,
                                home,
                                gateway,
                                &pins.log,
                                policy,
                                Some(&verified),
                                &text,
                            )
                            .await
                        }
                        Err(error) => Err(error),
                    },
                };
                // The same bytes again, marked unverified: the send happened, and the answer
                // is not proven. The reader of the log counts the pair as no successful send.
                // A failed write is an error, but only after the alarm below is reported.
                let kept = if matches!(checked, Ok(Ok(_))) {
                    Ok(())
                } else {
                    let mut unverified = record;
                    unverified.unverified = true;
                    crate::locallog::append_record(&claims_path, &unverified)
                        .context("could not keep that the answer is unverified")
                };
                let checked = match checked {
                    Err(error) => {
                        kept?;
                        return Err(error);
                    }
                    Ok(checked) => checked,
                };
                match checked {
                    Ok(cp) => verified = cp,
                    Err(e) => {
                        println!("ACCEPTED, but the response failed log verification");
                        let text = format!(
                            "the checkpoint in the accepted claim response: {}; no certificate was installed",
                            e.alarm_text()
                        );
                        crate::log_sync::report_log(crate::log_sync::alarm(text.clone()), home);
                        crate::claim::print_claim_log_status(
                            home,
                            Some((
                                sent_at,
                                ClaimResult::ResponseUnverified,
                                claim.results.len(),
                            )),
                            None,
                        );
                        kept?;
                        return Ok(Outcome::Alarm(text));
                    }
                }
                // The gateway accepted the claim and its response verified: only now does a
                // foreground run keep its value for the job, with the time of the checks.
                keep_for_job(home, self.surface, os, &self.results, self.measured_at);
                answered(&warnings, &[]);
                println!("{}", crate::ui::bold("ACCEPTED", crate::ui::styled()));
                for w in &warnings {
                    println!("  warning: {w}");
                }
                crate::claim::print_hints(manifest, &claim.results, &self.causes, os);
                let vpn_key = KeyPair::from_pem(std::str::from_utf8(&crate::home_fs::read(
                    &home.file("vpn-key.pem"),
                )?)?)?;
                let certificate_pem = certificate_pem.context(
                    "the accepted response carries no VPN certificate for the request this check sent; the installed ones are kept",
                )?;
                let described = crate::vpn::check_vpn_pair(&ca_pem, &certificate_pem, &vpn_key)
                    .context("the accepted response carries an unusable VPN certificate or CA; the installed ones are kept")?;
                home.install_vpn_pair(ca_pem.as_bytes(), certificate_pem.as_bytes())?;
                println!(
                    "VPN certificate {} ({described})",
                    home.file("vpn-cert.pem").display(),
                );
                println!("VPN CA          {}", home.file("ca.pem").display());
                (ClaimResult::Accepted, Vec::new(), warnings)
            }
            Response::Denied { reasons, .. } if open_pact_core::is_nonce_refusal(&reasons) => {
                // The gateway looked at no result. Like a lost answer, this decides nothing: the
                // scheduled job keeps what it owes and asks again with a new nonce.
                bail!(
                    "the gateway refused the nonce of the claim ({}); nothing was decided. Run the `check` again",
                    reasons.join("; ")
                );
            }
            Response::Denied { reasons, warnings } => {
                answered(&warnings, &reasons);
                println!("{}", crate::ui::bold("DENIED", crate::ui::styled()));
                for r in &reasons {
                    println!("  {r}");
                }
                for w in &warnings {
                    println!("  warning: {w}");
                }
                crate::claim::print_hints(manifest, &claim.results, &self.causes, os);
                (ClaimResult::Denied, reasons, warnings)
            }
        };
        crate::log_sync::report_log(LogSync::Verified(verified, own), home);
        let accepted = matches!(result, ClaimResult::Accepted);
        if crate::json_out::active() {
            crate::json_out::set_claim(crate::json_out::ClaimReport::new(
                open_pact_core::timestamp::rfc3339_auto(claimed_at),
                accepted,
                warnings,
                reasons.clone(),
                &claim.results,
                &self.causes,
                &self.compliance,
            ));
        }
        crate::claim::print_claim_log_status(
            home,
            Some((sent_at, result, claim.results.len())),
            None,
        );
        if changed.is_some() {
            println!("\n{}", notice());
        }
        if !accepted {
            println!("\nNext: fix the items above, then run {command} check again.");
        }
        Ok(if accepted {
            Outcome::Accepted { changed }
        } else {
            Outcome::Denied { reasons, changed }
        })
    }
}

/// Verifies the log and this device's own entries, then finds out whether the gateway lets the
/// device send. `Err` is the outcome of a `check` that sends nothing; what happened is printed.
/// With `store` false no file is written.
async fn admit(
    http: &reqwest::Client,
    home: &Home,
    manifest: &Manifest,
    enforced: &ManifestHash,
    enrolment: &mut Enrolment,
    changed: Option<&ManifestHash>,
    store: bool,
) -> Result<std::result::Result<(Checkpoint, OwnEntries), Outcome>> {
    let command = crate::command::client_command(&home.0);
    let notice = || crate::manifest::manifest_change_notice(enforced, &command);
    let sync = match crate::log_sync::sync_log_with(
        http, home, manifest, enforced, enrolment, store,
    )
    .await
    {
        Err(error)
            if error.downcast_ref::<reqwest::Error>().is_some_and(|error| {
                error.status() == Some(reqwest::StatusCode::FORBIDDEN)
                    && error
                        .url()
                        .is_some_and(|url| url.path().ends_with("/v1/log/mine"))
            }) =>
        {
            let state = match (
                crate::log_sync::status_after_log_denial(http, home, enrolment).await,
                changed,
            ) {
                (Ok(state), _) => state,
                (Err(_), Some(_)) => {
                    println!("{}", notice());
                    crate::claim::print_claim_log_status(home, None, Some("the manifest changed"));
                    return Ok(Err(Outcome::NotSent(NotSent::AcceptPending(
                        enforced.clone(),
                    ))));
                }
                (Err(error), None) => return Err(error),
            };
            if store && enrolment.last_status != Some(state) {
                enrolment.last_status = Some(state);
                home.write("enrolment.json", &serde_json::to_vec_pretty(enrolment)?)?;
            }
            return match state {
                DeviceStatus::Pending => {
                    println!("This device waits for IT approval.");
                    println!(
                        "Wizard step [4/6] is unfinished. Continue with: {} join",
                        command
                    );
                    crate::claim::print_claim_log_status(
                        home,
                        None,
                        Some("the device is waiting for IT approval"),
                    );
                    if changed.is_some() {
                        println!("\n{}", notice());
                    }
                    Ok(Err(Outcome::NotSent(NotSent::Pending)))
                }
                DeviceStatus::Revoked => {
                    println!("IT revoked this device.");
                    crate::claim::print_claim_log_status(
                        home,
                        None,
                        Some("IT revoked this device"),
                    );
                    Ok(Err(Outcome::NotSent(NotSent::Revoked)))
                }
                DeviceStatus::Approved => {
                    crate::claim::print_claim_log_status(
                        home,
                        None,
                        Some("the gateway denied log access after approval"),
                    );
                    Err(error)
                }
            };
        }
        result => result?,
    };
    if store
        && matches!(&sync, LogSync::Verified(..))
        && enrolment.last_status != Some(DeviceStatus::Approved)
    {
        enrolment.last_status = Some(DeviceStatus::Approved);
        home.write("enrolment.json", &serde_json::to_vec_pretty(enrolment)?)?;
    }
    Ok(match sync {
        LogSync::Verified(cp, own) => Ok((cp, own)),
        LogSync::AcceptPending(pending) => {
            crate::log_sync::report_log(LogSync::AcceptPending(pending.clone()), home);
            crate::claim::print_claim_log_status(home, None, Some("the manifest changed"));
            Err(Outcome::NotSent(NotSent::AcceptPending(pending)))
        }
        LogSync::Alarm(text) => {
            crate::log_sync::report_log(LogSync::Alarm(text.clone()), home);
            crate::claim::print_claim_log_status(
                home,
                None,
                Some("log verification did not complete"),
            );
            Err(Outcome::Alarm(text))
        }
    })
}

#[derive(Clone, Copy)]
pub(crate) enum ClaimResult {
    Accepted,
    Denied,
    ResponseUnverified,
}

pub(crate) fn current_os() -> Result<Os> {
    match std::env::consts::OS {
        "macos" => Ok(Os::Macos),
        "windows" => Ok(Os::Windows),
        "linux" => Ok(Os::Linux),
        other => bail!("unsupported OS {other}"),
    }
}

pub(crate) fn virtualized() -> Virtualized {
    let probe = if cfg!(target_os = "macos") {
        std::process::Command::new("sysctl")
            .args(["-n", "kern.hv_vmm_present"])
            .output()
    } else {
        std::process::Command::new("systemd-detect-virt")
            .arg("--quiet")
            .output()
    };
    match probe {
        Ok(out) if cfg!(target_os = "macos") && out.stdout.trim_ascii() == b"1" => Virtualized::Yes,
        Ok(out) if !cfg!(target_os = "macos") && out.status.success() => Virtualized::Yes,
        _ => Virtualized::No,
    }
}

pub(crate) fn collect_results(
    manifest: &Manifest,
    os: Os,
    device_config: Option<&device_config::DeviceConfig>,
    run: checks::Run<'_>,
    home: Option<&Home>,
) -> checks::Found {
    let found = checks::run(os, &manifest.body().controls, device_config, run, home);
    let results = disclosable(manifest, os, found.results);
    let causes = found
        .causes
        .into_iter()
        .filter(|(id, _)| results.contains_key(id))
        .collect();
    checks::Found { results, causes }
}

fn disclosable(
    manifest: &Manifest,
    _os: Os,
    mut all: BTreeMap<String, open_pact_core::ControlValue>,
) -> BTreeMap<String, open_pact_core::ControlValue> {
    manifest
        .body()
        .controls
        .iter()
        .filter_map(|c| {
            let value = all.remove(&c.id)?;
            if c.output.contains(&value) {
                return Some((c.id.clone(), value));
            }
            if value == "n/a" {
                let unknown = open_pact_core::ControlValue::from("unknown");
                if c.output.contains(&unknown) {
                    return Some((c.id.clone(), unknown));
                }
            }
            None
        })
        .collect()
}

/// Probes and sends `virtualized` only if the signed manifest discloses it.
pub(crate) fn disclosable_virtualized(
    manifest: &Manifest,
    probe: impl FnOnce() -> Virtualized,
) -> Option<Virtualized> {
    manifest.body().discloses(Metadata::Virtualized).then(probe)
}

/// The checkpoint goes into the claim only if the signed manifest discloses it.
pub(crate) fn disclosable_checkpoint(
    manifest: &Manifest,
    cp: Option<Checkpoint>,
) -> Option<LogCheckpoint> {
    cp.filter(|_| manifest.body().discloses(Metadata::LogCheckpoint))
        .map(|cp| LogCheckpoint {
            size: cp.size,
            root: cp.root,
        })
}

pub(crate) fn print_hints(
    manifest: &Manifest,
    results: &BTreeMap<String, open_pact_core::ControlValue>,
    causes: &BTreeMap<String, Vec<checks::Cause>>,
    os: Os,
) {
    for line in hint_lines(manifest, results, causes, os) {
        println!("{line}");
    }
}

/// The lines of each failing control: one `  why <id>: <cause>` line per cause, then
/// `  fix <id>: <steps>`, then `  run <id>: <command>` when the steps have a command. The steps
/// follow the rule version and the causes.
fn hint_lines(
    manifest: &Manifest,
    results: &BTreeMap<String, open_pact_core::ControlValue>,
    causes: &BTreeMap<String, Vec<checks::Cause>>,
    os: Os,
) -> Vec<String> {
    let mut lines = Vec::new();
    for c in &manifest.body().controls {
        let (Some(required), Some(value)) = (c.required.get(&os), results.get(&c.id)) else {
            continue;
        };
        if required.contains(value) {
            continue;
        }
        let causes = causes.get(&c.id).map_or(&[][..], Vec::as_slice);
        let Some(fix) = checks::fix_for_rule(
            &c.check,
            &c.id,
            &value.to_string(),
            os,
            Some(required),
            causes,
        ) else {
            continue;
        };
        for cause in causes
            .iter()
            .filter(|cause| **cause != checks::Cause::Other)
        {
            lines.push(format!("  why {}: {cause}", c.id));
        }
        // Steps that the fix keeps on separate lines (for the words of the app) are one line here.
        lines.push(format!("  fix {}: {}", c.id, fix.steps.replace('\n', " ")));
        if let Some(command) = fix.command_text() {
            lines.push(format!("  run {}: {command}", c.id));
        }
    }
    lines
}

pub(crate) fn print_claim_log_status(
    home: &Home,
    claim: Option<(String, ClaimResult, usize)>,
    reason: Option<&str>,
) {
    println!("{}", claim_log_status_text(home, claim, reason));
}

fn claim_log_status_text(
    home: &Home,
    claim: Option<(String, ClaimResult, usize)>,
    reason: Option<&str>,
) -> String {
    let path = home.file("claims.jsonl");
    let command = client_command(&home.0);
    let summary = match claim {
        Some((time, result, controls)) => {
            let outcome = match result {
                ClaimResult::Accepted => "accepted",
                ClaimResult::Denied => "denied",
                ClaimResult::ResponseUnverified => "accepted response not verified",
            };
            format!("  Last claim: {time}, {outcome}, {controls} controls.")
        }
        None => format!(
            "  No claim was sent because {}.",
            reason.unwrap_or("the check stopped before it sent a claim")
        ),
    };
    format!(
        "\nLocal claim log: {}\n  It holds every claim this device sent and each response, byte for byte.\n  Show it with: {command} log show\n{summary}",
        path.display()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake_gateway::DEMO_MANIFEST;
    use open_pact_core::{LogHash, PublicKey, dev_key};

    #[test]
    fn preview_checks_have_no_home_and_other_runs_keep_home() {
        let home = Home(std::path::PathBuf::from("client-home"));
        assert!(home_for_checks(&home, true).is_none());
        assert_eq!(
            home_for_checks(&home, false)
                .as_ref()
                .map(|run_home| &run_home.0),
            Some(&home.0)
        );
    }

    #[tokio::test]
    async fn a_second_holder_cannot_take_the_lock() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        let first = lock(&home).await.unwrap();
        assert!(try_lock(&home).unwrap().is_none());
        drop(first);
        assert!(try_lock(&home).unwrap().is_some());
    }

    #[tokio::test]
    async fn a_waiting_command_gives_up_with_the_lock_path() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        let _held = try_lock(&home).unwrap().unwrap();
        let mut waits = 0;
        let error = lock_for(&home, Duration::from_millis(300), || waits += 1)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("claim.lock"), "{error}");
        assert_eq!(waits, 1, "the wait is announced once, not on every poll");
    }

    #[tokio::test]
    async fn a_free_lock_announces_no_wait() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        let mut waits = 0;
        let _lock = lock_for(&home, Duration::from_millis(300), || waits += 1)
            .await
            .unwrap();
        assert_eq!(waits, 0);
    }

    fn demo_manifest() -> Manifest {
        Manifest::parse(include_bytes!("../../../examples/manifest.toml")).unwrap()
    }

    fn measured(value: &str) -> BTreeMap<String, ControlValue> {
        BTreeMap::from([("web_protection".to_owned(), ControlValue::from(value))])
    }

    #[test]
    fn a_foreground_run_keeps_its_value_for_the_job_on_macos() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        let manifest = demo_manifest();
        keep_for_job(
            &home,
            device_config::Surface::Check,
            Os::Macos,
            &measured("off"),
            1_000,
        );
        assert_eq!(
            remembered_for_job(
                &home,
                device_config::Surface::Job,
                Os::Macos,
                &manifest,
                1_060
            )
            .as_deref(),
            Some("off")
        );
    }

    #[test]
    fn only_a_foreground_run_on_macos_keeps_a_value() {
        let manifest = demo_manifest();
        for (surface, os) in [
            (device_config::Surface::Job, Os::Macos),
            (device_config::Surface::Check, Os::Linux),
            (device_config::Surface::Check, Os::Windows),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let home = Home(dir.path().to_path_buf());
            keep_for_job(&home, surface, os, &measured("on"), 1_000);
            assert_eq!(
                remembered_for_job(
                    &home,
                    device_config::Surface::Job,
                    Os::Macos,
                    &manifest,
                    1_001
                ),
                None,
                "{surface:?} {os:?}"
            );
            assert!(!dir.path().join(crate::foreground_value::FILE).exists());
        }
    }

    #[test]
    fn a_run_without_a_text_value_keeps_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        let results = BTreeMap::from([("web_protection".to_owned(), ControlValue::Integer(1))]);
        keep_for_job(
            &home,
            device_config::Surface::Check,
            Os::Macos,
            &results,
            1_000,
        );
        keep_for_job(
            &home,
            device_config::Surface::Check,
            Os::Macos,
            &BTreeMap::new(),
            1_000,
        );
        assert!(!dir.path().join(crate::foreground_value::FILE).exists());
    }

    #[test]
    fn the_job_reuses_a_value_only_while_it_is_younger_than_claim_max_age() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        let manifest = demo_manifest();
        // The demo manifest allows a claim of one day.
        assert_eq!(
            manifest.body().claim_max_age.min_duration(),
            Some(time::Duration::hours(24))
        );
        keep_for_job(
            &home,
            device_config::Surface::Check,
            Os::Macos,
            &measured("on"),
            1_000,
        );
        let job = |now| {
            remembered_for_job(
                &home,
                device_config::Surface::Job,
                Os::Macos,
                &manifest,
                now,
            )
        };
        assert_eq!(job(1_000 + 86_399).as_deref(), Some("on"));
        assert_eq!(job(1_000 + 86_400), None);
    }

    #[test]
    fn a_run_off_macos_or_in_the_foreground_reuses_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        let manifest = demo_manifest();
        crate::foreground_value::store(&home, "on", 1_000).unwrap();
        for (surface, os) in [
            (device_config::Surface::Check, Os::Macos),
            (device_config::Surface::Job, Os::Linux),
            (device_config::Surface::Job, Os::Windows),
        ] {
            assert_eq!(
                remembered_for_job(&home, surface, os, &manifest, 1_001),
                None,
                "{surface:?} {os:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_missing_home_has_nothing_to_lock() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().join("absent"));
        assert!(lock(&home).await.is_ok());
        assert!(try_lock(&home).unwrap().is_some());
        assert!(!home.0.exists());
    }

    #[test]
    fn the_check_hint_of_a_macos_screen_lock_follows_the_rule_version() {
        let demo = include_str!("../../../examples/manifest.toml");
        let hint_of = |version: u8, value: open_pact_core::ControlValue| {
            let manifest = Manifest::parse(
                demo.replace(
                    "builtin:screen_lock@1",
                    &format!("builtin:screen_lock@{version}"),
                )
                .as_bytes(),
            )
            .unwrap();
            let results = BTreeMap::from([("screen_lock".to_owned(), value)]);
            hint_lines(&manifest, &results, &BTreeMap::new(), Os::Macos)
                .into_iter()
                .find(|line| line.starts_with("  fix screen_lock: "))
                .expect("a screen_lock hint")
        };
        let v1 = hint_of(1, open_pact_core::ControlValue::Text("gt_15min".into()));
        assert!(v1.contains("Require password after"), "{v1}");
        assert!(
            !v1.contains("Turn display off") && !v1.contains("add up"),
            "{v1}"
        );
        let v2 = hint_of(2, open_pact_core::ControlValue::Integer(10));
        assert!(
            v2.contains("Turn display off") && v2.contains("Require password after"),
            "{v2}"
        );
        assert!(v2.contains("add up"), "{v2}");
    }

    #[test]
    fn the_hint_lines_of_a_failing_control_say_why_before_what_to_set() {
        let manifest =
            Manifest::parse(include_str!("../../../examples/manifest.toml").as_bytes()).unwrap();
        let results = BTreeMap::from([(
            "screen_lock".to_owned(),
            open_pact_core::ControlValue::Text("none".into()),
        )]);
        let causes = BTreeMap::from([("screen_lock".to_owned(), vec![checks::Cause::SaverNone])]);
        let lines = hint_lines(&manifest, &results, &causes, Os::Windows);
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert_eq!(lines[0], "  why screen_lock: The screen saver is (None).");
        assert!(
            lines[2].starts_with("  run screen_lock: reg add"),
            "{}",
            lines[2]
        );
        assert!(
            lines[1].starts_with("  fix screen_lock: This computer must lock after"),
            "{}",
            lines[1]
        );
        assert!(lines[1].contains("Wait to 5 min or less"), "{}", lines[1]);
        // A policy has a command to copy, on a line of its own.
        let results = BTreeMap::from([(
            "screen_lock".to_owned(),
            open_pact_core::ControlValue::Text("gt_15min".into()),
        )]);
        let causes = BTreeMap::from([(
            "screen_lock".to_owned(),
            vec![checks::Cause::LockPolicy { secs: 1200 }],
        )]);
        let lines = hint_lines(&manifest, &results, &causes, Os::Windows);
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert!(
            lines[2].starts_with("  run screen_lock: reg add "),
            "{}",
            lines[2]
        );
        // Without a cause the lines are the fix alone.
        let lines = hint_lines(&manifest, &results, &BTreeMap::new(), Os::Windows);
        assert_eq!(lines.len(), 1, "{lines:?}");
    }

    #[test]
    fn local_claim_log_summary_explains_the_file_and_last_claim() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        let text = claim_log_status_text(
            &home,
            Some(("2026-11-05T12:00:00Z".into(), ClaimResult::Accepted, 21)),
            None,
        );
        assert!(text.contains(&home.file("claims.jsonl").display().to_string()));
        assert!(text.contains("every claim this device sent"));
        assert!(text.contains("log show"));
        assert!(text.contains("2026-11-05T12:00:00Z, accepted, 21 controls"));
        let unverified = claim_log_status_text(
            &home,
            Some((
                "2026-11-05T12:00:00Z".into(),
                ClaimResult::ResponseUnverified,
                21,
            )),
            None,
        );
        assert!(unverified.contains("Local claim log:"));
        assert!(unverified.contains("Show it with:"));
        assert!(unverified.contains("accepted response not verified"));
        assert!(!unverified.contains("No claim was sent"));
        let empty =
            claim_log_status_text(&home, None, Some("the device is waiting for IT approval"));
        assert!(empty.contains("No claim was sent because the device is waiting for IT approval."));
    }

    #[test]
    fn sends_declared_results_even_without_an_os_requirement() {
        let toml = include_str!("../../../examples/manifest.toml").replace(
            r#"required = { macos = "on", windows = "on", linux = "on" }"#,
            r#"required = { macos = "on" }"#,
        );
        let manifest = Manifest::parse(toml.as_bytes()).unwrap();
        let all = BTreeMap::from(
            [
                ("disk_encryption", "full"),
                ("firewall", "on"),
                ("screen_lock", "le_5min"),
                ("os_supported", "unknown"),
                ("antimalware_active", "yes"),
            ]
            .map(|(k, v)| (k.to_string(), v.into())),
        );
        let ids = |os| -> Vec<String> {
            disclosable(&manifest, os, all.clone())
                .into_keys()
                .collect()
        };
        assert_eq!(
            ids(Os::Macos),
            [
                "antimalware_active",
                "disk_encryption",
                "firewall",
                "os_supported",
                "screen_lock"
            ]
        );
        assert_eq!(
            ids(Os::Linux),
            [
                "antimalware_active",
                "disk_encryption",
                "firewall",
                "os_supported",
                "screen_lock"
            ]
        );
    }

    #[test]
    fn sends_numeric_results_only_within_declared_bounds() {
        use open_pact_core::ControlValue;
        let manifest = Manifest::parse(include_bytes!("../../../examples/manifest.toml")).unwrap();
        for (value, expected) in [
            (ControlValue::Integer(0), true),
            (ControlValue::Integer(3650), true),
            (ControlValue::Integer(-1), false),
            (ControlValue::Integer(3651), false),
            ("unknown".into(), true),
            ("30".into(), false),
        ] {
            let all = BTreeMap::from([("os_patch_age_days".into(), value.clone())]);
            let sent = disclosable(&manifest, Os::Linux, all);
            assert_eq!(sent.get("os_patch_age_days"), expected.then_some(&value));
        }
    }

    #[test]
    fn substitutes_unknown_when_na_is_not_disclosed_but_unknown_is() {
        let template = include_str!("../../../examples/manifest.toml");
        let (body, log) = template.split_once("[log]").unwrap();
        let mut fixture = body.split("[[control]]").next().unwrap().to_string();
        for id in [
            "antimalware_active_threats",
            "antimalware_full_scan_age_days",
        ] {
            fixture.push_str(&format!("\n[[control]]\nid = \"{id}\"\nsource = \"company_policy\"\ncheck = \"builtin:{id}@1\"\noutput = {{ integer = {{ min = 0, max = 3650 }} }}\nrequired = {{ macos = {{ max = 0 }} }}\ngrace = \"1d\"\n"));
        }
        fixture.push_str("\n[[control]]\nid = \"web_protection\"\nsource = \"company_policy\"\ncheck = \"builtin:web_protection@1\"\noutput = [\"on\", \"off\", \"unknown\"]\nrequired = {}\ngrace = \"1d\"\n");
        fixture.push_str(&format!("\n[log]{log}"));
        let manifest = Manifest::parse(fixture.as_bytes()).unwrap();
        let all = BTreeMap::from([
            ("antimalware_active_threats".into(), "n/a".into()),
            ("antimalware_full_scan_age_days".into(), "n/a".into()),
            ("web_protection".into(), "n/a".into()),
        ]);

        let sent = disclosable(&manifest, Os::Macos, all);

        assert_eq!(sent["antimalware_active_threats"], "unknown");
        assert_eq!(sent["antimalware_full_scan_age_days"], "unknown");
        assert_eq!(sent["web_protection"], "unknown");

        let key = PublicKey::from(&dev_key::generate());
        let time = open_pact_core::timestamp::parse_rfc3339("2026-10-20T12:00:00Z").unwrap();
        let claim = Claim {
            manifest: manifest.hash().clone(),
            device: Pseudonym::of(&key),
            device_key: key,
            nonce: "n".into(),
            time,
            client: "open-pact-client 0.0.1".into(),
            os: Os::Macos,
            trust_level: open_pact_core::TrustLevel::L0,
            virtualized: Some(Virtualized::No),
            results: sent,
            csr_sha256: None,
            log_checkpoint: None,
        };
        let decision = open_pact_core::evaluate(
            &manifest,
            &claim,
            time,
            &open_pact_core::FirstFailures::new(),
        )
        .decision;
        let open_pact_core::Decision::Allow { warnings } = decision else {
            panic!("unknown detection results should receive unknown_grace");
        };
        let warnings = warnings.iter().map(ToString::to_string).collect::<Vec<_>>();
        assert_eq!(warnings.len(), 2);
        assert!(warnings.iter().any(|warning| {
            warning.starts_with("antimalware_active_threats = unknown")
                && warning.ends_with("access ends in 7d")
        }));
        assert!(warnings.iter().any(|warning| {
            warning.starts_with("antimalware_full_scan_age_days = unknown")
                && warning.ends_with("access ends in 7d")
        }));
    }

    #[test]
    fn keeps_na_when_declared_and_omits_na_when_unknown_is_not_declared() {
        let template = include_str!("../../../examples/manifest.toml").replace("\r\n", "\n");
        let manifest = Manifest::parse(template.as_bytes()).unwrap();
        let all = BTreeMap::from([
            ("antimalware_active_threats".into(), "n/a".into()),
            ("antimalware_full_scan_age_days".into(), "n/a".into()),
        ]);
        let sent = disclosable(&manifest, Os::Macos, all);
        assert_eq!(sent["antimalware_active_threats"], "n/a");
        assert_eq!(sent["antimalware_full_scan_age_days"], "n/a");

        let no_fallback = template
            .split("[[control]]")
            .map(|block| {
                if block.starts_with("\nid = \"antimalware_active_threats\"")
                    || block.starts_with("\nid = \"antimalware_full_scan_age_days\"")
                {
                    block
                        .lines()
                        .map(|line| {
                            if line.starts_with("output = ") {
                                "output = [\"0\", \"1\"]"
                            } else if line.starts_with("required = ") {
                                "required = {}"
                            } else {
                                line
                            }
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                        + "\n"
                } else {
                    block.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("[[control]]");
        let manifest = Manifest::parse(no_fallback.as_bytes()).unwrap();
        let all = BTreeMap::from([
            ("antimalware_active_threats".into(), "n/a".into()),
            ("antimalware_full_scan_age_days".into(), "n/a".into()),
        ]);
        assert!(disclosable(&manifest, Os::Macos, all).is_empty());
    }

    #[test]
    fn sends_log_checkpoint_only_if_the_manifest_discloses_it() {
        let toml = include_str!("../../../examples/manifest.toml");
        let cp = Checkpoint {
            origin: "pact.example.com/log".into(),
            size: 3,
            root: LogHash([1; 32]),
        };
        let listed = Manifest::parse(toml.as_bytes()).unwrap();
        assert_eq!(
            disclosable_checkpoint(&listed, Some(cp.clone())),
            Some(LogCheckpoint {
                size: 3,
                root: LogHash([1; 32])
            })
        );
        let unlisted = toml.replace(r#", "log_checkpoint"]"#, "]");
        assert_ne!(unlisted, toml);
        let unlisted = Manifest::parse(unlisted.as_bytes()).unwrap();
        assert_eq!(disclosable_checkpoint(&unlisted, Some(cp)), None);
    }

    #[test]
    fn probes_and_sends_virtualized_only_if_the_manifest_discloses_it() {
        let listed = Manifest::parse(DEMO_MANIFEST.as_bytes()).unwrap();
        assert_eq!(
            disclosable_virtualized(&listed, || Virtualized::Yes),
            Some(Virtualized::Yes)
        );
        let unlisted = DEMO_MANIFEST.replace(r#""virtualized", "#, "");
        assert_ne!(unlisted, DEMO_MANIFEST);
        let unlisted = Manifest::parse(unlisted.as_bytes()).unwrap();
        assert_eq!(
            disclosable_virtualized(&unlisted, || panic!("probed")),
            None
        );
    }
}
