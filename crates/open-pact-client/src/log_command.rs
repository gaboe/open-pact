//! The log commands: head, prove, and show.

use crate::gateway::{check_scheme, http_client};
use crate::home::{Enrolment, Home, LOG_CHECKPOINT};
use crate::json_out;
use crate::locallog;
use crate::log_sync::{
    LogSync, Pins, alarm, b64, fetch_my_entries, print_log_upgrade, report_log, sync_log,
    verify_checkpoint, verify_my_entries,
};
use crate::sent_data;
use anyhow::Context;
use anyhow::Result;
use anyhow::bail;
use open_pact_core::{Manifest, verify_claim};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::process::ExitCode;

pub(crate) fn log_head(home: &Home) -> Result<()> {
    if home.has_legacy_log_head() {
        print_log_upgrade(home);
    }
    let text = home
        .read_text(LOG_CHECKPOINT)?
        .context("no log checkpoint yet; run join or check")?;
    print!("{text}");
    if let Ok(pins) = Pins::load(home) {
        println!("\npinned company key {}", pins.company);
        println!("pinned log key {}", pins.log.vkey());
    }
    Ok(())
}

pub(crate) fn commitment(enrolment: &Enrolment) -> Result<String> {
    let mut h = Sha256::new();
    h.update(hex::decode(&enrolment.salt).context("salt in enrolment.json")?);
    h.update(enrolment.device.as_str());
    Ok(format!("sha256:{}", hex::encode(h.finalize())))
}

pub(crate) async fn log_prove(
    home: &Home,
    index: Option<u64>,
    insecure_dev: bool,
) -> Result<ExitCode> {
    let mut enrolment = home.enrolment()?;
    check_scheme(&enrolment.gateway, insecure_dev)?;
    if home.has_legacy_log_head() {
        print_log_upgrade(home);
        return Ok(ExitCode::FAILURE);
    }
    let manifest = Manifest::parse(&std::fs::read(home.file("manifest.toml"))?)?;
    if manifest.hash() != &enrolment.manifest {
        bail!("manifest.toml no longer matches the hash you signed");
    }
    let http = http_client()?;
    let enforced = enrolment.manifest.clone();
    let sync = sync_log(&http, home, &manifest, &enforced, &mut enrolment).await?;
    let LogSync::Verified(cp, own) = sync else {
        report_log(sync, home);
        return Ok(ExitCode::from(2));
    };
    let index = index.unwrap_or(own.enrolment);
    let response = fetch_my_entries(&http, home, &enrolment, manifest.body().log.as_ref()).await?;
    let pins = Pins::load(home)?;
    let cp = match verify_checkpoint(
        &http,
        home,
        &enrolment.gateway,
        &pins.log,
        manifest.body().log.as_ref(),
        Some(&cp),
        &response.checkpoint,
    )
    .await?
    {
        Ok(cp) => cp,
        Err(error) => {
            report_log(alarm(error.alarm_text()), home);
            return Ok(ExitCode::from(2));
        }
    };
    let signed = enrolment.manifest.clone();
    if let Err(error) = verify_my_entries(
        &response,
        &enrolment,
        &commitment(&enrolment)?,
        &cp,
        &signed,
    ) {
        report_log(alarm(error.to_string()), home);
        return Ok(ExitCode::from(2));
    }
    let item = std::iter::once(&response.manifest)
        .chain(response.device.iter())
        .find(|item| item.entry.index == index)
        .context("that entry is not available to this device")?;
    let (entry, proof) = (&item.entry, &item.proof);
    println!("Entry #{} {}", entry.index, serde_json::to_string(&entry)?);
    println!(
        "Leaf hash  {}  (sha256 of 0x00 || JCS({{kind, data}}))",
        entry.leaf_hash()
    );
    println!("Proof      {} hashes", proof.len());
    for h in proof {
        println!("           {h}");
    }
    println!(
        "INCLUDED in the checkpoint this device verified: size {} root {}",
        cp.size,
        b64(&cp.root)
    );
    if index == own.enrolment {
        println!(
            "This entry is your enrolment: sha256(salt || pseudonym) from enrolment.json matches."
        );
    }
    Ok(ExitCode::SUCCESS)
}

/// Runs `log show --json`: one document with the sends, or the error document.
pub(crate) async fn log_show_json(home: &Home, limit: Option<usize>) -> ExitCode {
    json_out::scope(
        json_out::Json::new(std::io::stdout(), json_out::Answers::default()),
        async {
            match sent_data::read(home, limit) {
                Ok(data) => {
                    json_out::document(&data);
                    json_out::settle(ExitCode::SUCCESS)
                }
                Err(error) => json_out::settle(json_out::failed(&format!("{error:#}"))),
            }
        },
    )
    .await
}

pub(crate) fn log_show(path: &Path) -> Result<()> {
    print!("{}", log_show_text(path)?);
    Ok(())
}

/// One block per send. The `unverified` twin of a send is the same send, so it has no block.
fn log_show_text(path: &Path) -> Result<String> {
    let records = locallog::read(path)?;
    let mut text = String::new();
    if records.is_empty() {
        text.push_str("No claims sent yet.\n");
    }
    for r in records.iter().filter(|record| !record.unverified) {
        text.push_str(&format!("== {}  sent sha256:{}\n", r.time, r.sent_sha256));
        let sent: Value = serde_json::from_slice(&r.sent()?)?;
        match sent["jws"].as_str().map(verify_claim) {
            Some(Ok(verified)) => {
                text.push_str(&serde_json::to_string_pretty(verified.claim())?);
                text.push('\n');
            }
            _ => text.push_str(&format!("{sent}\n")),
        }
        text.push_str("-- response\n");
        text.push_str(&format!("{}\n\n", String::from_utf8_lossy(&r.response()?)));
    }
    Ok(text)
}

#[cfg(test)]
mod tests;
