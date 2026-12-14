//! Manifest output and comparison: the review summary, the builtins list, and the list of changes.

use crate::accept::schedule_policy;
use crate::claim::current_os;
use crate::command::client_command;
use crate::gateway::{PublishedManifest, base, get_json};
use crate::home::{COMPANY_KEY, Home};
use crate::ui;
use anyhow::Context;
use anyhow::Result;
use open_pact_core::{Manifest, ManifestHash, Os};
use serde::Serialize;
use std::io::Write;

fn write_summary(
    output: &mut impl Write,
    manifest: &Manifest,
    company_fingerprint: &str,
    os: Os,
) -> std::io::Result<()> {
    let b = manifest.body();
    let list = |set: &mut dyn Iterator<Item = String>| set.collect::<Vec<_>>().join(", ");
    writeln!(
        output,
        "  Issuer       {}, valid from {}",
        b.issuer, b.valid_from
    )?;
    writeln!(output, "  Controller   {}", b.data_controller)?;
    writeln!(
        output,
        "  Recipients   {}",
        list(&mut b.claim_recipients.iter().cloned())
    )?;
    writeln!(output, "  Retention    claims kept {}", b.claim_retention)?;
    writeln!(
        output,
        "  Metadata     {}",
        list(&mut b.disclosed_metadata.iter().map(ToString::to_string))
    )?;
    writeln!(
        output,
        "  Claims       valid {}, unknown results tolerated for {}, minimum trust {:?}",
        b.claim_max_age, b.unknown_grace, b.min_trust_level
    )?;
    writeln!(output, "  Manifest     {}", manifest.hash())?;
    match &b.schedule {
        Some(schedule) => writeln!(output, "  {schedule}")?,
        None => writeln!(
            output,
            "  Automatic claims: none. You send claims by hand with `check`"
        )?,
    }
    writeln!(
        output,
        "  Company key  {}  (matches your invitation)",
        company_fingerprint
    )?;
    if let Some(policy) = &b.log {
        let witnesses = list(&mut policy.witnesses.iter().map(|w| w.name.clone()));
        writeln!(
            output,
            "  Witnesses    {}",
            if witnesses.is_empty() {
                "none"
            } else {
                &witnesses
            }
        )?;
        writeln!(output, "  Quorum       {}", policy.witness_quorum)?;
        writeln!(
            output,
            "  Split views  {}",
            if policy.allow_split_views {
                "allowed"
            } else {
                "not allowed"
            }
        )?;
    }
    let required = |c: &&open_pact_core::Control| c.required.get(&os).map(ToString::to_string);
    let (not_applicable, applicable): (Vec<_>, Vec<_>) = b
        .controls
        .iter()
        .partition(|c| required(c).as_deref() == Some("n/a"));
    let (enforced, reported): (Vec<_>, Vec<_>) =
        applicable.into_iter().partition(|c| required(c).is_some());
    let width = b.controls.iter().map(|c| c.id.len()).max().unwrap_or(0);
    let ui = ui::styled();
    let mut show = |title: String, controls: &[&open_pact_core::Control]| -> std::io::Result<()> {
        if controls.is_empty() {
            return Ok(());
        }
        writeln!(output, "\n  {}", ui::bold(&title, ui))?;
        for c in controls {
            let rule = required(c).map_or(String::new(), |r| format!("must be {r}, "));
            writeln!(output, "    {:<width$}  {rule}grace {}", c.id, c.grace)?;
            if let Some(why) = c
                .description
                .as_deref()
                .or_else(|| open_pact_core::builtin_about(&c.check))
            {
                writeln!(output, "    {:<width$}  why: {why}", "")?;
            }
            writeln!(output, "    {:<width$}  reports: {}", "", c.output)?;
        }
        Ok(())
    };
    show(
        format!("Required on this {os} device ({})", enforced.len()),
        &enforced,
    )?;
    show(
        format!("Reported, not required ({})", reported.len()),
        &reported,
    )?;
    if !not_applicable.is_empty() {
        writeln!(
            output,
            "\n  {}\n    {}",
            ui::bold(
                &format!("Not checked on {os}, always n/a ({})", not_applicable.len()),
                ui
            ),
            list(&mut not_applicable.iter().map(|c| c.id.clone()))
        )?;
    }
    writeln!(output)?;
    Ok(())
}

/// Prints the manifest summary. Under `--json` it goes to the note buffer like any other text, so
/// stdout keeps only JSON.
pub(crate) fn print_summary(manifest: &Manifest, company_fingerprint: &str, os: Os) -> Result<()> {
    let mut text = Vec::new();
    write_summary(&mut text, manifest, company_fingerprint, os)?;
    print!("{}", String::from_utf8(text)?);
    Ok(())
}

/// One built-in check in `manifest builtins --json`. The fields print in this order.
#[derive(Serialize)]
struct BuiltinEntry<'a> {
    check: String,
    id: &'a str,
    about: &'a str,
}

/// The built-in checks this client runs with their default text, in BUILTINS order: one line per
/// check, or with `json` one array.
pub(crate) fn manifest_builtins(json: bool) -> Result<String> {
    let entries: Vec<BuiltinEntry> = open_pact_core::builtin_defaults()
        .map(|(id, version, about)| BuiltinEntry {
            check: format!("builtin:{id}@{version}"),
            id,
            about,
        })
        .collect();
    if json {
        return Ok(format!("{}\n", serde_json::to_string(&entries)?));
    }
    Ok(entries
        .iter()
        .map(|entry| format!("{}  {}\n", entry.check, entry.about))
        .collect())
}

pub(crate) fn manifest_show(home: &Home) -> Result<String> {
    let enrolment = home.enrolment()?;
    let manifest_path = std::path::absolute(home.file("manifest.toml"))?;
    let manifest = home.signed_manifest()?;
    let company = home.read_text(COMPANY_KEY)?.context(
        "this device has no pinned company key; run `open-pact-client join <invitation from IT>`",
    )?;
    let mut output = Vec::new();
    write_summary(&mut output, &manifest, company.trim(), current_os()?)?;
    writeln!(output, "Signed hash  {}", enrolment.manifest)?;
    writeln!(
        output,
        "Full text    {}  (open it and read all of it)",
        manifest_path.display()
    )?;
    if let Some(index) = enrolment.log_entries.map(|entries| entries.manifest) {
        writeln!(output, "Transparency log entry  #{index}")?;
    } else {
        writeln!(
            output,
            "Transparency log entry index is not stored locally. Verify it with: {} log prove",
            client_command(&home.0)
        )?;
    }
    Ok(String::from_utf8(output)?)
}

/// The hash of the manifest the gateway enforces now.
pub(crate) async fn enforced_manifest(
    http: &reqwest::Client,
    gateway: &str,
) -> Result<ManifestHash> {
    let published: PublishedManifest =
        get_json(http, format!("{}/v1/manifest", base(gateway))).await?;
    Ok(ManifestHash::of(published.toml.as_bytes()))
}

pub(crate) fn manifest_change_notice(enforced: &ManifestHash, command: &str) -> String {
    format!(
        "The manifest changed: the gateway now enforces {enforced}. Run `{command} accept` to \
         review and sign it. Controls the new manifest adds or tightens fail now, and access ends \
         when their grace runs out."
    )
}

/// The error when `manifest.toml` is not the text `enrolment.json` signed. An accept that stopped
/// after it wrote one of the two files leaves exactly this state.
pub(crate) fn stored_manifest_mismatch(
    home: &Home,
    stored: &ManifestHash,
    signed: &ManifestHash,
) -> anyhow::Error {
    anyhow::anyhow!(
        "manifest.toml ({stored}) and enrolment.json (signed {signed}) disagree. An accept may have \
         stopped part way. Run `{} accept` to finish it.",
        client_command(&home.0)
    )
}

/// The requirement of a control on every operating system, its grace and its output. Operating
/// systems with the same requirement share one clause.
fn control_rule(c: &open_pact_core::Control) -> String {
    let mut clauses: Vec<(String, Vec<String>)> = Vec::new();
    for os in Os::ALL {
        let requirement = match c.required.get(&os) {
            Some(required) => format!("must be {required}"),
            None => "not required".into(),
        };
        match clauses.iter_mut().find(|(text, _)| *text == requirement) {
            Some((_, systems)) => systems.push(os.to_string()),
            None => clauses.push((requirement, vec![os.to_string()])),
        }
    }
    let clauses = clauses
        .iter()
        .map(|(text, systems)| format!("{text} on {}", systems.join(", ")))
        .collect::<Vec<_>>()
        .join("; ");
    format!("{clauses} (grace {}, reports {})", c.grace, c.output)
}

/// One difference between the manifest a device signed and the one the gateway enforces now.
/// `before` or `after` is null for a control that was added or removed.
#[derive(Debug, PartialEq, Serialize)]
pub struct ManifestChange {
    pub id: String,
    pub before: Option<String>,
    pub after: Option<String>,
    #[serde(skip)]
    pub(crate) line: String,
}

impl ManifestChange {
    /// A change of one id from `before` to `after`, for an app that shows a sample.
    pub fn new(id: impl Into<String>, before: Option<String>, after: Option<String>) -> Self {
        let id = id.into();
        ManifestChange {
            line: format!("changed control {id}"),
            id,
            before,
            after,
        }
    }
}

/// A control as the owner reads it in a change: its rule and its check.
fn control_state(c: &open_pact_core::Control) -> String {
    format!("{}; check {}", control_rule(c), c.check)
}

/// What `new` changes against `old`, the manifest this device signed, one line per change.
pub(crate) fn manifest_changes(old: &Manifest, new: &Manifest) -> Vec<String> {
    manifest_change_list(old, new)
        .into_iter()
        .map(|change| change.line)
        .collect()
}

pub(crate) fn manifest_change_list(old: &Manifest, new: &Manifest) -> Vec<ManifestChange> {
    let (was, now) = (old.body(), new.body());
    let mut changes = Vec::new();
    for c in &now.controls {
        match was.control(&c.id) {
            None => changes.push(ManifestChange {
                id: c.id.clone(),
                before: None,
                after: Some(control_state(c)),
                line: format!("added control {}: {}", c.id, control_rule(c)),
            }),
            Some(before) if control_rule(before) != control_rule(c) || before.check != c.check => {
                let mut line = format!("changed control {}:", c.id);
                if control_rule(before) != control_rule(c) {
                    line += &format!(" {} (was {})", control_rule(c), control_rule(before));
                }
                if before.check != c.check {
                    line += &format!(" check {} (was {})", c.check, before.check);
                }
                changes.push(ManifestChange {
                    id: c.id.clone(),
                    before: Some(control_state(before)),
                    after: Some(control_state(c)),
                    line,
                });
            }
            Some(_) => {}
        }
    }
    for c in &was.controls {
        if now.control(&c.id).is_none() {
            changes.push(ManifestChange {
                id: c.id.clone(),
                before: Some(control_state(c)),
                after: None,
                line: format!("removed control {}", c.id),
            });
        }
    }
    let list = |items: Vec<String>| items.join(", ");
    let mut term = |id: &str, name: &str, before: String, after: String| {
        if before != after {
            changes.push(ManifestChange {
                id: id.to_owned(),
                line: format!("{name}: {after} (was {before})"),
                before: Some(before),
                after: Some(after),
            });
        }
    };
    term(
        "disclosed_metadata",
        "disclosed metadata",
        list(
            was.disclosed_metadata
                .iter()
                .map(ToString::to_string)
                .collect(),
        ),
        list(
            now.disclosed_metadata
                .iter()
                .map(ToString::to_string)
                .collect(),
        ),
    );
    term(
        "claim_retention",
        "claim retention",
        was.claim_retention.to_string(),
        now.claim_retention.to_string(),
    );
    term(
        "claim_recipients",
        "claim recipients",
        list(was.claim_recipients.iter().cloned().collect()),
        list(now.claim_recipients.iter().cloned().collect()),
    );
    term(
        "data_controller",
        "data controller",
        was.data_controller.clone(),
        now.data_controller.clone(),
    );
    term("issuer", "issuer", was.issuer.clone(), now.issuer.clone());
    term(
        "valid_from",
        "valid from",
        was.valid_from.to_string(),
        now.valid_from.to_string(),
    );
    term(
        "claim_max_age",
        "claims valid for",
        was.claim_max_age.to_string(),
        now.claim_max_age.to_string(),
    );
    term(
        "unknown_grace",
        "unknown results tolerated for",
        was.unknown_grace.to_string(),
        now.unknown_grace.to_string(),
    );
    term(
        "min_trust_level",
        "minimum trust level",
        format!("{:?}", was.min_trust_level),
        format!("{:?}", now.min_trust_level),
    );
    let minimum_words = |manifest: &open_pact_core::ManifestBody| {
        manifest.min_client.as_ref().map_or_else(
            || "none".to_owned(),
            |min| format!("{} by {}", min.version, min.by.as_str()),
        )
    };
    term(
        "min_client",
        "minimum client version",
        minimum_words(was),
        minimum_words(now),
    );
    let schedule_words = |manifest: &open_pact_core::ManifestBody| {
        schedule_policy(manifest).unwrap_or_else(|| "none".to_owned())
    };
    term(
        "schedule",
        "automatic claims",
        schedule_words(was),
        schedule_words(now),
    );
    // A parsed manifest always has its log policy.
    let (was_log, now_log) = (
        was.log
            .as_ref()
            .expect("a parsed manifest has a log policy"),
        now.log
            .as_ref()
            .expect("a parsed manifest has a log policy"),
    );
    let witnesses = |log: &open_pact_core::LogPolicy| {
        log.witnesses
            .iter()
            .map(|w| w.name.clone())
            .collect::<Vec<_>>()
    };
    term(
        "log_witnesses",
        "log witnesses",
        list(witnesses(was_log)),
        list(witnesses(now_log)),
    );
    term(
        "log_witness_quorum",
        "log witness quorum",
        was_log.witness_quorum.to_string(),
        now_log.witness_quorum.to_string(),
    );
    term(
        "log_allows_split_views",
        "log allows split views",
        was_log.allow_split_views.to_string(),
        now_log.allow_split_views.to_string(),
    );
    term(
        "log_checkpoint_max_age",
        "log checkpoint max age",
        was_log.checkpoint_max_age.to_string(),
        now_log.checkpoint_max_age.to_string(),
    );
    changes
}

#[cfg(test)]
mod tests;
