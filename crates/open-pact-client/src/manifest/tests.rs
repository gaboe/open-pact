use super::*;
use crate::fake_gateway::{Company, DEMO_MANIFEST, Witness};
use crate::log_sync::OwnEntries;
use crate::test_support::{
    PASSWORD_RULE, always_schedule, demo_manifest, enrolled_home, home_files, with_password_rule,
    without_schedule, witnessed_manifest,
};
use std::fs;

#[test]
fn manifest_show_prints_the_signed_summary_and_does_not_change_the_home() {
    let company = Company::new();
    let dir = tempfile::tempdir().unwrap();
    let home = enrolled_home(dir.path(), "https://gateway.example", &company);
    let output_without_index = manifest_show(&home).unwrap();
    assert!(output_without_index.contains("log prove"));
    let mut enrolment = home.enrolment().unwrap();
    enrolment.log_entries = Some(OwnEntries {
        manifest: 12,
        enrolment: 13,
    });
    home.write("enrolment.json", &serde_json::to_vec(&enrolment).unwrap())
        .unwrap();
    let before = home_files(&home);

    let output = manifest_show(&home).unwrap();

    assert!(output.contains("Issuer       company.example"));
    assert!(output.contains("Company key  "));
    assert!(output.contains(&format!("Signed hash  {}", enrolment.manifest)));
    assert!(output.contains(&format!(
        "Full text    {}  (open it and read all of it)",
        std::path::absolute(home.file("manifest.toml"))
            .unwrap()
            .display()
    )));
    assert!(output.contains(
        "Automatic claims: only while vpn.example.org answers at 10.0.0.1:443, every 55 minutes, and at once when a result gets worse or a failing control passes again"
    ));
    assert!(output.contains("Transparency log entry  #12"));
    assert_eq!(home_files(&home), before);
}

#[test]
fn manifest_show_rejects_a_manifest_that_differs_from_the_signed_hash() {
    let company = Company::new();
    let dir = tempfile::tempdir().unwrap();
    let home = enrolled_home(dir.path(), "https://gateway.example", &company);
    let changed =
        DEMO_MANIFEST.replace("issuer = \"company.example\"", "issuer = \"other.example\"");
    assert_ne!(
        Manifest::parse(changed.as_bytes()).unwrap().hash(),
        &home.enrolment().unwrap().manifest
    );
    fs::write(home.file("manifest.toml"), changed).unwrap();

    let error = manifest_show(&home).unwrap_err();

    assert!(
        error.to_string().contains("disagree") && error.to_string().contains("accept"),
        "{error}"
    );
}

#[test]
fn manifest_show_without_enrolment_points_to_join() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home(dir.path().to_path_buf());

    let error = manifest_show(&home).unwrap_err();

    assert!(error.to_string().contains("run `open-pact-client join"));
}

#[test]
fn manifest_changes_list_the_minimum_client_version() {
    let old = Manifest::parse(DEMO_MANIFEST.as_bytes()).unwrap();
    let new_toml = DEMO_MANIFEST.replace(
        r#"min_trust_level = "L0""#,
        "min_trust_level = \"L0\"\nmin_client = { version = \"0.11.0\", by = \"2026-12-15\" }",
    );
    let new = Manifest::parse(new_toml.as_bytes()).unwrap();
    assert_eq!(
        manifest_changes(&old, &new),
        ["minimum client version: 0.11.0 by 2026-12-15 (was none)"]
    );
    assert!(manifest_changes(&new, &new).is_empty());
}

#[test]
fn manifest_changes_list_controls_and_consent_terms() {
    let demo = DEMO_MANIFEST.replace("\r\n", "\n");
    let old = Manifest::parse(demo.replace(PASSWORD_RULE, "").as_bytes()).unwrap();
    let new_toml = demo
        .replace(
            "required = { macos = { max = 30 }, windows = { max = 30 }, linux = { max = 30 } }\ngrace = \"1d\"",
            "required = { macos = { max = 14 }, windows = { max = 14 }, linux = { max = 14 } }\ngrace = \"1d\"",
        )
        .replace(r#"claim_retention = "12mo""#, r#"claim_retention = "18mo""#)
        .replace(r#", "virtualized", "log_checkpoint"]"#, r#", "log_checkpoint"]"#)
        .replace(r#""Company IT security", "#, "")
        .replace("Company Ltd.,", "Company Group Ltd.,")
        .replace(r#"min_trust_level = "L0""#, r#"min_trust_level = "L1""#);
    let start = new_toml.find("[[control]]\nid = \"uptime_days\"").unwrap();
    let end = start + new_toml[start..].find("\n\n").unwrap() + 2;
    let new_toml = format!("{}{}", &new_toml[..start], &new_toml[end..]);
    let new = Manifest::parse(new_toml.as_bytes()).unwrap();
    assert_eq!(
        manifest_changes(&old, &new),
        [
            "changed control os_patch_age_days: must be <= 14 on macos, windows, linux (grace 1d, reports integer 0..=3650, unknown) (was must be <= 30 on macos, windows, linux (grace 1d, reports integer 0..=3650, unknown))",
            "added control password_min_length: must be >= 10 on macos, windows, linux (grace 1d, reports integer 0..=2147483647, unknown, none)",
            "removed control uptime_days",
            "disclosed metadata: manifest_hash, device_pseudonym, device_key, nonce, time, client_version, os, trust_level, vpn_certificate_request, log_checkpoint (was manifest_hash, device_pseudonym, device_key, nonce, time, client_version, os, trust_level, vpn_certificate_request, virtualized, log_checkpoint)",
            "claim retention: 18mo (was 12mo)",
            "claim recipients: auditor on request (was Company IT security, auditor on request)",
            "data controller: Company Group Ltd., dpo@company.example (was Company Ltd., dpo@company.example)",
            "minimum trust level: L1 (was L0)",
        ]
    );
    assert!(manifest_changes(&new, &new).is_empty());
    // A requirement that differs on one system names that system, and the others it shares.
    let demo = Manifest::parse(DEMO_MANIFEST.as_bytes()).unwrap();
    let windows_only = Manifest::parse(
        DEMO_MANIFEST
            .replace(
                "required = { macos = { max = 30 }, windows = { max = 30 }, linux = { max = 30 } }",
                "required = { macos = { max = 30 }, windows = { max = 14 }, linux = { max = 30 } }",
            )
            .as_bytes(),
    )
    .unwrap();
    assert_eq!(
        manifest_changes(&demo, &windows_only),
        [
            "changed control os_patch_age_days: must be <= 30 on macos, linux; must be <= 14 on windows (grace 1d, reports integer 0..=3650, unknown) (was must be <= 30 on macos, windows, linux (grace 1d, reports integer 0..=3650, unknown))"
        ]
    );
    // Wording that changes no requirement, grace, output or check is not a change.
    let reworded = Manifest::parse(
        DEMO_MANIFEST
            .replace(
                "rationale = \"A lost laptop must not expose client data.\"",
                "rationale = \"Reworded for clarity.\"",
            )
            .as_bytes(),
    )
    .unwrap();
    assert_ne!(reworded.hash(), demo.hash());
    assert!(manifest_changes(&demo, &reworded).is_empty());
}

#[test]
fn manifest_builtins_json_is_one_entry_per_builtin_in_order() {
    let text = manifest_builtins(true).unwrap();
    let entries: Vec<serde_json::Value> = serde_json::from_str(&text).unwrap();
    assert_eq!(entries.len(), open_pact_core::builtin_defaults().count());
    let (id, version, about) = open_pact_core::builtin_defaults().next().unwrap();
    assert!(text.starts_with(&format!(
        r#"[{{"check":"builtin:{id}@{version}","id":"{id}","about":"#
    )));
    assert_eq!(
        entries[0],
        serde_json::json!({"check": format!("builtin:{id}@{version}"), "id": id, "about": about})
    );
    assert!(
        entries
            .iter()
            .all(|entry| entry.as_object().unwrap().len() == 3)
    );
}

#[test]
fn manifest_builtins_text_prints_the_check_then_its_text_on_one_line() {
    let text = manifest_builtins(false).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), open_pact_core::builtin_defaults().count());
    let (id, version, about) = open_pact_core::builtin_defaults().next().unwrap();
    assert_eq!(lines[0], format!("builtin:{id}@{version}  {about}"));
}

#[test]
fn the_review_summary_shows_the_default_text_of_a_builtin_without_a_description() {
    let summary = |toml: &str| {
        let manifest = Manifest::parse(toml.as_bytes()).unwrap();
        let mut output = Vec::new();
        write_summary(&mut output, &manifest, "sha256:fictional", Os::Macos).unwrap();
        String::from_utf8(output).unwrap()
    };
    let firewall = open_pact_core::builtin_about("builtin:firewall@1").unwrap();
    assert!(summary(&demo_manifest()).contains(&format!("why: {firewall}\n")));
    let owner_words = demo_manifest().replace(
        "check = \"builtin:firewall@1\"",
        "check = \"builtin:firewall@1\"\ndescription = \"Our own words.\"",
    );
    let with_description = summary(&owner_words);
    assert!(with_description.contains("why: Our own words.\n"));
    assert!(!with_description.contains(firewall));
}

#[test]
fn the_review_summary_states_the_automatic_claims_in_plain_words() {
    let summary = |toml: &str| {
        let manifest = Manifest::parse(toml.as_bytes()).unwrap();
        let mut output = Vec::new();
        write_summary(&mut output, &manifest, "sha256:fictional", Os::Macos).unwrap();
        String::from_utf8(output).unwrap()
    };
    assert!(summary(&demo_manifest()).contains(
        "  Automatic claims: only while vpn.example.org answers at 10.0.0.1:443, every 55 minutes, and at once when a result gets worse or a failing control passes again\n"
    ));
    assert!(
        summary(&always_schedule()).contains("  Automatic claims: every 1 hour on any network, and at once when a result gets worse or a failing control passes again\n")
    );
    assert!(
        summary(&without_schedule())
            .contains("  Automatic claims: none. You send claims by hand with `check`\n")
    );
}

#[test]
fn manifest_changes_keep_their_lines_and_get_ids() {
    let plain = witnessed_manifest(&Witness::new());
    let old = Manifest::parse(plain.as_bytes()).unwrap();
    let new = Manifest::parse(with_password_rule(&plain).as_bytes()).unwrap();
    let list = manifest_change_list(&old, &new);
    assert_eq!(
        manifest_changes(&old, &new),
        list.iter()
            .map(|change| change.line.clone())
            .collect::<Vec<_>>()
    );
    let added = list
        .iter()
        .find(|change| change.id == "password_min_length");
    assert!(added.is_some_and(|change| change.before.is_none() && change.after.is_some()));
    let removed = manifest_change_list(&new, &old);
    let gone = removed
        .iter()
        .find(|change| change.id == "password_min_length");
    assert!(gone.is_some_and(|change| change.before.is_some() && change.after.is_none()));
}
