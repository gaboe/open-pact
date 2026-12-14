use super::*;
use crate::fake_gateway::{Company, DEMO_MANIFEST, snapshot};
use crate::test_support::{json_capture, preview_gateway};
use open_pact_core::PublicKey;
use serde_json::Value;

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
