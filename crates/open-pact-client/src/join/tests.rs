use super::*;
#[cfg(unix)]
use crate::JoinAction;
use crate::approval::{APPROVAL_POLL_INTERVAL, wait_for_approval};
use crate::approval::{ApprovalWait, approval_confirmation, approval_exit, approved_next_hint};
use crate::device_config;
use crate::device_config::DeviceConfig;
use crate::device_key;
use crate::fake_gateway::{
    Company, DEMO_MANIFEST, FakeGateway, Reply, Witness, not_found, serve_log,
};
use crate::home::{COMPANY_KEY, LOG_CHECKPOINT};
use crate::host;
use crate::host::Host;
use crate::join::setup::setup_device;
use crate::join::setup::{JOIN_ANSWERS, after_approval};
use crate::json_out;
use crate::json_out::{JoinStep, StepState};
use crate::log_sync::verify_checkpoint;
use crate::schedule;
use crate::session::JoinChoices;
#[cfg(unix)]
use crate::test_support::action_names;
use crate::test_support::{
    answering_host, approval_fixture, claim_fixture_replying, counting_host, enrolled_home,
    enrolled_home_with, grown_checkpoint, json_capture, my_entries_response,
    put_gateway_in_enrolment, save_approval, session_of, step_log, valid_pair,
    witnessed_join_fixture, witnessed_manifest,
};
#[cfg(unix)]
use crate::test_support::{demo_manifest, plan_inputs};
use crate::{APPROVAL_NEEDED_CODE, ApprovalNeeded};
use open_pact_core::{Checkpoint, LogHash, ManifestHash, Note, PublicKey};
use serde_json::json;
#[cfg(unix)]
use std::path::PathBuf;

#[cfg(unix)]
#[test]
fn a_key_file_path_that_is_not_utf8_never_stops_the_command() {
    use std::os::unix::ffi::OsStrExt;
    let path = Path::new(std::ffi::OsStr::from_bytes(b"/home/\xff/device-dev.pem"));
    let detail = key_detail(
        serde_json::json!({}),
        Some(KeyStore::File),
        Some(path),
        crate::device_key::KeyFileReason::NoUsableTpm,
    );
    assert_eq!(detail["key_file"], "/home/\u{fffd}/device-dev.pem");
    let line = key_file_line(path, crate::device_key::KeyFileReason::NoUsableTpm);
    assert!(line.contains("/home/\u{fffd}/device-dev.pem"), "{line}");
}

#[test]
fn a_resumed_join_names_the_key_file_it_reuses() {
    let dir = tempfile::tempdir().unwrap();
    let file = DeviceKey::key_file_path(dir.path());
    std::fs::write(&file, b"key").unwrap();
    let (detail, line) = saved_key(dir.path(), true);
    assert_eq!(detail["key_store"], "file");
    assert_eq!(detail["key_file"], file.display().to_string());
    assert_eq!(detail["key_file_reason"], "existing_file");
    assert_eq!(
        line.unwrap(),
        format!(
            "  Device key   file: {}, because this home already had this key file.",
            file.display()
        )
    );
    let (detail, line) = saved_key(dir.path(), false);
    assert_eq!(detail["key_store"], "file");
    assert!(detail["key_file"].is_null(), "only Windows names the file");
    assert_eq!(line, None);
}

#[tokio::test]
async fn join_retries_a_dropped_or_truncated_status_response() {
    for (first_status, first_body) in [(0, String::new()), (598, r#"{"state":"pending""#.into())] {
        let company = Company::new();
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home(dir.path(), "", &company);
        let enrolment = home.enrolment().unwrap();
        let manifest = Manifest::parse(DEMO_MANIFEST.as_bytes()).unwrap();
        let gateway = FakeGateway::start(move |line, nth| match line {
            "POST /v1/nonce" => (200, json!({"nonce":format!("network-{nth}")}).to_string()),
            "POST /v1/device/status" if nth == 0 => (first_status, first_body.clone()),
            "POST /v1/device/status" => (200, r#"{"state":"revoked"}"#.into()),
            _ => not_found(),
        })
        .await;
        let mut enrolment = enrolment;
        put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);

        let waited = wait_for_approval(
            &http_client().unwrap(),
            &home,
            &enrolment,
            &manifest,
            Duration::from_millis(1),
            false,
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(waited, ApprovalWait::Revoked);
        assert_eq!(
            gateway
                .requests()
                .iter()
                .filter(|request| request.as_str() == "POST /v1/device/status")
                .count(),
            2
        );
        assert!(
            !gateway
                .requests()
                .iter()
                .any(|request| request == "POST /v1/log/mine")
        );
    }
}

#[tokio::test]
async fn join_stops_on_a_complete_malformed_status_response() {
    let company = Company::new();
    let dir = tempfile::tempdir().unwrap();
    let home = enrolled_home(dir.path(), "", &company);
    let mut enrolment = home.enrolment().unwrap();
    let manifest = Manifest::parse(DEMO_MANIFEST.as_bytes()).unwrap();
    let gateway = FakeGateway::start(|line, nth| match line {
        "POST /v1/nonce" => (200, json!({"nonce":format!("malformed-{nth}")}).to_string()),
        "POST /v1/device/status" => (200, "not json".into()),
        _ => not_found(),
    })
    .await;
    put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);

    let error = wait_for_approval(
        &http_client().unwrap(),
        &home,
        &enrolment,
        &manifest,
        Duration::from_millis(1),
        false,
    )
    .await
    .unwrap_err()
    .to_string();

    assert!(error.contains("expected ident"), "{error}");
    assert_eq!(
        gateway
            .requests()
            .iter()
            .filter(|request| request.as_str() == "POST /v1/device/status")
            .count(),
        1
    );
}

#[tokio::test]
async fn join_retries_a_transient_consistency_proof_fetch_failure() {
    let company = Company::new();
    let witness = Witness::new();
    let toml = witnessed_manifest(&witness);
    let dir = tempfile::tempdir().unwrap();
    let home = enrolled_home_with(dir.path(), "", &company, &toml);
    let (manifest, mut enrolment, entries, _, approved_checkpoint) =
        approval_fixture(&home, &company, &witness);
    let response = my_entries_response(&approved_checkpoint, &entries, 3);
    let gateway = FakeGateway::start(move |line, nth| match line {
        "POST /v1/nonce" => (200, json!({"nonce":format!("proof-{nth}")}).to_string()),
        "POST /v1/device/status" => (200, r#"{"state":"approved"}"#.into()),
        "POST /v1/log/mine" => (200, response.clone()),
        line if line.starts_with("GET /v1/log/proof/consistency?") && nth == 0 => {
            (503, "{}".into())
        }
        line => serve_log(&entries, line).unwrap_or_else(not_found),
    })
    .await;
    put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);

    let waited = wait_for_approval(
        &http_client().unwrap(),
        &home,
        &enrolment,
        &manifest,
        Duration::from_millis(1),
        false,
    )
    .await
    .unwrap()
    .unwrap();

    assert_eq!(waited, ApprovalWait::Approved);
    assert_eq!(
        gateway
            .requests()
            .iter()
            .filter(|request| request.as_str() == "POST /v1/device/status")
            .count(),
        2
    );
    assert_eq!(
        gateway
            .requests()
            .iter()
            .filter(|request| request.starts_with("GET /v1/log/proof/consistency?"))
            .count(),
        2
    );
}

#[tokio::test]
async fn join_refuses_to_resume_an_enrolment_with_another_device_key() {
    let company = Company::new();
    let witness = Witness::new();
    let manifest = witnessed_manifest(&witness);
    let published = Company::published(&manifest, &company.key);
    let log = company.log.vkey();
    let mut checkpoint = Note::parse(&company.empty_checkpoint()).unwrap();
    witness.cosign(
        &mut checkpoint,
        u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap(),
    );
    let checkpoint = checkpoint.to_string();
    let gateway = FakeGateway::start(move |line, _| match line {
        "GET /v1/manifest" => (200, published.clone()),
        "GET /v1/log/key" => (200, format!("{log}\n")),
        "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
        _ => not_found(),
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let home = enrolled_home_with(dir.path(), &gateway.url, &company, &manifest);
    DeviceKey::delete(dir.path()).unwrap();
    DeviceKey::load_or_create(dir.path(), true).unwrap();
    let invitation = Invitation::new(
        &gateway.url,
        &PublicKey::from(&company.key),
        &company.log,
        open_pact_core::InvitationCode::from_bytes([7; 32]),
    )
    .encode();

    let error = join(
        &home,
        &invitation,
        true,
        true,
        JoinOptions {
            insecure_dev: false,
            executable: &std::env::current_exe().unwrap(),
            no_wait: true,
            poll_interval: APPROVAL_POLL_INTERVAL,
        },
    )
    .await
    .unwrap_err()
    .to_string();

    assert!(error.contains("This home has an enrolment for a different device key."));
    assert!(error.contains("delete-device-key"));
    assert!(
        !gateway
            .requests()
            .iter()
            .any(|request| request == "POST /v1/enroll" || request == "POST /v1/device/status")
    );
}

#[tokio::test]
async fn join_reenrols_after_the_saved_device_key_is_deleted() {
    let witness = Witness::new();
    let toml = witnessed_manifest(&witness);
    let company = Company::new();
    let published = Company::published(&toml, &company.key);
    let log = company.log.vkey();
    let mut checkpoint = company.sign(&Checkpoint {
        origin: company.log.origin().into(),
        size: 1,
        root: LogHash([3; 32]),
    });
    witness.cosign(
        &mut checkpoint,
        u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap(),
    );
    let checkpoint = checkpoint.to_string();
    let checkpoint_for_gateway = checkpoint.clone();
    let gateway = FakeGateway::start(move |line, _| match line {
        "GET /v1/manifest" => (200, published.clone()),
        "GET /v1/log/key" => (200, format!("{log}\n")),
        "GET /v1/log/checkpoint" => (200, checkpoint_for_gateway.clone()),
        "POST /v1/enroll" => (
            200,
            json!({"salt":"11".repeat(32),"state":"pending"}).to_string(),
        ),
        _ => not_found(),
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let home = enrolled_home_with(dir.path(), &gateway.url, &company, &toml);
    home.write(LOG_CHECKPOINT, checkpoint.as_bytes()).unwrap();
    let original = home.enrolment().unwrap();
    let old_invitation = Invitation::new(
        &gateway.url,
        &PublicKey::from(&company.key),
        &company.log,
        open_pact_core::InvitationCode::from_bytes([7; 32]),
    )
    .encode();

    DeviceKey::delete(dir.path()).unwrap();
    DeviceKey::load_or_create(dir.path(), true).unwrap();
    let mismatch = join(
        &home,
        &old_invitation,
        true,
        true,
        JoinOptions {
            insecure_dev: false,
            executable: &std::env::current_exe().unwrap(),
            no_wait: true,
            poll_interval: APPROVAL_POLL_INTERVAL,
        },
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(mismatch.contains("This home has an enrolment for a different device key."));
    assert!(gateway.posts().is_empty(), "mismatch must not enrol");

    DeviceKey::delete(dir.path()).unwrap();
    let new_invitation = Invitation::new(
        &gateway.url,
        &PublicKey::from(&company.key),
        &company.log,
        open_pact_core::InvitationCode::from_bytes([8; 32]),
    )
    .encode();
    let exit = join(
        &home,
        &new_invitation,
        true,
        true,
        JoinOptions {
            insecure_dev: false,
            executable: &std::env::current_exe().unwrap(),
            no_wait: true,
            poll_interval: APPROVAL_POLL_INTERVAL,
        },
    )
    .await
    .unwrap();

    assert_eq!(exit, ExitCode::SUCCESS);
    assert_eq!(gateway.posts(), vec!["POST /v1/enroll"]);
    let replacement = home.enrolment().unwrap();
    assert_ne!(replacement.device, original.device);
    assert!(dir.path().join("device-dev.pem").exists());
}

#[tokio::test]
async fn check_reports_consistency_proof_url_and_json_error() {
    let company = Company::new();
    let dir = tempfile::tempdir().unwrap();
    let home = enrolled_home(dir.path(), "", &company);
    let new = Checkpoint {
        origin: company.log.origin().into(),
        size: 2,
        root: LogHash([1; 32]),
    };
    let new_note = company.sign(&new).to_string();
    let old = Checkpoint {
        origin: company.log.origin().into(),
        size: 1,
        root: LogHash([2; 32]),
    };
    let gateway = FakeGateway::start(|line, _| {
        if line.starts_with("GET /v1/log/proof/consistency?") {
            (200, "not json".into())
        } else {
            not_found()
        }
    })
    .await;
    let error = verify_checkpoint(
        &http_client().unwrap(),
        &home,
        &gateway.url,
        &company.log,
        None,
        Some(&old),
        &new_note,
    )
    .await
    .unwrap()
    .unwrap_err()
    .alarm_text();

    assert!(error.contains(&format!(
        "GET {}/v1/log/proof/consistency?from=1&to=2",
        gateway.url
    )));
    assert!(
        error.contains("expected ident at line 1 column 2"),
        "{error}"
    );
}

#[tokio::test]
async fn join_waits_for_approval_and_verifies_its_log_entry() {
    let company = Company::new();
    let witness = Witness::new();
    let toml = witnessed_manifest(&witness);
    let dir = tempfile::tempdir().unwrap();
    let home = enrolled_home_with(dir.path(), "", &company, &toml);
    let (_manifest, mut enrolment, entries, before_approval, approved_checkpoint) =
        approval_fixture(&home, &company, &witness);
    let response = my_entries_response(&approved_checkpoint, &entries, 3);
    let entries_for_log = entries.clone();
    let published = Company::published(&toml, &company.key);
    let log_key = company.log.vkey();
    // The approved device's first two mine calls answer 503: the wait keeps polling.
    let gateway = FakeGateway::start_with(move |line, nth| match line {
        "POST /v1/log/mine" if nth < 2 => Reply::new(503, "{}").header("Retry-After", "1"),
        "POST /v1/log/mine" => Reply::new(200, response.clone()),
        "GET /v1/manifest" => Reply::new(200, published.clone()),
        "GET /v1/log/key" => Reply::new(200, format!("{log_key}\n")),
        "GET /v1/log/checkpoint" => Reply::new(
            200,
            if nth == 0 {
                before_approval.clone()
            } else {
                approved_checkpoint.clone()
            },
        ),
        "POST /v1/nonce" => Reply::new(200, json!({"nonce":format!("approval-{nth}")}).to_string()),
        "POST /v1/device/status" => Reply::new(
            200,
            json!({"state": if nth == 0 { "pending" } else { "approved" }}).to_string(),
        ),
        _ => {
            let (status, body) = serve_log(&entries_for_log, line).unwrap_or_else(not_found);
            Reply::new(status, body)
        }
    })
    .await;
    put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);
    let invitation = Invitation::new(
        &gateway.url,
        &PublicKey::from(&company.key),
        &company.log,
        open_pact_core::InvitationCode::from_bytes([7; 32]),
    )
    .encode();

    let code = join(
        &home,
        &invitation,
        true,
        true,
        JoinOptions {
            insecure_dev: false,
            executable: &std::env::current_exe().unwrap(),
            no_wait: false,
            poll_interval: Duration::from_millis(1),
        },
    )
    .await
    .unwrap();

    assert_eq!(code, ExitCode::SUCCESS);
    assert_eq!(approval_confirmation(), "This device is approved.");
    assert_eq!(
        approved_next_hint("open-pact-client", false),
        "Next: open-pact-client check\nThen, if the company allows automatic sending: open-pact-client schedule on"
    );
    let pending = approved_next_hint("open-pact-client", true);
    assert!(pending.contains("open-pact-client join"), "{pending}");
    assert!(!pending.contains("schedule on"), "{pending}");
    let requests = gateway.requests();
    assert!(!requests.iter().any(|request| request == "POST /v1/enroll"));
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.as_str() == "POST /v1/device/status")
            .count(),
        3,
        "the wait polls the status again after the second mine 503"
    );
    let second_status = requests
        .iter()
        .enumerate()
        .filter(|(_, request)| request.as_str() == "POST /v1/device/status")
        .nth(1)
        .unwrap()
        .0;
    let log_read = requests
        .iter()
        .position(|request| request == "POST /v1/log/mine")
        .unwrap();
    assert!(
        second_status < log_read,
        "approval status precedes private log read"
    );
    let mines = gateway.bodies("POST /v1/log/mine");
    assert_eq!(mines.len(), 3, "two 503 answers, then the proof");
    let nonces: std::collections::BTreeSet<String> = mines
        .iter()
        .map(|body| {
            serde_json::from_str::<serde_json::Value>(body).unwrap()["nonce"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    assert_eq!(nonces.len(), 3, "every mine call signs a fresh nonce");
    assert!(
        !requests.iter().any(|request| request == "POST /v1/claim"),
        "a non-terminal join stops before finish and check"
    );
    let resumed = resume_join(
        &home,
        false,
        &std::env::current_exe().unwrap(),
        false,
        Duration::from_millis(1),
    )
    .await
    .unwrap();
    assert_eq!(resumed, ExitCode::SUCCESS);
    let resumed_requests = gateway.requests();
    assert!(
        !resumed_requests
            .iter()
            .any(|request| request == "POST /v1/enroll")
    );
    assert!(
        !resumed_requests
            .iter()
            .any(|request| request == "POST /v1/claim")
    );
}

#[tokio::test]
async fn join_waits_until_the_approval_entry_reaches_the_signed_checkpoint() {
    let company = Company::new();
    let witness = Witness::new();
    let toml = witnessed_manifest(&witness);
    let dir = tempfile::tempdir().unwrap();
    let home = enrolled_home_with(dir.path(), "", &company, &toml);
    let (manifest, mut enrolment, entries, before_approval, approved_checkpoint) =
        approval_fixture(&home, &company, &witness);
    let lagging_response = my_entries_response(&before_approval, &entries, 2);
    let approved_response = my_entries_response(&approved_checkpoint, &entries, 3);
    let entries_for_log = entries.clone();
    let gateway = FakeGateway::start(move |line, nth| match line {
        "POST /v1/nonce" => (200, json!({"nonce":format!("lag-{nth}")}).to_string()),
        "POST /v1/device/status" => (200, r#"{"state":"approved"}"#.into()),
        "POST /v1/log/mine" if nth == 0 => (200, lagging_response.clone()),
        "POST /v1/log/mine" => (200, approved_response.clone()),
        _ => serve_log(&entries_for_log, line).unwrap_or_else(not_found),
    })
    .await;
    put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);

    let waited = wait_for_approval(
        &http_client().unwrap(),
        &home,
        &enrolment,
        &manifest,
        Duration::from_millis(1),
        false,
    )
    .await
    .unwrap()
    .unwrap();

    assert_eq!(waited, ApprovalWait::Approved);
    assert_eq!(
        gateway
            .requests()
            .iter()
            .filter(|request| request.as_str() == "POST /v1/log/mine")
            .count(),
        2
    );
}

#[tokio::test]
async fn join_stops_when_it_revokes_a_waiting_device() {
    let company = Company::new();
    let dir = tempfile::tempdir().unwrap();
    let home = enrolled_home(dir.path(), "", &company);
    let manifest = Manifest::parse(DEMO_MANIFEST.as_bytes()).unwrap();
    let mut enrolment = home.enrolment().unwrap();
    let gateway = FakeGateway::start(|line, nth| match line {
        "POST /v1/nonce" => (200, json!({"nonce":format!("revoked-{nth}")}).to_string()),
        "POST /v1/device/status" => (
            200,
            json!({"state": if nth == 0 { "pending" } else { "revoked" }}).to_string(),
        ),
        _ => not_found(),
    })
    .await;
    put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);

    let waited = wait_for_approval(
        &http_client().unwrap(),
        &home,
        &enrolment,
        &manifest,
        Duration::from_millis(1),
        false,
    )
    .await
    .unwrap()
    .unwrap();

    assert_eq!(waited, ApprovalWait::Revoked);
    assert_eq!(
        approval_exit(waited, "open-pact-client", false),
        ExitCode::FAILURE
    );
    assert!(
        !gateway
            .requests()
            .iter()
            .any(|request| request == "POST /v1/log/mine")
    );
}

#[tokio::test]
async fn join_no_wait_does_not_poll_status() {
    let company = Company::new();
    let dir = tempfile::tempdir().unwrap();
    let home = enrolled_home(dir.path(), "", &company);
    let mut enrolment = home.enrolment().unwrap();
    let manifest = Manifest::parse(DEMO_MANIFEST.as_bytes()).unwrap();
    let gateway = FakeGateway::start(|_, _| not_found()).await;
    put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);

    let code = wait_after_join(
        &http_client().unwrap(),
        &home,
        &enrolment,
        &manifest,
        JoinOptions {
            insecure_dev: true,
            executable: &std::env::current_exe().unwrap(),
            no_wait: true,
            poll_interval: APPROVAL_POLL_INTERVAL,
        },
        false,
    )
    .await
    .unwrap();

    assert_eq!(code, ExitCode::SUCCESS);
    assert!(gateway.posts().is_empty());
}

#[tokio::test]
async fn join_pins_the_manifest_response_it_shows_and_signs() {
    let company = Company::new();
    let attacker = dev_key::generate();
    let forged = DEMO_MANIFEST.replace(
        r#"data_controller = "Company Ltd., dpo@company.example""#,
        r#"data_controller = "Someone else""#,
    );
    assert_ne!(forged, DEMO_MANIFEST);
    let real = Company::published(DEMO_MANIFEST, &company.key);
    let (log, checkpoint) = (company.log.vkey(), company.empty_checkpoint());
    let gateway = FakeGateway::start(move |line, nth| match line {
        "GET /v1/manifest" if nth == 0 => (200, Company::published(&forged, &attacker)),
        "GET /v1/manifest" => (200, real.clone()),
        "GET /v1/log/key" => (200, format!("{log}\n")),
        "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
        _ => not_found(),
    })
    .await;
    let invitation = Invitation::new(
        &gateway.url,
        &PublicKey::from(&company.key),
        &company.log,
        open_pact_core::InvitationCode::from_bytes([7; 32]),
    )
    .encode();
    let dir = tempfile::tempdir().unwrap();
    let home = Home(dir.path().to_path_buf());

    let joined = join(
        &home,
        &invitation,
        true,
        true,
        JoinOptions {
            insecure_dev: false,
            executable: &std::env::current_exe().unwrap(),
            no_wait: true,
            poll_interval: APPROVAL_POLL_INTERVAL,
        },
    )
    .await;

    assert_eq!(gateway.posts(), Vec::<String>::new(), "no enrolment sent");
    assert!(!home.file(COMPANY_KEY).exists(), "nothing pinned");
    let error = format!("{:#}", joined.expect_err("join must fail"));
    assert!(error.contains("company key differs"), "{error}");
}

async fn join_with_manifest(toml: String) -> (FakeGateway, anyhow::Result<ExitCode>) {
    let company = Company::new();
    let published = Company::published(&toml, &company.key);
    let (log, checkpoint) = (company.log.vkey(), company.empty_checkpoint());
    let gateway = FakeGateway::start(move |line, _| match line {
        "GET /v1/manifest" => (200, published.clone()),
        "GET /v1/log/key" => (200, format!("{log}\n")),
        "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
        _ => not_found(),
    })
    .await;
    let invitation = Invitation::new(
        &gateway.url,
        &PublicKey::from(&company.key),
        &company.log,
        open_pact_core::InvitationCode::from_bytes([7; 32]),
    )
    .encode();
    let dir = tempfile::tempdir().unwrap();
    let joined = join(
        &Home(dir.path().to_path_buf()),
        &invitation,
        true,
        true,
        JoinOptions {
            insecure_dev: false,
            executable: &std::env::current_exe().unwrap(),
            no_wait: true,
            poll_interval: APPROVAL_POLL_INTERVAL,
        },
    )
    .await;
    (gateway, joined)
}

#[tokio::test]
async fn join_refuses_a_builtin_this_client_does_not_implement() {
    for (from, to) in [
        (
            r#"check = "builtin:disk_encryption@1""#,
            r#"check = "builtin:nonexistent@999""#,
        ),
        (
            r#"check = "builtin:disk_encryption@1""#,
            r#"check = "builtin:disk_encryption@2""#,
        ),
        (r#"id = "firewall""#, r#"id = "installed_apps""#),
    ] {
        assert!(DEMO_MANIFEST.contains(from));
        let (gateway, joined) = join_with_manifest(DEMO_MANIFEST.replace(from, to)).await;
        assert_eq!(
            gateway.posts(),
            Vec::<String>::new(),
            "{to}: nothing signed or sent"
        );
        let error = format!("{:#}", joined.expect_err(to));
        assert!(error.contains("does not implement"), "{error}");
    }
}

/// The questions that join asks before the list when the process runs as root, as the
/// container scenarios do: "Continue as root anyway?".
fn root_questions() -> usize {
    #[cfg(unix)]
    if unsafe { libc::geteuid() } == 0 {
        return 1;
    }
    0
}

fn join_options(executable: &Path) -> JoinOptions<'_> {
    JoinOptions {
        insecure_dev: false,
        executable,
        no_wait: true,
        poll_interval: APPROVAL_POLL_INTERVAL,
    }
}

#[tokio::test]
async fn join_asks_once_and_sends_nothing_on_no() {
    let (gateway, invitation) = witnessed_join_fixture().await;
    let dir = tempfile::tempdir().unwrap();
    let home = Home(dir.path().join("client"));
    let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let executable = std::env::current_exe().unwrap();

    // As root, the first question is "Continue as root anyway?": yes, so that the no is for
    // the list.
    let answers = if root_questions() == 1 {
        vec!["y\n", "n\n"]
    } else {
        vec!["n\n"]
    };
    let code = host::with_host(
        answering_host(answers, &asked),
        join(&home, &invitation, false, true, join_options(&executable)),
    )
    .await
    .unwrap();

    assert_eq!(code, ExitCode::FAILURE);
    assert_eq!(
        asked.load(std::sync::atomic::Ordering::SeqCst),
        1 + root_questions()
    );
    assert_eq!(gateway.posts(), Vec::<String>::new(), "nothing was sent");
    for name in [
        "enrolment.json",
        "device.json",
        "owner-dev.pem",
        "device-dev.pem",
    ] {
        assert!(!home.file(name).exists(), "{name} was not written");
    }
    assert!(
        schedule::installed_jobs(&home, &executable)
            .unwrap()
            .user
            .is_none()
    );
}

#[tokio::test]
async fn join_asks_once_for_the_whole_list_and_turns_nothing_on_before_approval() {
    let (gateway, invitation) = witnessed_join_fixture().await;
    let dir = tempfile::tempdir().unwrap();
    let home = Home(dir.path().join("client"));
    let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let executable = std::env::current_exe().unwrap();

    let code = host::with_host(
        counting_host("y\n", &asked),
        join(&home, &invitation, false, true, join_options(&executable)),
    )
    .await
    .unwrap();

    assert_eq!(code, ExitCode::SUCCESS);
    assert_eq!(
        asked.load(std::sync::atomic::Ordering::SeqCst),
        1 + root_questions(),
        "one question for the list"
    );
    assert_eq!(
        gateway.posts(),
        ["POST /v1/enroll"],
        "only the enrolment went out"
    );
    assert!(home.file("enrolment.json").exists());
    let saved = DeviceConfig::load(&home).unwrap();
    assert!(
        !saved.auto_send && !saved.setup_answered,
        "no choice is applied before IT approves"
    );
    let approval = saved
        .join_approval
        .expect("the approved list is kept for the resume");
    assert!(
        approval.auto_send,
        "the owner approved the job: it is on by default"
    );
    assert!(
        schedule::installed_jobs(&home, &executable)
            .unwrap()
            .user
            .is_none(),
        "no job before the signature and the approval"
    );
}

#[tokio::test]
async fn a_resumed_join_does_what_was_approved_and_not_what_its_own_flags_say() {
    let fixture = claim_fixture_replying(
        None,
        |signed| signed.to_string(),
        grown_checkpoint,
        valid_pair,
        None,
        None,
    )
    .await;
    let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    // The owner approved no automatic sending and one folder. The run that resumes says the
    // opposite on its command line.
    save_approval(&fixture.home, false);
    let flags = json_out::Answers {
        auto_send: true,
        ..json_out::Answers::default()
    };

    let code = JOIN_ANSWERS
        .scope(
            flags,
            host::with_host(
                counting_host("", &asked),
                after_approval(
                    &fixture.home,
                    false,
                    &std::env::current_exe().unwrap(),
                    true,
                ),
            ),
        )
        .await
        .unwrap();

    assert_eq!(code, ExitCode::SUCCESS);
    let saved = DeviceConfig::load(&fixture.home).unwrap();
    assert!(!saved.auto_send, "no job that the owner did not approve");
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_old_record_in_json_mode_stops_with_the_remaining_steps_and_changes_nothing() {
    let fixture = claim_fixture_replying(
        None,
        |signed| signed.to_string(),
        grown_checkpoint,
        valid_pair,
        None,
        None,
    )
    .await;
    let (capture, json) = json_capture();
    let error = json_out::scope(json, async {
        let error = setup_device(&fixture.home, false, &std::env::current_exe().unwrap())
            .await
            .unwrap_err();
        let _ = json_out::failed_error(&error);
        error
    })
    .await;

    let needed = error.downcast_ref::<ApprovalNeeded>().expect("typed error");
    assert!(!needed.steps.is_empty(), "the steps are listed");
    let lines = capture.lines();
    assert_eq!(
        lines.last().unwrap()["code"],
        APPROVAL_NEEDED_CODE,
        "{lines:?}"
    );
    let saved = DeviceConfig::load(&fixture.home).unwrap();
    assert!(
        !saved.setup_answered && !saved.auto_send,
        "nothing was done"
    );
    assert!(
        !fixture
            .gateway
            .posts()
            .contains(&"POST /v1/claim".to_string()),
        "no claim"
    );
}

#[tokio::test]
async fn an_old_record_in_json_mode_goes_on_when_the_caller_approved_the_list() {
    let fixture = claim_fixture_replying(
        None,
        |signed| signed.to_string(),
        grown_checkpoint,
        valid_pair,
        None,
        None,
    )
    .await;
    let answers = json_out::Answers {
        auto_send: false,
        approved: json_out::Approval::Flags,
        ..json_out::Answers::default()
    };

    let code = json_out::scope(
        json_out::Json::observed(answers, |_| {}),
        setup_device(&fixture.home, false, &std::env::current_exe().unwrap()),
    )
    .await
    .unwrap();

    assert_eq!(code, ExitCode::SUCCESS);
    assert!(DeviceConfig::load(&fixture.home).unwrap().setup_answered);
}

#[tokio::test]
async fn the_approved_list_is_saved_before_the_enrolment_so_a_crash_cannot_lose_it() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home(dir.path().join("client"));
    std::fs::create_dir_all(&home.0).unwrap();
    let enrolment = Enrolment {
        gateway: "https://gateway.example".into(),
        manifest: open_pact_core::ManifestHash::of(b"manifest"),
        device: Pseudonym::of(
            &DeviceKey::load_or_create(&home.0, true)
                .unwrap()
                .public_key(),
        ),
        salt: "salt".into(),
        log_entries: None,
        last_status: None,
    };
    // The enrolment file cannot be written: a folder holds its name. The process ends there.
    std::fs::create_dir(home.file("enrolment.json")).unwrap();
    let approval = device_config::JoinApproval {
        manifest: None,
        auto_send: false,
        run_as: device_config::RunAs::User,
        stops_job: None,

        _legacy_folders: Default::default(),
    };

    let outcome = keep_enrolment(&home, approval, false, &enrolment).await;

    assert!(outcome.is_err(), "the write of the enrolment failed");
}

#[tokio::test]
async fn an_old_record_without_an_approved_list_asks_once_before_it_does_step_5() {
    let fixture = claim_fixture_replying(
        None,
        |signed| signed.to_string(),
        grown_checkpoint,
        valid_pair,
        None,
        None,
    )
    .await;
    let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let flags = json_out::Answers {
        auto_send: false,
        ..json_out::Answers::default()
    };

    let code = JOIN_ANSWERS
        .scope(
            flags,
            host::with_host(
                counting_host("n\n", &asked),
                after_approval(
                    &fixture.home,
                    false,
                    &std::env::current_exe().unwrap(),
                    true,
                ),
            ),
        )
        .await
        .unwrap();

    assert_eq!(code, ExitCode::FAILURE);
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(
        !DeviceConfig::load(&fixture.home).unwrap().setup_answered,
        "nothing was done on a no"
    );
    assert!(
        !fixture
            .gateway
            .posts()
            .contains(&"POST /v1/claim".to_string()),
        "no claim on a no"
    );
}

#[tokio::test]
async fn the_join_refuses_to_sign_a_manifest_that_changed_after_the_owner_read_it() {
    let (gateway, invitation) = witnessed_join_fixture().await;
    let dir = tempfile::tempdir().unwrap();
    let home = Home(dir.path().join("client"));
    let executable = std::env::current_exe().unwrap();
    let answers = json_out::Answers {
        auto_send: true,
        manifest: Some(ManifestHash::of(b"the manifest that the owner read\n")),
        ..json_out::Answers::default()
    };

    let error = json_out::scope(
        json_out::Json::observed(answers, |_| {}),
        host::with_host(
            Host::closed(),
            join(&home, &invitation, true, true, join_options(&executable)),
        ),
    )
    .await
    .unwrap_err();

    assert!(
        format!("{error:#}").contains("changed the manifest after you read it"),
        "{error:#}"
    );
    assert!(
        error.is::<ManifestChanged>(),
        "an app maps the refusal to a new review"
    );
    assert!(gateway.posts().is_empty(), "nothing was sent");
    assert!(!home.file("enrolment.json").exists());
    assert!(!home.file("owner-dev.pem").exists(), "nothing was signed");
}

#[cfg(unix)]
#[test]
fn a_join_that_stops_before_the_approval_lists_the_rest_as_a_later_run() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home(dir.path().join("client"));
    let manifest = Manifest::parse(demo_manifest().as_bytes()).unwrap();
    let current = DeviceConfig::default();
    let mut inputs = plan_inputs(&home, &manifest, &current, Os::Linux);
    inputs.waits = false;
    inputs.finishes = false;
    let plan = join_plan(&inputs).unwrap();
    assert_eq!(
        action_names(&plan),
        [
            "\"sign_manifest\"",
            "\"create_device_key\"",
            "\"enrol\"",
            "\"deferred\""
        ]
    );
    let lines: Vec<String> = plan.iter().map(ToString::to_string).collect();
    assert!(
        lines[2].contains("does not wait for IT to approve it"),
        "{}",
        lines[2]
    );
    assert!(
        lines[3].contains("After IT approves the device, run"),
        "{}",
        lines[3]
    );
    assert!(lines[3].contains("send the first claim"), "{}", lines[3]);
    // A run that waits for IT but has no terminal to ask on also leaves the rest for later.
    inputs.waits = true;
    let plan = join_plan(&inputs).unwrap();
    assert!(plan[2].to_string().contains("wait until IT approves it"));
    assert!(matches!(plan[3], JoinAction::Deferred { .. }));
}

fn key_step(steps: &std::sync::Mutex<Vec<JoinStep>>) -> JoinStep {
    steps
        .lock()
        .unwrap()
        .iter()
        .find(|step| step.step == 3 && step.detail.is_some())
        .cloned()
        .expect("a step 3 event with a detail")
}

#[tokio::test]
async fn the_join_keeps_the_key_store_that_the_preview_showed() {
    let (gateway, invitation) = witnessed_join_fixture().await;
    let dir = tempfile::tempdir().unwrap();
    let session = session_of(&Home(dir.path().to_path_buf()));
    // The preview says TPM. A later probe would say file.
    device_key::seam::set_store(dir.path(), KeyStore::Tpm);
    let preview = session.join_preview(&invitation).await.unwrap();
    assert_eq!(preview.key_store(), Some(KeyStore::Tpm));
    device_key::seam::set_store(dir.path(), KeyStore::File);

    let error = session
        .join(
            &invitation,
            JoinChoices {
                no_wait: true,
                key_store: preview.key_store(),
                ..JoinChoices::default()
            },
            std::future::pending(),
            |_| {},
        )
        .await
        .unwrap_err();

    let text = format!("{error:#}");
    assert!(text.contains("start join again"), "{text}");
    assert_eq!(
        DeviceKey::key_file(dir.path()),
        None,
        "no key file was made"
    );
    assert!(gateway.posts().is_empty(), "nothing was registered");
}

#[tokio::test]
async fn a_key_file_that_appears_after_a_tpm_review_stops_the_join_before_it_sends_anything() {
    let (gateway, invitation) = witnessed_join_fixture().await;
    let dir = tempfile::tempdir().unwrap();
    let session = session_of(&Home(dir.path().to_path_buf()));
    device_key::seam::set_store(dir.path(), KeyStore::Tpm);
    let preview = session.join_preview(&invitation).await.unwrap();
    assert_eq!(preview.key_store(), Some(KeyStore::Tpm));
    // Another join leaves a key file before the owner confirms.
    let file = DeviceKey::key_file_path(dir.path());
    dev_key::load_or_create(&file).unwrap();
    let before = std::fs::read(&file).unwrap();

    let error = session
        .join(
            &invitation,
            JoinChoices {
                no_wait: true,
                key_store: preview.key_store(),
                ..JoinChoices::default()
            },
            std::future::pending(),
            |_| {},
        )
        .await
        .unwrap_err();

    let text = format!("{error:#}");
    assert!(text.contains("review the join again"), "{text}");
    assert!(gateway.posts().is_empty(), "no enrol request");
    assert_eq!(
        std::fs::read(&file).unwrap(),
        before,
        "the key file is untouched"
    );
    assert!(!dir.path().join("enrolment.json").exists());
}

#[tokio::test]
async fn a_key_that_is_gone_after_a_reuse_review_stops_the_join_before_it_makes_another() {
    let (gateway, invitation) = witnessed_join_fixture().await;
    let dir = tempfile::tempdir().unwrap();
    let session = session_of(&Home(dir.path().to_path_buf()));
    let file = DeviceKey::key_file_path(dir.path());
    dev_key::load_or_create(&file).unwrap();
    let preview = session.join_preview(&invitation).await.unwrap();
    assert!(preview.key_reuse());
    std::fs::remove_file(&file).unwrap();

    let error = session
        .join(
            &invitation,
            JoinChoices {
                no_wait: true,
                key_reuse: preview.key_reuse(),
                ..JoinChoices::default()
            },
            std::future::pending(),
            |_| {},
        )
        .await
        .unwrap_err();

    let text = format!("{error:#}");
    assert!(text.contains("review the join again"), "{text}");
    assert!(gateway.posts().is_empty(), "no enrol request");
    assert_eq!(DeviceKey::key_file(dir.path()), None, "no key was made");
}

#[tokio::test]
async fn an_enrolment_that_appears_after_a_review_stops_the_join_before_the_saved_branch() {
    let (gateway, invitation) = witnessed_join_fixture().await;
    let dir = tempfile::tempdir().unwrap();
    let session = session_of(&Home(dir.path().to_path_buf()));
    device_key::seam::set_store(dir.path(), KeyStore::File);
    let preview = session.join_preview(&invitation).await.unwrap();
    assert_eq!(preview.key_store(), Some(KeyStore::File));
    // Another join enrols the device with a key file before the owner confirms.
    session
        .join(
            &invitation,
            JoinChoices {
                software_key: true,
                no_wait: true,
                ..JoinChoices::default()
            },
            std::future::pending(),
            |_| {},
        )
        .await
        .unwrap();
    let posts = gateway.posts();
    let (steps, on_step) = step_log();

    let error = session
        .join(
            &invitation,
            JoinChoices {
                no_wait: true,
                key_store: preview.key_store(),
                ..JoinChoices::default()
            },
            std::future::pending(),
            on_step,
        )
        .await
        .unwrap_err();

    let text = format!("{error:#}");
    assert!(text.contains("review the join again"), "{text}");
    assert_eq!(gateway.posts(), posts, "nothing more was sent");
    assert!(
        steps.lock().unwrap().is_empty(),
        "the saved branch did not run"
    );
}

#[tokio::test]
async fn a_resume_with_no_wait_fails_when_the_key_of_the_enrolment_is_gone() {
    let (_gateway, invitation) = witnessed_join_fixture().await;
    let dir = tempfile::tempdir().unwrap();
    let session = session_of(&Home(dir.path().to_path_buf()));
    let choices = || JoinChoices {
        software_key: true,
        no_wait: true,
        ..JoinChoices::default()
    };
    session
        .join(&invitation, choices(), std::future::pending(), |_| {})
        .await
        .unwrap();
    std::fs::remove_file(DeviceKey::key_file_path(dir.path())).unwrap();

    let error = session
        .resume_join(choices(), std::future::pending(), |_| {})
        .await
        .unwrap_err();

    assert!(format!("{error:#}").contains("no device key"), "{error:#}");
}

#[tokio::test]
async fn contradicting_join_choices_end_with_an_error_before_any_work() {
    let (gateway, invitation) = witnessed_join_fixture().await;
    let dir = tempfile::tempdir().unwrap();
    let session = session_of(&Home(dir.path().to_path_buf()));
    for choices in [
        JoinChoices {
            software_key: true,
            key_store: Some(KeyStore::Tpm),
            ..JoinChoices::default()
        },
        JoinChoices {
            key_reuse: true,
            key_store: Some(KeyStore::File),
            ..JoinChoices::default()
        },
    ] {
        let error = session
            .join(&invitation, choices, std::future::pending(), |_| {})
            .await
            .unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains("review the join again"), "{text}");
    }
    assert!(gateway.posts().is_empty(), "nothing was sent");
    assert_eq!(DeviceKey::key_file(dir.path()), None, "no key was made");
}

#[cfg(unix)]
#[test]
fn a_preview_path_that_is_not_utf8_serialises_with_replacement_characters() {
    use std::os::unix::ffi::OsStrExt;
    let path = PathBuf::from(std::ffi::OsStr::from_bytes(b"/home/\xff/device-dev.pem"));
    let plan = vec![
        JoinAction::SignManifest {
            owner_key: path.clone(),
            manifest_hash: ManifestHash::of(b"fictional"),
        },
        JoinAction::CreateDeviceKey {
            store: KeyStore::File,
            path,
        },
    ];
    let json = serde_json::to_value(&plan).expect("the plan serialises");
    assert_eq!(json[0]["owner_key"], "/home/\u{fffd}/device-dev.pem");
    assert_eq!(json[1]["path"], "/home/\u{fffd}/device-dev.pem");
}

#[tokio::test]
async fn a_file_store_that_the_preview_showed_makes_a_key_file_whatever_a_later_probe_says() {
    let (gateway, invitation) = witnessed_join_fixture().await;
    let dir = tempfile::tempdir().unwrap();
    let session = session_of(&Home(dir.path().to_path_buf()));
    device_key::seam::set_store(dir.path(), KeyStore::File);
    let preview = session.join_preview(&invitation).await.unwrap();
    assert_eq!(preview.key_store(), Some(KeyStore::File));
    device_key::seam::set_store(dir.path(), KeyStore::Tpm);
    let (steps, on_step) = step_log();

    session
        .join(
            &invitation,
            JoinChoices {
                no_wait: true,
                key_store: preview.key_store(),
                ..JoinChoices::default()
            },
            std::future::pending(),
            on_step,
        )
        .await
        .unwrap();

    let file = DeviceKey::key_file_path(dir.path());
    assert!(file.exists());
    assert_eq!(gateway.posts(), vec!["POST /v1/enroll"]);
    let detail = key_step(&steps).detail.unwrap();
    assert_eq!(detail["key_store"], "file");
    assert_eq!(detail["key_file"], file.to_string_lossy().into_owned());
    assert_eq!(detail["key_file_reason"], "no_usable_tpm");
}

#[tokio::test]
async fn a_resume_without_an_invitation_names_its_key_file_and_refuses_another_one() {
    let (_gateway, invitation) = witnessed_join_fixture().await;
    let dir = tempfile::tempdir().unwrap();
    let session = session_of(&Home(dir.path().to_path_buf()));
    let choices = || JoinChoices {
        software_key: true,
        no_wait: true,
        ..JoinChoices::default()
    };
    session
        .join(&invitation, choices(), std::future::pending(), |_| {})
        .await
        .unwrap();
    let file = DeviceKey::key_file_path(dir.path());

    let (steps, on_step) = step_log();
    session
        .resume_join(choices(), std::future::pending(), on_step)
        .await
        .unwrap();
    let step = key_step(&steps);
    assert_eq!(step.state, StepState::Skipped);
    let detail = step.detail.unwrap();
    assert_eq!(detail["key_file"], file.to_string_lossy().into_owned());
    assert_eq!(detail["key_file_reason"], "existing_file");

    // Another key file with the same name is not the key of this enrolment.
    let other = tempfile::tempdir().unwrap();
    DeviceKey::load_or_create(other.path(), true).unwrap();
    std::fs::copy(DeviceKey::key_file_path(other.path()), &file).unwrap();
    let (steps, on_step) = step_log();
    let error = session
        .resume_join(choices(), std::future::pending(), on_step)
        .await
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("different device key"),
        "{error:#}"
    );
    assert!(
        !steps.lock().unwrap().iter().any(|step| step.step == 3),
        "the resume names no key file that it refuses"
    );
}
