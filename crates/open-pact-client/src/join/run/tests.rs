use super::*;
use crate::device_config::DeviceConfig;
use crate::device_key::{NEEDS_ELEVATION_CODE, NeedsElevation};
use crate::fake_gateway::{Company, FakeGateway, Witness, not_found};
use crate::it_text::failure_of;
use crate::join::device_code;
use crate::join::setup::after_approval;
use crate::join::{invitation_refused, keys_stay_line, refused_as_revoked};
use crate::json_out;
use crate::test_support::{
    claim_fixture_replying, grown_checkpoint, json_capture, valid_pair, witnessed_join_fixture,
    witnessed_manifest,
};
use open_pact_core::{Checkpoint, Invitation, LogHash, PublicKey};
use serde_json::Value;
use std::time::Duration;

#[tokio::test]
async fn join_json_prints_the_wizard_events_until_it_waits_for_it() {
    let (gateway, invitation) = witnessed_join_fixture().await;
    let dir = tempfile::tempdir().unwrap();
    let home = Home(dir.path().to_path_buf());
    let (capture, json) = json_capture();

    let code = join_json(
        &home,
        Some(&invitation),
        true,
        JoinOptions {
            insecure_dev: false,
            executable: &std::env::current_exe().unwrap(),
            no_wait: true,
            poll_interval: Duration::from_millis(1),
        },
        json,
    )
    .await;

    assert_eq!(code, ExitCode::SUCCESS);
    assert_eq!(gateway.posts(), vec!["POST /v1/enroll"]);
    let lines = capture.lines();
    let steps: Vec<(u64, &str)> = lines
        .iter()
        .filter_map(|line| Some((line["step"].as_u64()?, line["state"].as_str()?)))
        .collect();
    assert_eq!(
        steps,
        [
            (1, "started"),
            (1, "done"),
            (2, "started"),
            (2, "done"),
            (3, "started"),
            (3, "done"),
            (4, "started"),
            (4, "waiting"),
        ],
        "{lines:?}"
    );
    assert_eq!(lines[0]["title"], "Check the invitation");
    assert_eq!(lines[1]["detail"]["gateway"], gateway.url);
    let waiting = &lines[lines.len() - 2];
    let code = waiting["detail"]["device_code"].as_str().unwrap();
    assert_eq!(code.len(), 12);
    assert!(code.bytes().all(|byte| byte.is_ascii_hexdigit()));
    let enrolment = home.enrolment().unwrap();
    assert_eq!(code, device_code(&enrolment.device));
    let last = lines.last().unwrap();
    assert_eq!(last["result"], "enrolled");
    assert_eq!(last["device"], enrolment.device.as_str());
    assert_eq!(last["manifest_hash"], enrolment.manifest.as_str());
}

#[test]
fn a_refused_invitation_reads_as_one_plain_sentence_whatever_the_cause() {
    use reqwest::StatusCode;
    let refused = json!({"status":"denied","reasons":["invalid or used invitation"]});
    assert!(invitation_refused(StatusCode::FORBIDDEN, &refused));
    assert!(!invitation_refused(StatusCode::BAD_REQUEST, &refused));
    assert!(!invitation_refused(
        StatusCode::FORBIDDEN,
        &json!({"status":"denied","reasons":["manifest not accepted"]})
    ));
    assert!(!invitation_refused(
        StatusCode::FORBIDDEN,
        &json!({"status":"denied"})
    ));
    assert!(!INVITATION_REFUSED.contains('{'));
    assert!(INVITATION_REFUSED.contains("join page"));
}

#[tokio::test]
async fn join_json_reports_a_refused_enrolment_as_an_error_line() {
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
    let gateway = FakeGateway::start(move |line, _| match line {
        "GET /v1/manifest" => (200, published.clone()),
        "GET /v1/log/key" => (200, format!("{log}\n")),
        "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
        "POST /v1/enroll" => (403, json!({"status":"denied"}).to_string()),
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
    let (capture, json) = json_capture();

    let code = join_json(
        &Home(dir.path().to_path_buf()),
        Some(&invitation),
        true,
        JoinOptions {
            insecure_dev: false,
            executable: &std::env::current_exe().unwrap(),
            no_wait: false,
            poll_interval: Duration::from_millis(1),
        },
        json,
    )
    .await;

    assert_eq!(code, ExitCode::FAILURE);
    let lines = capture.lines();
    let last = lines.last().unwrap();
    assert!(
        last["error"]
            .as_str()
            .unwrap()
            .contains("Enrolment refused"),
        "{lines:?}"
    );
    assert!(lines.iter().all(|line| line.get("result").is_none()));
}

/// A join with a software key that the gateway refuses with `body`. Gives the home folder.
async fn refused_join(body: Value) -> tempfile::TempDir {
    refused_join_with(403, body.to_string()).await.0
}

/// As `refused_join`, with the raw body of the refusal, and the JSON lines the join wrote.
async fn refused_join_with(
    status: u16,
    body: String,
) -> (tempfile::TempDir, json_out::testing::Capture) {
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
    let gateway = FakeGateway::start(move |line, _| match line {
        "GET /v1/manifest" => (200, published.clone()),
        "GET /v1/log/key" => (200, format!("{log}\n")),
        "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
        "POST /v1/enroll" => (status, body.clone()),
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
    let (capture, json) = json_capture();
    let code = join_json(
        &Home(dir.path().to_path_buf()),
        Some(&invitation),
        true,
        JoinOptions {
            insecure_dev: false,
            executable: &std::env::current_exe().unwrap(),
            no_wait: false,
            poll_interval: Duration::from_millis(1),
        },
        json,
    )
    .await;
    assert_eq!(code, ExitCode::FAILURE);
    (dir, capture)
}

#[tokio::test]
async fn a_refusal_without_json_still_says_that_the_keys_stay() {
    let (dir, capture) = refused_join_with(403, "Forbidden".into()).await;

    assert!(dir.path().join("owner-dev.pem").exists());
    assert!(dir.path().join("device-dev.pem").exists());
    let lines = capture.lines();
    let error = lines.last().unwrap()["error"].as_str().unwrap().to_string();
    assert!(
        error.contains("Enrolment refused")
            && error.contains("Forbidden")
            && error.contains("Nothing was registered")
            && error.contains("the next join uses them"),
        "{error}"
    );
}

#[tokio::test]
async fn a_refusal_whose_body_breaks_off_still_says_that_the_keys_stay() {
    // 599: the gateway sends 403 and a length of 100, then closes after 9 bytes.
    let (dir, capture) = refused_join_with(599, "Forbidden".into()).await;

    assert!(dir.path().join("owner-dev.pem").exists());
    assert!(dir.path().join("device-dev.pem").exists());
    let lines = capture.lines();
    let error = lines.last().unwrap()["error"].as_str().unwrap().to_string();
    assert!(
        error.contains("Enrolment refused")
            && error.contains("403")
            && error.contains("the next join uses them"),
        "{error}"
    );
}

#[tokio::test]
async fn a_refused_join_keeps_the_keys_for_the_next_join() {
    let dir = refused_join(json!({"status":"denied","reasons":["invalid invitation"]})).await;

    assert!(dir.path().join("owner-dev.pem").exists());
    assert!(dir.path().join("device-dev.pem").exists());
    let line = keys_stay_line(dir.path());
    assert!(
        line.contains("Nothing was registered") && line.contains("the next join uses them"),
        "{line}"
    );
}

#[tokio::test]
async fn a_join_for_a_revoked_device_deletes_the_device_key_and_keeps_the_owner_key() {
    let dir = refused_join(json!({"status":"denied","reasons":["device revoked"]})).await;

    assert!(
        !dir.path().join("device-dev.pem").exists(),
        "the revoked key is useless"
    );
    assert!(dir.path().join("owner-dev.pem").exists());
}

#[test]
fn only_the_reason_device_revoked_counts_as_a_revoked_refusal() {
    assert!(refused_as_revoked(&json!({"reasons":["device revoked"]})));
    assert!(!refused_as_revoked(
        &json!({"reasons":["invalid invitation"]})
    ));
    assert!(!refused_as_revoked(&json!({"status":"denied"})));
}

/// Runs `join --json` on a refused invitation and gives every line it printed.
async fn refused_join_lines() -> Vec<serde_json::Value> {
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
    let gateway = FakeGateway::start(move |line, _| match line {
        "GET /v1/manifest" => (200, published.clone()),
        "GET /v1/log/key" => (200, format!("{log}\n")),
        "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
        "POST /v1/enroll" => (
            403,
            json!({"status":"denied","reasons":["invalid or used invitation"]}).to_string(),
        ),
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
    let (capture, json) = json_capture();

    let code = join_json(
        &Home(dir.path().to_path_buf()),
        Some(&invitation),
        true,
        JoinOptions {
            insecure_dev: false,
            executable: &std::env::current_exe().unwrap(),
            no_wait: false,
            poll_interval: Duration::from_millis(1),
        },
        json,
    )
    .await;

    assert_eq!(code, ExitCode::FAILURE);
    capture.lines()
}

#[tokio::test]
async fn join_json_shows_the_advice_for_a_refused_invitation_and_keeps_the_raw_answer_for_it() {
    let lines = refused_join_lines().await;
    let last = lines.last().unwrap();
    // The app shows the last line of the run: the advice, not the raw gateway answer.
    assert!(
        last["error"]
            .as_str()
            .unwrap()
            .starts_with(INVITATION_REFUSED),
        "{lines:?}"
    );
    assert!(lines.iter().all(|line| line.get("result").is_none()));
}

#[tokio::test]
async fn a_refused_invitation_in_json_keeps_the_retained_keys_note() {
    let lines = refused_join_lines().await;
    let error = lines.last().unwrap()["error"].as_str().unwrap().to_owned();
    // The note tells the owner that the keys stay on disk and how to remove them.
    assert!(error.contains("Nothing was registered"), "{lines:?}");
    assert!(error.contains("uninstall"), "{lines:?}");
}

#[tokio::test]
async fn session_join_gives_the_raw_refusal_to_it_and_the_advice_as_the_cause() {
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
    let gateway = FakeGateway::start(move |line, _| match line {
        "GET /v1/manifest" => (200, published.clone()),
        "GET /v1/log/key" => (200, format!("{log}\n")),
        "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
        "POST /v1/enroll" => (
            403,
            json!({"status":"denied","reasons":["invalid or used invitation"]}).to_string(),
        ),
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
    let session = crate::Session::open(
        Some(dir.path().to_path_buf()),
        std::env::current_exe().unwrap(),
    )
    .unwrap();
    let choices = crate::JoinChoices {
        software_key: true,
        no_wait: false,
        auto_send: false,
        manifest_hash: None,
        approved: None,
        key_store: None,
        key_reuse: false,
    };

    let error = session
        .join(&invitation, choices, std::future::pending(), |_| {})
        .await
        .unwrap_err();

    let failure = failure_of(&error);
    assert_eq!(failure.cause, INVITATION_REFUSED);
    // IT gets the raw answer of the gateway, and the owner never sees it in the cause.
    assert!(
        failure.scripts.iter().any(|script| {
            script.contains("Gateway answer (403 Forbidden)")
                && script.contains("invalid or used invitation")
        }),
        "{failure:?}"
    );
}

#[tokio::test]
async fn a_refusal_for_lack_of_elevation_is_an_error_line_with_a_fixed_code() {
    let (capture, json) = json_capture();
    let code = json_out::scope(json, async {
        json_out::failed_error(&anyhow::Error::new(NeedsElevation))
    })
    .await;

    assert_eq!(code, ExitCode::FAILURE);
    let lines = capture.lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["code"], NEEDS_ELEVATION_CODE);
    assert_eq!(lines[0]["code"], "needs_elevation");
    assert!(
        lines[0]["error"]
            .as_str()
            .unwrap()
            .contains("Run as administrator"),
        "{lines:?}"
    );

    let (capture, json) = json_capture();
    let other = json_out::scope(json, async {
        json_out::failed_error(&anyhow::anyhow!("fictional failure"))
    })
    .await;
    assert_eq!(other, ExitCode::FAILURE);
    assert_eq!(
        capture.lines(),
        vec![serde_json::json!({"error": "fictional failure"})]
    );
}

#[tokio::test]
async fn join_json_runs_setup_and_the_first_claim_from_its_flags() {
    let fixture = claim_fixture_replying(
        None,
        |signed| signed.to_string(),
        grown_checkpoint,
        valid_pair,
        None,
        None,
    )
    .await;
    let capture = json_out::testing::Capture::default();
    let json = json_out::Json::new(
        capture.clone(),
        json_out::Answers {
            auto_send: false,
            // The flags of `join --json` are the answers: they approve the list.
            approved: json_out::Approval::Flags,
            ..json_out::Answers::default()
        },
    );

    let code = json_out::scope(json, async {
        after_approval(
            &fixture.home,
            false,
            &std::env::current_exe().unwrap(),
            true,
        )
        .await
        .unwrap()
    })
    .await;

    assert_eq!(code, ExitCode::SUCCESS);
    let lines = capture.lines();
    let steps: Vec<(u64, &str)> = lines
        .iter()
        .filter_map(|line| Some((line["step"].as_u64()?, line["state"].as_str()?)))
        .collect();
    assert_eq!(
        steps,
        [(5, "started"), (5, "done"), (6, "started"), (6, "done")]
    );
    assert_eq!(lines[1]["detail"]["auto_send"], false);
    assert_eq!(lines[3]["detail"]["accepted"], true);
    assert_eq!(lines[3]["detail"]["controls"][0]["id"], "os_supported");
    assert!(DeviceConfig::load(&fixture.home).unwrap().setup_answered);
    assert!(
        fixture
            .gateway
            .posts()
            .contains(&"POST /v1/claim".to_string())
    );
}
