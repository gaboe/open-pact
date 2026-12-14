use super::*;
use crate::check::check;
use crate::fake_gateway;
use crate::fake_gateway::{Company, FakeGateway, Witness, checkpoint_of, not_found};
use crate::gateway::http_client;
use crate::test_support::{enrolled_home_with, witnessed_manifest};
use open_pact_core::{PublicKey, dev_key};
use std::fs;
use std::process::ExitCode;

#[test]
fn a_changed_company_key_or_log_key_is_reported() {
    let fingerprint = || PublicKey::from(&dev_key::generate()).fingerprint();
    let log = |k: &PublicKey| LogKey::new("pact.example.com/log", k);
    let (log_a, log_b) = (
        log(&PublicKey::from(&dev_key::generate())),
        log(&PublicKey::from(&dev_key::generate())),
    );
    let company = fingerprint();
    let pins = Pins {
        company: company.clone(),
        log: log_a.clone(),
    };
    assert_eq!(pins.differs(&company, &format!("{}\n", log_a.vkey())), None);
    let other = fingerprint();
    assert!(
        pins.differs(&other, &log_a.vkey())
            .unwrap()
            .starts_with("the company key changed")
    );
    assert!(
        pins.differs(&company, &log_b.vkey())
            .unwrap()
            .starts_with("the log key changed")
    );
}

#[tokio::test]
async fn check_reports_device_state_after_private_log_denial_under_path_prefix() {
    for state in ["pending", "revoked"] {
        let company = Company::new();
        let witness = Witness::new();
        let toml = witnessed_manifest(&witness);
        let published = Company::published(&toml, &company.key);
        let log = company.log.vkey();
        let mut checkpoint = Note::parse(&company.empty_checkpoint()).unwrap();
        witness.cosign(
            &mut checkpoint,
            u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap(),
        );
        let checkpoint = checkpoint.to_string();
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /api/v1/manifest" => (200, published.clone()),
            "GET /api/v1/log/key" => (200, log.clone()),
            "GET /api/v1/log/checkpoint" => (200, checkpoint.clone()),
            "POST /api/v1/nonce" => (200, json!({"nonce":"state-nonce"}).to_string()),
            "POST /api/v1/log/mine" => (403, json!({"status":"denied"}).to_string()),
            "POST /api/v1/device/status" => (200, json!({"state":state}).to_string()),
            _ => not_found(),
        })
        .await;
        let dir = tempfile::tempdir().unwrap();
        let gateway_url = format!("{}/api", gateway.url);
        let home = enrolled_home_with(dir.path(), &gateway_url, &company, &toml);
        fs::write(home.file("claims.jsonl"), b"{\"time\":\n").unwrap();
        assert_eq!(
            check(&home, true, &std::env::current_exe().unwrap())
                .await
                .unwrap(),
            ExitCode::FAILURE,
            "{state}"
        );
        assert_eq!(
            gateway.posts(),
            [
                "POST /api/v1/nonce",
                "POST /api/v1/log/mine",
                "POST /api/v1/nonce",
                "POST /api/v1/device/status"
            ]
        );
        assert!(!home.file("vpn-key.pem").exists());
    }
}

#[tokio::test]
async fn first_checkpoint_requires_gateway_and_witness_signatures_without_public_entries() {
    for case in ["valid", "wrong gateway", "missing witness", "wrong witness"] {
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
        let mut note = if case == "wrong gateway" {
            Company::new().sign(&cp)
        } else {
            company.sign(&cp)
        };
        let now = u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap();
        if case != "missing witness" {
            witness.cosign(&mut note, now);
        }
        if case == "wrong witness" {
            note.signatures.last_mut().unwrap().payload[12] ^= 1;
        }
        let published = Company::published(&toml, &company.key);
        let log = company.log.vkey();
        let note = note.to_string();
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => (200, published.clone()),
            "GET /v1/log/key" => (200, log.clone()),
            "GET /v1/log/checkpoint" => (200, note.clone()),
            _ => not_found(),
        })
        .await;
        let result = sync_checkpoint(
            &http_client().unwrap(),
            &home,
            &gateway.url,
            manifest.body().log.as_ref(),
        )
        .await
        .unwrap();
        assert_eq!(result.is_ok(), case == "valid", "{case}: {result:?}");
        assert_eq!(home.checkpoint().unwrap().is_some(), case == "valid");
        assert_eq!(
            gateway.requests(),
            [
                "GET /v1/manifest",
                "GET /v1/log/key",
                "GET /v1/log/checkpoint"
            ]
        );
    }
}

fn decode_policy(query: &str) -> LogPolicy {
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(query)
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[test]
fn the_policy_query_round_trips_and_stays_small() {
    assert_eq!(policy_query(None), "");
    let toml = witnessed_manifest(&Witness::new());
    let manifest = Manifest::parse(toml.as_bytes()).unwrap();
    let policy = manifest.body().log.clone().unwrap();
    let query = policy_query(Some(&policy));
    let value = query.strip_prefix("?policy=").unwrap();
    assert_eq!(
        serde_json::to_value(decode_policy(value)).unwrap(),
        serde_json::to_value(&policy).unwrap()
    );
    assert!(!value.contains(['+', '/', '=']));
    let mut big = policy.clone();
    let witness = big.witnesses[0].clone();
    big.witnesses = vec![witness; 200];
    assert_eq!(policy_query(Some(&big)), "");
}

#[test]
fn retry_after_is_a_whole_number_of_seconds_from_1_to_10() {
    for (value, secs) in [
        (Some("1"), 1),
        (Some(" 10 "), 10),
        (Some("0"), 5),
        (Some("11"), 5),
        (Some("2.5"), 5),
        (Some("Wed, 21 Oct 2026 07:28:00 GMT"), 5),
        (Some("-1"), 5),
        (None, 5),
    ] {
        assert_eq!(
            parse_retry_after(value),
            Duration::from_secs(secs),
            "{value:?}"
        );
    }
}

/// A gateway whose first checkpoint answer is a 503 with this Retry-After, then `second`.
async fn busy_then(
    note: String,
    second: u16,
    retry_after: &str,
) -> (FakeGateway, std::time::Instant) {
    let retry_after = retry_after.to_string();
    let gateway = FakeGateway::start_with(move |line, nth| match line {
        "GET /v1/log/checkpoint" if nth == 0 => {
            fake_gateway::Reply::new(503, "busy").header("retry-after", &retry_after)
        }
        "GET /v1/log/checkpoint" => fake_gateway::Reply::new(second, note.clone()),
        _ => fake_gateway::Reply::new(404, "{}"),
    })
    .await;
    (gateway, std::time::Instant::now())
}

#[tokio::test]
async fn a_503_checkpoint_is_retried_once_after_retry_after() {
    let company = Company::new();
    let note = company.empty_checkpoint();
    let (gateway, start) = busy_then(note.clone(), 200, "1").await;
    let text = get_checkpoint(&http_client().unwrap(), &gateway.url, None)
        .await
        .unwrap();
    assert_eq!(text, note);
    assert!(start.elapsed() >= Duration::from_secs(1));
    assert_eq!(
        gateway.requests(),
        ["GET /v1/log/checkpoint", "GET /v1/log/checkpoint"]
    );
}

#[tokio::test]
async fn a_second_503_checkpoint_is_an_error() {
    let (gateway, _) = busy_then("x".into(), 503, "1").await;
    let error = get_checkpoint(&http_client().unwrap(), &gateway.url, None)
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("503"), "{error:#}");
    assert_eq!(gateway.requests().len(), 2);
}

#[tokio::test]
async fn another_error_status_is_not_retried() {
    let gateway = FakeGateway::start(|_, _| (500, "no".into())).await;
    get_checkpoint(&http_client().unwrap(), &gateway.url, None)
        .await
        .unwrap_err();
    assert_eq!(gateway.requests().len(), 1);
}

#[tokio::test]
async fn the_checkpoint_request_carries_the_verifying_policy_and_both_tries_agree() {
    let witness = Witness::new();
    let toml = witnessed_manifest(&witness);
    let manifest = Manifest::parse(toml.as_bytes()).unwrap();
    let policy = manifest.body().log.clone().unwrap();
    let (gateway, _) = busy_then("x".into(), 200, "1").await;
    get_checkpoint(&http_client().unwrap(), &gateway.url, Some(&policy))
        .await
        .unwrap();
    let sent = gateway.policies();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0], sent[1]);
    assert_eq!(
        serde_json::to_value(decode_policy(&sent[0])).unwrap(),
        serde_json::to_value(&policy).unwrap()
    );
    assert!(gateway.targets()[0].starts_with("GET /v1/log/checkpoint?policy="));
    assert!(
        gateway
            .requests()
            .iter()
            .all(|l| l == "GET /v1/log/checkpoint")
    );
}

#[tokio::test]
async fn a_mine_503_repeats_the_whole_fetch_with_a_new_nonce_once() {
    let company = Company::new();
    let witness = Witness::new();
    let toml = witnessed_manifest(&witness);
    let manifest = Manifest::parse(toml.as_bytes()).unwrap();
    let policy = manifest.body().log.clone().unwrap();
    for (second, expected) in [(404, "does not support"), (503, "503")] {
        let gateway = FakeGateway::start_with(move |line, nth| match line {
            "POST /v1/nonce" => {
                fake_gateway::Reply::new(200, json!({"nonce": format!("{nth:064x}")}).to_string())
            }
            "POST /v1/log/mine" if nth == 0 => {
                fake_gateway::Reply::new(503, "busy").header("retry-after", "1")
            }
            "POST /v1/log/mine" => fake_gateway::Reply::new(second, "{}"),
            _ => fake_gateway::Reply::new(404, "{}"),
        })
        .await;
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), &gateway.url, &company, &toml);
        let enrolment = home.enrolment().unwrap();
        let error = fetch_my_entries(&http_client().unwrap(), &home, &enrolment, Some(&policy))
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains(expected), "{error:#}");
        assert_eq!(
            gateway.requests(),
            [
                "POST /v1/nonce",
                "POST /v1/log/mine",
                "POST /v1/nonce",
                "POST /v1/log/mine"
            ]
        );
        let sent = gateway.policies();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0], sent[1]);
        let nonces: Vec<String> = gateway
            .bodies("POST /v1/log/mine")
            .iter()
            .map(|b| serde_json::from_str::<serde_json::Value>(b).unwrap()["nonce"].to_string())
            .collect();
        assert_ne!(nonces[0], nonces[1]);
    }
}

#[tokio::test]
async fn own_entries_use_private_endpoint_and_reject_bad_proofs() {
    for (corrupt, stored) in [(false, false), (false, true), (true, false)] {
        let company = Company::new();
        let witness = Witness::new();
        let toml = witnessed_manifest(&witness);
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), "", &company, &toml);
        let mut enrolment = home.enrolment().unwrap();
        if stored {
            enrolment.log_entries = Some(OwnEntries {
                manifest: 0,
                enrolment: 1,
            });
        }
        let mine = commitment(&enrolment).unwrap();
        let entries = vec![
            Entry {
                index: 0,
                kind: EntryKind::ManifestPublished,
                data: json!({"manifest": enrolment.manifest}),
            },
            Entry {
                index: 1,
                kind: EntryKind::DeviceEnrolled,
                data: json!({"commitment": mine}),
            },
            Entry {
                index: 2,
                kind: EntryKind::DeviceApproved,
                data: json!({"commitment": mine}),
            },
        ];
        let mut cp = checkpoint_of(company.log.origin(), &entries, 3);
        let leaves: Vec<_> = entries.iter().map(Entry::leaf_hash).collect();
        let mut note = company.sign(&cp);
        witness.cosign(
            &mut note,
            u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap(),
        );
        let mut response = MyEntries {
            checkpoint: note.to_string(),
            manifest: open_pact_core::EntryWithProof {
                entry: entries[0].clone(),
                proof: open_pact_core::inclusion_proof(&leaves, 0).unwrap(),
            },
            device: entries[1..]
                .iter()
                .map(|entry| open_pact_core::EntryWithProof {
                    entry: entry.clone(),
                    proof: open_pact_core::inclusion_proof(&leaves, entry.index).unwrap(),
                })
                .collect(),
        };
        if corrupt {
            response.device[1].proof[0] = LogHash([0; 32]);
        }
        let response = serde_json::to_string(&response).unwrap();
        let gateway = FakeGateway::start(move |line, _| match line {
            "POST /v1/nonce" => (200, json!({"nonce":"own-entry-nonce"}).to_string()),
            "POST /v1/log/mine" => (200, response.clone()),
            _ => not_found(),
        })
        .await;
        enrolment.gateway = gateway.url.clone();
        let enforced = enrolment.manifest.clone();
        let result = check_own_entries(
            &http_client().unwrap(),
            &home,
            &mut enrolment,
            &enforced,
            &mut cp,
        )
        .await
        .unwrap();
        assert_eq!(result.is_ok(), !corrupt, "{result:?}");
        assert_eq!(gateway.requests(), ["POST /v1/nonce", "POST /v1/log/mine"]);
        assert_eq!(enrolment.log_entries.is_some(), !corrupt);
    }
}

#[tokio::test]
async fn old_gateway_returns_a_clear_version_error_without_fetching_the_full_log() {
    let company = Company::new();
    let toml = witnessed_manifest(&Witness::new());
    let dir = tempfile::tempdir().unwrap();
    let home = enrolled_home_with(dir.path(), "", &company, &toml);
    let mut enrolment = home.enrolment().unwrap();
    let mut cp = Checkpoint {
        origin: company.log.origin().into(),
        size: 1,
        root: LogHash([0; 32]),
    };
    let gateway = FakeGateway::start(|line, _| match line {
        "POST /v1/nonce" => (200, json!({"nonce":"old-gateway-nonce"}).to_string()),
        "POST /v1/log/mine" => not_found(),
        _ => not_found(),
    })
    .await;
    enrolment.gateway = gateway.url.clone();

    let enforced = enrolment.manifest.clone();
    let error = check_own_entries(
        &http_client().unwrap(),
        &home,
        &mut enrolment,
        &enforced,
        &mut cp,
    )
    .await
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        "The gateway does not support this client version. Ask IT to update the gateway to 0.4.0 or later."
    );
    assert_eq!(gateway.requests(), ["POST /v1/nonce", "POST /v1/log/mine"]);
}
