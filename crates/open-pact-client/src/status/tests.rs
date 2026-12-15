use super::*;
use std::path::Path;

use crate::fake_gateway::{
    Company, DEMO_MANIFEST, FakeGateway, Reply, Witness, not_found, snapshot,
};

/// What the checkpoint route answers instead of the stored checkpoint: the request number and
/// the stored text in, the reply out.
type CheckpointOverride = std::sync::Arc<dyn Fn(usize, &str) -> Reply + Send + Sync>;
use open_pact_core::{Claim, ControlValue, Os, Pseudonym, TrustLevel};
use serde_json::json;

const STATES: &[&str] = &[
    "approved_ok",
    "grace_warning",
    "denied",
    "pending_approval",
    "revoked",
    "accept_pending",
    "off_vpn",
    "off_vpn_always",
    "log_alarm",
    "auto_off",
    "auto_on",
    "job_missing",
    "job_leftover",
    "no_claim",
    "not_enrolled",
    "lost_response",
    "damaged_log",
    "stale_claim",
];

struct Fixture {
    _dir: tempfile::TempDir,
    home: Home,
    gateway: FakeGateway,
    signed: ManifestHash,
    enforced: ManifestHash,
    job: JobStatus,
    _closed: tokio::net::TcpSocket,
    probe: String,
    now: time::OffsetDateTime,
}

fn fixture_manifest(witness: &Witness, schedule: &str) -> String {
    let header = &DEMO_MANIFEST[..DEMO_MANIFEST.find("[[control]]").unwrap()];
    format!(
        r#"{header}
[[control]]
id = "firewall"
source = "company_policy"
check = "builtin:firewall@1"
output = ["on", "off", "unknown"]
required = {{ macos = "on", windows = "on", linux = "on" }}
grace = "1d"

[log]
witnesses = [{{ name = "witness.example.org/test", key = "{}" }}]
witness_quorum = 1
checkpoint_max_age = "1h"

{schedule}
"#,
        witness.key.vkey()
    )
}

impl Fixture {
    async fn new(state: &str) -> Self {
        Self::new_with(state, None).await
    }

    async fn new_with(state: &str, over: Option<CheckpointOverride>) -> Self {
        let now = open_pact_core::timestamp::parse_rfc3339("2026-11-16T10:00:00Z")
            .unwrap()
            .to_offset(time::UtcOffset::UTC);
        let company = Company::new();
        let witness = Witness::new();
        let closed = tokio::net::TcpSocket::new_v4().unwrap();
        closed.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let probe = closed.local_addr().unwrap().to_string();
        let schedule = match state {
            "off_vpn" => {
                format!("[schedule]\nmode = \"vpn\"\nvpn_probe = \"{probe}\"\ninterval = \"55m\"")
            }
            "off_vpn_always" => format!(
                "[schedule.vpn]\nprobes = [{{ address = \"{probe}\" }}]\ninterval = \"55m\"\n\n[schedule.always]\ninterval = \"6h\""
            ),
            _ => "[schedule]\nmode = \"always\"\ninterval = \"55m\"".into(),
        };
        let toml = fixture_manifest(&witness, &schedule);
        let manifest = Manifest::parse(toml.as_bytes()).unwrap();
        let enforced_toml = if state.starts_with("accept_pending") {
            toml.replace("company.example", "new-policy.example")
        } else {
            toml.clone()
        };
        let signed = manifest.hash().clone();
        let enforced = ManifestHash::of(enforced_toml.as_bytes());
        let published = Company::published(&enforced_toml, &company.key);
        let published = if state == "bad_company_signature" {
            let mut body: serde_json::Value = serde_json::from_str(&published).unwrap();
            body["toml"] = json!(enforced_toml.replace("company.example", "other.example"));
            body.to_string()
        } else {
            published
        };
        let entry = open_pact_core::Entry {
            index: 0,
            kind: open_pact_core::EntryKind::ManifestPublished,
            data: json!({"manifest":signed.as_str()}),
        };
        let mut checkpoint = company.sign(&crate::fake_gateway::checkpoint_of(
            company.log.origin(),
            &[entry],
            1,
        ));
        witness.cosign(
            &mut checkpoint,
            u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap(),
        );
        let stored_checkpoint = checkpoint.to_string();
        let checkpoint = if state == "proof_unavailable" {
            let mut newer = company.sign(&crate::fake_gateway::checkpoint_of(
                company.log.origin(),
                &[
                    open_pact_core::Entry {
                        index: 0,
                        kind: open_pact_core::EntryKind::ManifestPublished,
                        data: json!({"manifest":signed.as_str()}),
                    },
                    open_pact_core::Entry {
                        index: 1,
                        kind: open_pact_core::EntryKind::ManifestPublished,
                        data: json!({"manifest":signed.as_str()}),
                    },
                ],
                2,
            ));
            witness.cosign(
                &mut newer,
                u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap(),
            );
            newer.to_string()
        } else if state == "log_alarm" {
            "not a checkpoint".into()
        } else {
            stored_checkpoint.clone()
        };
        let log = company.log.vkey();
        let approval = match state {
            "pending_approval" => "pending",
            "revoked" => "revoked",
            _ => "approved",
        };
        // What the gateway says of the consent: the enforced manifest and the end of the grace, or the
        // end of the grace of another manifest.
        let consent = match state {
            "accept_pending_dated" => Some((enforced.clone(), "2026-12-15T09:00:00Z")),
            "accept_pending_other" => Some((signed.clone(), "2026-12-15T09:00:00Z")),
            _ => None,
        };
        let stored_text = stored_checkpoint.clone();
        let gateway = FakeGateway::start_with(move |line, nth| {
            if line == "GET /v1/log/checkpoint"
                && let Some(over) = &over
            {
                return over(nth, &stored_text);
            }
            let (status, body) = match line {
                "GET /v1/manifest" => (200, published.clone()),
                "GET /v1/log/key" => (200, log.clone()),
                "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
                "POST /v1/nonce" => (200, json!({"nonce":"status-nonce"}).to_string()),
                "POST /v1/device/status" => {
                    let mut answer = json!({"state":approval});
                    if let Some((manifest, deadline)) = &consent {
                        answer["consent"] = json!({"manifest": manifest, "deadline": deadline});
                    }
                    (200, answer.to_string())
                }
                "GET /v1/log/proof/consistency?from=1&to=2" => (503, "try later".into()),
                _ => not_found(),
            };
            Reply::new(status, body)
        })
        .await;
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        let device = crate::DeviceKey::load_or_create(dir.path(), true).unwrap();
        let last_status = match state {
            "pending_approval" => DeviceStatus::Pending,
            "revoked" => DeviceStatus::Revoked,
            _ => DeviceStatus::Approved,
        };
        let enrolment = Enrolment {
            gateway: gateway.url.clone(),
            manifest: signed.clone(),
            device: Pseudonym::of(&device.public_key()),
            salt: "00".repeat(32),
            log_entries: None,
            last_status: Some(last_status),
        };
        if state != "not_enrolled" {
            home.write("enrolment.json", &serde_json::to_vec(&enrolment).unwrap())
                .unwrap();
            home.write("manifest.toml", toml.as_bytes()).unwrap();
            home.write(crate::home::LOG_CHECKPOINT, stored_checkpoint.as_bytes())
                .unwrap();
            Pins {
                company: company.fingerprint(),
                log: company.log.clone(),
            }
            .save(&home)
            .unwrap();
        }
        let auto_send = !matches!(state, "auto_off" | "job_leftover" | "not_enrolled");
        DeviceConfig {
            auto_send,
            setup_answered: true,
            ..Default::default()
        }
        .save(&home)
        .unwrap();
        let job = match state {
            "job_missing" => JobStatus::Missing,
            "job_leftover" => JobStatus::Leftover,
            "auto_off" | "not_enrolled" => JobStatus::Absent,
            _ => JobStatus::Current,
        };
        if matches!(job, JobStatus::Current | JobStatus::Leftover) {
            home.write(
                crate::schedule::APPLIED,
                br#"{"run_as":"user","executable":"/usr/local/bin/open-pact-client"}"#,
            )
            .unwrap();
        }
        if !matches!(state, "no_claim" | "not_enrolled") {
            let time = now
                - if state == "stale_claim" {
                    time::Duration::days(2)
                } else {
                    time::Duration::minutes(10)
                };
            let value = if matches!(state, "grace_warning" | "denied") {
                "off"
            } else {
                "on"
            };
            let origin = crate::sent_data::origin_of(&enrolment.gateway);
            let pseudonym = enrolment.device.to_string();
            let claim = Claim {
                manifest: signed.clone(),
                device: enrolment.device,
                device_key: device.public_key(),
                nonce: "claim-nonce".into(),
                time,
                client: "open-pact-client 0.5.0".into(),
                os: Os::Macos,
                trust_level: TrustLevel::L0,
                virtualized: None,
                results: [("firewall".into(), ControlValue::from(value))].into(),
                csr_sha256: None,
                log_checkpoint: None,
            };
            let sent = json!({"jws": device.sign_claim(&claim).unwrap()});
            let response = match state {
                "grace_warning" => {
                    json!({"status":"accepted","warnings":["firewall = off, on required, access ends in 23h"],"certificate_pem":null,"ca_pem":""})
                }
                "denied" => {
                    json!({"status":"denied","reasons":["firewall = off, on required, grace 1d ended"]})
                }
                "lost_response" => json!({"unconfirmed":true}),
                _ => json!({"status":"accepted","warnings":[],"certificate_pem":null,"ca_pem":""}),
            };
            locallog::append_with_status(
                &home.file("claims.jsonl"),
                &serde_json::to_vec(&sent).unwrap(),
                &serde_json::to_vec(&response).unwrap(),
                Some(if state == "denied" { 403 } else { 200 }),
            )
            .unwrap();
            let mut records = locallog::read(&home.file("claims.jsonl")).unwrap();
            records[0].time = timestamp(time);
            records[0].destination = origin;
            records[0].device = Some(pseudonym);
            records[0].response_incomplete = state == "lost_response";
            let mut line = serde_json::to_string(&records[0]).unwrap() + "\n";
            if state == "damaged_log" {
                line.push_str("{damaged\n");
            }
            home.write("claims.jsonl", line.as_bytes()).unwrap();
            if !matches!(state, "auto_off" | "not_enrolled") {
                let note = if state == "log_alarm" {
                    Some("alarm the saved checkpoint did not verify")
                } else {
                    None
                };
                home.write("report-state.json", &serde_json::to_vec(&json!({"vpn_up":!matches!(state, "off_vpn" | "off_vpn_always"), "last_success":time.unix_timestamp(), "last_note":note})).unwrap()).unwrap();
                if state == "log_alarm" {
                    home.write("schedule.log", b"2026-11-16T09:50:00Z TRANSPARENCY LOG ALARM: the saved checkpoint did not verify\n").unwrap();
                }
            }
        }
        Self {
            _dir: dir,
            home,
            gateway,
            signed,
            enforced,
            job,
            _closed: closed,
            probe,
            now,
        }
    }

    async fn report(&self, online: bool) -> Report {
        let before = snapshot(&self.home.0);
        let report = collect_with(
            &self.home,
            online,
            false,
            &std::env::current_exe().unwrap(),
            self.now,
            |_, _| Ok(self.job.into()),
        )
        .await
        .unwrap();
        assert_eq!(
            snapshot(&self.home.0),
            before,
            "status must not write files"
        );
        assert!(
            !self
                .gateway
                .requests()
                .iter()
                .any(|line| line.contains("/v1/claim")),
            "status must not send a claim"
        );
        report
    }

    fn normalize(&self, text: &str) -> String {
        text.replace(
            &self.home.0.to_string_lossy().to_string(),
            "/home/example/pact",
        )
        .replace(self.signed.as_str(), "sha256:<signed>")
        .replace(self.enforced.as_str(), "sha256:<enforced>")
        .replace(&self.probe, "127.0.0.1:7443")
    }
}

fn check_snapshot(name: &str, rendered: &str) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/status/{name}.txt"));
    if std::env::var_os("STATUS_UPDATE_SNAPSHOTS").is_some() {
        std::fs::write(&path, rendered).unwrap();
    }
    assert_eq!(
        std::fs::read_to_string(&path)
            .unwrap()
            .replace("\r\n", "\n"),
        rendered.replace("\r\n", "\n"),
        "{}",
        path.display()
    );
}

async fn snapshot_case(state: &str) {
    let fixture = Fixture::new(state).await;
    let report = fixture.report(true).await;
    check_snapshot(state, &fixture.normalize(&report.render()));
    assert_eq!(
        serde_json::to_value(&report).unwrap()["exit_code"],
        report.exit_code
    );
}

macro_rules! snapshots {
    ($($state:ident),+ $(,)?) => {$ (
        #[tokio::test]
        async fn $state() { snapshot_case(stringify!($state)).await; }
    )+};
}
snapshots!(
    approved_ok,
    grace_warning,
    denied,
    pending_approval,
    revoked,
    accept_pending,
    off_vpn,
    off_vpn_always,
    log_alarm,
    auto_off,
    auto_on,
    job_missing,
    job_leftover,
    no_claim,
    not_enrolled,
    lost_response,
    damaged_log,
    stale_claim
);

#[tokio::test]
async fn a_failed_vpn_probe_raises_an_issue_only_when_nothing_sends_elsewhere() {
    let vpn_only = Fixture::new("off_vpn").await.report(true).await;
    assert!(
        vpn_only
            .issues
            .iter()
            .any(|issue| issue.message == "The signed VPN probe failed."),
        "{:?}",
        vpn_only.issues
    );
    let both = Fixture::new("off_vpn_always").await.report(true).await;
    assert!(
        !both
            .issues
            .iter()
            .any(|issue| issue.message == "The signed VPN probe failed."),
        "{:?}",
        both.issues
    );
    assert_eq!(
        both.schedule.vpn,
        "probe failed now; sending continues off the VPN"
    );
}

#[tokio::test]
async fn local_snapshot_points_to_the_online_command() {
    let fixture = Fixture::new("approved_ok").await;
    let report = fixture.report(false).await;
    check_snapshot("local_approved_ok", &fixture.normalize(&report.render()));
}

#[tokio::test]
async fn a_local_report_words_a_job_that_the_owner_turned_off_apart_from_one_never_set_up() {
    let fixture = Fixture::new("approved_ok").await;
    let _ = std::fs::remove_file(fixture.home.file(crate::schedule::APPLIED));
    let fixture = &fixture;
    let job = |config: crate::device_config::DeviceConfig| async move {
        config.save(&fixture.home).unwrap();
        fixture.report(false).await.schedule.job
    };
    let on = crate::device_config::DeviceConfig {
        auto_send: true,
        ..Default::default()
    };
    assert_eq!(
        job(on.clone()).await,
        "no installation record; OS job not checked"
    );
    // Sending is off and the owner never said no: an install that failed leaves exactly this.
    assert_eq!(
        job(crate::device_config::DeviceConfig::default()).await,
        "no installation record; OS job not checked"
    );
    let off = crate::device_config::DeviceConfig {
        owner_chose_off: true,
        ..Default::default()
    };
    assert_eq!(
        job(off.clone()).await,
        "no installation record; sending is off; OS job not checked"
    );
    // A SYSTEM install that waits, or a join that did not finish step 5, is a setup to finish.
    let pending = crate::device_config::DeviceConfig {
        system_job_pending: true,
        ..Default::default()
    };
    assert_eq!(
        job(pending).await,
        "no installation record; OS job not checked"
    );
    let unfinished = crate::device_config::DeviceConfig {
        join_unfinished: true,
        ..Default::default()
    };
    assert_eq!(
        job(unfinished).await,
        "no installation record; OS job not checked"
    );
    std::fs::write(fixture.home.file(crate::schedule::APPLIED), b"{}").unwrap();
    // The owner's off with a record left over is still the owner's off: the window and the tray
    // read it from one place.
    assert_eq!(
        job(off).await,
        "installation recorded; sending is off; OS job not checked"
    );
}

#[tokio::test]
async fn the_json_report_carries_the_background_state_and_its_three_times() {
    let fixture = Fixture::new("approved_ok").await;
    let config = crate::device_config::DeviceConfig {
        auto_send: true,
        ..Default::default()
    };
    config.save(&fixture.home).unwrap();
    std::fs::write(fixture.home.file(crate::schedule::APPLIED), b"{}").unwrap();
    // The job woke half a minute before the report.
    std::fs::File::create(fixture.home.file(crate::schedule::JOB_WAKE))
        .unwrap()
        .set_modified(
            std::time::UNIX_EPOCH
                + std::time::Duration::from_secs(
                    u64::try_from(fixture.now.unix_timestamp() - 30).unwrap(),
                ),
        )
        .unwrap();
    let report = fixture.report(false).await;
    let json = serde_json::to_value(&report).unwrap();
    let background = json["background"].as_object().expect("the report has it");
    let mut keys: Vec<_> = background.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["last_check", "last_wake", "next_check", "state"]);
    assert_eq!(background["state"], "ok", "{background:?}");
    assert!(background["last_wake"].is_i64());
    // The turned-off split of the window is the model's state.
    let off = crate::device_config::DeviceConfig {
        owner_chose_off: true,
        ..Default::default()
    };
    off.save(&fixture.home).unwrap();
    let json = serde_json::to_value(fixture.report(false).await).unwrap();
    assert_eq!(json["background"]["state"], "turned_off");
    assert_eq!(json["background"]["next_check"], serde_json::Value::Null);
}

#[tokio::test]
async fn an_online_report_words_the_absent_job_by_who_turned_sending_off() {
    for (owner_chose_off, expected) in [
        (true, "not installed; sending is off; OS checked now"),
        (false, "not installed; OS checked now"),
    ] {
        let fixture = Fixture::new("auto_off").await;
        let _ = std::fs::remove_file(fixture.home.file(crate::schedule::APPLIED));
        let mut config = DeviceConfig::load(&fixture.home).unwrap();
        config.owner_chose_off = owner_chose_off;
        config.save(&fixture.home).unwrap();
        let report = collect_with(
            &fixture.home,
            true,
            false,
            &std::env::current_exe().unwrap(),
            fixture.now,
            |_, _| Ok(JobStatus::Absent.into()),
        )
        .await
        .unwrap();
        assert_eq!(report.schedule.job, expected);
    }
}

#[tokio::test]
async fn local_mode_makes_no_requests_and_leaves_live_answers_unknown() {
    for state in STATES {
        let fixture = Fixture::new(state).await;
        let report = fixture.report(false).await;
        assert!(fixture.gateway.requests().is_empty(), "{state}");
        assert!(
            report
                .manifest
                .as_ref()
                .is_none_or(|manifest| manifest.enforced.is_none())
        );
        assert_ne!(
            report.exit_code, 0,
            "a file-only report must not promise live OK: {state}"
        );
    }
}

/// The deadline of the consent is the gateway's structured answer, never a time read from a claim
/// text: it counts only for the manifest this status read, and its absence is no date.
#[tokio::test]
async fn the_consent_deadline_comes_from_the_gateway_answer_for_the_enforced_manifest() {
    for (state, expected) in [
        ("accept_pending_dated", Some("2026-12-15T09:00:00Z")),
        // The gateway names another manifest than the one it enforces here: no date.
        ("accept_pending_other", None),
        // An old gateway sends no consent: no date.
        ("accept_pending", None),
        ("approved_ok", None),
    ] {
        let fixture = Fixture::new(state).await;
        let report = fixture.report(true).await;
        let evidence = report.manifest.as_ref().unwrap();
        assert_eq!(evidence.consent_deadline.as_deref(), expected, "{state}");
        if let Some(date) = expected {
            // The issue line names the same date as the consent of the gateway answer.
            let text = report.render();
            assert!(
                text.contains(&format!("Deadline: {date}")),
                "{state}: {text}"
            );
            assert!(!text.contains("Deadline: Unknown"), "{state}: {text}");
            assert!(
                !text.contains("Exact deadline unknown here"),
                "{state}: {text}"
            );
        }
        assert_eq!(
            report.render().contains("Consent deadline: "),
            expected.is_some(),
            "{state}"
        );
    }
    // A local status asks nobody: no date.
    let fixture = Fixture::new("accept_pending_dated").await;
    let report = fixture.report(false).await;
    assert_eq!(report.manifest.unwrap().consent_deadline, None);
}

#[tokio::test]
async fn status_authentication_sends_only_the_device_status_statement() {
    let fixture = Fixture::new("approved_ok").await;
    assert_eq!(fixture.report(true).await.exit_code, 0);
    assert_eq!(
        fixture.gateway.posts(),
        ["POST /v1/nonce", "POST /v1/device/status"]
    );
    let body: serde_json::Value =
        serde_json::from_str(&fixture.gateway.bodies("POST /v1/device/status")[0]).unwrap();
    assert!(body["pseudonym"].is_string());
    assert!(body.get("claim").is_none());
}

#[tokio::test]
async fn an_alarm_does_not_authenticate_or_claim_live_approval() {
    let fixture = Fixture::new("log_alarm").await;
    let report = fixture.report(true).await;
    assert_eq!(report.exit_code, 2);
    assert!(fixture.gateway.posts().is_empty());
    assert!(report.approval.source.contains("not refreshed"));
    assert!(report.manifest.unwrap().enforced.is_none());
}

#[tokio::test]
async fn online_approval_replaces_a_stale_saved_revocation_without_writing_it() {
    let fixture = Fixture::new("approved_ok").await;
    let mut enrolment = fixture.home.enrolment().unwrap();
    enrolment.last_status = Some(DeviceStatus::Revoked);
    fixture
        .home
        .write("enrolment.json", &serde_json::to_vec(&enrolment).unwrap())
        .unwrap();
    assert_eq!(fixture.report(false).await.exit_code, 1);
    assert_eq!(fixture.report(true).await.exit_code, 0);
    assert_eq!(
        fixture.home.enrolment().unwrap().last_status,
        Some(DeviceStatus::Revoked)
    );
}

#[tokio::test]
async fn damaged_history_does_not_turn_an_older_accepted_claim_into_ok() {
    let fixture = Fixture::new("damaged_log").await;
    let report = fixture.report(true).await;
    assert_eq!(report.exit_code, 1);
    assert!(
        report
            .issues
            .iter()
            .any(|issue| issue.message.contains("latest outcome is unknown"))
    );
}

#[tokio::test]
async fn an_unreachable_gateway_retains_local_evidence_and_reports_unknown_live_state() {
    let fixture = Fixture::new("grace_warning").await;
    let mut enrolment = fixture.home.enrolment().unwrap();
    enrolment.gateway = format!("http://{}", fixture.probe);
    fixture
        .home
        .write("enrolment.json", &serde_json::to_vec(&enrolment).unwrap())
        .unwrap();
    let report = fixture.report(true).await;
    assert_eq!(report.exit_code, 1);
    assert!(report.last_claim.unwrap().warnings[0].contains("23h"));
    assert!(
        report
            .limitations
            .iter()
            .any(|text| text.contains("Gateway refresh failed"))
    );
}

#[tokio::test]
async fn the_deadline_note_shows_only_when_a_deadline_is_unknown() {
    let fixture = Fixture::new("grace_warning").await;
    let mut report = fixture.report(true).await;
    assert!(
        report
            .issues
            .iter()
            .all(|issue| !issue.deadline.starts_with("Exact deadline unknown"))
    );
    assert!(
        !report
            .limitations
            .iter()
            .any(|text| text == DEADLINE_LIMITATION)
    );
    assert!(
        report
            .limitations
            .iter()
            .any(|text| text == CERTIFICATE_LIMITATION)
    );
    report.issues[0].deadline = "Exact deadline unknown; the claim time is unreadable.".into();
    report.finish();
    report.finish();
    assert_eq!(
        report
            .limitations
            .iter()
            .filter(|text| *text == DEADLINE_LIMITATION)
            .count(),
        1
    );
}

#[tokio::test]
async fn a_relative_deadline_becomes_an_absolute_time() {
    let fixture = Fixture::new("grace_warning").await;
    let report = fixture.report(true).await;
    let warning = report
        .issues
        .iter()
        .find(|issue| issue.urgency == Urgency::Warning)
        .unwrap();
    assert!(warning.message.contains("2026-11-16T09:50:00Z"));
    assert!(warning.message.contains("access ends in 23h"));
    assert_eq!(
        warning.deadline,
        "about 2026-11-17T08:50:00Z (gateway said 'access ends in 23h' at 2026-11-16T09:50:00Z)"
    );
}

#[tokio::test]
async fn a_deadline_in_the_past_is_reported_as_passed() {
    let fixture = Fixture::new("grace_warning").await;
    let later = fixture.now + time::Duration::hours(30);
    let report = collect_with(
        &fixture.home,
        false,
        false,
        &std::env::current_exe().unwrap(),
        later,
        |_, _| Ok(fixture.job.into()),
    )
    .await
    .unwrap();
    assert!(report.render().contains(
        "   Deadline passed at about 2026-11-17T08:50:00Z (gateway said 'access ends in 23h' at 2026-11-16T09:50:00Z)\n"
    ));
}

#[test]
fn access_spans_cover_the_gateway_formats() {
    let at = |text| access_span(text).map(|(_, span)| span.whole_minutes());
    assert_eq!(at("firewall = off, access ends in 30m"), Some(30));
    assert_eq!(at("firewall = off, access ends in 23h"), Some(23 * 60));
    assert_eq!(at("firewall = off, access ends in 7d"), Some(7 * 24 * 60));
    assert_eq!(
        at("firewall = off, access ends in 2d 5h"),
        Some((2 * 24 + 5) * 60)
    );
    assert_eq!(at("firewall = off, on required"), None);
    assert_eq!(at("firewall = off, access ends in soon"), None);
    assert!(
        warning_deadline(
            "firewall = off",
            "2026-11-16T09:50:00Z",
            "2026-11-16T09:50:00Z",
            time::OffsetDateTime::now_utc()
        )
        .starts_with("Exact deadline unknown")
    );
}

/// The gateway refused the nonce before it looked at a result: the stored answer is no verdict.
#[test]
fn a_stored_nonce_refusal_is_no_verdict() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("claims.jsonl");
    for (reasons, outcome) in [
        (vec!["expired nonce"], "unknown"),
        (vec!["unknown or used nonce"], "unknown"),
        (vec!["firewall = off, on required"], "denied"),
        (
            vec!["expired nonce", "firewall = off, on required"],
            "denied",
        ),
    ] {
        let body = serde_json::to_vec(&json!({"status":"denied","reasons":reasons})).unwrap();
        locallog::append_with_status(&path, b"sent", &body, Some(403)).unwrap();
        let record = locallog::read(&path).unwrap().pop().unwrap();
        let (shown, _, shown_reasons) = outcome_of(&record).unwrap();
        assert!(shown.starts_with(outcome), "{reasons:?}: {shown}");
        assert_eq!(
            shown_reasons.is_empty(),
            outcome == "unknown",
            "{reasons:?}"
        );
    }
}

/// A denial lists the failures with a grace beside the one that denied; an older gateway sends none.
#[test]
fn a_stored_denial_keeps_its_warnings() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("claims.jsonl");
    for (body, warnings) in [
        (
            json!({"status":"denied","reasons":["disk_encryption = none, full required"],"warnings":["firewall = off, on required, access ends in 23h"]}),
            vec!["firewall = off, on required, access ends in 23h"],
        ),
        (
            json!({"status":"denied","reasons":["disk_encryption = none, full required"]}),
            vec![],
        ),
    ] {
        locallog::append_with_status(
            &path,
            b"sent",
            &serde_json::to_vec(&body).unwrap(),
            Some(403),
        )
        .unwrap();
        let record = locallog::read(&path).unwrap().pop().unwrap();
        let (shown, shown_warnings, reasons) = outcome_of(&record).unwrap();
        assert_eq!(shown, "denied");
        assert_eq!(shown_warnings, warnings);
        assert_eq!(reasons, ["disk_encryption = none, full required"]);
    }
}

#[tokio::test]
async fn a_nearby_manual_claim_does_not_supply_the_scheduled_result() {
    let fixture = Fixture::new("approved_ok").await;
    let path = fixture.home.file("claims.jsonl");
    let first = locallog::read(&path).unwrap().remove(0);
    locallog::append_with_status(
        &path,
        &first.sent().unwrap(),
        &serde_json::to_vec(&json!({"status":"denied","reasons":["firewall = off, on required"]}))
            .unwrap(),
        Some(403),
    )
    .unwrap();
    let mut records = locallog::read(&path).unwrap();
    records[1].time = "2026-11-16T09:50:30Z".into();
    let lines: String = records
        .iter()
        .map(|record| serde_json::to_string(record).unwrap() + "\n")
        .collect();
    fixture
        .home
        .write("claims.jsonl", lines.as_bytes())
        .unwrap();
    let text = fixture.report(false).await.render();
    assert!(text.contains("Last claim response: 2026-11-16T09:50:30Z, denied."));
    assert!(text.contains("Last answered scheduled claim: 2026-11-16T09:50:00Z."));
    assert!(
        fixture
            .report(false)
            .await
            .schedule
            .last_scheduled_claim
            .unwrap()
            .response
            .is_none()
    );
}

#[tokio::test]
async fn resolved_manifest_notes_do_not_require_action() {
    let fixture = Fixture::new("approved_ok").await;
    fixture
        .home
        .write(
            "report-state.json",
            &serde_json::to_vec(
                &json!({"vpn_up":true,"last_note":format!("changed {}",fixture.signed)}),
            )
            .unwrap(),
        )
        .unwrap();
    assert_eq!(fixture.report(true).await.exit_code, 0);
    assert!(
        !fixture
            .report(false)
            .await
            .issues
            .iter()
            .any(|issue| issue.message.contains("changed manifest"))
    );
    fixture.home.write("report-state.json", &serde_json::to_vec(&json!({"vpn_up":true,"last_note":format!("changed {}",ManifestHash::of(b"old policy"))})).unwrap()).unwrap();
    assert!(
        fixture
            .report(false)
            .await
            .issues
            .iter()
            .any(|issue| issue.message.contains("changed manifest"))
    );
    assert_eq!(fixture.report(true).await.exit_code, 0);
}

#[tokio::test]
async fn damaged_optional_files_preserve_text_and_json_reports() {
    for file in [
        "report-state.json",
        "device.json",
        "schedule.log",
        "claims.jsonl",
    ] {
        let fixture = Fixture::new("approved_ok").await;
        if file == "claims.jsonl" {
            std::fs::remove_file(fixture.home.file(file)).unwrap();
            locallog::append_with_status(&fixture.home.file(file), b"not json", b"{}", Some(200))
                .unwrap();
        } else {
            fixture.home.write(file, b"\xff{").unwrap();
        }
        for online in [false, true] {
            let report = fixture.report(online).await;
            assert!(
                report.render().contains(&format!("damaged: {file}")),
                "{file}"
            );
            assert!(
                serde_json::to_string(&report)
                    .unwrap()
                    .contains(&format!("damaged: {file}")),
                "{file}"
            );
            assert!(report.manifest.is_some());
            assert_eq!(report.exit_code, 1);
        }
    }
}

#[test]
fn the_changed_enrolment_keeps_the_command_line_text() {
    assert_eq!(
        crate::status::EnrolmentChanged.to_string(),
        "enrolment.json changed while it was read; try again"
    );
}

#[tokio::test]
async fn the_saved_enrolment_is_known_only_when_it_can_be_read() {
    let enrolled = Fixture::new("approved_ok").await;
    assert!(saved_enrolment(&enrolled.home).unwrap());
    let none = Fixture::new("not_enrolled").await;
    assert!(none.home.read_text("enrolment.json").unwrap().is_none());
    assert!(!saved_enrolment(&none.home).unwrap());
    enrolled.home.write("enrolment.json", b"{").unwrap();
    assert!(
        saved_enrolment(&enrolled.home).is_err(),
        "a damaged enrolment is an unknown state, not a device that has not joined"
    );
}

#[tokio::test]
async fn damaged_enrolment_still_renders_an_unknown_report() {
    let fixture = Fixture::new("approved_ok").await;
    fixture.home.write("enrolment.json", b"{").unwrap();
    let report = fixture.report(false).await;
    assert_eq!(report.exit_code, 3);
    assert!(report.render().contains("damaged: enrolment.json"));
    assert!(
        serde_json::to_string(&report)
            .unwrap()
            .contains("damaged: enrolment.json")
    );
}

#[tokio::test]
async fn lasting_manifest_mismatch_shows_the_accept_fix() {
    let fixture = Fixture::new("approved_ok").await;
    let text = fixture
        .home
        .read_text("manifest.toml")
        .unwrap()
        .unwrap()
        .replace("company.example", "next.example");
    fixture
        .home
        .write("manifest.toml", text.as_bytes())
        .unwrap();
    let report = fixture.report(false).await;
    let rendered = report.render();
    assert_eq!(report.exit_code, 1);
    assert!(rendered.contains("The signed local manifest is unavailable"));
    assert!(rendered.contains("accept"));
    assert!(!rendered.contains("busy:"));
}

#[tokio::test]
async fn generation_reads_retry_only_when_enrolment_changes() {
    let fixture = Fixture::new("approved_ok").await;
    let before = std::fs::read(fixture.home.file("enrolment.json")).unwrap();
    let manifest = fixture
        .home
        .read_text("manifest.toml")
        .unwrap()
        .unwrap()
        .replace("company.example", "next.example")
        .into_bytes();
    let mut enrolled = fixture.home.enrolment().unwrap();
    enrolled.manifest = ManifestHash::of(&manifest);
    let after = serde_json::to_vec(&enrolled).unwrap();
    let mut reads = std::collections::VecDeque::from([
        ("enrolment.json", before.clone()),
        ("manifest.toml", manifest.clone()),
        ("enrolment.json", after.clone()),
        ("enrolment.json", after.clone()),
        ("manifest.toml", manifest.clone()),
        ("enrolment.json", after.clone()),
    ]);
    let result = read_generation(|file| {
        let (expected, bytes) = reads.pop_front().expect("too many reads");
        assert_eq!(file, expected);
        Ok(Some(bytes))
    })
    .unwrap();
    let Generation::Enrolled(generation) = result else {
        panic!("expected the stable second generation")
    };
    assert_eq!(generation.enrolment.manifest, enrolled.manifest);
    assert_eq!(generation.manifest.unwrap().hash(), &enrolled.manifest);
    assert!(reads.is_empty());

    let mut reads = std::collections::VecDeque::from([
        ("enrolment.json", before.clone()),
        ("manifest.toml", manifest.clone()),
        ("enrolment.json", before.clone()),
    ]);
    let result = read_generation(|file| {
        let (expected, bytes) = reads.pop_front().expect("too many reads");
        assert_eq!(file, expected);
        Ok(Some(bytes))
    })
    .unwrap();
    let Generation::Enrolled(generation) = result else {
        panic!("expected the stable enrolment")
    };
    assert_eq!(
        generation.enrolment.manifest,
        fixture.home.enrolment().unwrap().manifest
    );
    assert!(generation.manifest.is_err());
    assert!(reads.is_empty());
}

#[tokio::test]
async fn generation_reads_stop_after_three_changed_enrolments() {
    let fixture = Fixture::new("approved_ok").await;
    let manifest = std::fs::read(fixture.home.file("manifest.toml")).unwrap();
    let mut enrolment_reads = 0;
    let mut manifest_reads = 0;
    let result = read_generation(|file| {
        if file == "enrolment.json" {
            enrolment_reads += 1;
            Ok(Some(vec![enrolment_reads]))
        } else {
            assert_eq!(file, "manifest.toml");
            manifest_reads += 1;
            Ok(Some(manifest.clone()))
        }
    })
    .unwrap();
    assert!(matches!(result, Generation::Busy));
    assert_eq!(enrolment_reads, 6);
    assert_eq!(manifest_reads, 3);
}

#[tokio::test]
async fn unreadable_optional_files_preserve_the_report() {
    for file in [
        "device.json",
        "report-state.json",
        "schedule.log",
        "claims.jsonl",
    ] {
        let fixture = Fixture::new("approved_ok").await;
        let _ = std::fs::remove_file(fixture.home.file(file));
        std::fs::create_dir(fixture.home.file(file)).unwrap();
        for online in [false, true] {
            let report = fixture.report(online).await;
            assert!(
                report.render().contains(&format!("damaged: {file}")),
                "{file}"
            );
            assert!(report.manifest.is_some());
            assert_eq!(report.exit_code, 1);
            if file == "device.json" {
                assert!(report.render().contains("Automatic sending: unknown."));
                assert!(
                    serde_json::to_value(&report).unwrap()["schedule"]["owner_consented"].is_null()
                );
            }
        }
    }
}

#[tokio::test]
async fn damaged_checkpoint_is_a_local_problem_not_a_network_fix() {
    let fixture = Fixture::new("approved_ok").await;
    fixture
        .home
        .write(crate::home::LOG_CHECKPOINT, b"not a checkpoint")
        .unwrap();
    let report = fixture.report(true).await;
    assert_eq!(report.exit_code, 1);
    assert!(report.render().contains("damaged: log-checkpoint.txt"));
    assert!(!report.render().contains("Connect the company network"));
    assert!(
        !fixture
            .gateway
            .requests()
            .iter()
            .any(|line| line.starts_with("POST "))
    );
}

#[tokio::test]
async fn unavailable_consistency_proof_is_not_a_log_alarm() {
    let fixture = Fixture::new("proof_unavailable").await;
    let report = fixture.report(true).await;
    assert_eq!(report.exit_code, 1);
    assert!(report.render().contains("consistency proof"));
    assert!(!report.render().contains("ALARM"));
    assert!(
        !fixture
            .gateway
            .requests()
            .iter()
            .any(|line| line.starts_with("POST "))
    );
    assert!(
        fixture
            .gateway
            .requests()
            .iter()
            .any(|line| line.contains("/proof/consistency"))
    );
}

#[tokio::test]
async fn accept_restores_missing_or_damaged_signed_manifest() {
    for state in ["missing", "damaged", "different"] {
        let fixture = Fixture::new("approved_ok").await;
        let original = fixture.home.read_text("manifest.toml").unwrap().unwrap();
        match state {
            "missing" => std::fs::remove_file(fixture.home.file("manifest.toml")).unwrap(),
            _ => {
                let text = if state == "different" {
                    original.replace("company.example", "other.example")
                } else {
                    "not a manifest".into()
                };
                fixture
                    .home
                    .write("manifest.toml", text.as_bytes())
                    .unwrap();
            }
        }
        let enrolment = std::fs::read(fixture.home.file("enrolment.json")).unwrap();
        assert_eq!(
            crate::accept::accept(
                &fixture.home,
                true,
                false,
                &std::env::current_exe().unwrap()
            )
            .await
            .unwrap(),
            ExitCode::SUCCESS
        );
        assert_eq!(
            fixture.home.read_text("manifest.toml").unwrap().unwrap(),
            original
        );
        assert_eq!(
            std::fs::read(fixture.home.file("enrolment.json")).unwrap(),
            enrolment
        );
        assert!(
            !fixture
                .gateway
                .requests()
                .iter()
                .any(|line| line.starts_with("POST "))
        );
        assert_eq!(fixture.report(true).await.exit_code, 0);
    }
}

#[tokio::test]
async fn accept_refuses_a_manifest_the_company_did_not_sign() {
    let fixture = Fixture::new("bad_company_signature").await;
    std::fs::remove_file(fixture.home.file("manifest.toml")).unwrap();
    let enrolment = std::fs::read(fixture.home.file("enrolment.json")).unwrap();
    assert!(
        crate::accept::accept(
            &fixture.home,
            true,
            false,
            &std::env::current_exe().unwrap()
        )
        .await
        .is_err()
    );
    assert!(!fixture.home.file("manifest.toml").exists());
    assert_eq!(
        std::fs::read(fixture.home.file("enrolment.json")).unwrap(),
        enrolment
    );
    assert!(
        !fixture
            .gateway
            .requests()
            .iter()
            .any(|line| line.starts_with("POST "))
    );
}

#[tokio::test]
async fn saved_alarm_keeps_exit_2_when_enrolment_is_damaged() {
    let fixture = Fixture::new("approved_ok").await;
    fixture
        .home
        .write(
            "report-state.json",
            &serde_json::to_vec(&json!({"vpn_up":true,"last_note":"alarm checkpoint kept"}))
                .unwrap(),
        )
        .unwrap();
    fixture.home.write("enrolment.json", b"{").unwrap();
    let report = fixture.report(false).await;
    assert_eq!(report.exit_code, 2);
    assert!(
        report
            .render()
            .contains("Saved scheduled log alarm: checkpoint kept")
    );
}

#[tokio::test]
async fn local_mode_names_the_online_command_only_when_online_can_answer() {
    for state in STATES {
        let fixture = Fixture::new(state).await;
        let report = fixture.report(false).await;
        let line = "status --online` for current approval and manifest.";
        assert_eq!(
            report.render().contains(line),
            *state != "not_enrolled",
            "{state}"
        );
        assert!(
            !fixture.report(true).await.render().contains(line),
            "{state}"
        );
    }
}

#[tokio::test]
async fn a_revoked_device_is_told_to_contact_it_and_the_job_command_is_secondary() {
    let fixture = Fixture::new("revoked").await;
    let report = fixture.report(true).await;
    let issue = &report.issues[0];
    assert!(
        issue
            .message
            .ends_with("It cannot send claims. Contact IT.")
    );
    assert_eq!(issue.command, None);
    assert!(
        issue
            .stop_job_command
            .as_ref()
            .unwrap()
            .ends_with("schedule off")
    );
}

#[tokio::test]
async fn send_time_and_response_time_are_distinct_evidence() {
    let fixture = Fixture::new("approved_ok").await;
    let mut records = locallog::read(&fixture.home.file("claims.jsonl")).unwrap();
    records[0].time = "2026-11-16T09:51:00Z".into();
    fixture
        .home
        .write(
            "claims.jsonl",
            (serde_json::to_string(&records[0]).unwrap() + "\n").as_bytes(),
        )
        .unwrap();
    let report = fixture.report(false).await;
    let claim = report.last_claim.as_ref().unwrap();
    assert_eq!(claim.sent_at.as_deref(), Some("2026-11-16T09:50:00Z"));
    assert_eq!(claim.response_at, "2026-11-16T09:51:00Z");
}

#[tokio::test]
async fn a_denied_answer_names_the_response_time() {
    let fixture = Fixture::new("denied").await;
    let mut records = locallog::read(&fixture.home.file("claims.jsonl")).unwrap();
    records[0].time = "2026-11-16T09:51:00Z".into();
    fixture
        .home
        .write(
            "claims.jsonl",
            (serde_json::to_string(&records[0]).unwrap() + "\n").as_bytes(),
        )
        .unwrap();
    let report = fixture.report(false).await;
    let claim = report.last_claim.as_ref().unwrap();
    assert_eq!(claim.sent_at.as_deref(), Some("2026-11-16T09:50:00Z"));
    assert!(
        report.issues.iter().any(|issue| issue
            .message
            .starts_with("Gateway at 2026-11-16T09:51:00Z: ")),
        "{:?}",
        report.issues
    );
}

#[tokio::test]
async fn a_finding_is_worded_with_the_causes_of_the_job_that_measured_the_same_values() {
    let fixture = Fixture::new("denied").await;
    let mut report = fixture.report(false).await;
    let manifest =
        Manifest::parse(&std::fs::read(fixture.home.file("manifest.toml")).unwrap()).unwrap();
    // The claim of the fixture is a macOS claim; the cause that this test uses is a Windows one.
    report.last_claim.as_mut().unwrap().os = Some(open_pact_core::Os::Windows);
    let results = report.last_claim.as_ref().unwrap().results.clone();
    let causes = std::collections::BTreeMap::from([(
        "firewall".to_owned(),
        vec![crate::checks::Cause::NeedsAdmin],
    )]);
    let fix_of = |report: &Report| {
        report
            .issues
            .iter()
            .find(|issue| issue.message.starts_with("Gateway at "))
            .and_then(|issue| issue.fix.as_deref().map(str::to_owned))
            .unwrap()
    };
    let before = fix_of(&report);
    // A job that measured other values says nothing about this claim.
    report.schedule.system_job_causes = causes.clone();
    report.reword_findings(Some(&manifest));
    assert_eq!(fix_of(&report), before);
    // The same values: the text takes the causes that the JSON of the schedule holds.
    report.schedule.system_job_results = results;
    report.reword_findings(Some(&manifest));
    assert_eq!(fix_of(&report), crate::checks::NEEDS_ADMIN_STEPS);
    assert_ne!(before, crate::checks::NEEDS_ADMIN_STEPS);
}

#[tokio::test]
async fn a_warning_counts_from_the_claim_time_not_from_the_response_time() {
    let fixture = Fixture::new("grace_warning").await;
    let mut records = locallog::read(&fixture.home.file("claims.jsonl")).unwrap();
    records[0].time = "2026-11-16T09:50:10Z".into();
    fixture
        .home
        .write(
            "claims.jsonl",
            (serde_json::to_string(&records[0]).unwrap() + "\n").as_bytes(),
        )
        .unwrap();
    let report = fixture.report(false).await;
    let issue = report
        .issues
        .iter()
        .find(|issue| issue.message.contains("access ends in"))
        .unwrap();
    assert!(
        issue
            .message
            .starts_with("Gateway at 2026-11-16T09:50:10Z: "),
        "{}",
        issue.message
    );
    assert!(
        issue.deadline.contains("at 2026-11-16T09:50:10Z)")
            && issue.deadline.contains("about 2026-11-17T08:50:00Z"),
        "{}",
        issue.deadline
    );
}

#[tokio::test]
async fn a_system_job_without_inspection_cannot_produce_ok() {
    let fixture = Fixture::new("approved_ok").await;
    let report = collect_with(
        &fixture.home,
        true,
        false,
        &std::env::current_exe().unwrap(),
        fixture.now,
        |_, _| Ok(JobStatus::SystemUnconfirmed.into()),
    )
    .await
    .unwrap();
    assert_eq!(report.exit_code, 3);
    assert!(
        report
            .limitations
            .iter()
            .any(|line| line.contains("SYSTEM job installation is unconfirmed"))
    );
}

#[tokio::test]
async fn a_system_job_whose_state_shows_a_recent_check_is_a_job_that_works() {
    let fixture = Fixture::new("auto_on").await;
    let mut config = DeviceConfig::load(&fixture.home).unwrap();
    config.auto_send = true;
    config.run_as = crate::device_config::RunAs::System;
    config.save(&fixture.home).unwrap();
    let last = fixture.now.unix_timestamp() - 300;
    let report = collect_with(
        &fixture.home,
        true,
        false,
        &std::env::current_exe().unwrap(),
        fixture.now,
        |_, _| {
            Ok(JobInspection::system_works_fixture(
                crate::machine::MachineClient::Missing,
                last,
            ))
        },
    )
    .await
    .unwrap();
    assert_eq!(report.schedule.job_status, Some(JobStatus::SystemWorks));
    let shown = OffsetDateTime::from_unix_timestamp(last).unwrap();
    assert_eq!(
        report.schedule.system_job_last_check.as_deref(),
        Some(timestamp(shown).as_str())
    );
    // No line asks IT to inspect the task, and the app is told to ask the job, not to measure.
    assert!(
        !report
            .limitations
            .iter()
            .any(|line| line.contains("unconfirmed")),
        "{:?}",
        report.limitations
    );
    assert!(report.schedule.job_fix.is_none());
    assert!(report.schedule.measures_in_system_job());
    // A job that is missing measures nothing: the app checks itself.
    let mut missing = report;
    missing.schedule.job_status = Some(JobStatus::Missing);
    assert!(!missing.schedule.measures_in_system_job());
}

#[tokio::test]
async fn sending_that_is_off_with_a_saved_system_choice_is_told_apart_from_a_user_device() {
    let fixture = Fixture::new("auto_off").await;
    let mut config = DeviceConfig::load(&fixture.home).unwrap();
    assert!(!config.auto_send);
    let before = fixture.report(false).await;
    assert!(!before.schedule.system_job_off, "a user device");
    config.run_as = crate::device_config::RunAs::System;
    config.save(&fixture.home).unwrap();
    let report = fixture.report(false).await;
    assert!(report.schedule.system_job_off);
    assert!(!report.schedule.system_job, "no SYSTEM job is on");
    // The item about the off sending has no plain `schedule on` for the app to run as the user.
    let item = report
        .issues
        .iter()
        .find(|issue| {
            issue.message == "Automatic sending is off, but the signed manifest has a schedule."
        })
        .expect("the signed schedule is listed as off");
    assert!(
        item.command
            .as_deref()
            .is_some_and(|command| command.ends_with("schedule on --system")),
        "{:?}",
        item.command
    );
}

#[tokio::test]
async fn an_outdated_system_job_tells_the_owner_to_update_it_from_an_elevated_prompt() {
    let fixture = Fixture::new("auto_on").await;
    let mut config = DeviceConfig::load(&fixture.home).unwrap();
    config.auto_send = true;
    config.run_as = crate::device_config::RunAs::System;
    config.save(&fixture.home).unwrap();
    let report = collect_with(
        &fixture.home,
        true,
        false,
        &std::env::current_exe().unwrap(),
        fixture.now,
        |_, _| Ok(JobStatus::Outdated.into()),
    )
    .await
    .unwrap();
    assert!(report.schedule.system_job);
    assert_eq!(report.schedule.job_status, Some(JobStatus::Outdated));
    let issue = report
        .issues
        .iter()
        .find(|issue| {
            issue.message == "Automatic sending is on, but its job needs installation or update."
        })
        .expect("the outdated job is listed");
    assert!(
        issue
            .command
            .as_deref()
            .is_some_and(|command| command.ends_with("schedule on --system")),
        "{:?}",
        issue.command
    );
}

async fn system_report(fixture: &Fixture, inspection: JobInspection) -> Report {
    let mut config = DeviceConfig::load(&fixture.home).unwrap();
    config.auto_send = true;
    config.run_as = crate::device_config::RunAs::System;
    config.save(&fixture.home).unwrap();
    collect_with(
        &fixture.home,
        true,
        false,
        &std::env::current_exe().unwrap(),
        fixture.now,
        |_, _| Ok(inspection),
    )
    .await
    .unwrap()
}

fn package(version: &str) -> crate::machine::MachineClient {
    crate::machine::MachineClient::Present {
        version: semver::Version::parse(version).unwrap(),
    }
}

#[tokio::test]
async fn an_outdated_package_and_a_missing_task_show_as_two_issues_with_their_own_fixes() {
    let fixture = Fixture::new("auto_on").await;
    let report = system_report(
        &fixture,
        JobInspection::system_fixture(package("0.0.1"), "missing"),
    )
    .await;
    assert_eq!(report.schedule.machine_client, Some(MachineState::Outdated));
    assert_eq!(report.schedule.job_status, Some(JobStatus::Missing));
    let machine = report
        .issues
        .iter()
        .find(|issue| issue.message == "The machine client is older than this client.")
        .expect("the package issue");
    assert!(machine.command.is_none());
    assert!(machine.fix.as_deref().unwrap().contains(
        "Upgrade it from an elevated Windows PowerShell 5.1 prompt (powershell.exe, not pwsh)"
    ));
    let task = report
        .issues
        .iter()
        .find(|issue| {
            issue
                .message
                .starts_with("Automatic sending is on, but its job")
        })
        .expect("the task issue");
    assert!(task.command.is_none());
    assert!(
        task.fix
            .as_deref()
            .unwrap()
            .contains("schedule on --system")
    );
    assert_eq!(
        report.schedule.machine_fix.as_deref(),
        machine.fix.as_deref()
    );
    assert_eq!(report.schedule.job_fix.as_deref(), task.fix.as_deref());
}

#[tokio::test]
async fn a_missing_package_still_shows_the_task_and_a_current_package_shows_only_the_task() {
    let fixture = Fixture::new("auto_on").await;
    let report = system_report(
        &fixture,
        JobInspection::system_fixture(crate::machine::MachineClient::Missing, "stale"),
    )
    .await;
    assert_eq!(report.schedule.machine_client, Some(MachineState::Missing));
    assert!(report.issues.iter().any(|issue| {
        issue.message == "The machine client is not installed."
            && issue
                .fix
                .as_deref()
                .is_some_and(|fix| fix.contains("msiexec.exe"))
    }));
    assert!(report.issues.iter().any(|issue| {
        issue
            .message
            .starts_with("Automatic sending is on, but its job")
            && issue.command.is_none()
    }));

    let fixture = Fixture::new("auto_on").await;
    let report = system_report(
        &fixture,
        JobInspection::system_fixture(package(env!("CARGO_PKG_VERSION")), "missing"),
    )
    .await;
    assert_eq!(report.schedule.machine_client, Some(MachineState::Current));
    assert_eq!(report.schedule.machine_fix, None);
    assert_eq!(report.issues.len(), 1, "{:?}", report.issues);
}

#[tokio::test]
async fn a_package_problem_and_a_foreign_task_show_the_package_fix_once() {
    let fixture = Fixture::new("auto_on").await;
    let report = system_report(
        &fixture,
        JobInspection::system_fixture(package("0.0.1"), "not_ours"),
    )
    .await;
    let machine = report
        .schedule
        .machine_fix
        .clone()
        .expect("the package fix");
    let shown = report
        .issues
        .iter()
        .filter(|issue| {
            issue
                .fix
                .as_deref()
                .is_some_and(|fix| fix.contains(&*machine))
        })
        .count();
    assert_eq!(shown, 1, "{:?}", report.issues);
    let task = report
        .issues
        .iter()
        .find(|issue| issue.message.contains("is not the machine client's"))
        .expect("the not-ours issue");
    assert!(task.fix.as_deref().unwrap().contains("schtasks.exe"));
    assert_eq!(report.schedule.job_fix.as_deref(), task.fix.as_deref());
}

#[tokio::test]
async fn a_task_that_is_not_ours_lists_the_removal_block() {
    let fixture = Fixture::new("auto_on").await;
    let report = system_report(
        &fixture,
        JobInspection::system_fixture(package(env!("CARGO_PKG_VERSION")), "not_ours"),
    )
    .await;
    assert_eq!(report.schedule.job_status, Some(JobStatus::NotOurs));
    let issue = report
        .issues
        .iter()
        .find(|issue| issue.message.contains("is not the machine client's"))
        .expect("the not-ours issue");
    let fix = issue.fix.as_deref().unwrap();
    assert!(
        fix.contains("schtasks.exe") && !fix.contains("Remove-Item"),
        "{fix}"
    );
    assert!(issue.command.is_none());
    assert_eq!(
        serde_json::to_value(JobStatus::NotOurs).unwrap(),
        json!("not_ours")
    );
}

#[tokio::test]
async fn a_pending_system_job_is_one_issue_with_the_machine_clients_command() {
    let fixture = Fixture::new("auto_off").await;
    let mut config = DeviceConfig::load(&fixture.home).unwrap();
    config.system_job_pending = true;
    config.save(&fixture.home).unwrap();
    let report = collect_with(
        &fixture.home,
        false,
        false,
        &std::env::current_exe().unwrap(),
        fixture.now,
        |_, _| Ok(JobStatus::Absent.into()),
    )
    .await
    .unwrap();
    assert!(report.schedule.system_job_pending);
    let pending: Vec<_> = report
        .issues
        .iter()
        .filter(|issue| issue.message == "Automatic sending waits for the SYSTEM job.")
        .collect();
    assert_eq!(pending.len(), 1, "{:?}", report.issues);
    // Local mode probes nothing, so it cannot know that the machine client passed its protection
    // check: the fix points at the online report and offers no line that runs it.
    let fix = pending[0].fix.as_deref().unwrap();
    assert!(fix.contains("status --online"), "{fix}");
    assert!(!fix.contains(&crate::machine::machine_command(
        &fixture.home.0,
        "schedule on --system",
        &crate::machine::machine_path(),
        None
    )));
    assert_eq!(crate::machine::PROBES.with(std::cell::Cell::get), 0);
    assert_eq!(report.exit_code, 1);
}

async fn pending_report(inspection: JobInspection) -> Report {
    let fixture = Fixture::new("auto_off").await;
    let mut config = DeviceConfig::load(&fixture.home).unwrap();
    config.system_job_pending = true;
    config.save(&fixture.home).unwrap();
    collect_with_pending(
        &fixture.home,
        true,
        false,
        &std::env::current_exe().unwrap(),
        fixture.now,
        |_, _| Ok(JobStatus::Absent.into()),
        |_| Ok(inspection),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn an_online_pending_system_job_reports_the_machine_client_and_the_task() {
    for (client, task, state, status) in [
        (
            package(env!("CARGO_PKG_VERSION")),
            "missing",
            MachineState::Current,
            JobStatus::Missing,
        ),
        (
            package("0.0.1"),
            "missing",
            MachineState::Outdated,
            JobStatus::Missing,
        ),
        (
            crate::machine::MachineClient::Missing,
            "missing",
            MachineState::Missing,
            JobStatus::Missing,
        ),
        (
            package(env!("CARGO_PKG_VERSION")),
            "not_ours",
            MachineState::Current,
            JobStatus::NotOurs,
        ),
    ] {
        let report = pending_report(JobInspection::system_fixture(client, task)).await;
        assert!(report.schedule.system_job_pending);
        assert_eq!(report.schedule.machine_client, Some(state));
        assert_eq!(report.schedule.pending_job_status, Some(status));
        // The job that runs now is the user job, which stays until the switch succeeds.
        assert_eq!(report.schedule.job_status, Some(JobStatus::Absent));
        let pending: Vec<_> = report
            .issues
            .iter()
            .filter(|issue| issue.message == "Automatic sending waits for the SYSTEM job.")
            .collect();
        assert_eq!(pending.len(), 1, "{:?}", report.issues);
        let fix = pending[0].fix.as_deref().unwrap();
        match (state, status) {
            (_, JobStatus::NotOurs) => assert!(fix.contains("schtasks.exe"), "{fix}"),
            (MachineState::Missing, _) => assert!(fix.contains("msiexec.exe"), "{fix}"),
            _ => assert!(fix.contains("schedule on --system"), "{fix}"),
        }
        // The fix is in the issue once: the report holds no second copy.
        assert_eq!(report.schedule.machine_fix, None);
    }
}

#[tokio::test]
async fn a_local_report_of_a_revoked_system_job_starts_no_machine_probe_and_an_online_one_does() {
    // The machine client is a controlled answer, not the one installed where the test runs. An
    // online report names the machine client when it is usable, else the Windows tools. A local
    // report never probes and names the Windows tools.
    let present = crate::machine::MachineClient::Present {
        version: crate::machine::running_version(),
    };
    for (online, client) in [
        (false, crate::machine::MachineClient::Missing),
        (false, present.clone()),
        (true, crate::machine::MachineClient::Missing),
        (true, present),
    ] {
        let usable = matches!(client, crate::machine::MachineClient::Present { .. });
        let _client = crate::machine::FakeMachineClient::is(client);
        let fixture = Fixture::new("revoked").await;
        let mut config = DeviceConfig::load(&fixture.home).unwrap();
        config.auto_send = true;
        config.run_as = crate::device_config::RunAs::System;
        config.save(&fixture.home).unwrap();
        crate::machine::PROBES.with(|probes| probes.set(0));
        let report = collect_with(
            &fixture.home,
            online,
            false,
            &std::env::current_exe().unwrap(),
            fixture.now,
            |_, _| Ok(JobStatus::SystemUnconfirmed.into()),
        )
        .await
        .unwrap();
        let revoked = report
            .issues
            .iter()
            .find(|issue| issue.message.contains("IT revoked this device"))
            .expect("the revoked issue");
        let stop = revoked.stop_job_command.as_deref().unwrap();
        if online && usable {
            assert!(stop.contains("schedule off"), "{stop}");
            assert!(!stop.contains("schtasks.exe"), "{stop}");
        } else {
            assert!(stop.contains("schtasks.exe"), "{stop}");
        }
        // The offline answer is the plain removal block: Windows tools only, no machine client.
        assert_eq!(
            crate::machine::PROBES.with(std::cell::Cell::get),
            usize::from(online),
            "online {online}"
        );
    }
}

#[tokio::test]
async fn a_revoked_device_with_a_system_job_gets_the_system_stop_text() {
    let fixture = Fixture::new("revoked").await;
    let mut config = DeviceConfig::load(&fixture.home).unwrap();
    config.auto_send = true;
    config.run_as = crate::device_config::RunAs::System;
    config.save(&fixture.home).unwrap();
    let report = collect_with(
        &fixture.home,
        true,
        false,
        &std::env::current_exe().unwrap(),
        fixture.now,
        |_, _| Ok(JobStatus::SystemUnconfirmed.into()),
    )
    .await
    .unwrap();
    let revoked = report
        .issues
        .iter()
        .find(|issue| issue.message.contains("IT revoked this device"))
        .expect("the revoked issue");
    let stop = revoked.stop_job_command.as_deref().unwrap();
    assert!(
        !stop.contains(std::env::current_exe().unwrap().to_str().unwrap()),
        "{stop}"
    );
    assert!(
        stop.contains("schtasks.exe") || stop.contains("schedule off"),
        "{stop}"
    );
}

#[tokio::test]
async fn a_changed_company_key_stops_before_device_authentication() {
    let fixture = Fixture::new("approved_ok").await;
    let attacker = Company::new();
    let published = Company::published(
        &std::fs::read_to_string(fixture.home.file("manifest.toml")).unwrap(),
        &attacker.key,
    );
    let gateway = FakeGateway::start(move |line, _| match line {
        "GET /v1/manifest" => (200, published.clone()),
        _ => not_found(),
    })
    .await;
    let mut enrolment = fixture.home.enrolment().unwrap();
    enrolment.gateway = gateway.url.clone();
    fixture
        .home
        .write("enrolment.json", &serde_json::to_vec(&enrolment).unwrap())
        .unwrap();
    let report = fixture.report(true).await;
    assert_eq!(report.exit_code, 2);
    assert_eq!(gateway.requests(), ["GET /v1/manifest"]);
}

#[tokio::test]
async fn an_update_notice_is_the_last_text_line_and_a_json_field() {
    let fixture = Fixture::new("approved_ok").await;
    let mut report = fixture.report(true).await;
    assert!(serde_json::to_value(&report).unwrap()["update"].is_null());
    assert!(!report.render().contains("is available"));
    report.update = Some(crate::update::Notice {
        current: "0.6.0".into(),
        latest: "0.6.1".into(),
        command: Some("brew upgrade open-pact"),
    });
    assert!(report.render().ends_with(&format!(
        "Exit: {}\nopen-pact-client 0.6.1 is available. Update: brew upgrade open-pact\n",
        report.exit_code
    )));
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["update"]["current"], "0.6.0");
    assert_eq!(json["update"]["latest"], "0.6.1");
    assert_eq!(json["update"]["command"], "brew upgrade open-pact");
}

#[test]
fn a_system_job_log_that_is_readable_gives_its_last_line_and_no_note() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("schedule.log");
    std::fs::write(
        &path,
        "2026-11-16T09:50:00Z first\n2026-11-16T09:51:00Z last\n",
    )
    .unwrap();
    let (log, note) = read_system_job_log(Ok(path));
    assert!(log.unwrap().ends_with("last\n"));
    assert_eq!(note, None);
    let (log, note) = read_system_job_log(Ok(dir.path().join("missing.log")));
    assert_eq!((log, note), (None, None));
}

#[test]
fn a_system_job_log_that_cannot_be_read_names_its_path_and_asks_for_an_elevated_prompt() {
    let dir = tempfile::tempdir().unwrap();
    // A folder where the file belongs cannot be read, as a file of administrators cannot.
    let path = dir.path().join("schedule.log");
    std::fs::create_dir(&path).unwrap();
    let (log, note) = read_system_job_log(Ok(path.clone()));
    assert_eq!(log, None);
    let note = note.unwrap();
    assert!(note.contains(&path.display().to_string()), "{note}");
    assert!(note.contains("elevated prompt"), "{note}");
    let (log, note) = read_system_job_log(Err(anyhow::anyhow!("ProgramData is not set")));
    assert_eq!(log, None);
    assert!(note.unwrap().contains("elevated prompt"));
}

#[tokio::test]
async fn status_of_a_system_job_never_shows_the_log_in_the_home() {
    let fixture = Fixture::new("approved_ok").await;
    fixture
        .home
        .write(
            "schedule.log",
            b"2026-11-16T09:50:00Z a line the user wrote\n",
        )
        .unwrap();
    let report = fixture.report(false).await;
    assert!(report.render().contains("a line the user wrote"));
    assert_eq!(report.schedule.last_job_log_note, None);
    DeviceConfig {
        auto_send: true,
        setup_answered: true,
        run_as: RunAs::System,
        ..Default::default()
    }
    .save(&fixture.home)
    .unwrap();
    let report = fixture.report(false).await;
    let text = report.render();
    assert!(!text.contains("a line the user wrote"), "{text}");
    assert_eq!(report.schedule.last_job_log_line, None);
    // The note names the log path; where ProgramData holds no such log, there is nothing to say.
    let mut report = report;
    let note = "The SYSTEM job log is C:\\ProgramData\\open-pact\\system\\ab12\\schedule.log. Reading it needs an elevated prompt.".to_owned();
    report.schedule.last_job_log_note = Some(note.clone());
    assert!(report.render().contains(&note));
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["schedule"]["last_job_log_note"], note);
}

#[tokio::test]
async fn a_late_gateway_503_is_retried_and_status_verifies_the_checkpoint() {
    // The first answer comes after the old 3 s limit, then 503 with Retry-After: 1; the retry is 200.
    let over: CheckpointOverride = std::sync::Arc::new(|nth, stored| {
        if nth == 0 {
            Reply::new(503, "try later")
                .header("Retry-After", "1")
                .delayed(std::time::Duration::from_millis(3500))
        } else {
            Reply::new(200, stored)
        }
    });
    let fixture = Fixture::new_with("approved_ok", Some(over)).await;
    let started = std::time::Instant::now();
    let report = fixture.report(true).await;
    assert!(started.elapsed() < std::time::Duration::from_secs(20));
    assert_eq!(report.exit_code, 0, "{}", report.render());
    assert!(
        report.log.contains("checkpoint verified now"),
        "{}",
        report.log
    );
    let checkpoints = fixture
        .gateway
        .requests()
        .iter()
        .filter(|line| *line == "GET /v1/log/checkpoint")
        .count();
    assert_eq!(checkpoints, 2);
    assert!(
        fixture.gateway.policies().len() >= 2,
        "both tries carry the saved manifest's policy"
    );
}

#[tokio::test]
async fn two_gateway_503s_are_a_refresh_failure_and_never_a_log_alarm() {
    let over: CheckpointOverride =
        std::sync::Arc::new(|_, _| Reply::new(503, "try later").header("Retry-After", "1"));
    let fixture = Fixture::new_with("approved_ok", Some(over)).await;
    let report = fixture.report(true).await;
    assert_eq!(report.exit_code, 1);
    assert!(
        report
            .limitations
            .iter()
            .any(|text| text.starts_with("Gateway refresh failed:")),
        "{:?}",
        report.limitations
    );
    assert!(report.issues.iter().any(|issue| {
        issue
            .message
            .contains("Live approval and manifest agreement could not be confirmed.")
    }));
    let rendered = report.render();
    assert!(!rendered.contains("ALARM"), "{rendered}");
    assert!(
        !rendered.contains("consistency proof unavailable"),
        "{rendered}"
    );
}

#[test]
fn the_status_hint_of_a_macos_screen_lock_follows_the_rule_version() {
    let demo = include_str!("../../../../examples/manifest.toml");
    let hint_of = |version: u8, value: ControlValue| {
        let manifest = Manifest::parse(
            demo.replace(
                "builtin:screen_lock@1",
                &format!("builtin:screen_lock@{version}"),
            )
            .as_bytes(),
        )
        .unwrap();
        let evidence = ClaimEvidence {
            sent_at: None,
            response_at: "2026-11-16T10:00:00Z".into(),
            response: "denied".into(),
            warnings: Vec::new(),
            reasons: Vec::new(),
            manifest: Some(manifest.hash().clone()),
            os: Some(Os::Macos),
            results: std::collections::BTreeMap::from([("screen_lock".into(), value)]),
        };
        finding_hint(
            Some(&manifest),
            &evidence,
            "screen_lock = x, required",
            &Default::default(),
        )
    };
    let v1 = hint_of(1, ControlValue::Text("gt_15min".into()));
    assert!(v1.contains("Require password after"), "{v1}");
    assert!(
        !v1.contains("Turn display off") && !v1.contains("add up"),
        "{v1}"
    );
    let v2 = hint_of(2, ControlValue::Integer(10));
    assert!(
        v2.contains("Turn display off") && v2.contains("add up"),
        "{v2}"
    );
}

#[test]
fn an_outdated_client_warning_gets_the_update_hint_and_its_countdown() {
    let reason = open_pact_core::Reason::ClientOutdated {
        version: "0.10.2".parse().unwrap(),
        min: "0.11.0".parse().unwrap(),
        by: open_pact_core::timestamp::parse_rfc3339("2026-11-23T10:00:00Z").unwrap(),
        left: Some(time::Duration::days(5) + time::Duration::hours(3)),
    };
    let message = reason.to_string();
    assert_eq!(
        message,
        "client_version = 0.10.2, 0.11.0 or newer required, access ends in 5d 3h"
    );
    assert_eq!(
        access_span(&message),
        Some(("5d 3h", time::Duration::hours(123)))
    );
    let evidence = ClaimEvidence {
        sent_at: None,
        response_at: "2026-11-18T07:00:00Z".into(),
        response: "allowed".into(),
        warnings: vec![message.clone()],
        reasons: Vec::new(),
        manifest: None,
        os: Some(Os::Macos),
        results: std::collections::BTreeMap::new(),
    };
    assert_eq!(
        finding_hint(None, &evidence, &message, &Default::default()),
        OUTDATED_CLIENT_HINT
    );
    let deadline = warning_deadline(
        &message,
        "2026-11-18T07:00:00Z",
        "2026-11-18T07:00:01Z",
        open_pact_core::timestamp::parse_rfc3339("2026-11-18T07:00:02Z").unwrap(),
    );
    assert!(
        deadline.starts_with("about 2026-11-23T10:00:00Z"),
        "{deadline}"
    );
}
