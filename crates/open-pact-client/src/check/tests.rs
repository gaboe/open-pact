use super::*;
use crate::background;
use crate::checks;
use crate::claim;
use crate::device_config;
use crate::device_config::DeviceConfig;
use crate::fake_gateway::{
    Company, DEMO_MANIFEST, FakeGateway, Witness, checkpoint_of, not_found, snapshot,
};
#[cfg(target_os = "macos")]
use crate::foreground_value;
use crate::home::Enrolment;
use crate::json_out;
use crate::locallog;
use crate::log_command::commitment;
use crate::manifest::manifest_change_notice;
use crate::notify;
use crate::schedule;
use crate::sent_data;
use crate::test_support::{
    AGREED, ClaimFixture, EARLIER_PAIR, VpnPair, check_under, check_under_previewed,
    check_with_response_checkpoint, claim_fixture_replying, claim_fixture_slow, claim_posts,
    cosigned_empty_checkpoint, earlier_pair, enrolled_home, enrolled_home_with, every_55_minutes,
    first_send_pending, grown_checkpoint, job_log_text, json_capture, open_probe, previewed_claim,
    schedule_state, sent_claim, tick_once, tick_under, unchanged, valid_pair, vpn_schedule,
    vpn_table, with_password_rule, with_schedule, witnessed_manifest,
};
use open_pact_core::{
    DeviceStatus, Entry, EntryKind, Manifest, ManifestHash, MyEntries, Note, dev_key, verify_claim,
};
use serde_json::Value;
use std::time::Duration;

#[tokio::test]
async fn check_after_a_log_alarm_sends_nothing_and_writes_no_file() {
    let company = Company::new();
    let attacker = dev_key::generate();
    let log = company.log.vkey();
    let gateway = FakeGateway::start(move |line, _| match line {
        "GET /v1/manifest" => (200, Company::published(DEMO_MANIFEST, &attacker)),
        "GET /v1/log/key" => (200, format!("{log}\n")),
        "POST /v1/nonce" => (200, r#"{"nonce":"n"}"#.into()),
        "POST /v1/claim" => (
            200,
            r#"{"status":"accepted","warnings":[],"certificate_pem":null,"ca_pem":"attacker CA"}"#
                .into(),
        ),
        _ => not_found(),
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let home = enrolled_home(dir.path(), &gateway.url, &company);
    let before = snapshot(dir.path());

    let code = check(&home, false, &std::env::current_exe().unwrap()).await;

    assert_eq!(gateway.posts(), Vec::<String>::new(), "no nonce, no claim");
    let after = snapshot(dir.path());
    assert_eq!(after, before, "no CA, certificate, key or log written");
    assert_eq!(code.unwrap(), ExitCode::from(2));
}

#[tokio::test]
async fn check_dry_run_shows_the_claim_check_sends_and_changes_nothing() {
    for (manifest_changed, enforced) in [
        (
            false,
            (|signed: &str| signed.to_string()) as fn(&str) -> String,
        ),
        (true, with_password_rule),
    ] {
        let (code, _, _, _, sent, preview) =
            check_under_previewed(true, enforced, grown_checkpoint, valid_pair, None).await;
        assert_eq!(code.unwrap(), ExitCode::SUCCESS);
        let (sent, preview) = (
            serde_json::from_str::<Value>(&sent).unwrap(),
            preview.unwrap(),
        );
        let mut claim = sent_claim(&sent);
        let mut previewed = previewed_claim(&preview);
        // Each run reads the machine again, so a value can differ. The controls are the same.
        let [sent_ids, previewed_ids] = [&mut claim, &mut previewed].map(|claim| {
            let Value::Object(results) = claim["results"].take() else {
                panic!("the claim has no results")
            };
            results.into_iter().map(|(id, _)| id).collect::<Vec<_>>()
        });
        assert!(!sent_ids.is_empty());
        assert_eq!(previewed_ids, sent_ids);
        assert!(
            claim["log_checkpoint"].is_object(),
            "the comparison covers the log checkpoint"
        );
        assert_eq!(previewed, claim);
        assert_eq!(preview.get("manifest_toml"), sent.get("manifest_toml"));
        assert_eq!(preview.get("manifest_toml").is_some(), manifest_changed);
        assert!(preview.get("jws").is_none());
    }
}

fn always_every_55_minutes() -> open_pact_core::Schedule {
    open_pact_core::Schedule::legacy_always(every_55_minutes())
}

/// An address that refuses connections while the socket lives.
fn refused_probe() -> (tokio::net::TcpSocket, String) {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = socket.local_addr().unwrap().to_string();
    (socket, address)
}

async fn scheduled_fixture(
    reply: Option<&str>,
    enforced: impl FnOnce(&str) -> String,
    response: impl FnOnce(&Company, &Witness, &[Entry], u64) -> Option<String>,
) -> ClaimFixture {
    claim_fixture_replying(reply, enforced, response, valid_pair, None, None).await
}

#[tokio::test]
async fn a_scheduled_claim_that_is_accepted_spends_the_approval_of_the_first_send() {
    // Step 5 is done: the first send is what is left, and the job sends it.
    let sent = first_send_pending(Some(ManifestHash::of(b"x\n"))).await;
    let (_probe, address) = open_probe();
    tick_once(&sent, &address).await.unwrap();
    assert_eq!(claim_posts(&sent), 1);
    assert!(
        DeviceConfig::load(&sent.home)
            .unwrap()
            .join_approval
            .is_none(),
        "the approval is spent when the job's claim is accepted"
    );
    // Step 5 has not run: its approval stays for step 5.
    let waiting = first_send_pending(Some(ManifestHash::of(b"x\n"))).await;
    let mut config = DeviceConfig::load(&waiting.home).unwrap();
    config.setup_answered = false;
    config.save(&waiting.home).unwrap();
    tick_once(&waiting, &address).await.unwrap();
    assert_eq!(claim_posts(&waiting), 1);
    assert!(
        DeviceConfig::load(&waiting.home)
            .unwrap()
            .join_approval
            .is_some()
    );
}

#[tokio::test]
async fn a_scheduled_tick_on_the_vpn_sends_one_claim_and_installs_the_pair() {
    let fixture = scheduled_fixture(None, unchanged, grown_checkpoint).await;
    let (_probe, address) = open_probe();
    tick_once(&fixture, &address).await.unwrap();
    assert_eq!(claim_posts(&fixture), 1);
    let records = locallog::read(&fixture.home.file("claims.jsonl")).unwrap();
    assert_eq!(records.len(), 1);
    let gateway = fixture.home.enrolment().unwrap().gateway;
    assert!(records[0].destination.is_some());
    assert_eq!(
        records[0].destination,
        sent_data::origin_of(&gateway),
        "the log records the gateway the claim went to"
    );
    assert_eq!(
        records[0].device.as_deref(),
        Some(fixture.home.enrolment().unwrap().device.as_str()),
        "the log records the pseudonym that signed the claim"
    );
    let [ca, cert] = earlier_pair(&fixture);
    assert_eq!(ca, fixture.pair.ca.as_bytes());
    assert_eq!(cert, fixture.pair.cert.as_deref().unwrap().as_bytes());
    let state = schedule_state(&fixture);
    assert!(state["last_success"].is_number());
    assert_eq!(state["reconnect_pending"], false);
    assert_eq!(job_log_text(&fixture), "", "nothing needs the owner");

    tick_once(&fixture, &address).await.unwrap();
    assert_eq!(claim_posts(&fixture), 1, "no trigger is due again so soon");
}

#[tokio::test]
async fn a_scheduled_tick_off_the_vpn_contacts_no_gateway() {
    let fixture = scheduled_fixture(None, unchanged, grown_checkpoint).await;
    let (_socket, address) = refused_probe();
    tick_once(&fixture, &address).await.unwrap();
    assert_eq!(fixture.gateway.requests(), Vec::<String>::new());
    assert!(!fixture.home.file("claims.jsonl").exists());
    assert!(schedule_state(&fixture)["last_success"].is_null());
}

/// A probe address that accepts `answers` connections and then refuses.
fn probe_answering(answers: usize) -> (std::thread::JoinHandle<()>, String) {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = probe.local_addr().unwrap().to_string();
    let closed = std::thread::spawn(move || {
        for _ in 0..answers {
            drop(probe.accept().unwrap().0);
        }
        drop(probe);
    });
    (closed, address)
}

#[tokio::test]
async fn a_scheduled_tick_whose_probe_fails_at_send_start_contacts_no_gateway() {
    let fixture = scheduled_fixture(None, unchanged, grown_checkpoint).await;
    let (closed, address) = probe_answering(1);
    tick_once(&fixture, &address).await.unwrap();
    closed.join().unwrap();
    assert_eq!(
        fixture.gateway.requests(),
        Vec::<String>::new(),
        "no manifest, checkpoint, nonce or log request leaves the device off the VPN"
    );
    assert!(!fixture.home.file("claims.jsonl").exists());
    assert_eq!(earlier_pair(&fixture), EARLIER_PAIR);
    let state = schedule_state(&fixture);
    assert_eq!(state["vpn_up"], false);
    assert_eq!(state["reconnect_pending"], true, "the reconnect stays due");
}

#[tokio::test]
async fn a_scheduled_tick_sends_no_claim_when_the_vpn_drops_before_the_post() {
    let fixture = scheduled_fixture(None, unchanged, grown_checkpoint).await;
    let (closed, address) = probe_answering(2);
    tick_once(&fixture, &address).await.unwrap();
    closed.join().unwrap();
    assert_eq!(claim_posts(&fixture), 0);
    assert_eq!(
        fixture.gateway.posts(),
        ["POST /v1/nonce", "POST /v1/log/mine"],
        "only the log question went out before the last probe"
    );
    assert!(!fixture.home.file("claims.jsonl").exists());
    assert_eq!(earlier_pair(&fixture), EARLIER_PAIR);
    let state = schedule_state(&fixture);
    assert_eq!(state["vpn_up"], false);
    assert_eq!(state["reconnect_pending"], true, "the reconnect stays due");
}

#[tokio::test]
async fn a_reconnect_inside_the_interval_sends_no_second_claim() {
    let fixture = scheduled_fixture(None, unchanged, grown_checkpoint).await;
    let (_open, open) = open_probe();
    let (_socket, refused) = refused_probe();
    tick_once(&fixture, &open).await.unwrap();
    assert_eq!(claim_posts(&fixture), 1);
    for _ in 0..3 {
        tick_once(&fixture, &refused).await.unwrap();
        tick_once(&fixture, &open).await.unwrap();
    }
    assert_eq!(
        claim_posts(&fixture),
        1,
        "the probe came back three times and no claim went out"
    );
    assert_eq!(schedule_state(&fixture)["reconnect_pending"], true);
}

#[tokio::test]
async fn a_waiting_device_is_not_asked_again_before_the_interval() {
    let company = Company::new();
    let witness = Witness::new();
    let toml = witnessed_manifest(&witness);
    let published = Company::published(&toml, &company.key);
    let log = company.log.vkey();
    let checkpoint = cosigned_empty_checkpoint(&company, &witness);
    let gateway = FakeGateway::start(move |line, _| match line {
        "GET /v1/manifest" => (200, published.clone()),
        "GET /v1/log/key" => (200, log.clone()),
        "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
        "POST /v1/nonce" => (200, json!({"nonce":"n"}).to_string()),
        "POST /v1/log/mine" => (403, json!({"status":"denied"}).to_string()),
        "POST /v1/device/status" => (200, json!({"state":"revoked"}).to_string()),
        _ => not_found(),
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let home = enrolled_home_with(dir.path(), &gateway.url, &company, &toml);
    home.write(device_config::FILE, AGREED.as_bytes()).unwrap();
    let (_open, address) = open_probe();
    let schedule = vpn_schedule(&address);
    let authorization = schedule::ScheduleAuthorization {
        manifest_hash: home.enrolment().unwrap().manifest,
        schedule,
        owner_consented: true,
        self_removal: false,
    };
    let executable = std::env::current_exe().unwrap();
    let tick = || {
        schedule::tick(
            &home,
            &home,
            &authorization,
            &executable,
            checks::EventMarkerReads::default,
        )
    };
    tick().await.unwrap();
    let first = gateway.requests().len();
    assert!(first > 0);
    for _ in 0..3 {
        tick().await.unwrap();
    }
    assert_eq!(
        gateway.requests().len(),
        first,
        "no second attempt inside the interval"
    );
    let log = std::fs::read_to_string(home.file("schedule.log")).unwrap();
    assert_eq!(log.matches("IT revoked this device").count(), 1, "{log}");
}

#[tokio::test]
async fn a_scheduled_run_skips_its_tick_while_another_command_holds_the_claim_lock() {
    let (_probe, address) = open_probe();
    let fixture = claim_fixture_replying(
        None,
        unchanged,
        grown_checkpoint,
        valid_pair,
        Some(AGREED),
        Some(&vpn_table(&address)),
    )
    .await;
    let executable = std::env::current_exe().unwrap();
    let run = || {
        schedule::run(
            &fixture.home,
            schedule::Command::Run {
                system: false,
                user_home: None,
            },
            &executable,
        )
    };
    let held = claim::try_lock(&fixture.home).unwrap().unwrap();
    run().await.unwrap();
    assert_eq!(fixture.gateway.requests(), Vec::<String>::new());
    assert!(!fixture.home.file("report-state.json").exists());
    drop(held);
    run().await.unwrap();
    assert_eq!(claim_posts(&fixture), 1);
}

/// A manual `check` shares nothing with the job: it writes no job state and no record of its
/// claim. The job compares only with the last claim the gateway answered to the job itself, so
/// it may send one claim more after a manual check.
#[tokio::test]
async fn a_manual_check_leaves_the_job_state_untouched() {
    let fixture = scheduled_fixture(None, unchanged, grown_checkpoint).await;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    // The job's claim showed a failing control, and the job's last check saw it too.
    let state = serde_json::to_vec(&json!({
        "vpn_up": true,
        "format": 1,
        "last_success": now - 100,
        "last_compliance": { "os_supported": false },
        "last_observed_compliance": { "os_supported": false },
    }))
    .unwrap();
    fixture.home.write("report-state.json", &state).unwrap();

    // The owner fixes it and sends the pass by hand.
    let executable = std::env::current_exe().unwrap();
    let outcome = check_run(&fixture.home, false, &executable, false)
        .await
        .unwrap();
    assert!(outcome.delivered());
    assert_eq!(claim_posts(&fixture), 1);
    assert_eq!(
        std::fs::read(fixture.home.file("report-state.json")).unwrap(),
        state
    );
    assert!(!fixture.home.file("last-claim.json").exists());
}

#[tokio::test]
async fn a_manual_check_creates_no_job_state() {
    let fixture = scheduled_fixture(None, unchanged, grown_checkpoint).await;
    let executable = std::env::current_exe().unwrap();
    let outcome = check_run(&fixture.home, false, &executable, false)
        .await
        .unwrap();
    assert!(outcome.delivered());
    assert!(!fixture.home.file("last-claim.json").exists());
    assert!(!fixture.home.file("report-state.json").exists());
}

/// A control for the fixture's manifest. TOML lets a control table follow `[log]`, so the
/// fixture takes it where it puts a schedule.
#[cfg(target_os = "macos")]
const WEB_PROTECTION_CONTROL: &str = "[[control]]\nid = \"web_protection\"\nsource = \"company_policy\"\ncheck = \"builtin:web_protection@1\"\noutput = [\"on\", \"off\", \"unknown\"]\nrequired = {}\ngrace = \"1d\"";

#[cfg(target_os = "macos")]
async fn web_protection_fixture(reply: Option<&str>) -> ClaimFixture {
    claim_fixture_replying(
        reply,
        unchanged,
        grown_checkpoint,
        valid_pair,
        None,
        Some(WEB_PROTECTION_CONTROL),
    )
    .await
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn an_accepted_foreground_check_keeps_its_value_for_the_job() {
    let fixture = web_protection_fixture(None).await;
    let executable = std::env::current_exe().unwrap();
    let outcome = check_run(&fixture.home, false, &executable, false)
        .await
        .unwrap();
    assert!(outcome.delivered());
    assert!(fixture.home.file(foreground_value::FILE).exists());
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn a_denied_foreground_check_keeps_no_value_for_the_job() {
    let reply = r#"{"status":"denied","reasons":["a fictional reason"]}"#;
    let fixture = web_protection_fixture(Some(reply)).await;
    let executable = std::env::current_exe().unwrap();
    check_run(&fixture.home, false, &executable, false)
        .await
        .unwrap();
    assert_eq!(claim_posts(&fixture), 1);
    assert!(!fixture.home.file(foreground_value::FILE).exists());
}

/// The nonce came, and the check failed before the claim went out: the gateway heard of no
/// claim, so the job keeps the value it had.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn a_foreground_check_that_fails_before_the_send_keeps_no_value_for_the_job() {
    let fixture = web_protection_fixture(None).await;
    foreground_value::store(&fixture.home, "on", 1_000).unwrap();
    let before = std::fs::read(fixture.home.file(foreground_value::FILE)).unwrap();
    std::fs::write(fixture.home.file("vpn-key.pem"), "not a key").unwrap();
    let executable = std::env::current_exe().unwrap();
    check_run(&fixture.home, false, &executable, false)
        .await
        .err()
        .expect("an unusable VPN key stops the check");
    assert_eq!(claim_posts(&fixture), 0);
    assert!(
        fixture
            .gateway
            .posts()
            .contains(&"POST /v1/nonce".to_owned()),
        "the failure comes after the nonce"
    );
    assert_eq!(
        std::fs::read(fixture.home.file(foreground_value::FILE)).unwrap(),
        before
    );
}

/// The value ages from the checks, not from the send that waited for the gateway.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn the_kept_value_carries_the_time_of_the_checks() {
    let fixture = web_protection_fixture(None).await;
    let prepared = claim::prepare(&fixture.home, false, false, device_config::Surface::Check)
        .await
        .unwrap();
    std::thread::sleep(Duration::from_millis(2100));
    let before_send = time::OffsetDateTime::now_utc().unix_timestamp();
    prepared
        .send(&fixture.home, || std::future::ready(true), |_, _| {})
        .await
        .unwrap();
    let kept: Value = fixture
        .home
        .read_json(foreground_value::FILE)
        .unwrap()
        .expect("the accepted send kept its value");
    let measured_at = kept["measured_at"].as_i64().unwrap();
    assert!(
        measured_at <= before_send - 2,
        "{measured_at} is not from before the wait ({before_send})"
    );
}

#[tokio::test]
async fn a_manual_check_leaves_a_state_that_does_not_read_as_it_is() {
    let fixture = scheduled_fixture(None, unchanged, grown_checkpoint).await;
    fixture
        .home
        .write("report-state.json", b"{ not json")
        .unwrap();
    let executable = std::env::current_exe().unwrap();
    let outcome = check_run(&fixture.home, false, &executable, false)
        .await
        .unwrap();
    assert!(outcome.delivered());
    assert_eq!(
        std::fs::read(fixture.home.file("report-state.json")).unwrap(),
        b"{ not json"
    );
}

/// A tick keeps the state lock while it collects the results. The manual check needs only
/// the claim lock, so it ends at once.
#[tokio::test]
async fn a_manual_check_does_not_wait_for_the_state_lock_of_a_tick() {
    let fixture = scheduled_fixture(None, unchanged, grown_checkpoint).await;
    fixture
        .home
        .write(
            "report-state.json",
            br#"{"vpn_up":true,"last_success":1000}"#,
        )
        .unwrap();
    let held = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(fixture.home.file("report-schedule.lock"))
        .unwrap();
    held.try_lock().unwrap();
    let started = std::time::Instant::now();
    let executable = std::env::current_exe().unwrap();
    let outcome = check_run(&fixture.home, false, &executable, false)
        .await
        .unwrap();
    assert!(outcome.delivered());
    assert!(started.elapsed() < std::time::Duration::from_secs(20));
}

/// The gateway refused the nonce before it looked at a result: that is no verdict. A manual
/// check fails, and the job keeps what it owes and asks again.
#[tokio::test]
async fn a_nonce_refusal_is_no_verdict_for_the_check_or_the_job() {
    let reply = r#"{"status":"denied","reasons":["expired nonce"]}"#;
    let fixture = scheduled_fixture(Some(reply), unchanged, grown_checkpoint).await;
    let executable = std::env::current_exe().unwrap();
    let error = check_run(&fixture.home, false, &executable, false)
        .await
        .err()
        .expect("a refused nonce is an error");
    assert!(
        format!("{error:#}").contains("refused the nonce"),
        "{error:#}"
    );

    let (_probe, address) = open_probe();
    for round in 1..=2 {
        let error = tick_once(&fixture, &address).await.unwrap_err();
        assert!(
            format!("{error:#}").contains("refused the nonce"),
            "{error:#}"
        );
        let state = schedule_state(&fixture);
        assert_eq!(state["last_success"], Value::Null, "round {round}");
        assert_eq!(state["last_attempt"], Value::Null, "round {round}");
        assert_eq!(state["last_compliance"], Value::Null, "round {round}");
        // The job asks again at its next wake, with a new nonce.
        assert_eq!(claim_posts(&fixture), 1 + round, "round {round}");
    }
}

#[tokio::test]
async fn a_denied_scheduled_claim_counts_as_delivered_and_tells_the_owner() {
    let reply = r#"{"status":"denied","reasons":["firewall must be on"]}"#;
    let fixture = scheduled_fixture(Some(reply), unchanged, grown_checkpoint).await;
    let (_probe, address) = open_probe();
    tick_once(&fixture, &address).await.unwrap();
    assert_eq!(claim_posts(&fixture), 1);
    assert!(schedule_state(&fixture)["last_success"].is_number());
    assert_eq!(earlier_pair(&fixture), EARLIER_PAIR);
    let log = job_log_text(&fixture);
    assert!(
        log.contains("denied") && log.contains("firewall must be on"),
        "{log}"
    );
}

/// What the background indicator says about the device of `fixture`, with its job registered and
/// woken now. The gateway's answers are read from the home, as the job and the tray read them.
fn background_state(fixture: &ClaimFixture) -> background::State {
    std::fs::write(fixture.home.file(schedule::APPLIED), b"{}").unwrap();
    schedule::touch_wake(&fixture.home, &fixture.home);
    background::background(
        &fixture.home.0,
        time::OffsetDateTime::now_utc().unix_timestamp(),
    )
    .state
}

#[tokio::test]
async fn the_gateways_denial_of_a_job_claim_blocks_until_an_accepted_answer() {
    let denied = r#"{"status":"denied","reasons":["firewall must be on"]}"#;
    let (_probe, address) = open_probe();
    let schedule = vpn_table("127.0.0.1:9");
    let fixture = claim_fixture_replying(
        Some(denied),
        unchanged,
        grown_checkpoint,
        valid_pair,
        Some(AGREED),
        Some(&schedule),
    )
    .await;
    tick_once(&fixture, &address).await.unwrap();
    assert!(last_claim_denied(&fixture.home));
    assert_eq!(background_state(&fixture), background::State::Blocked);
    // The next claim the gateway accepts clears it: the same log, read the same way.
    let accepted = claim_fixture_replying(
        None,
        unchanged,
        grown_checkpoint,
        valid_pair,
        Some(AGREED),
        Some(&schedule),
    )
    .await;
    tick_once(&accepted, &address).await.unwrap();
    assert!(!last_claim_denied(&accepted.home));
    assert_eq!(background_state(&accepted), background::State::Ok);
}

#[tokio::test]
async fn the_gateways_denial_of_a_manual_check_blocks_the_same_way() {
    let denied = json!({"status":"denied","reasons":["password too short"]}).to_string();
    let executable = std::env::current_exe().unwrap();
    let schedule = vpn_table("127.0.0.1:9");
    let fixture = claim_fixture_replying(
        Some(&denied),
        |signed| signed.to_string(),
        grown_checkpoint,
        valid_pair,
        Some(AGREED),
        Some(&schedule),
    )
    .await;
    check_run(&fixture.home, false, &executable, false)
        .await
        .unwrap();
    assert_eq!(background_state(&fixture), background::State::Blocked);
    // A manual check the gateway accepts: not blocked any more, without the job running.
    let accepted = claim_fixture_replying(
        None,
        |signed| signed.to_string(),
        grown_checkpoint,
        valid_pair,
        Some(AGREED),
        Some(&schedule),
    )
    .await;
    check_run(&accepted.home, false, &executable, false)
        .await
        .unwrap();
    assert_eq!(background_state(&accepted), background::State::Ok);
}

#[tokio::test]
async fn a_scheduled_claim_under_a_changed_manifest_tells_the_owner_to_accept() {
    let fixture = scheduled_fixture(None, with_password_rule, grown_checkpoint).await;
    let (_probe, address) = open_probe();
    tick_once(&fixture, &address).await.unwrap();
    assert_eq!(claim_posts(&fixture), 1);
    let log = job_log_text(&fixture);
    assert!(
        log.contains("The manifest changed") && log.contains("accept"),
        "{log}"
    );
}

#[tokio::test]
async fn a_scheduled_log_alarm_is_noted_and_installs_nothing() {
    let fixture = scheduled_fixture(None, unchanged, |_, _, _, _| None).await;
    let (_probe, address) = open_probe();
    tick_once(&fixture, &address).await.unwrap();
    assert_eq!(earlier_pair(&fixture), EARLIER_PAIR);
    let state = schedule_state(&fixture);
    assert!(state["last_success"].is_null());
    assert!(
        state["last_attempt"].is_number(),
        "the gateway answered, so the next attempt waits for the interval"
    );
    assert_eq!(state["reconnect_pending"], false);
    let log = job_log_text(&fixture);
    assert!(log.contains("TRANSPARENCY LOG ALARM"), "{log}");
    tick_once(&fixture, &address).await.unwrap();
    assert_eq!(
        job_log_text(&fixture)
            .matches("TRANSPARENCY LOG ALARM")
            .count(),
        1
    );
}

#[tokio::test]
async fn a_scheduled_run_that_cannot_reach_the_gateway_keeps_the_trigger_and_logs_the_error() {
    let (_probe, address) = open_probe();
    let fixture = claim_fixture_replying(
        None,
        unchanged,
        grown_checkpoint,
        valid_pair,
        Some(AGREED),
        Some(&vpn_table(&address)),
    )
    .await;
    let (_socket, refused) = refused_probe();
    let mut enrolment: Enrolment = fixture.home.enrolment().unwrap();
    enrolment.gateway = format!("http://{refused}");
    fixture
        .home
        .write("enrolment.json", &serde_json::to_vec(&enrolment).unwrap())
        .unwrap();
    let error = schedule::run(
        &fixture.home,
        schedule::Command::Run {
            system: false,
            user_home: None,
        },
        &std::env::current_exe().unwrap(),
    )
    .await
    .unwrap_err();
    assert!(format!("{error:#}").contains("/v1/manifest"), "{error:#}");
    let state = schedule_state(&fixture);
    assert!(state["last_success"].is_null());
    assert_eq!(state["reconnect_pending"], true);
    assert!(job_log_text(&fixture).contains("error:"));
}

#[tokio::test]
async fn check_sends_the_signed_manifest_and_names_accept_when_the_gateway_enforces_another() {
    let (code, _, _, _, claim) =
        check_under(with_password_rule, grown_checkpoint, valid_pair, None).await;
    assert_eq!(code.unwrap(), ExitCode::SUCCESS);
    let claim: Value = serde_json::from_str(&claim).unwrap();
    let signed = claim["manifest_toml"].as_str().expect("manifest_toml sent");
    let jws = verify_claim(claim["jws"].as_str().unwrap()).unwrap();
    assert_eq!(&jws.claim().manifest, &ManifestHash::of(signed.as_bytes()));
    assert!(!signed.contains("password_min_length"));
    assert!(!jws.claim().results.contains_key("password_min_length"));

    let (code, _, _, _, claim) = check_under(
        |signed| signed.to_string(),
        grown_checkpoint,
        valid_pair,
        None,
    )
    .await;
    assert_eq!(code.unwrap(), ExitCode::SUCCESS);
    assert!(
        serde_json::from_str::<Value>(&claim).unwrap()["manifest_toml"].is_null(),
        "an unchanged manifest is not sent"
    );
}

/// A gateway that refuses status for this device must not end `check` with a bare HTTP 403
/// when the manifest changed: the owner learns to run accept.
#[tokio::test]
async fn check_names_accept_instead_of_an_http_error_when_the_manifest_changed() {
    let company = Company::new();
    let witness = Witness::new();
    let toml = witnessed_manifest(&witness);
    let published = Company::published(&with_password_rule(&toml), &company.key);
    let log = company.log.vkey();
    let mut checkpoint = Note::parse(&company.empty_checkpoint()).unwrap();
    witness.cosign(
        &mut checkpoint,
        u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap(),
    );
    let checkpoint = checkpoint.to_string();
    let gateway = FakeGateway::start(move |line, _| match line {
        "GET /v1/manifest" => (200, published.clone()),
        "GET /v1/log/key" => (200, log.clone()),
        "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
        "POST /v1/nonce" => (200, json!({"nonce":"n"}).to_string()),
        "POST /v1/log/mine" | "POST /v1/device/status" => {
            (403, json!({"status":"denied"}).to_string())
        }
        _ => not_found(),
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let home = enrolled_home_with(dir.path(), &gateway.url, &company, &toml);
    assert_eq!(
        check(&home, true, &std::env::current_exe().unwrap())
            .await
            .unwrap(),
        ExitCode::FAILURE
    );
    assert_eq!(
        gateway.posts(),
        [
            "POST /v1/nonce",
            "POST /v1/log/mine",
            "POST /v1/nonce",
            "POST /v1/device/status"
        ]
    );
    let enforced = ManifestHash::of(with_password_rule(&toml).as_bytes());
    let notice = manifest_change_notice(&enforced, "open-pact-client");
    assert!(notice.contains(enforced.as_str()), "{notice}");
    assert!(notice.contains("Run `open-pact-client accept`"), "{notice}");
}

/// F2: the gateway committed an acceptance whose response was lost, so this device still holds
/// the manifest it signed before. `check` names `accept` and returns the notice exit code, not
/// the log alarm, and sends no claim.
#[tokio::test]
async fn check_names_accept_when_the_gateway_already_moved_the_device() {
    let company = Company::new();
    let witness = Witness::new();
    let old = witnessed_manifest(&witness);
    let new_toml = with_password_rule(&old);
    let new_hash = ManifestHash::of(new_toml.as_bytes());
    let dir = tempfile::tempdir().unwrap();
    let home = enrolled_home_with(dir.path(), "", &company, &old);
    let mut enrolment = home.enrolment().unwrap();
    let mine = commitment(&enrolment).unwrap();
    let entries = vec![
        Entry {
            index: 0,
            kind: EntryKind::ManifestPublished,
            data: json!({"manifest": new_hash}),
        },
        Entry {
            index: 1,
            kind: EntryKind::DeviceEnrolled,
            data: json!({"commitment": mine}),
        },
        Entry {
            index: 2,
            kind: EntryKind::ManifestAccepted,
            data: json!({"commitment": mine, "manifest": new_hash}),
        },
    ];
    let leaves: Vec<_> = entries.iter().map(Entry::leaf_hash).collect();
    let mut note = company.sign(&checkpoint_of(company.log.origin(), &entries, 3));
    witness.cosign(
        &mut note,
        u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap(),
    );
    let checkpoint = note.to_string();
    let response = serde_json::to_string(&MyEntries {
        checkpoint: checkpoint.clone(),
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
    })
    .unwrap();
    let published = Company::published(&new_toml, &company.key);
    let log = company.log.vkey();
    let gateway = FakeGateway::start(move |line, _| match line {
        "GET /v1/manifest" => (200, published.clone()),
        "GET /v1/log/key" => (200, log.clone()),
        "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
        "POST /v1/nonce" => (200, json!({"nonce":"lost-response"}).to_string()),
        "POST /v1/log/mine" => (200, response.clone()),
        _ => not_found(),
    })
    .await;
    enrolment.gateway = gateway.url.clone();
    home.write(
        "enrolment.json",
        &serde_json::to_vec_pretty(&enrolment).unwrap(),
    )
    .unwrap();

    assert_eq!(
        check(&home, true, &std::env::current_exe().unwrap())
            .await
            .unwrap(),
        ExitCode::FAILURE
    );
    assert_eq!(
        gateway.posts(),
        ["POST /v1/nonce", "POST /v1/log/mine"],
        "no claim is sent under the manifest the gateway no longer enforces"
    );
    assert_eq!(home.enrolment().unwrap().manifest, enrolment.manifest);
    assert_eq!(
        std::fs::read_to_string(home.file("manifest.toml")).unwrap(),
        old
    );
}

/// The gateway enforces a manifest this device has not signed, and the log holds no acceptance
/// of it for this device. No owner accepted it, so `check` raises the log alarm, not the notice
/// to run `accept`, and sends no claim.
#[tokio::test]
async fn check_alarms_when_the_enforced_manifest_has_no_acceptance_for_this_device() {
    let company = Company::new();
    let witness = Witness::new();
    let old = witnessed_manifest(&witness);
    let new_toml = with_password_rule(&old);
    let new_hash = ManifestHash::of(new_toml.as_bytes());
    let dir = tempfile::tempdir().unwrap();
    let home = enrolled_home_with(dir.path(), "", &company, &old);
    let mut enrolment = home.enrolment().unwrap();
    let mine = commitment(&enrolment).unwrap();
    let entries = vec![
        Entry {
            index: 0,
            kind: EntryKind::ManifestPublished,
            data: json!({"manifest": new_hash}),
        },
        Entry {
            index: 1,
            kind: EntryKind::DeviceEnrolled,
            data: json!({"commitment": mine}),
        },
    ];
    let leaves: Vec<_> = entries.iter().map(Entry::leaf_hash).collect();
    let mut note = company.sign(&checkpoint_of(company.log.origin(), &entries, 2));
    witness.cosign(
        &mut note,
        u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap(),
    );
    let checkpoint = note.to_string();
    let response = serde_json::to_string(&MyEntries {
        checkpoint: checkpoint.clone(),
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
    })
    .unwrap();
    let published = Company::published(&new_toml, &company.key);
    let log = company.log.vkey();
    let gateway = FakeGateway::start(move |line, _| match line {
        "GET /v1/manifest" => (200, published.clone()),
        "GET /v1/log/key" => (200, log.clone()),
        "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
        "POST /v1/nonce" => (200, json!({"nonce":"no-acceptance"}).to_string()),
        "POST /v1/log/mine" => (200, response.clone()),
        _ => not_found(),
    })
    .await;
    enrolment.gateway = gateway.url.clone();
    home.write(
        "enrolment.json",
        &serde_json::to_vec_pretty(&enrolment).unwrap(),
    )
    .unwrap();

    assert_eq!(
        check(&home, true, &std::env::current_exe().unwrap())
            .await
            .unwrap(),
        ExitCode::from(2)
    );
    assert_eq!(
        gateway.posts(),
        ["POST /v1/nonce", "POST /v1/log/mine"],
        "no claim is sent under a manifest no owner accepted"
    );
    assert_eq!(home.enrolment().unwrap().manifest, enrolment.manifest);
    assert_eq!(
        std::fs::read_to_string(home.file("manifest.toml")).unwrap(),
        old
    );
}

/// F2: an acceptance stopped after it wrote manifest.toml and before it wrote enrolment.json.
/// `check` names `accept` as the way to finish it.
#[tokio::test]
async fn check_names_accept_when_manifest_toml_and_enrolment_disagree() {
    let company = Company::new();
    let witness = Witness::new();
    let old = witnessed_manifest(&witness);
    let new_toml = with_password_rule(&old);
    let dir = tempfile::tempdir().unwrap();
    let home = enrolled_home_with(dir.path(), "http://127.0.0.1:9", &company, &old);
    home.write("manifest.toml", new_toml.as_bytes()).unwrap();

    let error = format!(
        "{:#}",
        check(&home, true, &std::env::current_exe().unwrap())
            .await
            .unwrap_err()
    );
    assert!(
        error.contains("disagree") && error.contains("accept` to finish it"),
        "{error}"
    );
    assert!(error.contains("open-pact-client"), "{error}");
}

/// The scheduled run hands the warnings of its accepted answer to the notice. The tests of the
/// answer and of the notice alone do not see a run that drops them.
#[tokio::test]
async fn the_scheduled_run_gives_the_warning_of_its_answer_to_the_notice() {
    let warning = "client_version = 0.10.2, 0.11.0 or newer required, access ends in 2d 5h";
    let fixture = claim_fixture_slow(
        None,
        |signed| signed.to_string(),
        grown_checkpoint,
        valid_pair,
        None,
        None,
        (Duration::ZERO, json!([warning])),
    )
    .await;
    crate::notify::take_shown();
    tick_under(&fixture, &always_every_55_minutes())
        .await
        .unwrap();
    let shown = crate::notify::take_shown();
    assert_eq!(
        shown.len(),
        1,
        "the notice of the answer is shown once: {shown:?}"
    );
    assert!(
        shown[0].contains("2 days 5 hours") || shown[0].contains("2 dny 5 hodin"),
        "{shown:?}"
    );
}

/// The warnings of an accepted answer reach the caller when the answer is verified, also when the
/// certificate step that follows fails, and the claim log is not read for them.
#[tokio::test]
async fn the_answer_reaches_the_caller_before_a_certificate_failure() {
    let warning = "client_version = 0.10.2, 0.11.0 or newer required, access ends in 5d";
    let fixture = claim_fixture_slow(
        None,
        |signed| signed.to_string(),
        grown_checkpoint,
        |vpn| VpnPair {
            cert: Some("FICTIONAL NOT A CERTIFICATE".into()),
            ..valid_pair(vpn)
        },
        None,
        None,
        (Duration::ZERO, json!([warning])),
    )
    .await;
    let prepared = claim::prepare(&fixture.home, false, false, device_config::Surface::Job)
        .await
        .unwrap();
    let mut heard = None;
    let result = prepared
        .send(
            &fixture.home,
            || std::future::ready(true),
            |warnings, reasons| heard = Some((warnings.to_vec(), reasons.to_vec())),
        )
        .await;
    assert!(result.is_err(), "the unusable certificate fails the send");
    assert_eq!(heard, Some((vec![warning.to_owned()], Vec::new())));
    let finding = notify::find(&[warning.to_owned()], &[]).unwrap();
    assert_eq!(finding.left.as_deref(), Some("5d"));
}

#[cfg(any(unix, windows))]
#[tokio::test]
async fn invalid_device_config_still_sends_all_manifest_controls() {
    use base64::Engine;
    let (code, _, after, _) =
        check_with_response_checkpoint(grown_checkpoint, valid_pair, Some("{not json")).await;
    assert_eq!(code.unwrap(), ExitCode::SUCCESS);
    let record: locallog::Record = serde_json::from_slice(&after["claims.jsonl"]).unwrap();
    let sent: Value = serde_json::from_slice(&record.sent().unwrap()).unwrap();
    let payload = sent["jws"].as_str().unwrap().split('.').nth(1).unwrap();
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .unwrap();
    let claim: Value = serde_json::from_slice(&bytes).unwrap();
    let manifest = Manifest::parse(&after["manifest.toml"]).unwrap();
    assert_eq!(
        claim["results"].as_object().unwrap().len(),
        manifest.body().controls.len()
    );
    assert!(!String::from_utf8(bytes).unwrap().contains("not a list"));
}

#[tokio::test]
async fn a_scheduled_run_follows_the_signed_manifest_while_an_accept_is_pending() {
    let (_probe, open) = open_probe();
    let (_closed, refused) = refused_probe();
    let refused_table = vpn_table(&refused);
    let fixture = claim_fixture_replying(
        None,
        |signed| with_schedule(&with_password_rule(signed), &refused_table),
        grown_checkpoint,
        valid_pair,
        Some(AGREED),
        Some(&vpn_table(&open)),
    )
    .await;
    let stored = std::fs::read(fixture.home.file("manifest.toml")).unwrap();
    schedule::run(
        &fixture.home,
        schedule::Command::Run {
            system: false,
            user_home: None,
        },
        &std::env::current_exe().unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        claim_posts(&fixture),
        1,
        "the probe of the signed manifest answers, the probe of the pending one does not"
    );
    let log = job_log_text(&fixture);
    assert!(
        log.contains("The manifest changed") && log.contains("accept"),
        "{log}"
    );
    assert_eq!(
        std::fs::read(fixture.home.file("manifest.toml")).unwrap(),
        stored,
        "only accept replaces the signed manifest"
    );
}

#[tokio::test]
async fn a_scheduled_tick_under_always_sends_without_a_probe() {
    let fixture = scheduled_fixture(None, unchanged, grown_checkpoint).await;
    tick_under(&fixture, &always_every_55_minutes())
        .await
        .unwrap();
    assert_eq!(claim_posts(&fixture), 1);
    assert!(schedule_state(&fixture)["last_success"].is_number());
    tick_under(&fixture, &always_every_55_minutes())
        .await
        .unwrap();
    assert_eq!(claim_posts(&fixture), 1, "the interval has not passed");
}

#[tokio::test]
async fn the_job_reads_always_from_the_signed_manifest() {
    let fixture = claim_fixture_replying(
        None,
        unchanged,
        grown_checkpoint,
        valid_pair,
        Some(AGREED),
        Some("[schedule]\nmode = \"always\"\ninterval = \"1h\""),
    )
    .await;
    schedule::run(
        &fixture.home,
        schedule::Command::Run {
            system: false,
            user_home: None,
        },
        &std::env::current_exe().unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(claim_posts(&fixture), 1);
}

/// A saved pending or revoked status does not hide the claim. `check` asks the gateway again,
/// and the dry run cannot, so it prints the claim and the saved status.
#[tokio::test]
async fn check_dry_run_prints_the_claim_when_the_saved_status_is_pending_or_revoked() {
    for (state, status) in [
        (DeviceStatus::Pending, "pending"),
        (DeviceStatus::Revoked, "revoked"),
    ] {
        let company = Company::new();
        let witness = Witness::new();
        let toml = witnessed_manifest(&witness);
        let published = Company::published(&toml, &company.key);
        let log = company.log.vkey();
        let checkpoint = cosigned_empty_checkpoint(&company, &witness);
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => (200, published.clone()),
            "GET /v1/log/key" => (200, log.clone()),
            "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
            _ => not_found(),
        })
        .await;
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), &gateway.url, &company, &toml);
        let mut enrolment = home.enrolment().unwrap();
        enrolment.last_status = Some(state);
        home.write("enrolment.json", &serde_json::to_vec(&enrolment).unwrap())
            .unwrap();
        let before = snapshot(dir.path());

        let claim::Preview::Request {
            request,
            last_status,
        } = check_preview(&home, true).await.unwrap()
        else {
            panic!("{status}: the dry run printed no claim");
        };
        assert_eq!(last_status, Some(status));
        assert!(
            request["claim"].is_object(),
            "{status}: the claim is printed"
        );
        assert_eq!(
            gateway.posts(),
            Vec::<String>::new(),
            "{status}: no signed request"
        );
        assert!(
            gateway
                .requests()
                .iter()
                .all(|request| request.starts_with("GET ")),
            "{status}: only GET requests: {:?}",
            gateway.requests()
        );
        assert_eq!(snapshot(dir.path()), before, "{status}: no file written");
        assert_eq!(
            check_dry_run(&home, true).await.unwrap(),
            ExitCode::SUCCESS,
            "{status}"
        );
    }
}

#[tokio::test]
async fn check_dry_run_reports_a_log_alarm_like_check() {
    let company = Company::new();
    let attacker = dev_key::generate();
    let log = company.log.vkey();
    let gateway = FakeGateway::start(move |line, _| match line {
        "GET /v1/manifest" => (200, Company::published(DEMO_MANIFEST, &attacker)),
        "GET /v1/log/key" => (200, format!("{log}\n")),
        _ => not_found(),
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let home = enrolled_home(dir.path(), &gateway.url, &company);
    let before = snapshot(dir.path());
    let preview = check_preview(&home, false).await.unwrap();
    let claim::Preview::NotSent(claim::Outcome::Alarm(_)) = preview else {
        panic!("a changed company key must stop the dry run");
    };
    assert_eq!(gateway.posts(), Vec::<String>::new());
    let after = snapshot(dir.path());
    assert_eq!(after, before);
    assert_eq!(
        check_dry_run(&home, false).await.unwrap(),
        ExitCode::from(2)
    );
}

#[tokio::test]
async fn text_output_goes_to_the_notes_while_json_is_on() {
    let (capture, json) = json_capture();
    json_out::scope(json, async {
        println!("first");
        print!("par");
        println!("tial");
        assert_eq!(json_out::last_note().as_deref(), Some("partial"));
    })
    .await;
    assert_eq!(
        capture.text(),
        "",
        "text output never reaches the JSON stream"
    );
}

#[tokio::test]
async fn check_json_prints_the_accepted_claim() {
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

    let code = check_json(
        &fixture.home,
        false,
        &std::env::current_exe().unwrap(),
        json,
    )
    .await;

    assert_eq!(code, ExitCode::SUCCESS);
    let report: Value = serde_json::from_str(&capture.text()).expect("one JSON document");
    assert_eq!(report["accepted"], true);
    assert!(report["sent_at"].as_str().unwrap().ends_with('Z'));
    assert_eq!(report["warnings"], json!([]));
    assert_eq!(report["reasons"], json!([]));
    let controls = report["controls"].as_array().unwrap();
    assert_eq!(controls.len(), 1);
    assert_eq!(controls[0]["id"], "os_supported");
    assert!(controls[0]["ok"].is_boolean());
    assert!(controls[0].get("value").is_some());
    // The causes are the reading of the host that runs the test: Debian names a distribution that the
    // client does not check. The key is missing when there is none (json_out has that test with a
    // fixed input), and a list of facts otherwise.
    if let Some(causes) = controls[0].get("causes") {
        assert!(causes.as_array().is_some_and(|list| !list.is_empty()));
    }
    assert!(
        fixture
            .gateway
            .posts()
            .contains(&"POST /v1/claim".to_string())
    );
}

#[tokio::test]
async fn check_json_prints_the_reasons_of_a_denied_claim() {
    let denied = json!({"status":"denied","reasons":["password too short"]}).to_string();
    let fixture = claim_fixture_replying(
        Some(&denied),
        |signed| signed.to_string(),
        grown_checkpoint,
        valid_pair,
        None,
        None,
    )
    .await;
    let (capture, json) = json_capture();

    let code = check_json(
        &fixture.home,
        false,
        &std::env::current_exe().unwrap(),
        json,
    )
    .await;

    assert_eq!(code, ExitCode::FAILURE);
    let report: Value = serde_json::from_str(&capture.text()).unwrap();
    assert_eq!(report["accepted"], false);
    assert_eq!(report["reasons"], json!(["password too short"]));
    assert_eq!(report["warnings"], json!([]));
}

#[tokio::test]
async fn check_json_reports_a_failure_as_an_error_document() {
    let dir = tempfile::tempdir().unwrap();
    let (capture, json) = json_capture();

    let code = check_json(
        &Home(dir.path().to_path_buf()),
        false,
        &std::env::current_exe().unwrap(),
        json,
    )
    .await;

    assert_eq!(code, ExitCode::FAILURE);
    let report: Value = serde_json::from_str(&capture.text()).unwrap();
    assert!(
        report["error"]
            .as_str()
            .is_some_and(|text| !text.is_empty()),
        "{report}"
    );
    assert_eq!(report.as_object().unwrap().len(), 1);
}
