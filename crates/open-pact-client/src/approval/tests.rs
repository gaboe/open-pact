use super::*;
use crate::accept::accept;
use crate::device_config::DeviceConfig;
use crate::fake_gateway::{
    Company, FakeGateway, Reply, Witness, checkpoint_of, not_found, serve_log,
};
use crate::gateway::http_client;
use crate::home_lock;
use crate::join::setup::PRETEND_JOB_ON;
use crate::join::setup::setup_device;
use crate::json_out;
use crate::test_support::{
    approval_fixture, enrolled_home_with, listing, my_entries_response, put_gateway_in_enrolment,
    save_approval, with_password_rule, witnessed_manifest,
};
use crate::{ApprovalNeeded, PlanChanged};
use open_pact_core::{Entry, Pseudonym, PublicKey, dev_key};
use serde_json::json;

#[test]
fn approval_interruption_uses_the_interrupt_exit_status() {
    assert_eq!(
        approval_exit(ApprovalWait::Interrupted, "open-pact-client", false),
        ExitCode::from(130)
    );
}

#[test]
fn approval_interruption_names_step_four_and_its_continuation() {
    assert_eq!(
        stopped_message(4, "open-pact-client join"),
        "Stopped at [4/6]. Continue with: open-pact-client join"
    );
}

#[test]
fn step_four_intro_distinguishes_approved_resume_from_pending_approval() {
    let approved = step_four_intro(Some(ApprovalProgress::Approved), "CODE");
    assert!(approved.contains("This device is already approved."));
    assert!(!approved.contains("Read this code to IT"));
    assert!(!approved.contains("Keep this window open"));

    let pending = step_four_intro(Some(ApprovalProgress::Pending), "CODE");
    assert!(pending.contains("CODE"));
    assert!(pending.contains("Read this code to IT. IT approves the device with it."));
}

#[test]
fn a_stored_manifest_that_disagrees_with_the_enrolment_stops_a_waiting_join() {
    let company = Company::new();
    let witness = Witness::new();
    let toml = witnessed_manifest(&witness);
    let dir = tempfile::tempdir().unwrap();
    let home = enrolled_home_with(dir.path(), "", &company, &toml);
    let waited = home.enrolment().unwrap();
    require_same_registration(&home, &waited).unwrap();
    // An `accept` stopped after it wrote manifest.toml and before it wrote enrolment.json.
    home.write("manifest.toml", with_password_rule(&toml).as_bytes())
        .unwrap();
    let error = require_same_registration(&home, &waited).unwrap_err();
    assert!(format!("{error:#}").contains("disagree"), "{error:#}");
}

/// The state that a `check` saved while a poll was on the network: a newer checkpoint, and
/// the status Approved.
fn save_newer_state(home: &Home, checkpoint: &str) {
    let lock = home_lock::exclusive(&home.0).expect("the poll holds no home lock");
    home.write(LOG_CHECKPOINT, checkpoint.as_bytes()).unwrap();
    let mut enrolment = home.enrolment().unwrap();
    enrolment.last_status = Some(DeviceStatus::Approved);
    home.write(
        "enrolment.json",
        &serde_json::to_vec_pretty(&enrolment).unwrap(),
    )
    .unwrap();
    drop(lock);
}

/// Polls once while `save_newer_state` runs on the network wait of the first status answer.
/// The first poll learns `first`; every later poll learns that the device is approved, with
/// the checkpoint `approved`. Gives the result, the gateway and the home.
async fn poll_that_meets_newer_state(
    first_status: &'static str,
    first_checkpoint: impl FnOnce(&Company, &Witness, &[Entry]) -> Option<String>,
) -> (
    std::result::Result<ApprovalProgress, WaitError>,
    FakeGateway,
    Home,
    (String, String),
    tempfile::TempDir,
) {
    let company = Company::new();
    let witness = Witness::new();
    let toml = witnessed_manifest(&witness);
    let dir = tempfile::tempdir().unwrap();
    let home = enrolled_home_with(dir.path(), "", &company, &toml);
    let (manifest, mut enrolment, entries, _, approved) =
        approval_fixture(&home, &company, &witness);
    let first = first_checkpoint(&company, &witness, &entries).unwrap_or_else(|| approved.clone());
    let log_key = company.log.vkey();
    let (later, first_mine) = (
        my_entries_response(&approved, &entries, 3),
        my_entries_response(&first, &entries, 3),
    );
    let gateway = FakeGateway::start_with({
        let approved = approved.clone();
        move |line, nth| match line {
            "GET /v1/log/key" => Reply::new(200, format!("{log_key}\n")),
            "GET /v1/log/checkpoint" => Reply::new(200, approved.clone()),
            "POST /v1/nonce" => Reply::new(200, json!({"nonce":format!("poll-{nth}")}).to_string()),
            // The first answer comes late: the poll is on the network meanwhile.
            "POST /v1/device/status" if nth == 0 => {
                Reply::new(200, json!({"state": first_status}).to_string())
                    .delayed(Duration::from_millis(700))
            }
            "POST /v1/device/status" => Reply::new(200, json!({"state":"approved"}).to_string()),
            "POST /v1/log/mine" if nth == 0 => Reply::new(200, first_mine.clone()),
            "POST /v1/log/mine" => Reply::new(200, later.clone()),
            _ => {
                let (status, body) = serve_log(&entries, line).unwrap_or_else(not_found);
                Reply::new(status, body)
            }
        }
    })
    .await;
    put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);
    home_lock::set_wait_for_tests(Duration::from_secs(10));
    let http = http_client().unwrap();
    let lease = home_lock::Lease::new(&home.0, home_lock::writer(&home.0).await.unwrap());
    let polled = Home(home.0.clone());
    let poll = home_lock::scoped(lease, poll_approval(&http, &polled, &enrolment, &manifest));
    tokio::pin!(poll);
    let check = async {
        while !gateway
            .requests()
            .iter()
            .any(|line| line == "POST /v1/device/status")
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // The poll is on the network. A check saves newer state, as it would between two polls.
        save_newer_state(&home, &approved);
    };
    let ended = tokio::select! {
        ended = &mut poll => panic!("the poll ended before the check saved: {ended:?}"),
        () = check => poll.await,
    };
    (ended, gateway, home, (approved, first), dir)
}

fn status_polls(gateway: &FakeGateway) -> usize {
    gateway
        .requests()
        .iter()
        .filter(|line| *line == "POST /v1/device/status")
        .count()
}

#[tokio::test]
async fn a_poll_that_met_a_newer_status_drops_its_pending_and_polls_again() {
    let (ended, gateway, home, _, _dir) =
        poll_that_meets_newer_state("pending", |_, _, _| None).await;
    // The first poll learned Pending. A check had saved Approved meanwhile: Pending is not
    // written over it, and the poll runs again and ends with the newer state.
    assert!(matches!(ended, Ok(ApprovalProgress::Approved)), "{ended:?}");
    assert_eq!(status_polls(&gateway), 2);
    assert_eq!(
        home.enrolment().unwrap().last_status,
        Some(DeviceStatus::Approved)
    );
}

#[tokio::test]
async fn a_poll_that_met_a_newer_checkpoint_drops_its_older_one_and_polls_again() {
    // The first poll is approved with a checkpoint that is older than the one a check saved
    // meanwhile (the same log, an earlier witness time).
    let (ended, gateway, home, (approved, older), _dir) =
        poll_that_meets_newer_state("approved", |company, witness, entries| {
            let mut older = company.sign(&checkpoint_of(company.log.origin(), entries, 3));
            let now = u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap();
            witness.cosign(&mut older, now - 60);
            Some(older.to_string())
        })
        .await;
    assert_ne!(older, approved, "the first poll holds another checkpoint");
    assert!(matches!(ended, Ok(ApprovalProgress::Approved)), "{ended:?}");
    assert_eq!(status_polls(&gateway), 2, "the first result was dropped");
    assert_eq!(
        home.read_text(LOG_CHECKPOINT).unwrap().as_deref(),
        Some(approved.as_str()),
        "the newer checkpoint is not replaced by an older one"
    );
}

#[tokio::test]
async fn a_poll_that_meets_newer_state_every_time_stops_after_five_polls_again() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let company = Company::new();
    let witness = Witness::new();
    let toml = witnessed_manifest(&witness);
    let dir = tempfile::tempdir().unwrap();
    let home = enrolled_home_with(dir.path(), "", &company, &toml);
    let (manifest, mut enrolment, _, _, _) = approval_fixture(&home, &company, &witness);
    let other_command = std::sync::Arc::new(AtomicBool::new(true));
    let answers = std::sync::Arc::new(AtomicUsize::new(0));
    let gateway = FakeGateway::start_with({
        let home = Home(home.0.clone());
        let (other_command, answers) = (other_command.clone(), answers.clone());
        move |line, nth| match line {
            "POST /v1/nonce" => crate::fake_gateway::Reply::new(
                200,
                json!({"nonce":format!("n-{nth}")}).to_string(),
            ),
            "POST /v1/device/status" => {
                // Another command saves a different status during every poll.
                if other_command.load(Ordering::SeqCst) {
                    let status = if answers.fetch_add(1, Ordering::SeqCst) % 2 == 0 {
                        DeviceStatus::Approved
                    } else {
                        DeviceStatus::Revoked
                    };
                    let mut enrolment = home.enrolment().unwrap();
                    enrolment.last_status = Some(status);
                    home.write(
                        "enrolment.json",
                        &serde_json::to_vec_pretty(&enrolment).unwrap(),
                    )
                    .unwrap();
                }
                crate::fake_gateway::Reply::new(200, json!({"state":"pending"}).to_string())
            }
            _ => crate::fake_gateway::Reply::new(404, "{}"),
        }
    })
    .await;
    put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);
    home_lock::set_wait_for_tests(Duration::from_secs(10));
    let http = http_client().unwrap();
    let lease = home_lock::Lease::new(&home.0, home_lock::writer(&home.0).await.unwrap());
    let polled = Home(home.0.clone());
    let ended =
        home_lock::scoped(lease, poll_approval(&http, &polled, &enrolment, &manifest)).await;
    let Err(WaitError::Fatal(error)) = ended else {
        panic!("the poll must stop with an error: {ended:?}");
    };
    assert!(format!("{error:#}").contains("Run join again"), "{error:#}");
    assert_eq!(status_polls(&gateway), 1 + MAX_IMMEDIATE_REPOLLS);
    // The home is as the other command left it, and a new join polls from it.
    other_command.store(false, Ordering::SeqCst);
    let lease = home_lock::Lease::new(&home.0, home_lock::writer(&home.0).await.unwrap());
    let resumed =
        home_lock::scoped(lease, poll_approval(&http, &polled, &enrolment, &manifest)).await;
    assert!(
        matches!(resumed, Ok(ApprovalProgress::Pending)),
        "{resumed:?}"
    );
    assert_eq!(
        home.enrolment().unwrap().last_status,
        Some(DeviceStatus::Pending)
    );
}

/// A first poll that ends for good (a reply that is no answer, or an alarm of the log)
/// ends the join at once, after a new enrolment as after a resume: no waiting status reaches an app before the error.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_first_poll_that_ends_for_good_shows_no_waiting_status() {
    for alarm in [false, true] {
        let company = Company::new();
        let witness = Witness::new();
        let toml = witnessed_manifest(&witness);
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), "", &company, &toml);
        let (manifest, mut enrolment, entries, _, approved_checkpoint) =
            approval_fixture(&home, &company, &witness);
        let entries_for_log = entries.clone();
        let log_key = company.log.vkey();
        // The private entries do not match the checkpoint: the check raises the alarm.
        let mut tampered = entries.clone();
        tampered[1].data = json!({ "commitment": "tampered" });
        let tampered = my_entries_response(&approved_checkpoint, &tampered, 3);
        let gateway = FakeGateway::start(move |line, nth| match line {
            "GET /v1/log/key" => (200, format!("{log_key}\n")),
            "GET /v1/log/checkpoint" => (200, approved_checkpoint.clone()),
            "POST /v1/nonce" if !alarm => (200, "not json".into()),
            "POST /v1/nonce" => (200, json!({"nonce":format!("ended-{nth}")}).to_string()),
            "POST /v1/device/status" => (200, json!({"state":"approved"}).to_string()),
            "POST /v1/log/mine" => (200, tampered.clone()),
            _ => serve_log(&entries_for_log, line).unwrap_or_else(not_found),
        })
        .await;
        put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);
        let steps = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = steps.clone();
        let http = http_client().unwrap();
        let result = json_out::scope(
            json_out::Json::observed(json_out::Answers::default(), move |step| {
                seen.lock().unwrap().push(step)
            }),
            wait_after_join(
                &http,
                &home,
                &enrolment,
                &manifest,
                JoinOptions {
                    insecure_dev: true,
                    executable: &std::env::current_exe().unwrap(),
                    no_wait: false,
                    poll_interval: Duration::from_millis(1),
                },
                true,
            ),
        )
        .await;
        let seen = steps.lock().unwrap();
        assert!(
            seen.iter().any(|step| step.step == 4),
            "step 4 opened: {seen:?}"
        );
        assert!(
            !seen
                .iter()
                .any(|step| step.state == json_out::StepState::Waiting),
            "alarm={alarm}: no waiting status before the end: {seen:?}"
        );
        assert!(
            result.is_err() || result.as_ref().is_ok_and(|code| *code != ExitCode::SUCCESS),
            "alarm={alarm}: {result:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_join_that_waits_for_it_gives_the_home_lock_to_every_other_writer() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let company = Company::new();
    let witness = Witness::new();
    let toml = witnessed_manifest(&witness);
    let dir = tempfile::tempdir().unwrap();
    let home = enrolled_home_with(dir.path(), "", &company, &toml);
    let (manifest, mut enrolment, entries, _, approved_checkpoint) =
        approval_fixture(&home, &company, &witness);
    let entries_for_log = entries.clone();
    let log_key = company.log.vkey();
    let polls = std::sync::Arc::new(AtomicUsize::new(0));
    let counted = polls.clone();
    let mine = my_entries_response(&approved_checkpoint, &entries, 3);
    let gateway = FakeGateway::start(move |line, nth| match line {
        "GET /v1/log/key" => (200, format!("{log_key}\n")),
        "GET /v1/log/checkpoint" => (200, approved_checkpoint.clone()),
        "POST /v1/nonce" => (200, json!({"nonce":format!("wait-{nth}")}).to_string()),
        // The first poll finds the device pending, every later one finds it approved.
        "POST /v1/device/status" => {
            let state = if counted.fetch_add(1, Ordering::SeqCst) == 0 {
                "pending"
            } else {
                "approved"
            };
            (200, json!({"state": state}).to_string())
        }
        "POST /v1/log/mine" => (200, mine.clone()),
        _ => serve_log(&entries_for_log, line).unwrap_or_else(not_found),
    })
    .await;
    put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);
    home_lock::set_wait_for_tests(Duration::from_secs(10));
    let http = http_client().unwrap();
    let program = std::env::current_exe().unwrap();
    let lease = home_lock::Lease::new(&home.0, home_lock::writer(&home.0).await.unwrap());
    let join = home_lock::scoped(
        lease,
        wait_after_join(
            &http,
            &home,
            &enrolment,
            &manifest,
            JoinOptions {
                insecure_dev: true,
                executable: &program,
                no_wait: false,
                poll_interval: Duration::from_millis(150),
            },
            false,
        ),
    );
    tokio::pin!(join);
    // The first poll found the device pending and stored that, before the other command comes.
    tokio::select! {
        _ = &mut join => panic!("the join waits for IT"),
        () = async {
            while home.enrolment().unwrap().last_status != Some(DeviceStatus::Pending) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        } => {}
    }
    // Another command of the same user: it gets the lock while the join waits for IT.
    let other = async {
        let started = std::time::Instant::now();
        loop {
            if let Some(lock) = home_lock::tick(&home.0).unwrap() {
                return (lock, started.elapsed());
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let (lock, took) = tokio::select! {
        _ = &mut join => panic!("the join waits for IT"),
        got = other => got,
    };
    assert!(took < Duration::from_secs(2), "{took:?}");
    // The other command holds the lock: the join does not fail. A poll that is on the
    // network needs no lock, and its write waits for the lock. The second poll finds the
    // device approved: that is not written while the other command holds the lock, and the
    // join does not go on.
    tokio::select! {
        _ = &mut join => panic!("the join must wait for the lock of the other command"),
        () = async {
            while polls.load(Ordering::SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        } => {}
        () = tokio::time::sleep(Duration::from_secs(5)) => {
            panic!("a second poll must run while the other command holds the lock")
        }
    }
    // The second poll found the device approved. Its write waits for the lock.
    assert_eq!(
        home.enrolment().unwrap().last_status,
        Some(DeviceStatus::Pending),
        "the write of the poll waits for the lock"
    );
    tokio::select! {
        _ = &mut join => panic!("the join must wait for the lock of the other command"),
        () = tokio::time::sleep(Duration::from_millis(300)) => {}
    }
    let held = polls.load(Ordering::SeqCst);
    tokio::select! {
        _ = &mut join => panic!("the join must wait for the lock of the other command"),
        () = tokio::time::sleep(Duration::from_millis(600)) => {}
    }
    assert_eq!(
        polls.load(Ordering::SeqCst),
        held,
        "no new poll while another command holds the lock"
    );
    drop(lock);
    // The lock is free again: the write of the poll goes through and the join ends.
    let code = tokio::time::timeout(Duration::from_secs(10), &mut join)
        .await
        .expect("the join ends when the lock is free")
        .unwrap();
    assert_eq!(code, ExitCode::SUCCESS);
    assert_eq!(
        home.enrolment().unwrap().last_status,
        Some(DeviceStatus::Approved),
        "the deferred write was done"
    );
}

#[test]
fn a_join_that_waited_goes_on_only_for_the_device_that_waited() {
    let company = Company::new();
    let witness = Witness::new();
    let toml = witnessed_manifest(&witness);
    let dir = tempfile::tempdir().unwrap();
    let home = enrolled_home_with(dir.path(), "", &company, &toml);
    let waited = home.enrolment().unwrap();
    require_same_registration(&home, &waited).unwrap();
    // The device enrolled again with another key while the join waited.
    let mut other = waited.clone();
    other.device = Pseudonym::of(&PublicKey::from(&dev_key::generate()));
    home.write("enrolment.json", &serde_json::to_vec(&other).unwrap())
        .unwrap();
    let error = require_same_registration(&home, &waited).unwrap_err();
    assert!(format!("{error:#}").contains("enrolled again"), "{error:#}");
    // An uninstall removed it.
    std::fs::remove_file(home.file("enrolment.json")).unwrap();
    let error = require_same_registration(&home, &waited).unwrap_err();
    assert!(
        format!("{error:#}").contains("not enrolled anymore"),
        "{error:#}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_manifest_that_accept_signed_during_the_wait_ends_the_join_and_writes_nothing() {
    // The job step stands in for the OS: no test installs a real LaunchAgent.
    PRETEND_JOB_ON.set(true);
    let company = Company::new();
    let witness = Witness::new();
    let toml = witnessed_manifest(&witness);
    let new_toml = with_password_rule(&toml);
    let new = Manifest::parse(new_toml.as_bytes()).unwrap();
    let published = Company::published(&new_toml, &company.key);
    let dir = tempfile::tempdir().unwrap();
    let home = enrolled_home_with(dir.path(), "", &company, &toml);
    dev_key::save(&dir.path().join("owner-dev.pem"), &dev_key::generate()).unwrap();
    let (manifest, mut enrolment, entries, _, approved_checkpoint) =
        approval_fixture(&home, &company, &witness);
    let reply = json!({"status":"accepted","state":"approved","manifest": new.hash()}).to_string();
    let entries_for_log = entries.clone();
    let log_key = company.log.vkey();
    let gateway = FakeGateway::start(move |line, nth| match line {
        "GET /v1/manifest" => (200, published.clone()),
        "GET /v1/log/key" => (200, format!("{log_key}\n")),
        "GET /v1/log/checkpoint" => (200, approved_checkpoint.clone()),
        "POST /v1/nonce" => (200, json!({"nonce":format!("changed-{nth}")}).to_string()),
        "POST /v1/device/accept" => (200, reply.clone()),
        "POST /v1/device/status" => (200, json!({"state":"pending"}).to_string()),
        _ => serve_log(&entries_for_log, line).unwrap_or_else(not_found),
    })
    .await;
    put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);
    // The owner approved the list for the manifest they signed.
    save_approval(&home, false);
    home_lock::set_wait_for_tests(Duration::from_secs(10));
    let http = http_client().unwrap();
    let program = std::env::current_exe().unwrap();
    let lease = home_lock::Lease::new(&home.0, home_lock::writer(&home.0).await.unwrap());
    let join = json_out::scope(
        json_out::Json::observed(json_out::Answers::default(), |_| {}),
        home_lock::scoped(
            lease,
            wait_after_join(
                &http,
                &home,
                &enrolment,
                &manifest,
                JoinOptions {
                    insecure_dev: true,
                    executable: &program,
                    no_wait: false,
                    poll_interval: Duration::from_millis(100),
                },
                true,
            ),
        ),
    );
    tokio::pin!(join);
    // While the join waits, the real `accept` signs the other manifest: manifest.toml and
    // the enrolment name it now. The saved approval is for the old one.
    let signed = std::sync::Mutex::new(None);
    let accept = async {
        let lock = home_lock::writer(&home.0).await.unwrap();
        let code = accept(&home, true, false, &program).await.unwrap();
        assert_eq!(code, ExitCode::SUCCESS);
        drop(lock);
        *signed.lock().unwrap() = Some(listing(dir.path()));
        std::future::pending::<()>().await
    };
    let outcome = tokio::select! {
        outcome = &mut join => outcome,
        () = accept => unreachable!(),
        () = tokio::time::sleep(Duration::from_secs(20)) => panic!("the join did not end"),
    };
    // The next poll finds another signed manifest: it writes nothing, and the join ends.
    let error = outcome.expect_err("the join stops at its next write");
    assert!(
        format!("{error:#}").contains("manifest this device signed changed"),
        "{error:#}"
    );
    assert_eq!(&home.enrolment().unwrap().manifest, new.hash());
    assert_eq!(
        Some(listing(dir.path())),
        signed.lock().unwrap().take(),
        "the join wrote nothing after accept"
    );
    // The next join reads the manifest that was signed, and step 5 asks the owner again:
    // the saved approval is for the other manifest.
    let error = json_out::scope(
        json_out::Json::observed(json_out::Answers::default(), |_| {}),
        setup_device(&home, false, &program),
    )
    .await
    .unwrap_err();
    assert!(
        error.is::<ApprovalNeeded>() || error.is::<PlanChanged>(),
        "{error:#}"
    );
    assert!(!DeviceConfig::load(&home).unwrap().setup_answered);
}

#[tokio::test]
async fn an_uninstall_during_the_network_poll_gets_the_lock_and_the_poll_ends_clearly() {
    let company = Company::new();
    let witness = Witness::new();
    let toml = witnessed_manifest(&witness);
    let dir = tempfile::tempdir().unwrap();
    let home = enrolled_home_with(dir.path(), "", &company, &toml);
    let (manifest, mut enrolment, _, _, _) = approval_fixture(&home, &company, &witness);
    let gateway = FakeGateway::start_with(|line, nth| match line {
        "POST /v1/nonce" => {
            crate::fake_gateway::Reply::new(200, json!({"nonce":format!("n-{nth}")}).to_string())
        }
        // The answer comes late: the poll is on the network meanwhile.
        "POST /v1/device/status" => {
            crate::fake_gateway::Reply::new(200, json!({"state":"pending"}).to_string())
                .delayed(Duration::from_millis(800))
        }
        _ => crate::fake_gateway::Reply::new(404, "{}"),
    })
    .await;
    put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);
    home_lock::set_wait_for_tests(Duration::from_secs(10));
    let http = http_client().unwrap();
    let lease = home_lock::Lease::new(&home.0, home_lock::writer(&home.0).await.unwrap());
    let poll = home_lock::scoped(lease, poll_approval(&http, &home, &enrolment, &manifest));
    tokio::pin!(poll);
    let uninstall = async {
        while !gateway
            .requests()
            .iter()
            .any(|line| line == "POST /v1/device/status")
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // The poll is on the network. The uninstall takes the lock at once, as it would
        // while the join sleeps between two polls.
        let lock = home_lock::exclusive(&home.0).expect("the poll holds no home lock");
        std::fs::remove_file(home.file("enrolment.json")).unwrap();
        drop(lock);
    };
    let ended = tokio::select! {
        ended = &mut poll => panic!("the poll ended before the uninstall ran: {ended:?}"),
        () = uninstall => poll.await,
    };
    // The answer arrived after the uninstall: nothing is written, and the message is clear.
    let Err(WaitError::Fatal(error)) = ended else {
        panic!("the poll must end with the clear error: {ended:?}");
    };
    assert!(
        format!("{error:#}").contains("not enrolled anymore"),
        "{error:#}"
    );
    assert!(!home.file("enrolment.json").exists(), "written again");
}
