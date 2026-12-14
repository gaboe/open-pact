use super::*;
use crate::device_config;
use crate::device_config::DeviceConfig;
use crate::fake_gateway::{Company, FakeGateway, Witness, not_found, snapshot};
use crate::join::plan::SetupChoices;
use crate::join::save_join_approval;
use crate::join::setup::{FAIL_JOB_STEP, PRETEND_JOB_ON};
use crate::join::setup::{apply_setup, forget_join_approval};
use crate::json_out;
use crate::schedule;
use crate::test_support::{
    accept_home, always_schedule, claim_fixture, claim_fixture_replying, cosigned_empty_checkpoint,
    demo_manifest, enrolled_home_with, grown_checkpoint, json_capture, save_approval, session_of,
    step_5_with, valid_pair, with_password_rule, without_schedule, witnessed_manifest,
};
use anyhow::Result;
use open_pact_core::{PublicKey, verify_claim};

async fn accept_schedule_change(
    auto_send: bool,
    interval: &str,
    status: u16,
) -> (tempfile::TempDir, Result<ExitCode>) {
    let (dir, result) = accept_change(auto_send, status, |old| {
        old.replacen(
            "interval = \"55m\"",
            &format!("interval = \"{interval}\""),
            1,
        )
    })
    .await;
    (dir, result)
}

/// A manifest with the schedule table cut off: the company defined no automatic sending.
fn cut_schedule(toml: &str) -> String {
    let at = toml.find("\n[schedule]").unwrap();
    format!("{}\n", &toml[..at])
}

/// Accepts the manifest that `new_toml` makes from the demo manifest, with the job step that
/// stands in for the OS.
async fn accept_change(
    auto_send: bool,
    status: u16,
    new_toml: impl FnOnce(&str) -> String,
) -> (tempfile::TempDir, Result<ExitCode>) {
    accept_between(auto_send, status, |old| old.to_owned(), new_toml).await
}

async fn accept_between(
    auto_send: bool,
    status: u16,
    signed: impl FnOnce(&str) -> String,
    new_toml: impl FnOnce(&str) -> String,
) -> (tempfile::TempDir, Result<ExitCode>) {
    accept_owned(auto_send, None, status, signed, new_toml).await
}

/// `owner_off` is the owner's no; `None` means sending is off by the owner's `schedule off`
/// when the signed manifest has a schedule, and off by no choice when it has none.
async fn accept_owned(
    auto_send: bool,
    owner_off: Option<bool>,
    status: u16,
    signed: impl FnOnce(&str) -> String,
    new_toml: impl FnOnce(&str) -> String,
) -> (tempfile::TempDir, Result<ExitCode>) {
    accept_configured(auto_send, owner_off, |_| {}, status, signed, new_toml).await
}

/// `accept_owned`, with `configure` to set more of the saved device state before the accept.
async fn accept_configured(
    auto_send: bool,
    owner_off: Option<bool>,
    configure: impl FnOnce(&mut device_config::DeviceConfig),
    status: u16,
    signed: impl FnOnce(&str) -> String,
    new_toml: impl FnOnce(&str) -> String,
) -> (tempfile::TempDir, Result<ExitCode>) {
    PRETEND_JOB_ON.set(true);
    let company = Company::new();
    let witness = Witness::new();
    let base = witnessed_manifest(&witness);
    let old = signed(&base);
    let new_toml = new_toml(&base);
    assert_ne!(old, new_toml);
    let published = Company::published(&new_toml, &company.key);
    let new = Manifest::parse(new_toml.as_bytes()).unwrap();
    let log = company.log.vkey();
    let checkpoint = cosigned_empty_checkpoint(&company, &witness);
    let reply = json!({"status":"accepted","state":"approved","manifest": new.hash()}).to_string();
    let gateway = FakeGateway::start(move |line, _| match line {
        "GET /v1/manifest" => (200, published.clone()),
        "GET /v1/log/key" => (200, format!("{log}\n")),
        "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
        "POST /v1/nonce" => (200, json!({"nonce":"accept-nonce"}).to_string()),
        "POST /v1/device/accept" => (status, reply.clone()),
        _ => not_found(),
    })
    .await;
    let (dir, _) = accept_home(&gateway.url, &company, &old);
    let home = Home(dir.path().to_path_buf());
    let mut config = device_config::DeviceConfig::load(&home).unwrap();
    config.auto_send = auto_send;
    config.owner_chose_off = owner_off.unwrap_or(!auto_send && old.contains("\n[schedule]"));
    configure(&mut config);
    config.save(&home).unwrap();

    let result = accept(&home, true, false, &std::env::current_exe().unwrap()).await;
    PRETEND_JOB_ON.set(false);
    (dir, result)
}

#[tokio::test]
async fn accept_keeps_automatic_sending_on_when_the_schedule_shortens() {
    let (dir, result) = accept_schedule_change(true, "30m", 200).await;
    assert_eq!(result.unwrap(), ExitCode::SUCCESS);
    let home = Home(dir.path().to_path_buf());
    assert!(device_config::DeviceConfig::load(&home).unwrap().auto_send);
    let stored = std::fs::read_to_string(home.file("manifest.toml")).unwrap();
    assert!(
        stored.contains("interval = \"30m\""),
        "the job follows this manifest"
    );
}

#[tokio::test]
async fn accept_keeps_automatic_sending_on_when_the_schedule_moves_to_always() {
    let (dir, result) = accept_change(true, 200, |old| {
        old.replace("mode = \"vpn\"", "mode = \"always\"")
            .replace("vpn_probe = \"10.0.0.1:443\"\n", "")
            .replace("vpn_probe_name = \"vpn.example.org\"\n", "")
    })
    .await;
    assert_eq!(result.unwrap(), ExitCode::SUCCESS);
    let home = Home(dir.path().to_path_buf());
    assert!(device_config::DeviceConfig::load(&home).unwrap().auto_send);
}

#[tokio::test]
async fn accept_turns_sending_back_on_after_the_owners_off_when_the_schedule_widens() {
    let (dir, result) = accept_schedule_change(false, "30m", 200).await;
    assert_eq!(result.unwrap(), ExitCode::SUCCESS);
    let home = Home(dir.path().to_path_buf());
    assert_eq!(sending_saved(&home), (true, false));
}

#[tokio::test]
async fn accept_of_a_manifest_without_a_schedule_turns_nothing_on() {
    // `schedule off` was run, and the company now publishes no schedule.
    let (dir, result) =
        accept_owned(false, Some(true), 200, |old| old.to_owned(), cut_schedule).await;
    assert_eq!(result.unwrap(), ExitCode::SUCCESS);
    let home = Home(dir.path().to_path_buf());
    assert_eq!(sending_saved(&home), (false, true));
    assert!(home.signed_manifest().unwrap().body().schedule.is_none());
}

#[tokio::test]
async fn accept_turns_automatic_sending_on_when_the_manifest_adds_a_schedule() {
    let (dir, result) = accept_between(false, 200, cut_schedule, |old| old.to_owned()).await;
    assert_eq!(result.unwrap(), ExitCode::SUCCESS);
    let home = Home(dir.path().to_path_buf());
    let config = device_config::DeviceConfig::load(&home).unwrap();
    assert!(config.auto_send);
    assert!(!config.system_job_pending);
    assert!(home.signed_manifest().unwrap().body().schedule.is_some());
}

#[tokio::test]
async fn accept_keeps_the_signed_manifest_and_sending_off_when_the_gateway_refuses_a_new_schedule()
{
    let (dir, result) = accept_between(false, 409, cut_schedule, |old| old.to_owned()).await;
    assert_eq!(result.unwrap(), ExitCode::FAILURE);
    let home = Home(dir.path().to_path_buf());
    assert!(!device_config::DeviceConfig::load(&home).unwrap().auto_send);
    assert!(home.signed_manifest().unwrap().body().schedule.is_none());
}

#[tokio::test]
async fn accept_stores_the_manifest_when_the_job_of_a_new_schedule_fails() {
    FAIL_JOB_STEP.set(true);
    let (dir, result) = accept_between(false, 200, cut_schedule, |old| old.to_owned()).await;
    FAIL_JOB_STEP.set(false);
    assert_eq!(
        result.unwrap(),
        ExitCode::SUCCESS,
        "the signed manifest is stored"
    );
    let home = Home(dir.path().to_path_buf());
    assert!(!device_config::DeviceConfig::load(&home).unwrap().auto_send);
    assert!(home.signed_manifest().unwrap().body().schedule.is_some());
}

/// A home that signed `signed`, with a gateway that publishes `published`.
async fn accept_fixture(
    signed: &str,
    published: &str,
) -> (tempfile::TempDir, FakeGateway, Home, Manifest) {
    PRETEND_JOB_ON.set(true);
    let company = Company::new();
    let witness = Witness::new();
    let published_toml = Company::published(published, &company.key);
    let new = Manifest::parse(published.as_bytes()).unwrap();
    let log = company.log.vkey();
    let checkpoint = cosigned_empty_checkpoint(&company, &witness);
    let reply = json!({"status":"accepted","state":"approved","manifest": new.hash()}).to_string();
    let gateway = FakeGateway::start(move |line, _| match line {
        "GET /v1/manifest" => (200, published_toml.clone()),
        "GET /v1/log/key" => (200, format!("{log}\n")),
        "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
        "POST /v1/nonce" => (200, json!({"nonce":"accept-nonce"}).to_string()),
        "POST /v1/device/accept" => (200, reply.clone()),
        _ => not_found(),
    })
    .await;
    let (dir, _) = accept_home(&gateway.url, &company, signed);
    let home = Home(dir.path().to_path_buf());
    (dir, gateway, home, new)
}

fn sending_saved(home: &Home) -> (bool, bool) {
    let config = device_config::DeviceConfig::load(home).unwrap();
    (config.auto_send, config.owner_chose_off)
}

#[tokio::test]
async fn accept_signs_nothing_when_the_manifest_is_not_the_one_the_owner_read() {
    let witness = Witness::new();
    let old = witnessed_manifest(&witness);
    let newer = old.replacen("interval = \"55m\"", "interval = \"5m\"", 1);
    let (dir, gateway, home, _) = accept_fixture(&cut_schedule(&old), &newer).await;
    let shown = Manifest::parse(old.as_bytes()).unwrap();
    let before = snapshot(dir.path());
    let code = accept_expecting(
        &home,
        true,
        false,
        &std::env::current_exe().unwrap(),
        Some(shown.hash()),
    )
    .await
    .unwrap();
    PRETEND_JOB_ON.set(false);
    assert_eq!(code, ExitCode::FAILURE);
    assert!(
        gateway.posts().is_empty(),
        "no POST: no nonce, no acceptance"
    );
    assert_eq!(snapshot(dir.path()), before, "no file is written");
}

#[tokio::test]
async fn accept_signs_the_manifest_the_owner_read() {
    let witness = Witness::new();
    let old = witnessed_manifest(&witness);
    let (_dir, gateway, home, new) = accept_fixture(&cut_schedule(&old), &old).await;
    let code = accept_expecting(
        &home,
        true,
        false,
        &std::env::current_exe().unwrap(),
        Some(new.hash()),
    )
    .await
    .unwrap();
    PRETEND_JOB_ON.set(false);
    assert_eq!(code, ExitCode::SUCCESS);
    assert_eq!(
        gateway.posts(),
        ["POST /v1/nonce", "POST /v1/device/accept"]
    );
}

fn unfinished_join(config: &mut device_config::DeviceConfig) {
    config.join_approval = Some(device_config::JoinApproval {
        manifest: None,
        auto_send: false,
        run_as: device_config::RunAs::User,
        stops_job: None,
        _legacy_folders: Default::default(),
    });
    config.setup_answered = false;
    config.join_unfinished = true;
}

#[tokio::test]
async fn accept_before_an_unfinished_join_keeps_the_off_that_the_join_stored() {
    // `join --no-wait --auto-send off`, IT approved, `accept` runs before the join is run again.
    let company = Company::new();
    let dir = tempfile::tempdir().unwrap();
    let home = enrolled_home_with(dir.path(), "", &company, &always_schedule());
    let approval = device_config::JoinApproval {
        manifest: None,
        auto_send: false,
        run_as: device_config::RunAs::User,
        stops_job: None,
        _legacy_folders: Default::default(),
    };
    save_join_approval(&home, approval, Some(true))
        .await
        .unwrap();
    assert_eq!(
        sending_saved(&home),
        (false, true),
        "stored with the approval"
    );

    let (dir, result) = accept_configured(
        false,
        Some(true),
        unfinished_join,
        200,
        |old| old.to_owned(),
        |old| old.replacen("interval = \"55m\"", "interval = \"5m\"", 1),
    )
    .await;
    assert_eq!(result.unwrap(), ExitCode::SUCCESS);
    assert_eq!(
        sending_saved(&Home(dir.path().to_path_buf())),
        (false, true)
    );
}

#[tokio::test]
async fn accept_does_not_turn_sending_on_while_a_join_is_unfinished() {
    let (dir, result) = accept_configured(
        false,
        Some(false),
        unfinished_join,
        200,
        cut_schedule,
        |old| old.to_owned(),
    )
    .await;
    assert_eq!(result.unwrap(), ExitCode::SUCCESS);
    assert_eq!(
        sending_saved(&Home(dir.path().to_path_buf())),
        (false, false)
    );
}

#[tokio::test]
async fn accept_installs_nothing_while_a_system_job_is_pending() {
    let (dir, result) = accept_configured(
        false,
        Some(false),
        |config| config.system_job_pending = true,
        200,
        cut_schedule,
        |old| old.to_owned(),
    )
    .await;
    assert_eq!(result.unwrap(), ExitCode::SUCCESS);
    let home = Home(dir.path().to_path_buf());
    assert_eq!(sending_saved(&home), (false, false));
    assert!(
        device_config::DeviceConfig::load(&home)
            .unwrap()
            .system_job_pending
    );
}

#[tokio::test]
async fn a_join_off_is_stored_whatever_the_manifest_defines_and_signing_a_schedule_overrides_it() {
    // The flag is stored whatever the manifest defines.
    let company = Company::new();
    let dir = tempfile::tempdir().unwrap();
    let home = enrolled_home_with(dir.path(), "", &company, &cut_schedule(&always_schedule()));
    let approval = device_config::JoinApproval {
        manifest: None,
        auto_send: false,
        run_as: device_config::RunAs::User,
        stops_job: None,
        _legacy_folders: Default::default(),
    };
    save_join_approval(&home, approval, Some(true))
        .await
        .unwrap();
    assert_eq!(sending_saved(&home), (false, true));
    let (dir, result) = accept_configured(
        false,
        Some(true),
        |_| {},
        200,
        cut_schedule,
        |old| old.to_owned(),
    )
    .await;
    assert_eq!(result.unwrap(), ExitCode::SUCCESS);
    // A later signature of a manifest with a schedule is the agreement to it.
    assert_eq!(
        sending_saved(&Home(dir.path().to_path_buf())),
        (true, false)
    );
}

#[tokio::test]
async fn a_restored_manifest_finishes_turning_sending_on() {
    // A failed install, then the local manifest.toml is gone: the retry restores it and turns on.
    let old = witnessed_manifest(&Witness::new());
    let (_dir, _gateway, home, new) = accept_fixture(&old, &old).await;
    std::fs::remove_file(home.file("manifest.toml")).unwrap();
    assert_eq!(sending_saved(&home), (false, false));
    PRETEND_JOB_ON.set(true);
    let code = accept_expecting(
        &home,
        true,
        false,
        &std::env::current_exe().unwrap(),
        Some(new.hash()),
    )
    .await
    .unwrap();
    PRETEND_JOB_ON.set(false);
    assert_eq!(code, ExitCode::SUCCESS);
    assert!(home.file("manifest.toml").exists());
    assert_eq!(sending_saved(&home), (true, false));
}

#[tokio::test]
async fn a_schedule_that_goes_and_comes_back_turns_sending_on_after_the_owners_off() {
    // Sending was on, `schedule off` was run, the company removed the schedule, and now adds it.
    let (dir, result) =
        accept_owned(false, Some(true), 200, cut_schedule, |old| old.to_owned()).await;
    assert_eq!(result.unwrap(), ExitCode::SUCCESS);
    let home = Home(dir.path().to_path_buf());
    assert_eq!(sending_saved(&home), (true, false));
    assert!(home.signed_manifest().unwrap().body().schedule.is_some());
}

#[tokio::test]
async fn accept_turns_sending_on_after_a_crash_that_stored_the_manifest() {
    let witness = Witness::new();
    let old = witnessed_manifest(&witness);
    // Resumed: the new manifest is stored, the enrolment still holds the old hash.
    let (dir, _gateway, home, _) = accept_fixture(&cut_schedule(&old), &old).await;
    home.write("manifest.toml", old.as_bytes()).unwrap();
    assert_eq!(sending_saved(&home), (false, false));
    let code = accept(&home, true, false, &std::env::current_exe().unwrap())
        .await
        .unwrap();
    PRETEND_JOB_ON.set(false);
    assert_eq!(code, ExitCode::SUCCESS);
    assert_eq!(sending_saved(&home), (true, false));
    drop(dir);

    // Already signed: the enrolment holds the new hash and sending is still off.
    let (_dir, gateway, home, _) = accept_fixture(&old, &old).await;
    assert_eq!(sending_saved(&home), (false, false));
    let code = accept(&home, true, false, &std::env::current_exe().unwrap())
        .await
        .unwrap();
    PRETEND_JOB_ON.set(false);
    assert_eq!(code, ExitCode::SUCCESS);
    assert!(gateway.posts().is_empty(), "nothing is signed again");
    assert_eq!(sending_saved(&home), (true, false));
}

#[tokio::test]
async fn the_review_shows_the_schedule_when_only_a_control_changed_and_sending_was_off() {
    let company = Company::new();
    let witness = Witness::new();
    let old = witnessed_manifest(&witness);
    let new_toml = with_password_rule(&old);
    let published = Company::published(&new_toml, &company.key);
    let log = company.log.vkey();
    let checkpoint = cosigned_empty_checkpoint(&company, &witness);
    let gateway = FakeGateway::start(move |line, _| match line {
        "GET /v1/manifest" => (200, published.clone()),
        "GET /v1/log/key" => (200, format!("{log}\n")),
        "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
        _ => not_found(),
    })
    .await;
    let (dir, _) = accept_home(&gateway.url, &company, &old);
    let home = Home(dir.path().to_path_buf());
    let mut config = device_config::DeviceConfig::load(&home).unwrap();
    config.auto_send = false;
    config.owner_chose_off = true;
    config.save(&home).unwrap();
    let preview = accept_preview(&home, false).await.unwrap();
    assert!(!preview.schedule_widened);
    assert!(preview.changes.iter().all(|change| change.id != "schedule"));
    assert!(agreeing_turns_sending_on(&home, &preview));
    let schedule = preview.schedule.as_deref().expect("the schedule is shown");
    assert!(schedule.contains("55 minutes"), "{schedule}");
    assert!(!schedule.starts_with("Automatic claims"), "{schedule}");
}

#[tokio::test]
async fn an_already_signed_manifest_turns_sending_on_after_an_interrupted_accept() {
    // The enrolment holds the new hash, `device.json` still holds the old `schedule off`:
    // the retry finishes the accept and clears the owner's off.
    let witness = Witness::new();
    let old = witnessed_manifest(&witness);
    let (_dir, _gateway, home, _) = accept_fixture(&old, &old).await;
    let mut config = device_config::DeviceConfig::load(&home).unwrap();
    config.owner_chose_off = true;
    config.save(&home).unwrap();
    let code = accept(&home, true, false, &std::env::current_exe().unwrap())
        .await
        .unwrap();
    assert_eq!(code, ExitCode::SUCCESS);
    PRETEND_JOB_ON.set(false);
    assert_eq!(sending_saved(&home), (true, false));
}

#[tokio::test]
async fn a_failed_install_after_an_earlier_off_is_a_setup_to_finish_not_the_owners_off() {
    let witness = Witness::new();
    let old = witnessed_manifest(&witness);
    let (_dir, _gateway, home, _) = accept_fixture(&old, &old).await;
    let mut config = device_config::DeviceConfig::load(&home).unwrap();
    config.auto_send = false;
    config.owner_chose_off = true;
    config.save(&home).unwrap();
    FAIL_JOB_STEP.set(true);
    let code = accept(&home, true, false, &std::env::current_exe().unwrap())
        .await
        .unwrap();
    FAIL_JOB_STEP.set(false);
    assert_eq!(code, ExitCode::SUCCESS);
    // Signing the schedule overruled the earlier off, and the install failed: sending is off
    // and the owner did not say no, which the apps word as a setup to finish.
    assert_eq!(sending_saved(&home), (false, false));
}

#[tokio::test]
async fn a_failed_install_gives_the_note_and_the_next_accept_retries() {
    let witness = Witness::new();
    let old = witnessed_manifest(&witness);
    let (_dir, _gateway, home, new) = accept_fixture(&cut_schedule(&old), &old).await;
    let session = session_of(&home);
    FAIL_JOB_STEP.set(true);
    let note = session
        .accept_with(Some(new.hash().clone()), |_| {})
        .await
        .unwrap();
    FAIL_JOB_STEP.set(false);
    let note = note.expect("the failure is handed back");
    assert!(note.contains("Automatic sending is not on"), "{note}");
    assert!(note.contains("schedule on"), "{note}");
    assert_eq!(sending_saved(&home), (false, false));

    let note = session.accept_with(None, |_| {}).await.unwrap();
    PRETEND_JOB_ON.set(false);
    assert_eq!(note, None);
    assert_eq!(sending_saved(&home), (true, false));
}

fn newer_interval(signed: &str) -> String {
    signed.replacen("interval = \"55m\"", "interval = \"5m\"", 1)
}

#[tokio::test]
async fn accept_and_check_accepts_the_new_manifest_and_then_runs_the_check() {
    let fixture = claim_fixture_replying(
        None,
        newer_interval,
        grown_checkpoint,
        valid_pair,
        None,
        None,
    )
    .await;
    let new = Manifest::parse(
        newer_interval(&std::fs::read_to_string(fixture.home.file("manifest.toml")).unwrap())
            .as_bytes(),
    )
    .unwrap();
    dev_key::save(&fixture.home.file("owner-dev.pem"), &dev_key::generate()).unwrap();
    PRETEND_JOB_ON.set(true);
    let session = session_of(&fixture.home);
    // The fake log knows only the old manifest, so the check fails after the accept: the accept
    // is not undone and the check's failure is the inner error.
    let (_warning, check) = session
        .accept_and_check_with(Some(new.hash().clone()), |_| {})
        .await
        .unwrap();
    PRETEND_JOB_ON.set(false);
    let posts = fixture.gateway.posts();
    assert_eq!(
        posts[..2],
        ["POST /v1/nonce", "POST /v1/device/accept"],
        "the accept comes first: {posts:?}"
    );
    assert!(
        posts[2..].contains(&"POST /v1/log/mine".to_string()),
        "the check starts right after it: {posts:?}"
    );
    assert!(check.is_err(), "{check:?}");
}

#[tokio::test]
async fn accept_and_check_sends_a_claim_for_the_manifest_the_device_signed() {
    let fixture = claim_fixture_replying(
        None,
        |signed| signed.to_string(),
        grown_checkpoint,
        valid_pair,
        None,
        None,
    )
    .await;
    let signed = Manifest::parse(
        std::fs::read_to_string(fixture.home.file("manifest.toml"))
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    dev_key::save(&fixture.home.file("owner-dev.pem"), &dev_key::generate()).unwrap();
    PRETEND_JOB_ON.set(true);
    let session = session_of(&fixture.home);
    let (_warning, check) = session
        .accept_and_check_with(Some(signed.hash().clone()), |_| {})
        .await
        .unwrap();
    PRETEND_JOB_ON.set(false);
    let report = check.expect("the check ran and the gateway accepted the claim");
    assert!(report.accepted);
    let body: Value =
        serde_json::from_str(&fixture.gateway.bodies("POST /v1/claim").remove(0)).unwrap();
    let jws = verify_claim(body["jws"].as_str().unwrap()).unwrap();
    assert_eq!(&jws.claim().manifest, signed.hash());
}

#[tokio::test]
async fn accept_and_check_refused_for_a_changed_manifest_sends_no_claim() {
    let fixture = claim_fixture_replying(
        None,
        newer_interval,
        grown_checkpoint,
        valid_pair,
        None,
        None,
    )
    .await;
    // The owner read the manifest the device already signed, not the one now published.
    let shown =
        Manifest::parse(&std::fs::read(fixture.home.file("manifest.toml")).unwrap()).unwrap();
    let session = session_of(&fixture.home);
    let error = session
        .accept_and_check_with(Some(shown.hash().clone()), |_| {})
        .await
        .unwrap_err();
    PRETEND_JOB_ON.set(false);
    assert_eq!(format!("{error:#}"), MANIFEST_CHANGED);
    assert!(
        fixture.gateway.posts().is_empty(),
        "no accept and no claim: {:?}",
        fixture.gateway.posts()
    );
}

#[tokio::test]
async fn a_schedule_off_that_ran_while_the_join_waited_wins_at_step_5() {
    let fixture = claim_fixture().await;
    let _jobs = schedule::FakeJobs::always(schedule::fake_no_job());
    // The join stored "sending on" when the owner signed. Then `schedule off` ran.
    save_approval(&fixture.home, true);
    let mut config = DeviceConfig::load(&fixture.home).unwrap();
    config.join_unfinished = true;
    config.owner_chose_off = true;
    config.save(&fixture.home).unwrap();
    let code = step_5_with(&fixture, json_out::Answers::default())
        .await
        .unwrap();
    assert_eq!(code, ExitCode::SUCCESS);
    let saved = DeviceConfig::load(&fixture.home).unwrap();
    assert!(saved.setup_answered && !saved.join_unfinished);
    assert!(
        !saved.auto_send && saved.owner_chose_off,
        "no job, and the owner's off stays"
    );
}

#[tokio::test]
async fn a_join_that_ends_early_keeps_the_job_to_itself_until_step_5_finishes() {
    let company = Company::new();
    let dir = tempfile::tempdir().unwrap();
    let home = enrolled_home_with(dir.path(), "", &company, &always_schedule());
    let approval = device_config::JoinApproval {
        manifest: None,
        auto_send: true,
        run_as: device_config::RunAs::System,
        stops_job: None,
        _legacy_folders: Default::default(),
    };
    save_join_approval(&home, approval, Some(false))
        .await
        .unwrap();
    // `PlanChanged` drops the approval and nothing else.
    forget_join_approval(&home).await.unwrap();
    let config = device_config::DeviceConfig::load(&home).unwrap();
    assert!(config.join_approval.is_none() && config.join_unfinished);
    assert!(!sending_turns_on(&home, &home.signed_manifest().unwrap()));
}

#[tokio::test]
async fn a_profile_of_an_older_client_with_a_stored_approval_is_an_unfinished_join() {
    let company = Company::new();
    let dir = tempfile::tempdir().unwrap();
    let home = enrolled_home_with(dir.path(), "", &company, &always_schedule());
    // The older client wrote the approval and no `join_unfinished` key.
    std::fs::write(
        home.file("device.json"),
        r#"{"auto_send":false,"run_as":"user","join_approval":{"auto_send":false,"run_as":"user"}}"#,
    )
    .unwrap();
    let config = device_config::DeviceConfig::load(&home).unwrap();
    assert!(!config.join_unfinished && config.join_approval.is_some());
    assert!(config.join_is_unfinished());
    assert!(!sending_turns_on(&home, &home.signed_manifest().unwrap()));
    assert_eq!(
        finish_join_first(&config, true, "open-pact-client").as_deref(),
        Some("Finish joining first: run open-pact-client join.")
    );
    // Nothing to say when no join is waiting, or when no schedule is defined.
    let done = device_config::DeviceConfig::default();
    assert_eq!(finish_join_first(&done, true, "c"), None);
    assert_eq!(finish_join_first(&config, false, "c"), None);
}

#[tokio::test]
async fn forgetting_a_legacy_approval_keeps_its_join_unfinished() {
    let company = Company::new();
    let dir = tempfile::tempdir().unwrap();
    let home = enrolled_home_with(dir.path(), "", &company, &always_schedule());
    // The older client wrote the approval and no `join_unfinished` key.
    std::fs::write(
        home.file("device.json"),
        r#"{"auto_send":false,"run_as":"user","join_approval":{"auto_send":false,"run_as":"user"}}"#,
    )
    .unwrap();
    forget_join_approval(&home).await.unwrap();
    let config = device_config::DeviceConfig::load(&home).unwrap();
    assert!(config.join_approval.is_none() && config.join_unfinished);
    assert!(config.join_is_unfinished());
    assert!(!sending_turns_on(&home, &home.signed_manifest().unwrap()));
}

#[tokio::test]
async fn step_5_with_sending_off_records_no_choice_of_the_owner() {
    let company = Company::new();
    let dir = tempfile::tempdir().unwrap();
    let home = enrolled_home_with(dir.path(), "", &company, &always_schedule());
    let _jobs = schedule::FakeJobs::always(schedule::fake_no_job());
    let choices = SetupChoices {
        auto_send: false,
        run_as: device_config::RunAs::User,
        stop: None,
    };
    let _ = apply_setup(&home, choices, &std::env::current_exe().unwrap()).await;
    assert_eq!(
        sending_saved(&home),
        (false, false),
        "the effective choice of step 5 is no word of the owner"
    );
    // `schedule off` is the owner's word for the job, but signing the rules turns it on (C1).
    let mut config = device_config::DeviceConfig::load(&home).unwrap();
    config.owner_chose_off = true;
    config.save(&home).unwrap();
    assert!(sending_turns_on(&home, &home.signed_manifest().unwrap()));
    let choices = SetupChoices {
        auto_send: true,
        run_as: device_config::RunAs::User,
        stop: None,
    };
    PRETEND_JOB_ON.set(true);
    apply_setup(&home, choices, &std::env::current_exe().unwrap())
        .await
        .unwrap();
    PRETEND_JOB_ON.set(false);
    assert_eq!(sending_saved(&home), (true, false));
}

#[test]
fn the_preview_says_sending_turns_on_only_by_the_rule_of_accept() {
    let company = Company::new();
    let witness = Witness::new();
    let old = witnessed_manifest(&witness);
    let (dir, _) = accept_home("http://127.0.0.1:9", &company, &old);
    let home = Home(dir.path().to_path_buf());
    let preview = |schedule_defined: bool| AcceptPreview {
        signed_hash: ManifestHash::of(b"a"),
        published_hash: ManifestHash::of(b"b"),
        changes: Vec::new(),
        schedule_widened: false,
        schedule: schedule_defined.then(|| "every 55 minutes".to_owned()),
    };
    assert!(agreeing_turns_sending_on(&home, &preview(true)));
    assert!(!agreeing_turns_sending_on(&home, &preview(false)));
    let mut config = device_config::DeviceConfig::load(&home).unwrap();
    config.owner_chose_off = true;
    config.save(&home).unwrap();
    assert!(
        agreeing_turns_sending_on(&home, &preview(true)),
        "agreeing is the consent, also after `schedule off`"
    );
    assert!(!agreeing_turns_sending_on(&home, &preview(false)));
    config.owner_chose_off = false;
    config.auto_send = true;
    config.save(&home).unwrap();
    assert!(!agreeing_turns_sending_on(&home, &preview(true)));
}

#[tokio::test]
async fn accept_keeps_automatic_sending_on_when_the_schedule_lengthens() {
    let (dir, result) = accept_schedule_change(true, "2h", 200).await;
    assert_eq!(result.unwrap(), ExitCode::SUCCESS);
    let home = Home(dir.path().to_path_buf());
    assert!(device_config::DeviceConfig::load(&home).unwrap().auto_send);
}

#[tokio::test]
async fn accept_keeps_automatic_sending_on_when_the_gateway_refuses() {
    let (dir, result) = accept_schedule_change(true, "30m", 409).await;
    assert_eq!(result.unwrap(), ExitCode::FAILURE);
    let home = Home(dir.path().to_path_buf());
    assert!(device_config::DeviceConfig::load(&home).unwrap().auto_send);
}

#[tokio::test]
async fn accept_keeps_automatic_sending_off_when_the_gateway_refuses() {
    let (dir, result) = accept_schedule_change(false, "30m", 409).await;
    assert_eq!(result.unwrap(), ExitCode::FAILURE);
    let home = Home(dir.path().to_path_buf());
    assert!(!device_config::DeviceConfig::load(&home).unwrap().auto_send);
}

#[tokio::test]
async fn a_dropped_accept_connection_keeps_automatic_sending_on() {
    let (dir, result) = accept_schedule_change(true, "30m", 0).await;
    assert!(result.is_err());
    let home = Home(dir.path().to_path_buf());
    assert!(device_config::DeviceConfig::load(&home).unwrap().auto_send);
    let stored = std::fs::read_to_string(home.file("manifest.toml")).unwrap();
    assert!(stored.contains("interval = \"55m\""));
    assert!(!stored.contains("interval = \"30m\""));
}

#[tokio::test]
async fn accept_signs_the_new_manifest_and_moves_the_enrolment() {
    // The job step stands in for the OS: no test installs a real LaunchAgent.
    PRETEND_JOB_ON.set(true);
    let company = Company::new();
    let witness = Witness::new();
    let old = witnessed_manifest(&witness);
    let new_toml = with_password_rule(&old);
    assert_ne!(old, new_toml);
    let published = Company::published(&new_toml, &company.key);
    let new = Manifest::parse(new_toml.as_bytes()).unwrap();
    let log = company.log.vkey();
    let checkpoint = cosigned_empty_checkpoint(&company, &witness);
    let reply = json!({"status":"accepted","state":"approved","manifest": new.hash()}).to_string();
    let gateway = FakeGateway::start(move |line, _| match line {
        "GET /v1/manifest" => (200, published.clone()),
        "GET /v1/log/key" => (200, format!("{log}\n")),
        "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
        "POST /v1/nonce" => (200, json!({"nonce":"accept-nonce"}).to_string()),
        "POST /v1/device/accept" => (200, reply.clone()),
        _ => not_found(),
    })
    .await;
    let (dir, owner) = accept_home(&gateway.url, &company, &old);
    let home = Home(dir.path().to_path_buf());
    let device = DeviceKey::load(&home.0).unwrap();

    assert_eq!(
        accept(&home, true, false, &std::env::current_exe().unwrap())
            .await
            .unwrap(),
        ExitCode::SUCCESS
    );
    assert_eq!(
        gateway.posts(),
        ["POST /v1/nonce", "POST /v1/device/accept"]
    );
    let sent: AcceptRequest =
        serde_json::from_str(&gateway.bodies("POST /v1/device/accept")[0]).unwrap();
    sent.verify().unwrap();
    assert_eq!(sent.previous, ManifestHash::of(old.as_bytes()));
    assert_eq!(&sent.manifest, new.hash());
    assert_eq!(sent.nonce, "accept-nonce");
    assert_eq!(sent.owner.key, PublicKey::from(&owner));
    assert_eq!(sent.device_key, device.public_key());
    assert_eq!(
        std::fs::read_to_string(home.file("manifest.toml")).unwrap(),
        new_toml
    );
    let enrolment = home.enrolment().unwrap();
    assert_eq!(&enrolment.manifest, new.hash());
    assert!(enrolment.log_entries.is_none());

    assert_eq!(
        accept(&home, true, false, &std::env::current_exe().unwrap())
            .await
            .unwrap(),
        ExitCode::SUCCESS
    );
    assert_eq!(gateway.posts().len(), 2, "nothing is left to accept");
}

#[tokio::test]
async fn a_refused_acceptance_keeps_the_signed_manifest() {
    let company = Company::new();
    let witness = Witness::new();
    let old = witnessed_manifest(&witness);
    let published = Company::published(&with_password_rule(&old), &company.key);
    let log = company.log.vkey();
    let checkpoint = cosigned_empty_checkpoint(&company, &witness);
    let gateway = FakeGateway::start(move |line, _| match line {
        "GET /v1/manifest" => (200, published.clone()),
        "GET /v1/log/key" => (200, log.clone()),
        "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
        "POST /v1/nonce" => (200, json!({"nonce":"n"}).to_string()),
        "POST /v1/device/accept" => (403, json!({"status":"denied"}).to_string()),
        _ => not_found(),
    })
    .await;
    let (dir, _) = accept_home(&gateway.url, &company, &old);
    let before = snapshot(dir.path());
    let home = Home(dir.path().to_path_buf());
    assert_eq!(
        accept(&home, true, false, &std::env::current_exe().unwrap())
            .await
            .unwrap(),
        ExitCode::FAILURE
    );
    // The checkpoint the gateway signed is verified and kept whatever the owner decides.
    let mut after = snapshot(dir.path());
    after.remove("log-checkpoint.txt");
    let mut before = before;
    before.remove("log-checkpoint.txt");
    assert_eq!(after, before);
}

#[test]
fn accept_lists_a_schedule_change_like_any_other_change() {
    let old = Manifest::parse(demo_manifest().as_bytes()).unwrap();
    let faster = Manifest::parse(
        demo_manifest()
            .replace("interval = \"55m\"", "interval = \"30m\"")
            .as_bytes(),
    )
    .unwrap();
    assert_eq!(
        manifest_changes(&old, &faster),
        [
            "automatic claims: only while vpn.example.org answers at 10.0.0.1:443, every 30 minutes, and at once when a result gets worse or a failing control passes again (was only while vpn.example.org answers at 10.0.0.1:443, every 55 minutes, and at once when a result gets worse or a failing control passes again)"
        ]
    );
    let none = Manifest::parse(without_schedule().as_bytes()).unwrap();
    assert_eq!(
        manifest_changes(&none, &old),
        [
            "automatic claims: only while vpn.example.org answers at 10.0.0.1:443, every 55 minutes, and at once when a result gets worse or a failing control passes again (was none)"
        ]
    );
    assert_eq!(
        manifest_changes(&old, &none),
        [
            "automatic claims: none (was only while vpn.example.org answers at 10.0.0.1:443, every 55 minutes, and at once when a result gets worse or a failing control passes again)"
        ]
    );
    assert!(manifest_changes(&old, &old).is_empty());
}

#[tokio::test]
async fn accept_preview_lists_the_changes_and_writes_and_sends_nothing() {
    let company = Company::new();
    let witness = Witness::new();
    let old = witnessed_manifest(&witness);
    let new_toml = with_password_rule(&old).replacen("interval = \"55m\"", "interval = \"30m\"", 1);
    let published = Company::published(&new_toml, &company.key);
    let new = Manifest::parse(new_toml.as_bytes()).unwrap();
    let log = company.log.vkey();
    let checkpoint = cosigned_empty_checkpoint(&company, &witness);
    let gateway = FakeGateway::start(move |line, _| match line {
        "GET /v1/manifest" => (200, published.clone()),
        "GET /v1/log/key" => (200, format!("{log}\n")),
        "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
        _ => not_found(),
    })
    .await;
    let (dir, _) = accept_home(&gateway.url, &company, &old);
    let home = Home(dir.path().to_path_buf());
    let before = snapshot(dir.path());
    let (capture, json) = json_capture();

    let code = accept_preview_json(&home, false, json).await;

    assert_eq!(code, ExitCode::SUCCESS);
    assert_eq!(snapshot(dir.path()), before, "no file written");
    assert!(gateway.posts().is_empty(), "{:?}", gateway.posts());
    let preview: Value = serde_json::from_str(&capture.text()).expect("one JSON document");
    assert_eq!(
        preview["signed_hash"],
        ManifestHash::of(old.as_bytes()).as_str()
    );
    assert_eq!(preview["published_hash"], new.hash().as_str());
    let changes = preview["changes"].as_array().unwrap();
    let password = changes
        .iter()
        .find(|change| change["id"] == "password_min_length")
        .expect("the added control");
    assert!(password["before"].is_null());
    assert!(password["after"].as_str().unwrap().contains("must be"));
    let schedule = changes
        .iter()
        .find(|change| change["id"] == "schedule")
        .unwrap();
    assert!(schedule["before"].as_str().unwrap().contains("55 minutes"));
    assert!(schedule["after"].as_str().unwrap().contains("30 minutes"));
    assert!(changes.iter().all(|change| change.get("line").is_none()));
    assert_eq!(preview["schedule_widened"], true);
}

#[tokio::test]
async fn accept_preview_keeps_its_keys_and_shows_the_widened_schedule_whatever_the_setting() {
    let company = Company::new();
    let witness = Witness::new();
    let old = witnessed_manifest(&witness);
    let new_toml = old.replacen("interval = \"55m\"", "interval = \"30m\"", 1);
    let published = Company::published(&new_toml, &company.key);
    let log = company.log.vkey();
    let checkpoint = cosigned_empty_checkpoint(&company, &witness);
    let gateway = FakeGateway::start(move |line, _| match line {
        "GET /v1/manifest" => (200, published.clone()),
        "GET /v1/log/key" => (200, format!("{log}\n")),
        "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
        _ => not_found(),
    })
    .await;
    let (dir, _) = accept_home(&gateway.url, &company, &old);
    let home = Home(dir.path().to_path_buf());
    for auto_send in [true, false, true] {
        let mut config = device_config::DeviceConfig::load(&home).unwrap();
        config.auto_send = auto_send;
        config.save(&home).unwrap();
        let preview = accept_preview(&home, false).await.unwrap();
        assert!(preview.schedule_widened, "the change stays visible");
    }
    // An unreadable profile does not stop the preview.
    std::fs::write(home.file("device.json"), "{").unwrap();
    let preview = accept_preview(&home, false).await.unwrap();
    assert!(preview.schedule_widened);
    let keys: std::collections::BTreeSet<_> = serde_json::to_value(&preview)
        .unwrap()
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    let expected = [
        "signed_hash",
        "published_hash",
        "changes",
        "schedule_widened",
    ];
    assert_eq!(keys, expected.iter().map(|k| k.to_string()).collect());
}

#[tokio::test]
async fn accept_preview_of_an_unchanged_manifest_has_no_changes() {
    let company = Company::new();
    let witness = Witness::new();
    let toml = witnessed_manifest(&witness);
    let published = Company::published(&toml, &company.key);
    let log = company.log.vkey();
    let gateway = FakeGateway::start(move |line, _| match line {
        "GET /v1/manifest" => (200, published.clone()),
        "GET /v1/log/key" => (200, format!("{log}\n")),
        _ => not_found(),
    })
    .await;
    let (dir, _) = accept_home(&gateway.url, &company, &toml);
    let (capture, json) = json_capture();

    let code = accept_preview_json(&Home(dir.path().to_path_buf()), false, json).await;

    assert_eq!(code, ExitCode::SUCCESS);
    let preview: Value = serde_json::from_str(&capture.text()).unwrap();
    assert_eq!(preview["signed_hash"], preview["published_hash"]);
    assert_eq!(preview["changes"], json!([]));
    assert_eq!(preview["schedule_widened"], false);
}
