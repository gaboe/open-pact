use super::*;
use crate::accept::accept;
use crate::background;
use crate::claim;
use crate::device_config;
use crate::device_config::DeviceConfig;
use crate::fake_gateway::{Company, FakeGateway, Witness, not_found};
use crate::home::user_profile;
use crate::host;
use crate::join::plan::join_approval;
use crate::join::run::join_json_answers;
use crate::json_out;
use crate::locallog;
use crate::schedule;
use crate::test_support::{
    ClaimFixture, accept_home, always_schedule, claim_fixture, claim_fixture_replying,
    claim_fixture_slow, cosigned_empty_checkpoint, counting_host, demo_manifest,
    enrolled_home_with, executable, first_send_pending, grown_checkpoint, json_capture,
    save_approval, step_5_with, valid_pair, with_password_rule, witnessed_manifest,
};
use crate::{APPROVAL_NEEDED_CODE, ApprovedSetup, SETUP_FAILED_CODE, Toggle};
use anyhow::Result;
use open_pact_core::{ManifestHash, dev_key};
use serde_json::{Value, json};
use std::fs;
use std::time::Duration;

#[tokio::test]
async fn a_system_choice_that_cannot_be_installed_waits_and_keeps_the_user_job() {
    let company = Company::new();
    let dir = tempfile::tempdir().unwrap();
    let home = enrolled_home_with(dir.path(), "", &company, &always_schedule());
    // An active user job is on while the owner switches to SYSTEM.
    home.write(
        device_config::FILE,
        br#"{"auto_send": true, "run_as": "user"}"#,
    )
    .unwrap();
    let choices = SetupChoices {
        auto_send: true,
        run_as: device_config::RunAs::System,
        stop: None,
    };
    // Only Windows can install a SYSTEM job, so the install fails here. Step 5 fails with it, and
    // it is not marked as done, so the next join does it again.
    let error = apply_setup(&home, choices, &std::env::current_exe().unwrap())
        .await
        .unwrap_err();
    assert!(error.is::<SetupFailed>(), "{error:#}");
    let config = device_config::DeviceConfig::load(&home).unwrap();
    assert!(config.system_job_pending && !config.setup_answered);
    assert!(config.auto_send);
    assert_eq!(config.run_as, device_config::RunAs::User);
    // The resumed wizard does step 5 again: nothing says that it was done.
    assert_eq!(wizard_resume(&home).unwrap(), WizardResume::Setup);
    // A choice that is not SYSTEM clears the pending state.
    let choices = SetupChoices {
        auto_send: false,
        run_as: device_config::RunAs::User,
        stop: None,
    };
    let _ = apply_setup(&home, choices, &std::env::current_exe().unwrap()).await;
    assert!(
        !device_config::DeviceConfig::load(&home)
            .unwrap()
            .system_job_pending
    );
    let saved = std::fs::read_to_string(home.file(device_config::FILE)).unwrap();
    assert!(!saved.contains("system_job_pending"), "{saved}");
}

#[test]
fn a_failed_user_job_install_names_the_retry_and_a_failed_system_install_names_status() {
    let error = anyhow::anyhow!("access is denied");
    let user = install_failure(&error, false, "open-pact-client").0;
    assert!(
        user.starts_with("The job was not installed: access is denied\n"),
        "{user}"
    );
    assert!(
        user.ends_with("Run `open-pact-client join` to try again."),
        "{user}"
    );
    assert!(!user.contains("Status shows"), "{user}");
    let system = install_failure(&error, true, "open-pact-client").0;
    assert!(
        system.ends_with("Status shows what is left to fix."),
        "{system}"
    );
    assert!(!system.contains("join"), "{system}");
}

/// The command line prints the whole text. A session that an app runs gets the cause, and the
/// scripts for IT apart.
#[tokio::test]
async fn a_failed_step_gives_an_app_the_cause_and_the_scripts_apart() {
    let error = ItText::say("The machine client is not installed.")
        .then_script_inline("Install it from an elevated prompt:", "& {\nBLOCK\n}")
        .into_error();
    let cli = install_failure(&error, true, "open-pact-client");
    assert!(cli.0.contains("BLOCK"), "{}", cli.0);
    assert!(cli.1.is_empty());
    let app = json_out::scope(
        json_out::Json::observed(json_out::Answers::default(), |_| {}),
        async { Ok::<_, anyhow::Error>(install_failure(&error, true, "open-pact-client")) },
    )
    .await
    .unwrap();
    assert_eq!(
        app.0,
        "The job was not installed: The machine client is not installed.\nWhat you approved stays. Status shows what is left to fix."
    );
    assert_eq!(
        app.1,
        ["Install it from an elevated prompt:\n& {\nBLOCK\n}"]
    );
    let removal = json_out::scope(
        json_out::Json::observed(json_out::Answers::default(), |_| {}),
        async { Ok::<_, anyhow::Error>(removal_failure(&error, "open-pact-client")) },
    )
    .await
    .unwrap();
    assert!(!removal.0.contains("BLOCK"), "{}", removal.0);
    assert_eq!(removal.1.len(), 1);
}

#[test]
fn a_nonce_refusal_is_not_a_denial_of_the_first_check() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home(dir.path().to_path_buf());
    let refusal = serde_json::to_vec(&json!({
        "status": "denied",
        "reasons": ["expired nonce"]
    }))
    .unwrap();
    locallog::append_with_status(&home.file("claims.jsonl"), b"claim", &refusal, Some(403))
        .unwrap();
    assert!(
        !last_claim_denied(&home),
        "the gateway looked at no result, so the join hint stays"
    );
}

#[test]
fn wizard_resume_requires_a_verified_first_check() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home(dir.path().to_path_buf());
    assert_eq!(wizard_resume(&home).unwrap(), WizardResume::Setup);
    fs::write(home.file(device_config::FILE), "{}").unwrap();
    assert_eq!(
        wizard_resume(&home).unwrap(),
        WizardResume::Setup,
        "a device.json that step 5 never answered does not skip step 5"
    );
    fs::write(
        home.file(device_config::FILE),
        r#"{"setup_answered": true}"#,
    )
    .unwrap();
    assert_eq!(wizard_resume(&home).unwrap(), WizardResume::FirstCheck);
    locallog::append(&home.file("claims.jsonl"), b"sent", b"upstream unavailable").unwrap();
    assert_eq!(wizard_resume(&home).unwrap(), WizardResume::FirstCheck);
    assert!(!last_claim_denied(&home), "a lost response is not a denial");
    let denied = serde_json::to_vec(&json!({
        "status": "denied",
        "reasons": ["screen_lock = none, le_5min required, grace 1d ended"]
    }))
    .unwrap();
    locallog::append_with_status(
        &home.file("claims.jsonl"),
        b"denied claim",
        &denied,
        Some(403),
    )
    .unwrap();
    assert_eq!(wizard_resume(&home).unwrap(), WizardResume::FirstCheck);
    assert!(
        last_claim_denied(&home),
        "check leaves out the join hint after a denial"
    );

    let certificate = "fictional certificate";
    let ca = "fictional certificate authority";
    let response = serde_json::to_vec(&json!({
        "status": "accepted",
        "warnings": [],
        "certificate_pem": certificate,
        "ca_pem": ca,
        "log_checkpoint": "fictional verified checkpoint"
    }))
    .unwrap();
    locallog::append_with_status(
        &home.file("claims.jsonl"),
        b"failed HTTP exchange",
        &response,
        Some(502),
    )
    .unwrap();
    assert_eq!(wizard_resume(&home).unwrap(), WizardResume::FirstCheck);
    locallog::append_with_status(
        &home.file("claims.jsonl"),
        b"verified claim",
        &response,
        Some(200),
    )
    .unwrap();
    assert_eq!(wizard_resume(&home).unwrap(), WizardResume::FirstCheck);
    fs::write(home.file("vpn-cert.pem"), certificate).unwrap();
    fs::write(home.file("ca.pem"), ca).unwrap();
    assert_eq!(wizard_resume(&home).unwrap(), WizardResume::Complete);

    let valid = fs::read_to_string(home.file("claims.jsonl"))
        .unwrap()
        .lines()
        .last()
        .unwrap()
        .as_bytes()
        .to_vec();
    let mut bad_hash: Value = serde_json::from_slice(&valid).unwrap();
    bad_hash["sent_sha256"] = json!("00".repeat(32));
    let mut history = serde_json::to_vec(&bad_hash).unwrap();
    history.push(b'\n');
    history.extend_from_slice(&valid);
    history.push(b'\n');
    history.extend_from_slice(b"{\"time\":\n");
    fs::write(home.file("claims.jsonl"), &history).unwrap();
    let (valid_records, damaged) = locallog::read_lenient(&home.file("claims.jsonl")).unwrap();
    assert_eq!(valid_records.len(), 1);
    assert_eq!(damaged, 2);
    assert_eq!(wizard_resume(&home).unwrap(), WizardResume::Complete);
    assert_eq!(fs::read(home.file("claims.jsonl")).unwrap(), history);
}

fn setup_context(toml: &str, os: Os) -> SetupContext {
    SetupContext {
        manifest: Manifest::parse(toml.as_bytes()).unwrap(),
        os,
        current: device_config::DeviceConfig::default(),
        elevated: false,
        stop: None,
        stop_error: None,
    }
}

#[test]
fn setup_answers_default_the_job_to_system_for_an_elevated_new_windows_device() {
    let context = |os, elevated, answered, run_as| {
        let mut context = setup_context(&demo_manifest(), os);
        context.elevated = elevated;
        context.current.setup_answered = answered;
        context.current.run_as = run_as;
        context
    };
    let on = json_out::Answers {
        auto_send: true,
        ..json_out::Answers::default()
    };
    let user = device_config::RunAs::User;
    let system = device_config::RunAs::System;
    assert_eq!(
        setup_answers(&context(Os::Windows, true, false, user), &on).run_as,
        system
    );
    assert_eq!(
        setup_answers(&context(Os::Windows, false, false, user), &on).run_as,
        user
    );
    assert_eq!(
        setup_answers(&context(Os::Windows, true, true, user), &on).run_as,
        user
    );
    assert_eq!(
        setup_answers(&context(Os::Macos, true, false, user), &on).run_as,
        user
    );
    let off = json_out::Answers::default();
    assert_eq!(
        setup_answers(&context(Os::Windows, true, false, user), &off).run_as,
        user,
        "no job, no change"
    );
}

#[tokio::test]
async fn step_five_saves_the_choices_and_counts_as_done() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home(dir.path().to_path_buf());
    assert_eq!(wizard_resume(&home).unwrap(), WizardResume::Setup);
    apply_setup(
        &home,
        SetupChoices {
            auto_send: false,
            run_as: device_config::RunAs::User,
            stop: None,
        },
        &std::env::current_exe().unwrap(),
    )
    .await
    .unwrap();
    let config = device_config::DeviceConfig::load(&home).unwrap();
    assert!(!config.auto_send);
    assert_eq!(wizard_resume(&home).unwrap(), WizardResume::FirstCheck);
}

/// What step 5 of a resumed join says, from a device with no saved list, to a caller that
/// gives its answers up front.
async fn first_approval(fixture: &ClaimFixture) -> ApprovalNeeded {
    let error = json_out::scope(
        json_out::Json::observed(json_out::Answers::default(), |_| {}),
        setup_device(&fixture.home, false, &std::env::current_exe().unwrap()),
    )
    .await
    .unwrap_err();
    error.downcast::<ApprovalNeeded>().expect("typed error")
}

#[tokio::test]
async fn step_5_does_a_shown_list_only_while_it_is_the_list_the_device_would_do_now() {
    let fixture = claim_fixture_replying(
        None,
        |signed| signed.to_string(),
        grown_checkpoint,
        valid_pair,
        None,
        None,
    )
    .await;
    // No explicit answer: nothing is approved, and the list comes back with its settings.
    let needed = first_approval(&fixture).await;
    assert!(!needed.steps.is_empty());
    // The same list, passed back, is done.
    let answers = json_out::Answers {
        auto_send: needed.auto_send,
        approved: json_out::Approval::Shown(needed.approved()),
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
async fn step_5_asks_again_when_the_job_changed_after_the_list_was_shown() {
    let fixture = claim_fixture_replying(
        None,
        |signed| signed.to_string(),
        grown_checkpoint,
        valid_pair,
        None,
        None,
    )
    .await;
    let needed = first_approval(&fixture).await;
    // Another process registers the job while the owner reads the list.
    let _jobs = schedule::FakeJobs::always(schedule::fake_user_job(Some("registration-a")));
    let mut shown = needed.approved();
    shown.auto_send = false;
    let (capture, json) = json_capture();
    let error = json_out::scope(json, async {
        let error = setup_device(&fixture.home, false, &std::env::current_exe().unwrap())
            .await
            .unwrap_err();
        let _ = json_out::failed_error(&error);
        error
    })
    .await;
    // The first run above has no answers, so it asks for approval again. A caller that shows
    // the old list gets the new one.
    assert!(error.is::<ApprovalNeeded>(), "{error:#}");
    assert_eq!(
        capture.lines().last().unwrap()["code"],
        APPROVAL_NEEDED_CODE
    );
    let answers = json_out::Answers {
        auto_send: false,
        approved: json_out::Approval::Shown(shown),
        ..json_out::Answers::default()
    };
    let error = json_out::scope(json_out::Json::observed(answers, |_| {}), async {
        setup_device(&fixture.home, false, &std::env::current_exe().unwrap())
            .await
            .unwrap_err()
    })
    .await;
    let changed = error.downcast_ref::<PlanChanged>().expect("typed error");
    assert!(
        changed
            .steps
            .iter()
            .any(|step| step.contains("stop the job that runs now")),
        "{:?}",
        changed.steps
    );
    assert!(!DeviceConfig::load(&fixture.home).unwrap().setup_answered);
}

#[tokio::test]
async fn an_approval_is_for_the_manifest_the_owner_signed() {
    let fixture = claim_fixture().await;
    // The owner approved a list for another manifest. `accept` moved the device to this one
    // while the join waited for IT.
    save_approval(&fixture.home, true);
    DeviceConfig {
        join_approval: DeviceConfig::load(&fixture.home)
            .unwrap()
            .join_approval
            .map(|approval| device_config::JoinApproval {
                manifest: Some(ManifestHash::of(b"the manifest the owner signed first\n")),
                ..approval
            }),
        ..DeviceConfig::load(&fixture.home).unwrap()
    }
    .save(&fixture.home)
    .unwrap();

    // A caller with no explicit answer gets the list for this manifest and does nothing.
    let error = step_5_with(&fixture, json_out::Answers::default())
        .await
        .unwrap_err();
    let needed = error.downcast_ref::<ApprovalNeeded>().expect("typed error");
    assert!(!needed.steps.is_empty());
    let saved = DeviceConfig::load(&fixture.home).unwrap();
    assert!(
        !saved.setup_answered && !saved.auto_send,
        "nothing was done"
    );

    // The flags ask for the opposite of what the old approval holds: the old approval does not
    // run and is dropped. The caller gets the list the flags would do, and the same flags on
    // the next call approve it.
    let flags = json_out::Answers {
        auto_send: false,
        approved: json_out::Approval::Flags,
        ..json_out::Answers::default()
    };
    let error = step_5_with(&fixture, flags.clone()).await.unwrap_err();
    let changed = error.downcast_ref::<PlanChanged>().expect("typed error");
    assert!(!changed.auto_send, "{changed:?}");
    let saved = DeviceConfig::load(&fixture.home).unwrap();
    assert!(!saved.setup_answered && saved.join_approval.is_none());
    let code = step_5_with(&fixture, flags).await.unwrap();
    assert_eq!(code, ExitCode::SUCCESS);
    assert!(DeviceConfig::load(&fixture.home).unwrap().setup_answered);
}

#[tokio::test]
async fn joining_under_a_schedule_installs_the_job_and_saves_sending_on() {
    let fixture = claim_fixture().await;
    PRETEND_JOB_ON.set(true);
    let flags = json_out::Answers {
        auto_send: true,
        ..json_out::Answers::default()
    };
    let needed = step_5_with(&fixture, flags.clone())
        .await
        .unwrap_err()
        .downcast::<ApprovalNeeded>()
        .expect("typed error");
    let answers = json_out::Answers {
        auto_send: needed.auto_send,
        approved: json_out::Approval::Shown(needed.approved()),
        ..json_out::Answers::default()
    };
    let code = step_5_with(&fixture, answers).await;
    PRETEND_JOB_ON.set(false);
    assert_eq!(code.unwrap(), ExitCode::SUCCESS);
    let saved = DeviceConfig::load(&fixture.home).unwrap();
    assert!(saved.auto_send && saved.setup_answered);
}

#[test]
fn joining_without_a_schedule_installs_no_job() {
    let witness = Witness::new();
    let toml = witnessed_manifest(&witness);
    let cut = &toml[..toml.find("\n[schedule]").unwrap()];
    let manifest = Manifest::parse(format!("{cut}\n").as_bytes()).unwrap();
    assert!(manifest.body().schedule.is_none());
    let current = DeviceConfig::default();
    let approval = join_approval(
        &manifest,
        current_os().unwrap(),
        false,
        &current,
        true,
        None,
    );
    assert!(!approval.auto_send);
    assert!(!approval_choices(&approval, &manifest, false).auto_send);
}

#[tokio::test]
async fn a_resume_that_confirmed_a_list_keeps_it_when_the_job_step_fails() {
    let fixture = claim_fixture().await;
    let error = step_5_with(
        &fixture,
        json_out::Answers {
            auto_send: true,
            ..json_out::Answers::default()
        },
    )
    .await
    .unwrap_err();
    let needed = error.downcast::<ApprovalNeeded>().expect("typed error");
    assert!(needed.auto_send, "the manifest sends automatically");
    // The job cannot be installed: step 5 fails at its job step.
    FAIL_JOB_STEP.set(true);
    let answers = json_out::Answers {
        auto_send: needed.auto_send,
        approved: json_out::Approval::Shown(needed.approved()),
        ..json_out::Answers::default()
    };
    let error = step_5_with(&fixture, answers).await.unwrap_err();
    assert!(error.is::<SetupFailed>(), "{error:#}");
    let saved = DeviceConfig::load(&fixture.home).unwrap();
    assert!(!saved.setup_answered, "step 5 is not done");
    assert!(
        saved.join_approval.is_some(),
        "the list the owner confirmed stays"
    );

    // A resume with no flags runs that list: it does not ask again.
    let error = step_5_with(&fixture, json_out::Answers::default())
        .await
        .unwrap_err();
    assert!(
        error.is::<SetupFailed>(),
        "the stored approval runs and fails again, it does not ask: {error:#}"
    );
    FAIL_JOB_STEP.set(false);
}

#[tokio::test]
async fn a_job_that_is_registered_while_sending_is_off_is_a_step_of_the_list() {
    let fixture = claim_fixture().await;
    // The device config says sending is off, and the OS holds a job anyway.
    let _jobs = schedule::FakeJobs::always(schedule::fake_user_job(Some("registration-a")));
    let off = json_out::Answers::default();
    let error = step_5_with(&fixture, off).await.unwrap_err();
    let needed = error.downcast_ref::<ApprovalNeeded>().expect("typed error");
    assert!(
        needed
            .steps
            .iter()
            .any(|step| step.contains("stop the job that runs now")),
        "{:?}",
        needed.steps
    );
}

#[tokio::test]
async fn a_job_that_is_loaded_without_a_file_is_refused_and_not_ignored() {
    let fixture = claim_fixture().await;
    let _jobs = schedule::FakeJobs::always(schedule::fake_user_job(None));
    let error = step_5_with(&fixture, json_out::Answers::default())
        .await
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("loaded but its file is missing"),
        "{error:#}"
    );
    assert!(!DeviceConfig::load(&fixture.home).unwrap().setup_answered);
}

#[tokio::test]
async fn a_job_registered_after_the_approval_is_left_alone_and_the_list_changes() {
    let fixture = claim_fixture().await;
    let needed = first_approval(&fixture).await;
    // The owner approved sending off while no job existed.
    let mut shown = needed.approved();
    shown.auto_send = false;
    shown.steps = {
        let context = super::setup_context(&fixture.home).unwrap();
        let now = setup_answers(&context, &json_out::Answers::default());
        action_lines(
            &after_approval_actions(&fixture.home, &context.manifest, context.os, &now).unwrap(),
        )
    };
    // The first read of the job (the list) finds none. Another process registers one before
    // step 5 changes anything: the second read finds it.
    let _jobs = schedule::FakeJobs::reads(vec![
        schedule::fake_no_job(),
        schedule::fake_user_job(Some("registration-b")),
    ]);
    let answers = json_out::Answers {
        auto_send: false,
        approved: json_out::Approval::Shown(shown),
        ..json_out::Answers::default()
    };
    let error = step_5_with(&fixture, answers).await.unwrap_err();
    let changed = error.downcast_ref::<PlanChanged>().expect("typed error");
    assert!(
        changed
            .steps
            .iter()
            .any(|step| step.contains("stop the job that runs now")),
        "{:?}",
        changed.steps
    );
    let saved = DeviceConfig::load(&fixture.home).unwrap();
    assert!(!saved.setup_answered, "step 5 did not finish");
}

#[tokio::test]
async fn step_5_stops_only_the_job_that_the_approved_list_names() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home(dir.path().join("client"));
    let stop = |identity: &str| {
        Some(device_config::StoppedJob {
            id: "org.open-pact.report.0123456789abcdef".into(),
            identity: Some(identity.into()),
            system: false,
        })
    };
    let choices = |stop| SetupChoices {
        auto_send: false,
        run_as: device_config::RunAs::User,
        stop,
    };
    // Registered another way than the list says.
    let _jobs = schedule::FakeJobs::always(schedule::fake_user_job(Some("registration-b")));
    let error = apply_setup(&home, choices(stop("registration-a")), &executable())
        .await
        .unwrap_err();
    assert!(error.is::<JobChanged>(), "{error:#}");
    // A job that the list did not name.
    let error = apply_setup(&home, choices(None), &executable())
        .await
        .unwrap_err();
    assert!(error.is::<JobChanged>(), "{error:#}");
    assert!(
        !home.file(device_config::FILE).exists(),
        "nothing was written"
    );
    // The job of the list is the job that is there: step 5 goes on.
    drop(_jobs);
    let _jobs = schedule::FakeJobs::always(schedule::fake_user_job(Some("registration-a")));
    apply_setup(&home, choices(stop("registration-a")), &executable())
        .await
        .unwrap();
    assert!(DeviceConfig::load(&home).unwrap().setup_answered);
}

fn shown_list(home: &Home, auto_send: bool) -> ApprovedSetup {
    let context = super::setup_context(home).unwrap();
    let now = setup_answers(
        &context,
        &json_out::Answers {
            auto_send,
            ..json_out::Answers::default()
        },
    );
    ApprovedSetup {
        auto_send: now.auto_send,
        steps: action_lines(
            &after_approval_actions(home, &context.manifest, context.os, &now).unwrap(),
        ),
        identity: setup_identity(&context, &now),
    }
}

#[tokio::test]
async fn step_5_asks_again_when_the_confirmed_list_is_for_another_manifest() {
    let fixture = claim_fixture().await;
    let needed = first_approval(&fixture).await;
    assert_eq!(
        needed.identity.manifest,
        fixture.home.signed_manifest().unwrap().hash().clone()
    );
    // The text of the steps is the same: only the manifest that the app showed is another one.
    let mut shown = needed.approved();
    shown.identity.manifest = ManifestHash::of(b"another manifest with other checks");
    let answers = json_out::Answers {
        auto_send: needed.auto_send,
        approved: json_out::Approval::Shown(shown.clone()),
        ..json_out::Answers::default()
    };
    let error = step_5_with(&fixture, answers).await.unwrap_err();
    let changed = error.downcast_ref::<PlanChanged>().expect("typed error");
    assert_eq!(changed.steps, shown.steps, "the same lines");
    assert_eq!(changed.identity, needed.identity);
    assert!(!DeviceConfig::load(&fixture.home).unwrap().setup_answered);
}

#[tokio::test]
async fn step_5_asks_again_when_another_registration_of_the_same_job_took_its_place() {
    let fixture = claim_fixture().await;
    let _jobs = schedule::FakeJobs::always(schedule::fake_user_job(Some("registration-a")));
    let shown = shown_list(&fixture.home, false);
    assert!(
        shown
            .identity
            .job
            .as_deref()
            .unwrap()
            .contains("registration-a")
    );
    // Another process registers a job of the same name and place, in another way, while the
    // owner reads the list. The text of the steps is the same.
    drop(_jobs);
    let _jobs = schedule::FakeJobs::always(schedule::fake_user_job(Some("registration-b")));
    let answers = json_out::Answers {
        auto_send: false,
        approved: json_out::Approval::Shown(shown.clone()),
        ..json_out::Answers::default()
    };
    let error = step_5_with(&fixture, answers).await.unwrap_err();
    let changed = error.downcast_ref::<PlanChanged>().expect("typed error");
    assert_eq!(changed.steps, shown.steps, "the same lines");
    assert!(
        changed
            .identity
            .job
            .as_deref()
            .unwrap()
            .contains("registration-b")
    );
    assert!(!DeviceConfig::load(&fixture.home).unwrap().setup_answered);
    // The list that the app shows again is the one that runs.
    let again = json_out::Answers {
        auto_send: false,
        approved: json_out::Approval::Shown(changed.approved()),
        ..json_out::Answers::default()
    };
    let result = step_5_with(&fixture, again).await;
    assert!(
        !result.is_err_and(|error| error.is::<PlanChanged>()),
        "the new list is accepted"
    );
}

#[tokio::test]
async fn a_confirmed_list_is_compared_also_while_a_saved_approval_is_still_valid() {
    let fixture = claim_fixture().await;
    save_approval(&fixture.home, false);
    // The saved approval is valid: it would run without a word. The app confirms another
    // manifest, so the confirmation is compared and does not run.
    let mut shown = shown_list(&fixture.home, false);
    shown.identity.manifest = ManifestHash::of(b"the manifest the app showed");
    let answers = json_out::Answers {
        auto_send: false,
        approved: json_out::Approval::Shown(shown),
        ..json_out::Answers::default()
    };
    let error = step_5_with(&fixture, answers).await.unwrap_err();
    let changed = error.downcast_ref::<PlanChanged>().expect("typed error");
    assert_eq!(
        changed.identity.manifest,
        fixture.home.signed_manifest().unwrap().hash().clone()
    );
    let saved = DeviceConfig::load(&fixture.home).unwrap();
    assert!(!saved.setup_answered);
    assert!(saved.join_approval.is_some(), "the saved approval stays");
    // The list that matches the device runs.
    let answers = json_out::Answers {
        auto_send: false,
        approved: json_out::Approval::Shown(changed.approved()),
        ..json_out::Answers::default()
    };
    let result = step_5_with(&fixture, answers).await;
    assert!(!result.is_err_and(|error| error.is::<PlanChanged>()));
    assert!(DeviceConfig::load(&fixture.home).unwrap().setup_answered);
}

#[tokio::test]
async fn a_job_that_is_gone_since_the_list_was_approved_is_a_finished_step() {
    let fixture = claim_fixture().await;
    let stopped = device_config::StoppedJob {
        id: "org.open-pact.report.0123456789abcdef".into(),
        identity: Some("registration-a".into()),
        system: false,
    };
    DeviceConfig {
        join_approval: Some(device_config::JoinApproval {
            manifest: Some(fixture.home.signed_manifest().unwrap().hash().clone()),
            auto_send: false,
            run_as: device_config::RunAs::User,
            stops_job: Some(stopped.clone()),

            _legacy_folders: Default::default(),
        }),
        ..DeviceConfig::load(&fixture.home).unwrap()
    }
    .save(&fixture.home)
    .unwrap();
    // An earlier run stopped the job and ended before it saved `setup_answered`.
    let _jobs = schedule::FakeJobs::always(schedule::fake_no_job());
    let context = super::setup_context(&fixture.home).unwrap();
    let (choices, stale) = setup_choices(&context);
    assert!(!stale, "the approval still holds");
    assert_eq!(choices.stop, Some(stopped));
    let result = step_5_with(&fixture, json_out::Answers::default()).await;
    assert!(!result.is_err_and(|error| error.is::<PlanChanged>()));
    let saved = DeviceConfig::load(&fixture.home).unwrap();
    assert!(
        saved.setup_answered,
        "the step is done and the approval is spent"
    );
    assert!(saved.join_approval.is_none());
    // A job that the approval did not name is not a finished step.
    let _jobs = schedule::FakeJobs::always(schedule::fake_user_job(Some("registration-b")));
    let other = approval_without_job(&fixture.home);
    let (_, stale) = setup_choices(&other);
    assert!(stale, "a job that the list does not name asks again");
}

/// The context of step 5 with a saved approval that names no job.
fn approval_without_job(home: &Home) -> SetupContext {
    let mut context = super::setup_context(home).unwrap();
    context.current.join_approval = Some(device_config::JoinApproval {
        manifest: Some(context.manifest.hash().clone()),
        auto_send: false,
        run_as: device_config::RunAs::User,
        stops_job: None,

        _legacy_folders: Default::default(),
    });
    context
}

#[tokio::test]
async fn a_scoped_schedule_off_with_no_job_changes_nothing_and_succeeds() {
    let fixture = claim_fixture().await;
    let _jobs = schedule::FakeJobs::always(schedule::fake_no_job());
    let mut config = DeviceConfig::load(&fixture.home).unwrap();
    config.auto_send = true;
    config.save(&fixture.home).unwrap();
    schedule::run(
        &fixture.home,
        schedule::Command::Off {
            dry_run: false,
            system: true,
        },
        std::path::Path::new("/fictional/open-pact-client"),
    )
    .await
    .unwrap();
    assert!(DeviceConfig::load(&fixture.home).unwrap().auto_send);
}

#[test]
fn a_registered_system_task_is_a_job_whatever_auto_send_says() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home(dir.path().join("client"));
    let os = current_os().unwrap();
    // An elevated account reads the task: its registration is the identity.
    let _jobs = schedule::FakeJobs::always(schedule::fake_system_job(
        schedule::SystemRegistration::Read(Some("task-xml-a".into())),
    ));
    let job = registered_job(&home, os)
        .unwrap()
        .expect("the SYSTEM task is a job");
    assert!(job.system);
    assert_eq!(job.identity.as_deref(), Some("task-xml-a"));
    // The device config does not name it: the flag is off, and the task is there.
    assert!(!DeviceConfig::load(&home).unwrap().auto_send);
    // A standard account cannot read it: the job has no identity, and it is still a job.
    drop(_jobs);
    let _jobs = schedule::FakeJobs::always(schedule::fake_system_job(
        schedule::SystemRegistration::Unreadable,
    ));
    let job = registered_job(&home, os)
        .unwrap()
        .expect("the SYSTEM task is a job");
    assert!(job.system && job.identity.is_none());
    // No task, no job: the flag alone names nothing.
    drop(_jobs);
    let _jobs = schedule::FakeJobs::always(schedule::fake_no_job());
    assert_eq!(registered_job(&home, os).unwrap(), None);
}

#[tokio::test]
async fn step_5_asks_again_when_the_registration_of_the_system_task_changed() {
    let fixture = claim_fixture().await;
    let registered = |text: &str| {
        schedule::fake_system_job(schedule::SystemRegistration::Read(Some(text.into())))
    };
    let _jobs = schedule::FakeJobs::always(registered("task-xml-a"));
    let shown = shown_list(&fixture.home, false);
    assert!(
        shown
            .steps
            .iter()
            .any(|step| step.contains("stop the job that runs now")),
        "{:?}",
        shown.steps
    );
    // Another task of the same name, with another registration, took its place.
    drop(_jobs);
    let _jobs = schedule::FakeJobs::always(registered("task-xml-b"));
    let answers = json_out::Answers {
        auto_send: false,
        approved: json_out::Approval::Shown(shown.clone()),
        ..json_out::Answers::default()
    };
    let error = step_5_with(&fixture, answers).await.unwrap_err();
    let changed = error.downcast_ref::<PlanChanged>().expect("typed error");
    assert_eq!(changed.steps, shown.steps, "the same lines");
    assert!(
        changed
            .identity
            .job
            .as_deref()
            .unwrap()
            .contains("task-xml-b")
    );
    assert!(!DeviceConfig::load(&fixture.home).unwrap().setup_answered);
}

#[tokio::test]
async fn a_system_task_that_this_account_cannot_read_waits_for_it_and_is_not_removed() {
    let fixture = claim_fixture().await;
    let _jobs = schedule::FakeJobs::always(schedule::fake_system_job(
        schedule::SystemRegistration::Unreadable,
    ));
    // The list says so before it asks.
    let needed = first_approval(&fixture).await;
    let line = needed
        .steps
        .iter()
        .find(|step| step.contains("stop the job that runs now"))
        .expect("the SYSTEM task is a step");
    assert!(line.contains("cannot read SYSTEM jobs"), "{line}");
    assert!(line.contains("IT verifies it"), "{line}");
    // The step does nothing to it, and writes nothing, until IT verifies it.
    let stop = registered_job(&fixture.home, current_os().unwrap()).unwrap();
    let choices = SetupChoices {
        auto_send: false,
        run_as: device_config::RunAs::User,
        stop,
    };
    let before = DeviceConfig::load(&fixture.home).unwrap();
    let error = apply_setup(&fixture.home, choices, &executable())
        .await
        .unwrap_err();
    let failed = error.downcast_ref::<SetupFailed>().expect("typed error");
    assert!(failed.0.contains("Ask IT to verify it"), "{}", failed.0);
    // The verified client in Program Files when it is usable, else the Windows tools.
    assert!(
        failed.0.contains("schedule off") || failed.0.contains("schtasks.exe"),
        "{}",
        failed.0
    );
    // IT runs the text from an elevated prompt: it never names the copy that this user runs
    // (the app's copy in the user's profile, which a standard user can replace).
    let own = executable().display().to_string();
    assert!(!failed.0.contains(&own), "{}", failed.0);
    if let Some(profile) = user_profile() {
        let profile = profile.display().to_string();
        assert!(
            !failed.0.lines().skip(1).any(|line| line.contains(&profile)),
            "the instruction names a path under the user profile: {}",
            failed.0
        );
    }
    assert_eq!(DeviceConfig::load(&fixture.home).unwrap(), before);
}

/// A device that approved the first send for the old manifest and then ran `accept`, which
/// signed the new one. The first send has not happened yet.
async fn first_send_after_accept() -> (tempfile::TempDir, FakeGateway, Home, ManifestHash) {
    let company = Company::new();
    let witness = Witness::new();
    let old = witnessed_manifest(&witness);
    let new_toml = with_password_rule(&old);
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
    let (dir, _) = accept_home(&gateway.url, &company, &old);
    let home = Home(dir.path().to_path_buf());
    // Step 5 is done for the old manifest, and its first send did not happen (it failed).
    save_approval(&home, false);
    let mut config = DeviceConfig::load(&home).unwrap();
    config.setup_answered = true;
    config.save(&home).unwrap();
    // The owner runs accept: the signed manifest is another one now.
    assert_eq!(
        accept(&home, true, false, &std::env::current_exe().unwrap())
            .await
            .unwrap(),
        ExitCode::SUCCESS
    );
    assert_eq!(&home.enrolment().unwrap().manifest, new.hash());
    (dir, gateway, home, new.hash().clone())
}

#[tokio::test]
async fn a_resumed_first_send_asks_again_after_accept_signed_another_manifest() {
    // The job step stands in for the OS: no test installs a real LaunchAgent.
    PRETEND_JOB_ON.set(true);
    let (_dir, gateway, home, new) = first_send_after_accept().await;
    let approved_for = DeviceConfig::load(&home)
        .unwrap()
        .join_approval
        .expect("the approval is kept until the first send is done")
        .manifest;
    assert_ne!(approved_for.as_ref(), Some(&new));
    // The next join resumes at the first send: it asks, and sends nothing.
    let error = json_out::scope(
        json_out::Json::observed(json_out::Answers::default(), |_| {}),
        after_approval(&home, false, &std::env::current_exe().unwrap(), true),
    )
    .await
    .unwrap_err();
    let needed = error.downcast_ref::<ApprovalNeeded>().expect("typed error");
    assert_eq!(needed.identity.manifest, new);
    assert!(
        needed.steps.iter().any(|step| step.contains("first check")),
        "{:?}",
        needed.steps
    );
    assert!(
        !gateway.posts().contains(&"POST /v1/claim".to_string()),
        "{:?}",
        gateway.posts()
    );
    assert_eq!(
        DeviceConfig::load(&home)
            .unwrap()
            .join_approval
            .unwrap()
            .manifest,
        approved_for,
        "asking changes nothing"
    );
    // The app shows the line and passes it back: the send may go on, for this manifest.
    let answers = json_out::Answers {
        approved: json_out::Approval::Shown(needed.approved()),
        ..json_out::Answers::default()
    };
    assert!(
        json_out::scope(
            json_out::Json::observed(answers, |_| {}),
            first_send_consent(&home),
        )
        .await
        .unwrap(),
        "the shown line is approved"
    );
    assert_eq!(
        DeviceConfig::load(&home)
            .unwrap()
            .join_approval
            .unwrap()
            .manifest,
        Some(new),
        "a send that fails again does not ask a second time"
    );
}

#[tokio::test]
async fn a_resumed_first_send_in_a_terminal_asks_and_stops_on_a_no() {
    // The job step stands in for the OS: no test installs a real LaunchAgent.
    PRETEND_JOB_ON.set(true);
    let (_dir, gateway, home, new) = first_send_after_accept().await;
    let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let go_on = host::with_host(counting_host("n\n", &asked), first_send_consent(&home))
        .await
        .unwrap();
    assert!(!go_on, "no answer stops the send");
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(!gateway.posts().contains(&"POST /v1/claim".to_string()));
    let go_on = host::with_host(counting_host("y\n", &asked), first_send_consent(&home))
        .await
        .unwrap();
    assert!(go_on);
    assert_eq!(
        DeviceConfig::load(&home)
            .unwrap()
            .join_approval
            .unwrap()
            .manifest,
        Some(new)
    );
    // Asked for, and answered: a second run asks nothing.
    assert!(
        host::with_host(counting_host("", &asked), first_send_consent(&home))
            .await
            .unwrap()
    );
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 2);
}

/// `join --json` at the first send, with the answers that the flags give.
async fn join_json_first_send(
    fixture: &ClaimFixture,
    auto_send: Option<Toggle>,
    confirm_first_send: Option<ManifestHash>,
) -> Result<ExitCode> {
    let answers = join_json_answers(auto_send, confirm_first_send).unwrap();
    json_out::scope(
        json_out::Json::observed(answers, |_| {}),
        after_approval(&fixture.home, false, &executable(), true),
    )
    .await
}

fn sent_claims(fixture: &ClaimFixture) -> usize {
    fixture
        .gateway
        .posts()
        .iter()
        .filter(|post| *post == "POST /v1/claim")
        .count()
}

#[tokio::test]
async fn join_json_confirms_the_first_send_with_the_manifest_hash_of_its_flag() {
    // The owner approved the first send for another manifest, then `accept` signed this one.
    let fixture =
        first_send_pending(Some(ManifestHash::of(b"the manifest the owner approved\n"))).await;
    let signed = fixture.home.signed_manifest().unwrap().hash().clone();
    // The flags of the join do not confirm it: `--auto-send` is for step 5. The error names
    // the manifest hash that the confirming call passes back.
    for auto_send in [None, Some(Toggle::On), Some(Toggle::Off)] {
        let error = join_json_first_send(&fixture, auto_send, None)
            .await
            .unwrap_err();
        let needed = error.downcast_ref::<ApprovalNeeded>().expect("typed error");
        assert!(
            needed
                .steps
                .iter()
                .any(|step| step.contains(signed.as_str())),
            "{:?}",
            needed.steps
        );
        assert_eq!(needed.identity.manifest, signed);
    }
    // A hash of another manifest confirms nothing.
    let other = ManifestHash::of(b"another manifest\n");
    let error = join_json_first_send(&fixture, Some(Toggle::On), Some(other))
        .await
        .unwrap_err();
    assert!(error.is::<ApprovalNeeded>(), "{error:#}");
    assert_eq!(sent_claims(&fixture), 0, "nothing was sent");
    // The hash that the error named sends the first claim.
    let code = join_json_first_send(&fixture, None, Some(signed))
        .await
        .unwrap();
    assert_eq!(code, ExitCode::SUCCESS);
    assert_eq!(sent_claims(&fixture), 1);
    assert!(
        DeviceConfig::load(&fixture.home)
            .unwrap()
            .join_approval
            .is_none(),
        "an accepted first send spends the approval"
    );
}

#[tokio::test]
async fn a_device_that_an_older_client_left_without_an_approval_asks_before_its_first_send() {
    let fixture = first_send_pending(None).await;
    // The file as origin/main wrote it after step 5: no `join_approval`.
    fixture
        .home
        .write(
            device_config::FILE,
            br#"{"auto_send":false,"run_as":"user","setup_answered":true}"#,
        )
        .unwrap();
    assert!(
        DeviceConfig::load(&fixture.home)
            .unwrap()
            .join_approval
            .is_none()
    );
    let signed = fixture.home.signed_manifest().unwrap().hash().clone();
    // JSON: it asks, and sends nothing.
    let error = join_json_first_send(&fixture, Some(Toggle::On), None)
        .await
        .unwrap_err();
    let needed = error.downcast_ref::<ApprovalNeeded>().expect("typed error");
    assert_eq!(needed.identity.manifest, signed);
    assert!(
        needed
            .steps
            .iter()
            .any(|step| step.contains("No approval of the first send is saved")),
        "{:?}",
        needed.steps
    );
    assert_eq!(sent_claims(&fixture), 0);
    // A terminal asks too, and a no sends nothing.
    let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let go_on = host::with_host(
        counting_host("n\n", &asked),
        first_send_consent(&fixture.home),
    )
    .await
    .unwrap();
    assert!(!go_on);
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(sent_claims(&fixture), 0);
    // The confirming call sends.
    let code = join_json_first_send(&fixture, None, Some(signed))
        .await
        .unwrap();
    assert_eq!(code, ExitCode::SUCCESS);
    assert_eq!(sent_claims(&fixture), 1);
}

#[tokio::test]
async fn an_accepted_response_that_failed_the_checkpoint_check_does_not_skip_the_question() {
    // The job step stands in for the OS: no test installs a real LaunchAgent.
    PRETEND_JOB_ON.set(true);
    // The gateway enforces another manifest than the signed one, and its accepted response has
    // no log checkpoint: the check raises the alarm.
    let fixture = claim_fixture_replying(
        None,
        with_password_rule,
        |_, _, _, _| None,
        valid_pair,
        None,
        None,
    )
    .await;
    let mut config = DeviceConfig::load(&fixture.home).unwrap();
    config.setup_answered = true;
    config.join_approval = None;
    config.save(&fixture.home).unwrap();
    let signed = fixture.home.signed_manifest().unwrap().hash().clone();
    let code = join_json_first_send(&fixture, None, Some(signed.clone()))
        .await
        .unwrap();
    assert_ne!(code, ExitCode::SUCCESS, "the check ended with the alarm");
    assert_eq!(sent_claims(&fixture), 1);
    // The record of the accepted response is kept, and the send does not count as verified.
    let records = locallog::read(&fixture.home.file("claims.jsonl")).unwrap();
    assert_eq!(
        records.len(),
        2,
        "the record, then the same bytes marked unverified"
    );
    assert_eq!(records[0].status, Some(200));
    assert!(
        matches!(
            serde_json::from_slice::<Response>(&records[0].response().unwrap()),
            Ok(Response::Accepted { .. })
        ),
        "the accepted response is recorded"
    );
    assert!(!records[0].unverified && records[1].unverified);
    assert_eq!(records[0].sent_sha256, records[1].sent_sha256);
    assert_eq!(
        crate::sent_data::read(&fixture.home, None)
            .unwrap()
            .sends
            .len(),
        1,
        "the pair is one send"
    );
    assert_eq!(
        background::background(
            &fixture.home.0,
            time::OffsetDateTime::now_utc().unix_timestamp()
        )
        .last_check,
        None,
        "and the background state does not show it as the last check"
    );
    assert!(!DeviceConfig::load(&fixture.home).unwrap().verified_send);
    // The owner signs the manifest that the gateway enforces. The next join asks under that
    // manifest, with the line that says a send happened.
    let owner = dev_key::generate();
    dev_key::save(&fixture.home.file("owner-dev.pem"), &owner).unwrap();
    assert_eq!(
        accept(&fixture.home, true, false, &executable())
            .await
            .unwrap(),
        ExitCode::SUCCESS
    );
    let new = fixture.home.signed_manifest().unwrap().hash().clone();
    assert_ne!(new, signed, "accept signed the new manifest");
    let needed = join_json_first_send(&fixture, None, None)
        .await
        .unwrap_err()
        .downcast::<ApprovalNeeded>()
        .expect("typed error");
    assert_eq!(needed.identity.manifest, new);
    assert!(
        needed.steps[0].contains(new.as_str()) && !needed.steps[0].contains(signed.as_str()),
        "{:?}",
        needed.steps
    );
    assert!(
        !needed.steps[0].contains("Nothing was sent yet"),
        "{:?}",
        needed.steps
    );
    assert_eq!(sent_claims(&fixture), 1, "nothing more was sent");
}

#[tokio::test]
async fn a_check_that_is_cut_off_before_its_checkpoint_check_keeps_the_record_and_verifies_nothing()
{
    // The consistency proof that the check of the accepted response needs never arrives.
    let fixture = claim_fixture_slow(
        None,
        |signed| signed.to_string(),
        grown_checkpoint,
        valid_pair,
        None,
        None,
        (Duration::from_secs(600), json!([])),
    )
    .await;
    let mut config = DeviceConfig::load(&fixture.home).unwrap();
    config.setup_answered = true;
    config.join_approval = None;
    config.save(&fixture.home).unwrap();
    {
        let executable = executable();
        let run = check_run(&fixture.home, false, &executable, false);
        tokio::pin!(run);
        let proof_asked = async {
            while !fixture
                .gateway
                .requests()
                .iter()
                .any(|line| line.starts_with("GET /v1/log/proof/consistency"))
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::select! {
            result = &mut run => panic!("the check ended before the proof: {}", result.is_ok()),
            () = proof_asked => {}
        }
        // The user stops the join here: the future is dropped while the proof is awaited.
    }
    assert_eq!(sent_claims(&fixture), 1);
    let records = locallog::read(&fixture.home.file("claims.jsonl")).unwrap();
    assert_eq!(records.len(), 1, "the accepted response is recorded");
    assert_eq!(records[0].status, Some(200));
    assert!(
        matches!(
            serde_json::from_slice::<Response>(&records[0].response().unwrap()),
            Ok(Response::Accepted { .. })
        ),
        "the accepted response is recorded"
    );
    assert!(
        !records[0].unverified && is_acceptance(&records[0]),
        "the gateway accepted it, and nothing took that back"
    );
    assert!(!DeviceConfig::load(&fixture.home).unwrap().verified_send);
    // The next join asks, and its line says that a send happened.
    let needed = join_json_first_send(&fixture, None, None)
        .await
        .unwrap_err()
        .downcast::<ApprovalNeeded>()
        .expect("typed error");
    assert!(
        !needed.steps[0].contains("Nothing was sent yet"),
        "{:?}",
        needed.steps
    );
    assert_eq!(sent_claims(&fixture), 1, "nothing more was sent");
}

#[tokio::test]
async fn the_record_of_an_accepted_send_is_written_before_its_checkpoint_check_starts() {
    // The consistency proof that the check of the accepted response needs never arrives, so
    // the check stays in its verification. A killed process stops it there.
    let fixture = claim_fixture_slow(
        None,
        |signed| signed.to_string(),
        grown_checkpoint,
        valid_pair,
        None,
        None,
        (Duration::from_secs(600), json!([])),
    )
    .await;
    let mut config = DeviceConfig::load(&fixture.home).unwrap();
    config.setup_answered = true;
    config.join_approval = None;
    config.save(&fixture.home).unwrap();
    let executable = executable();
    let run = check_run(&fixture.home, false, &executable, false);
    tokio::pin!(run);
    let proof_asked = async {
        while !fixture
            .gateway
            .requests()
            .iter()
            .any(|line| line.starts_with("GET /v1/log/proof/consistency"))
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::select! {
        result = &mut run => panic!("the check ended before the proof: {}", result.is_ok()),
        () = proof_asked => {}
    }
    // The check is inside its verification and is not dropped: the file already holds the send.
    let records = locallog::read(&fixture.home.file("claims.jsonl")).unwrap();
    assert_eq!(records.len(), 1, "the accepted response is recorded");
    assert!(is_acceptance(&records[0]));
    assert!(claims_may_have_been_sent(&fixture.home));
}

#[tokio::test]
async fn a_claim_history_that_does_not_read_is_not_nothing_sent() {
    let fixture = first_send_pending(None).await;
    let log = fixture.home.file("claims.jsonl");
    let ask = || async {
        join_json_first_send(&fixture, None, None)
            .await
            .unwrap_err()
            .downcast::<ApprovalNeeded>()
            .expect("typed error")
    };
    // Only a damaged record: the question stays, and the line does not say nothing was sent.
    std::fs::write(&log, b"{not a record\n").unwrap();
    let needed = ask().await;
    assert!(
        !needed.steps[0].contains("Nothing was sent yet"),
        "{:?}",
        needed.steps
    );
    // A history that cannot be read at all (a folder in place of the file): the same.
    std::fs::remove_file(&log).unwrap();
    std::fs::create_dir(&log).unwrap();
    let needed = ask().await;
    assert!(
        !needed.steps[0].contains("Nothing was sent yet"),
        "{:?}",
        needed.steps
    );
    assert_eq!(sent_claims(&fixture), 0);
    // No file: nothing was sent.
    std::fs::remove_dir(&log).unwrap();
    assert!(ask().await.steps[0].contains("Nothing was sent yet"));
}

#[tokio::test]
async fn a_given_hash_that_differs_from_the_signed_manifest_ignores_the_saved_approval() {
    let fixture = first_send_pending(Some(ManifestHash::of(b"x\n"))).await;
    let signed = fixture.home.signed_manifest().unwrap().hash().clone();
    // The saved approval is for the manifest that is signed now: nothing is left to ask.
    let mut config = DeviceConfig::load(&fixture.home).unwrap();
    config.join_approval.as_mut().unwrap().manifest = Some(signed.clone());
    config.save(&fixture.home).unwrap();
    // The call names another manifest (an old or a wrong hash): the saved approval is not used.
    let other = ManifestHash::of(b"another manifest\n");
    let error = join_json_first_send(&fixture, None, Some(other))
        .await
        .unwrap_err();
    let needed = error.downcast_ref::<ApprovalNeeded>().expect("typed error");
    assert_eq!(needed.identity.manifest, signed);
    assert!(
        needed.steps[0].contains("hash that you gave differs from the signed manifest")
            && !needed.steps[0].contains("You signed it after"),
        "{:?}",
        needed.steps
    );
    assert_eq!(sent_claims(&fixture), 0, "nothing was sent");
    assert_eq!(
        DeviceConfig::load(&fixture.home)
            .unwrap()
            .join_approval
            .unwrap()
            .manifest,
        Some(signed.clone()),
        "asking changes nothing"
    );
    // The hash of the signed manifest, or no hash, goes on with the saved approval.
    let code = join_json_first_send(&fixture, None, Some(signed))
        .await
        .unwrap();
    assert_eq!(code, ExitCode::SUCCESS);
    assert_eq!(sent_claims(&fixture), 1);
}

#[tokio::test]
async fn a_device_that_already_sent_claims_is_asked_only_when_none_was_accepted() {
    let fixture = first_send_pending(None).await;
    let ask = || async {
        join_json_first_send(&fixture, None, None)
            .await
            .unwrap_err()
            .downcast::<ApprovalNeeded>()
            .expect("typed error")
    };
    // No claim history: the line says that nothing was sent.
    let needed = ask().await;
    assert!(
        needed.steps[0].contains("Nothing was sent yet"),
        "{:?}",
        needed.steps
    );
    assert!(!DeviceConfig::load(&fixture.home).unwrap().verified_send);
    // A send that failed left a record: the line does not say that nothing was sent.
    locallog::append(
        &fixture.home.file("claims.jsonl"),
        b"sent",
        b"upstream unavailable",
    )
    .unwrap();
    let needed = ask().await;
    assert!(
        !needed.steps[0].contains("nothing was sent")
            && !needed.steps[0].contains("Nothing was sent"),
        "{:?}",
        needed.steps
    );
    assert_eq!(sent_claims(&fixture), 0);
    // The confirmed send is accepted: from then on nothing asks again.
    let signed = fixture.home.signed_manifest().unwrap().hash().clone();
    let code = join_json_first_send(&fixture, None, Some(signed))
        .await
        .unwrap();
    assert_eq!(code, ExitCode::SUCCESS);
    let asked_again = json_out::scope(
        json_out::Json::observed(json_out::Answers::default(), |_| {}),
        first_send_consent(&fixture.home),
    )
    .await
    .unwrap();
    assert!(asked_again, "an accepted claim leaves nothing to ask");
    assert!(
        DeviceConfig::load(&fixture.home).unwrap().verified_send,
        "the accepted response passed the checkpoint check"
    );
    // A hash of another manifest still asks.
    let other = ManifestHash::of(b"another manifest\n");
    let answers = join_json_answers(None, Some(other)).unwrap();
    let error = json_out::scope(
        json_out::Json::observed(answers, |_| {}),
        first_send_consent(&fixture.home),
    )
    .await
    .unwrap_err();
    assert!(error.is::<ApprovalNeeded>(), "{error:#}");
}

#[tokio::test]
async fn an_accepted_check_spends_the_approval_of_the_first_send() {
    // Step 5 is done: the first send is what is left, and a plain `check` sends it.
    let sent = first_send_pending(Some(ManifestHash::of(b"x\n"))).await;
    assert!(
        DeviceConfig::load(&sent.home)
            .unwrap()
            .join_approval
            .is_some()
    );
    let outcome = check_run(&sent.home, false, &executable(), false)
        .await
        .unwrap();
    assert!(matches!(outcome, claim::Outcome::Accepted { .. }));
    assert!(
        DeviceConfig::load(&sent.home)
            .unwrap()
            .join_approval
            .is_none(),
        "the approval is spent when the first claim is accepted"
    );
    assert!(
        DeviceConfig::load(&sent.home).unwrap().verified_send,
        "the verified send is marked in the same write"
    );
    // Step 5 has not run: its approval is still what the owner approved, and a check keeps it.
    let waiting = first_send_pending(Some(ManifestHash::of(b"x\n"))).await;
    let mut config = DeviceConfig::load(&waiting.home).unwrap();
    config.setup_answered = false;
    config.save(&waiting.home).unwrap();
    let outcome = check_run(&waiting.home, false, &executable(), false)
        .await
        .unwrap();
    assert!(matches!(outcome, claim::Outcome::Accepted { .. }));
    assert!(
        DeviceConfig::load(&waiting.home)
            .unwrap()
            .join_approval
            .is_some(),
        "a check before step 5 keeps the approval for step 5"
    );
    assert!(DeviceConfig::load(&waiting.home).unwrap().verified_send);
}

#[cfg(unix)]
#[tokio::test]
async fn a_job_that_changed_under_the_schedule_lock_gives_plan_changed_not_setup_failed() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home(dir.path().join("client"));
    std::fs::create_dir_all(&home.0).unwrap();
    let stop = device_config::StoppedJob {
        id: "org.open-pact.report.0123456789abcdef".into(),
        identity: Some("registration-a".into()),
        system: false,
    };
    let choices = SetupChoices {
        auto_send: false,
        run_as: device_config::RunAs::User,
        stop: Some(stop),
    };
    // The read under the claim lock finds the approved job. Another process registers it
    // again before the removal reads it under the schedule lock.
    let _jobs = schedule::FakeJobs::always(schedule::fake_user_job(Some("registration-a")));
    let _identity = schedule::FakeIdentity::now(Some("registration-b"));
    let error = apply_setup(&home, choices, &std::env::current_exe().unwrap())
        .await
        .unwrap_err();
    // `setup_device` turns this typed error into the list that is true now.
    assert!(error.is::<JobChanged>(), "{error:#}");
    assert!(!error.is::<SetupFailed>(), "{error:#}");
    assert!(!DeviceConfig::load(&home).unwrap().setup_answered);
}

#[test]
fn an_older_approval_without_a_manifest_applies_to_no_manifest() {
    let old: device_config::JoinApproval =
        serde_json::from_str(r#"{"auto_send":true,"run_as":"user","stops_job":true}"#).unwrap();
    assert_eq!(old.manifest, None);
    assert_eq!(old.stops_job, None);
}

#[tokio::test]
async fn a_failed_job_install_ends_step_5_with_its_code_and_keeps_the_approved_choices() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home(dir.path().to_path_buf());
    save_approval(&home, true);
    // No enrolment, so the job cannot be installed.
    let error = apply_setup(
        &home,
        SetupChoices {
            auto_send: true,
            run_as: device_config::RunAs::User,
            stop: None,
        },
        &std::env::current_exe().unwrap(),
    )
    .await
    .unwrap_err();
    assert!(error.is::<SetupFailed>(), "{error:#}");
    let (capture, json) = json_capture();
    json_out::scope(json, async {
        let _ = json_out::failed_error(&error);
    })
    .await;
    assert_eq!(capture.lines().last().unwrap()["code"], SETUP_FAILED_CODE);
    let saved = DeviceConfig::load(&home).unwrap();
    assert!(!saved.setup_answered, "step 5 is not done");
    assert!(saved.join_approval.is_some(), "the approved choices stay");
}

#[tokio::test]
async fn the_steps_after_approval_ask_nothing() {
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
    let answers = json_out::Answers {
        auto_send: false,
        ..json_out::Answers::default()
    };
    save_approval(&fixture.home, false);

    let code = JOIN_ANSWERS
        .scope(
            answers,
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
    assert_eq!(
        asked.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "setup and the first claim read no answer"
    );
    let saved = DeviceConfig::load(&fixture.home).unwrap();
    assert!(saved.setup_answered);
    assert!(saved.join_approval.is_none(), "the approval is used up");
    assert!(
        fixture
            .gateway
            .posts()
            .contains(&"POST /v1/claim".to_string())
    );
}
