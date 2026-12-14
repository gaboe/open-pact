use super::*;
use crate::approval::wait_after_join;
use crate::gateway::http_client;
use crate::join::setup::{WizardResume, wizard_resume};
use crate::test_support::{
    approval_fixture, enrolled_home_with, json_capture, my_entries_response, preview_gateway,
    put_gateway_in_enrolment, witnessed_join_fixture, witnessed_manifest,
};
use serde_json::Value;
#[cfg(windows)]
use std::path::PathBuf;
use std::time::Duration;

#[cfg(windows)]
#[test]
fn default_home_uses_userprofile_when_home_is_unset() {
    const CHILD: &str = "OPEN_PACT_TEST_DEFAULT_HOME_CHILD";
    if std::env::var_os(CHILD).is_some() {
        assert!(std::env::var_os("HOME").is_none());
        assert_eq!(
            Home::new(None).unwrap().0,
            PathBuf::from(r"C:\Users\example")
                .join(".config")
                .join("open-pact")
        );
        return;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "tests::default_home_uses_userprofile_when_home_is_unset",
            "--nocapture",
        ])
        .env_remove("HOME")
        .env("USERPROFILE", r"C:\Users\example")
        .env(CHILD, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

use fake_gateway::{Company, DEMO_MANIFEST, FakeGateway, Witness, not_found, serve_log};

#[tokio::test]
async fn approved_resume_checks_status_when_wizard_is_disabled() {
    const CHILD: &str = "OPEN_PACT_APPROVED_RESUME_TEST_CHILD";

    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::approved_resume_checks_status_when_wizard_is_disabled",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stdout}\n{stderr}");
        assert!(
            stdout.contains("This device is already approved."),
            "{stdout}\n{stderr}"
        );
        assert!(
            !stdout.contains("Read this code to IT"),
            "{stdout}\n{stderr}"
        );
        assert!(
            stdout.contains("Next: open-pact-client --home "),
            "{stdout}\n{stderr}"
        );
        assert!(stdout.contains("Local claim log:"), "{stdout}\n{stderr}");
        return;
    }

    let company = Company::new();
    let witness = Witness::new();
    let toml = witnessed_manifest(&witness);
    let dir = tempfile::tempdir().unwrap();
    let home = enrolled_home_with(dir.path(), "", &company, &toml);
    let (manifest, mut enrolment, entries, _, approved_checkpoint) =
        approval_fixture(&home, &company, &witness);
    let response = my_entries_response(&approved_checkpoint, &entries, 3);
    let entries_for_log = entries.clone();
    let log_key = company.log.vkey();
    let gateway = FakeGateway::start(move |line, _| match line {
        "GET /v1/log/key" => (200, format!("{log_key}\n")),
        "GET /v1/log/checkpoint" => (200, approved_checkpoint.clone()),
        "POST /v1/nonce" => (200, json!({"nonce":"resume"}).to_string()),
        "POST /v1/device/status" => (200, json!({"state":"approved"}).to_string()),
        "POST /v1/log/mine" => (200, response.clone()),
        _ => serve_log(&entries_for_log, line).unwrap_or_else(not_found),
    })
    .await;
    put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);
    home.write(device_config::FILE, br#"{"setup_answered": true}"#)
        .unwrap();
    let accepted_claim = serde_json::to_vec(&json!({
        "status": "accepted",
        "warnings": [],
        "certificate_pem": "earlier certificate",
        "ca_pem": "earlier CA",
        "log_checkpoint": "fictional verified checkpoint"
    }))
    .unwrap();
    locallog::append_with_status(
        &home.file("claims.jsonl"),
        b"completed setup",
        &accepted_claim,
        Some(200),
    )
    .unwrap();
    assert_eq!(wizard_resume(&home).unwrap(), WizardResume::Complete);

    let code = wait_after_join(
        &http_client().unwrap(),
        &home,
        &enrolment,
        &manifest,
        JoinOptions {
            insecure_dev: true,
            executable: &std::env::current_exe().unwrap(),
            no_wait: false,
            poll_interval: APPROVAL_POLL_INTERVAL,
        },
        false,
    )
    .await
    .unwrap();

    assert_eq!(code, ExitCode::SUCCESS);
    let requests = gateway.requests();
    let status = requests
        .iter()
        .position(|request| request == "POST /v1/device/status")
        .unwrap();
    let proof = requests
        .iter()
        .position(|request| request == "POST /v1/log/mine")
        .unwrap();
    assert!(status < proof, "status is checked before its signed proof");
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.as_str() == "POST /v1/device/status")
            .count(),
        1
    );
}

// ----- JSON output stays clean on the real stdout and stderr -----

const CHILD: &str = "OPEN_PACT_JSON_TEST_CHILD";
const BEGIN: &str = "BEGIN-JSON-OUTPUT";
const END: &str = "END-JSON-OUTPUT";

/// True in the child process that `run_child` starts for the test `name`.
fn in_child(name: &str) -> bool {
    std::env::var(CHILD).as_deref() == Ok(name)
}

/// Runs the test `name` again in a child of this test binary, so the test sees the real stdout
/// and stderr of a process. The parent test judges the child's output.
fn run_child(name: &str, stderr: std::process::Stdio) -> std::process::Output {
    std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &format!("tests::{name}"), "--nocapture"])
        .args(["--test-threads=1"])
        .env(CHILD, name)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(stderr)
        .output()
        .unwrap()
}

/// The lines the child wrote to its stdout between its markers.
fn marked_lines(stdout: &str) -> Vec<&str> {
    stdout
        .lines()
        .skip_while(|line| *line != BEGIN)
        .skip(1)
        .take_while(|line| *line != END)
        .collect()
}

#[tokio::test]
async fn child_join_json_on_the_real_stdout() {
    if !in_child("child_join_json_on_the_real_stdout") {
        return;
    }
    let (_gateway, invitation) = witnessed_join_fixture().await;
    let dir = tempfile::tempdir().unwrap();
    let home = Home(dir.path().to_path_buf());
    println!("\n{BEGIN}");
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
        json_out::Json::new(std::io::stdout(), json_out::Answers::default()),
    )
    .await;
    println!("{END}");
    assert_eq!(code, ExitCode::SUCCESS);
}

#[test]
fn a_new_join_with_json_writes_only_json_to_the_real_stdout() {
    let output = run_child(
        "child_join_json_on_the_real_stdout",
        std::process::Stdio::null(),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{stdout}");
    let lines = marked_lines(&stdout);
    assert!(lines.len() > 8, "{stdout}");
    for line in &lines {
        let value: Value = serde_json::from_str(line)
            .unwrap_or_else(|error| panic!("stdout holds {line:?}: {error}"));
        assert!(value.is_object(), "{line}");
    }
    assert!(
        lines.last().unwrap().contains("\"result\":\"enrolled\""),
        "{lines:?}"
    );
}

#[tokio::test]
async fn child_warning_on_a_broken_stderr() {
    if !in_child("child_warning_on_a_broken_stderr") {
        return;
    }
    let (capture, json) = json_capture();
    let code = json_out::scope(json, async {
        eprintln!("warning: fictional split view");
        json_out::failed("fictional failure")
    })
    .await;
    println!("\n{BEGIN}\nSURVIVED\n{END}");
    assert_eq!(code, ExitCode::FAILURE);
    assert_eq!(capture.lines(), [json!({"error": "fictional failure"})]);
}

#[test]
fn a_warning_on_a_broken_stderr_does_not_panic() {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let output = run_child(
        "child_warning_on_a_broken_stderr",
        std::process::Stdio::from(writer),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{stdout}");
    assert_eq!(marked_lines(&stdout), ["SURVIVED"]);
}

#[tokio::test]
async fn a_panic_in_a_command_comes_back_as_an_error() {
    let result = catch_panic(async { panic!("fictional panic") }).await;
    let text = format!("{:#}", result.expect_err("a panic is an error"));
    assert!(text.contains("fictional panic"), "{text}");
    let result = catch_panic(async { Ok(ExitCode::SUCCESS) }).await;
    assert!(matches!(result, Ok(code) if code == ExitCode::SUCCESS));
}

struct Broken;

impl Write for Broken {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("fictional full disk"))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn a_document_that_cannot_be_written_fails_the_command() {
    let company = Company::new();
    let toml = DEMO_MANIFEST.to_string();
    let (_gateway, invitation) = preview_gateway(&company, &toml).await;
    let dir = tempfile::tempdir().unwrap();
    let home = Home(dir.path().to_path_buf());
    let json = json_out::Json::new(Broken, json_out::Answers::default());

    let code = join_preview_json(
        &home,
        &invitation.encode(),
        false,
        &PreviewChoices::default(),
        json,
    )
    .await;

    assert_eq!(code, ExitCode::FAILURE);
}

#[tokio::test]
async fn a_failed_write_is_remembered_until_the_command_ends() {
    let json = json_out::Json::new(Broken, json_out::Answers::default());
    let (before, after) = json_out::scope(json, async {
        let before = json_out::write_failure();
        json_out::document(&json!({"fictional": true}));
        (before, json_out::write_failure())
    })
    .await;
    assert_eq!(before, None);
    assert!(after.is_some_and(|error| error.contains("fictional full disk")));
}
