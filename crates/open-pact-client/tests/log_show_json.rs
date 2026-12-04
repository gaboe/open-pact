//! The real binary on `log show --json`: stdout holds one document with the sends, newest first,
//! and nothing else. The home is a temporary folder with a log of fictional sends.

use std::process::Command;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn line(time: &str, sent: &str, response: &str) -> String {
    json!({
        "time": time,
        "sent_b64": STANDARD.encode(sent),
        "sent_sha256": hex::encode(Sha256::digest(sent)),
        "response_b64": STANDARD.encode(response),
        "response_sha256": hex::encode(Sha256::digest(response)),
        "status": 200,
    })
    .to_string()
}

fn show(log: Option<&str>, extra: &[&str]) -> (Value, std::process::Output) {
    let home = tempfile::tempdir().unwrap();
    if let Some(log) = log {
        std::fs::write(home.path().join("claims.jsonl"), log).unwrap();
    }
    let output = Command::new(env!("CARGO_BIN_EXE_open-pact-client"))
        .arg("--home")
        .arg(home.path())
        .args(["log", "show", "--json"])
        .args(extra)
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout.clone()).unwrap();
    let document = serde_json::from_str(&stdout)
        .unwrap_or_else(|error| panic!("stdout was {stdout:?}: {error}"));
    (document, output)
}

#[test]
fn a_home_without_a_log_prints_no_sends() {
    let (document, output) = show(None, &[]);

    assert!(output.status.success());
    assert_eq!(document, json!({"sends": [], "damaged": false}));
}

#[test]
fn the_sends_come_newest_first_and_a_limit_keeps_the_newest() {
    let log = [
        line(
            "2026-11-01T08:00:00Z",
            "first",
            r#"{"status":"denied","reasons":["fictional"]}"#,
        ),
        line(
            "2026-11-02T08:00:00Z",
            "second",
            r#"{"status":"accepted","warnings":[],"ca_pem":""}"#,
        ),
    ]
    .join("\n");

    let (all, output) = show(Some(&log), &[]);
    assert!(output.status.success());
    let raws: Vec<_> = all["sends"]
        .as_array()
        .unwrap()
        .iter()
        .map(|send| send["raw"].as_str().unwrap())
        .collect();
    assert_eq!(raws, ["second", "first"]);
    assert_eq!(all["sends"][0]["result"], "accepted");
    assert_eq!(all["sends"][1]["result"], "denied");
    assert_eq!(all["sends"][0]["response"]["status"], "accepted");
    assert_eq!(all["sends"][0]["claim"], Value::Null);
    assert_eq!(all["damaged"], false);

    let (newest, _) = show(Some(&log), &["--limit", "1"]);
    assert_eq!(newest["sends"].as_array().unwrap().len(), 1);
    assert_eq!(newest["sends"][0]["raw"], "second");
}

#[test]
fn a_damaged_log_prints_what_reads_and_says_so() {
    let log = format!(
        "{}\n{{\"time\":\n",
        line("2026-11-01T08:00:00Z", "only", "{}")
    );

    let (document, output) = show(Some(&log), &[]);

    assert!(output.status.success());
    assert_eq!(document["damaged"], true);
    assert_eq!(document["sends"].as_array().unwrap().len(), 1);
}
