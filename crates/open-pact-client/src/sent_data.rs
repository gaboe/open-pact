//! What this device sent, as a document for `log show --json` and for the apps. Each send comes
//! from `claims.jsonl`, which keeps the sent bytes and the gateway's answer byte for byte. Nothing
//! here writes a file, and nothing leaves the device: the sends go to the company gateway only.

use anyhow::Result;
use serde::Serialize;
use serde_json::Value;

use crate::{Home, locallog, status};

/// What the gateway decided about a send, as the log shows it.
///
/// A send whose answer is lost, incomplete or unusable has no result: that is no verdict, and the
/// log does not say more. The log also does not keep whether the client checked the checkpoint of
/// an accepted answer, so no send has a result for that.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SendResult {
    Accepted,
    Denied,
}

/// One send.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Sent {
    /// When the client logged the answer (RFC 3339).
    pub time: String,
    /// The SHA-256 of the sent bytes, as the log keeps it.
    pub sent_sha256: String,
    /// The gateway of this device's enrolment, when the enrolment can be read.
    pub destination: Option<String>,
    pub result: Option<SendResult>,
    /// How many checks the claim holds. `None` when the claim does not verify.
    pub checks: Option<usize>,
    /// The claim that the sent JWS carries, decoded and verified. `None` when it does not verify.
    pub claim: Option<Value>,
    /// The sent bytes as text.
    pub raw: String,
    /// The gateway's answer: JSON when it parses, else the text.
    pub response: Value,
}

/// Every send that can be read, newest first.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct SentData {
    pub sends: Vec<Sent>,
    /// Some lines of the log could not be read. The sends above are the ones that could.
    pub damaged: bool,
}

/// Reads the sends of `home`, newest first. `limit` keeps the newest ones only.
pub(crate) fn read(home: &Home, limit: Option<usize>) -> Result<SentData> {
    let (records, damaged) = locallog::read_lenient(&home.file("claims.jsonl"))?;
    let destination = home.enrolment().ok().map(|enrolment| enrolment.gateway);
    let sends = records
        .iter()
        .rev()
        .take(limit.unwrap_or(usize::MAX))
        .map(|record| send_of(record, destination.clone()))
        .collect::<Result<Vec<_>>>()?;
    Ok(SentData {
        sends,
        damaged: damaged > 0,
    })
}

fn send_of(record: &locallog::Record, destination: Option<String>) -> Result<Sent> {
    let sent = record.sent()?;
    let response = record.response()?;
    let verified = serde_json::from_slice::<Value>(&sent)
        .ok()
        .and_then(|value| value["jws"].as_str().map(str::to_owned))
        .and_then(|jws| open_pact_core::verify_claim(&jws).ok());
    let result = match status::outcome_of(record) {
        Ok(("accepted", ..)) => Some(SendResult::Accepted),
        Ok(("denied", ..)) => Some(SendResult::Denied),
        _ => None,
    };
    Ok(Sent {
        time: record.time.clone(),
        sent_sha256: record.sent_sha256.clone(),
        destination,
        result,
        checks: verified
            .as_ref()
            .map(|verified| verified.claim().results.len()),
        claim: verified
            .as_ref()
            .map(|verified| serde_json::to_value(verified.claim()))
            .transpose()?,
        raw: String::from_utf8_lossy(&sent).into_owned(),
        response: serde_json::from_slice(&response)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&response).into_owned())),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use open_pact_core::{Claim, ControlValue, ManifestHash, Os, Pseudonym, TrustLevel, dev_key};
    use serde_json::json;

    fn home() -> (tempfile::TempDir, Home) {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        (dir, home)
    }

    /// The bytes of a send that carries a signed claim with `checks` controls.
    fn signed_send(checks: usize) -> Vec<u8> {
        let key = dev_key::generate();
        let device_key = open_pact_core::PublicKey::from(&key);
        let claim = Claim {
            manifest: ManifestHash::of(b"manifest_version = 1\n"),
            device: Pseudonym::of(&device_key),
            device_key,
            nonce: "fictional-nonce".into(),
            time: open_pact_core::timestamp::parse_rfc3339("2026-11-03T08:12:44Z").unwrap(),
            client: "open-pact-client test".into(),
            os: Os::Macos,
            trust_level: TrustLevel::L0,
            virtualized: None,
            results: (0..checks)
                .map(|number| (format!("control_{number}"), ControlValue::from("on")))
                .collect(),
            csr_sha256: None,
            log_checkpoint: None,
        };
        serde_json::to_vec(&json!({"jws": open_pact_core::sign_claim(&claim, &key).unwrap()}))
            .unwrap()
    }

    fn accepted() -> Vec<u8> {
        serde_json::to_vec(
            &json!({"status":"accepted","warnings":[],"certificate_pem":null,"ca_pem":""}),
        )
        .unwrap()
    }

    #[test]
    fn an_empty_or_missing_log_has_no_sends_and_is_not_damaged() {
        let (_dir, home) = home();
        let data = read(&home, None).unwrap();
        assert_eq!(
            data,
            SentData {
                sends: Vec::new(),
                damaged: false
            }
        );
        std::fs::write(home.file("claims.jsonl"), b"").unwrap();
        assert!(read(&home, None).unwrap().sends.is_empty());
    }

    #[test]
    fn an_accepted_send_carries_its_claim_its_bytes_and_the_answer() {
        let (_dir, home) = home();
        let sent = signed_send(3);
        let response = accepted();
        locallog::append_with_status(&home.file("claims.jsonl"), &sent, &response, Some(200))
            .unwrap();

        let data = read(&home, None).unwrap();

        assert!(!data.damaged);
        let [one] = data.sends.as_slice() else {
            panic!("one send expected: {data:?}");
        };
        assert_eq!(one.result, Some(SendResult::Accepted));
        assert_eq!(one.checks, Some(3));
        assert_eq!(one.destination, None, "no enrolment is saved here");
        assert_eq!(one.raw.as_bytes(), sent);
        assert_eq!(one.response["status"], "accepted");
        let claim = one.claim.as_ref().unwrap();
        assert_eq!(claim["client"], "open-pact-client test");
        assert_eq!(claim["results"].as_object().unwrap().len(), 3);
        assert_eq!(one.sent_sha256.len(), 64);
    }

    #[test]
    fn a_denied_send_names_the_denial_and_a_lost_answer_names_no_result() {
        let (_dir, home) = home();
        let denied =
            serde_json::to_vec(&json!({"status":"denied","reasons":["fictional reason"]})).unwrap();
        locallog::append_with_status(
            &home.file("claims.jsonl"),
            &signed_send(1),
            &denied,
            Some(403),
        )
        .unwrap();
        locallog::append(
            &home.file("claims.jsonl"),
            b"not json",
            b"upstream unavailable",
        )
        .unwrap();

        let data = read(&home, None).unwrap();

        assert_eq!(data.sends[1].result, Some(SendResult::Denied));
        let lost = &data.sends[0];
        assert_eq!(lost.result, None);
        assert_eq!(
            lost.claim, None,
            "bytes that are no claim decode to nothing"
        );
        assert_eq!(lost.checks, None);
        assert_eq!(lost.raw, "not json");
        assert_eq!(lost.response, json!("upstream unavailable"));
    }

    #[test]
    fn a_damaged_log_gives_what_reads_newest_first() {
        let (_dir, home) = home();
        locallog::append(&home.file("claims.jsonl"), b"first", b"{}").unwrap();
        let mut text = std::fs::read_to_string(home.file("claims.jsonl")).unwrap();
        text.push_str("{\"time\":\n");
        std::fs::write(home.file("claims.jsonl"), text).unwrap();
        locallog::append(&home.file("claims.jsonl"), b"second", b"{}").unwrap();

        let data = read(&home, None).unwrap();

        assert!(data.damaged);
        let raws: Vec<_> = data.sends.iter().map(|send| send.raw.as_str()).collect();
        assert_eq!(raws, ["second", "first"]);
    }

    #[test]
    fn a_limit_keeps_the_newest_sends() {
        let (_dir, home) = home();
        for name in ["one", "two", "three"] {
            locallog::append(&home.file("claims.jsonl"), name.as_bytes(), b"{}").unwrap();
        }

        let two = read(&home, Some(2)).unwrap();
        let raws: Vec<_> = two.sends.iter().map(|send| send.raw.as_str()).collect();
        assert_eq!(raws, ["three", "two"]);
        assert!(read(&home, Some(0)).unwrap().sends.is_empty());
        assert_eq!(read(&home, Some(99)).unwrap().sends.len(), 3);
    }

    #[test]
    fn the_destination_is_the_gateway_of_the_enrolment() {
        let (_dir, home) = home();
        std::fs::write(
            home.file("enrolment.json"),
            json!({
                "gateway": "https://pact.example.com",
                "manifest": ManifestHash::of(b"manifest_version = 1\n"),
                "device": Pseudonym::of(&open_pact_core::PublicKey::from(&dev_key::generate())),
                "salt": "00",
            })
            .to_string(),
        )
        .unwrap();
        locallog::append(&home.file("claims.jsonl"), b"x", b"{}").unwrap();

        let data = read(&home, None).unwrap();

        assert_eq!(
            data.sends[0].destination.as_deref(),
            Some("https://pact.example.com")
        );
    }
}
