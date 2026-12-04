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
    /// The gateway this send went to, as the log recorded it when the send was written:
    /// `scheme://host[:port]`, never a path or credentials. `None`: the record has no readable
    /// destination, as with a send from before the log kept one.
    pub destination: Option<String>,
    pub result: Option<SendResult>,
    /// How many checks the claim holds. `None` when there is no claim to show.
    pub checks: Option<usize>,
    /// The claim that the sent JWS carries, decoded and verified, when it is from this device.
    /// `None` when it does not verify, or when it is not from this device (`claim_mismatch`).
    pub claim: Option<Value>,
    /// The sent claim verifies, but its device is not the one this home enrolled, so it is not
    /// shown as this device's claim.
    pub claim_mismatch: bool,
    /// The sent bytes as text.
    pub raw: String,
    /// The gateway's answer: JSON when it parses, else the text.
    pub response: Value,
}

/// The sends that can be read, newest first.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct SentData {
    pub sends: Vec<Sent>,
    /// Some lines of the log could not be read. The sends above are the ones that could.
    pub damaged: bool,
}

/// The origin of a gateway address: `scheme://host[:port]`. The path, the query and any user name
/// or password are left out. `None` when the address does not parse or is no http(s) address, so
/// a caller never has to print the raw text.
pub(crate) fn origin_of(gateway: &str) -> Option<String> {
    let url = reqwest::Url::parse(gateway).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    let host = url.host_str()?;
    Some(match url.port() {
        Some(port) => format!("{}://{host}:{port}", url.scheme()),
        None => format!("{}://{host}", url.scheme()),
    })
}

#[cfg(test)]
thread_local! {
    /// How many claims `send_of` verified on this thread.
    static VERIFIED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Reads the sends of `home`, newest first. `limit` keeps the newest ones only: the log is read one
/// line at a time, and only the sends that are kept are decoded and verified.
pub(crate) fn read(home: &Home, limit: Option<usize>) -> Result<SentData> {
    let (records, damaged) = locallog::read_newest(&home.file("claims.jsonl"), limit)?;
    // The identity this device enrolled with. A claim is this device's only when it names it.
    let identity = home.enrolment().ok().map(|enrolment| enrolment.device);
    let sends = records
        .iter()
        .rev()
        .map(|record| send_of(record, identity.as_ref()))
        .collect::<Result<Vec<_>>>()?;
    Ok(SentData {
        sends,
        damaged: damaged > 0,
    })
}

fn send_of(
    record: &locallog::Record,
    identity: Option<&open_pact_core::Pseudonym>,
) -> Result<Sent> {
    let sent = record.sent()?;
    let response = record.response()?;
    #[cfg(test)]
    VERIFIED.with(|count| count.set(count.get() + 1));
    // `verify_claim` checks the signature against the key in the claim and that the pseudonym
    // belongs to that key. Whether the claim is from this device is the check against the
    // enrolment below.
    let verified = serde_json::from_slice::<Value>(&sent)
        .ok()
        .and_then(|value| value["jws"].as_str().map(str::to_owned))
        .and_then(|jws| open_pact_core::verify_claim(&jws).ok());
    let own = verified
        .as_ref()
        .filter(|verified| identity == Some(&verified.claim().device));
    let result = match status::outcome_of(record) {
        Ok(("accepted", ..)) => Some(SendResult::Accepted),
        Ok(("denied", ..)) => Some(SendResult::Denied),
        _ => None,
    };
    Ok(Sent {
        time: record.time.clone(),
        sent_sha256: record.sent_sha256.clone(),
        destination: record.destination.as_deref().and_then(origin_of),
        result,
        checks: own.map(|verified| verified.claim().results.len()),
        claim: own
            .map(|verified| serde_json::to_value(verified.claim()))
            .transpose()?,
        claim_mismatch: verified.is_some() && own.is_none(),
        raw: String::from_utf8_lossy(&sent).into_owned(),
        response: serde_json::from_slice(&response)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&response).into_owned())),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use open_pact_core::{
        Claim, ControlValue, ManifestHash, Os, Pseudonym, PublicKey, TrustLevel, dev_key,
    };
    use serde_json::json;

    fn home() -> (tempfile::TempDir, Home) {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        (dir, home)
    }

    /// The enrolment of this device: its pseudonym is the one of `key`.
    fn enrol(home: &Home, key: &open_pact_core::SigningKey, gateway: &str) {
        std::fs::write(
            home.file("enrolment.json"),
            json!({
                "gateway": gateway,
                "manifest": ManifestHash::of(b"manifest_version = 1\n"),
                "device": Pseudonym::of(&PublicKey::from(key)),
                "salt": "00",
            })
            .to_string(),
        )
        .unwrap();
    }

    /// The bytes of a send that carries a claim of `key` with `checks` controls.
    fn signed_send_by(key: &open_pact_core::SigningKey, checks: usize) -> Vec<u8> {
        let device_key = PublicKey::from(key);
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
        serde_json::to_vec(&json!({"jws": open_pact_core::sign_claim(&claim, key).unwrap()}))
            .unwrap()
    }

    fn accepted() -> Vec<u8> {
        serde_json::to_vec(
            &json!({"status":"accepted","warnings":[],"certificate_pem":null,"ca_pem":""}),
        )
        .unwrap()
    }

    fn append(home: &Home, sent: &[u8], response: &[u8], destination: Option<&str>) {
        locallog::append_to(
            &home.file("claims.jsonl"),
            sent,
            response,
            Some(200),
            destination.map(str::to_owned),
        )
        .unwrap();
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
        let key = dev_key::generate();
        enrol(&home, &key, "https://pact.example.com");
        let sent = signed_send_by(&key, 3);
        append(&home, &sent, &accepted(), Some("https://pact.example.com"));

        let data = read(&home, None).unwrap();

        assert!(!data.damaged);
        let [one] = data.sends.as_slice() else {
            panic!("one send expected: {data:?}");
        };
        assert_eq!(one.result, Some(SendResult::Accepted));
        assert_eq!(one.checks, Some(3));
        assert_eq!(one.destination.as_deref(), Some("https://pact.example.com"));
        assert!(!one.claim_mismatch);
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
        let key = dev_key::generate();
        enrol(&home, &key, "https://pact.example.com");
        let denied =
            serde_json::to_vec(&json!({"status":"denied","reasons":["fictional reason"]})).unwrap();
        append(&home, &signed_send_by(&key, 1), &denied, None);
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
        assert!(!lost.claim_mismatch, "no claim is no foreign claim");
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
    fn each_send_keeps_the_destination_it_went_to_and_a_new_enrolment_changes_none() {
        let (_dir, home) = home();
        let key = dev_key::generate();
        enrol(&home, &key, "https://pact.example.com");
        append(&home, b"old", b"{}", None);
        append(&home, b"first", b"{}", Some("https://old.example.com:8443"));
        append(&home, b"second", b"{}", Some("https://pact.example.com"));
        enrol(&home, &key, "https://another.example.org");

        let data = read(&home, None).unwrap();

        let destinations: Vec<_> = data
            .sends
            .iter()
            .map(|send| send.destination.as_deref())
            .collect();
        assert_eq!(
            destinations,
            [
                Some("https://pact.example.com"),
                Some("https://old.example.com:8443"),
                None
            ],
            "a send from before the log kept a destination has none"
        );
    }

    #[test]
    fn no_destination_shows_credentials_or_an_unreadable_address() {
        assert_eq!(
            origin_of("https://user:password@gw.example").as_deref(),
            Some("https://gw.example")
        );
        assert_eq!(
            origin_of("https://user:password@gw.example:8443/v1/claim?x=1#y").as_deref(),
            Some("https://gw.example:8443")
        );
        assert_eq!(
            origin_of("http://[::1]:9000/").as_deref(),
            Some("http://[::1]:9000")
        );
        for unreadable in ["", "not a url", "ftp://gw.example", "https://"] {
            assert_eq!(origin_of(unreadable), None, "{unreadable:?}");
        }

        let (_dir, home) = home();
        // A record that a person or an older client wrote with credentials in it.
        for destination in ["https://user:password@gw.example/path", "::not a url::"] {
            append(&home, b"x", b"{}", Some(destination));
        }
        let data = read(&home, None).unwrap();
        assert_eq!(
            data.sends[1].destination.as_deref(),
            Some("https://gw.example")
        );
        assert_eq!(data.sends[0].destination, None);
        let document = serde_json::to_string(&data).unwrap();
        assert!(!document.contains("password"), "{document}");
        assert!(!document.contains("not a url"), "{document}");
    }

    #[test]
    fn a_claim_is_shown_only_when_it_is_from_the_enrolled_device() {
        let (_dir, home) = home();
        let own = dev_key::generate();
        let other = dev_key::generate();
        enrol(&home, &own, "https://pact.example.com");
        append(&home, &signed_send_by(&own, 2), &accepted(), None);
        append(&home, &signed_send_by(&other, 4), &accepted(), None);

        let data = read(&home, None).unwrap();

        let foreign = &data.sends[0];
        assert_eq!(foreign.claim, None);
        assert_eq!(foreign.checks, None);
        assert!(foreign.claim_mismatch);
        assert!(foreign.raw.contains("jws"), "the raw form stays");
        let mine = &data.sends[1];
        assert_eq!(mine.checks, Some(2));
        assert!(mine.claim.is_some());
        assert!(!mine.claim_mismatch);

        // Without an enrolment there is no identity to match: no claim is shown as this device's.
        std::fs::remove_file(home.file("enrolment.json")).unwrap();
        let data = read(&home, None).unwrap();
        assert!(data.sends.iter().all(|send| send.claim.is_none()));
        assert!(data.sends.iter().all(|send| send.claim_mismatch));
    }

    #[test]
    fn a_log_of_ten_thousand_sends_gives_the_newest_page_and_verifies_only_that() {
        let (_dir, home) = home();
        let key = dev_key::generate();
        enrol(&home, &key, "https://pact.example.com");
        let sent = signed_send_by(&key, 1);
        let mut text = Vec::new();
        for number in 0..10_000 {
            let response = serde_json::to_vec(
                &json!({"status":"accepted","warnings":[format!("send {number}")],"certificate_pem":null,"ca_pem":""}),
            )
            .unwrap();
            let record = locallog::make_record(
                &sent,
                &response,
                Some(200),
                Some("https://pact.example.com".into()),
            );
            text.extend(serde_json::to_vec(&record).unwrap());
            text.push(b'\n');
        }
        std::fs::write(home.file("claims.jsonl"), text).unwrap();
        VERIFIED.with(|count| count.set(0));

        let data = read(&home, Some(50)).unwrap();

        assert_eq!(data.sends.len(), 50);
        assert!(!data.damaged);
        assert_eq!(data.sends[0].response["warnings"][0], "send 9999");
        assert_eq!(data.sends[49].response["warnings"][0], "send 9950");
        assert_eq!(
            VERIFIED.with(|count| count.get()),
            50,
            "only the sends that are returned were decoded and verified"
        );
        // The next page asks for more, and gets the same newest sends first.
        let more = read(&home, Some(100)).unwrap();
        assert_eq!(more.sends.len(), 100);
        assert_eq!(more.sends[..50], data.sends[..]);
    }
}
