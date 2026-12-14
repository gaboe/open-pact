//! Fixtures shared by the unit tests of this crate.

#[cfg(unix)]
use crate::JoinAction;
use crate::check::check;
use crate::check::check_preview;
use crate::device_config::DeviceConfig;
use crate::device_key::DeviceKey;
use crate::fake_gateway::{
    Company, DEMO_MANIFEST, FakeGateway, Reply, Witness, checkpoint_of, not_found, serve_log,
    snapshot,
};
use crate::home::{Enrolment, Home, LOG_CHECKPOINT};
use crate::host::Host;
use crate::join::plan::PlanInputs;
use crate::join::setup::setup_device;
use crate::json_out::JoinStep;
use crate::log_command::commitment;
use crate::log_sync::Pins;
use crate::session::Session;
#[cfg(windows)]
use crate::vpn::VPN_DIR;
use crate::{checks, claim, device_config, json_out, schedule};
use anyhow::Result;
use open_pact_core::{
    Checkpoint, Entry, EntryKind, Invitation, LogHash, Manifest, ManifestHash, MyEntries, Note, Os,
    Pseudonym, PublicKey, dev_key, verify_claim,
};
use rcgen::{CertificateParams, KeyPair};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

pub(crate) fn approval_fixture(
    home: &Home,
    company: &Company,
    witness: &Witness,
) -> (Manifest, Enrolment, Vec<Entry>, String, String) {
    let manifest = Manifest::parse(&fs::read(home.file("manifest.toml")).unwrap()).unwrap();
    let enrolment = home.enrolment().unwrap();
    let entries = vec![
        Entry {
            index: 0,
            kind: EntryKind::ManifestPublished,
            data: json!({"manifest": enrolment.manifest.as_str()}),
        },
        Entry {
            index: 1,
            kind: EntryKind::DeviceEnrolled,
            data: json!({"commitment": commitment(&enrolment).unwrap()}),
        },
        Entry {
            index: 2,
            kind: EntryKind::DeviceApproved,
            data: json!({"commitment": commitment(&enrolment).unwrap()}),
        },
    ];
    let mut before_approval = company.sign(&checkpoint_of(company.log.origin(), &entries, 2));
    let now = u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap();
    witness.cosign(&mut before_approval, now);
    let before_approval = before_approval.to_string();
    home.write(LOG_CHECKPOINT, before_approval.as_bytes())
        .unwrap();
    let mut approved = company.sign(&checkpoint_of(company.log.origin(), &entries, 3));
    witness.cosign(&mut approved, now);
    let approved = approved.to_string();
    (manifest, enrolment, entries, before_approval, approved)
}

pub(crate) fn my_entries_response(checkpoint: &str, entries: &[Entry], size: usize) -> String {
    let leaves: Vec<_> = entries.iter().map(Entry::leaf_hash).collect();
    serde_json::to_string(&MyEntries {
        checkpoint: checkpoint.into(),
        manifest: open_pact_core::EntryWithProof {
            entry: entries[0].clone(),
            proof: open_pact_core::inclusion_proof(&leaves[..size], 0).unwrap(),
        },
        device: entries[1..size]
            .iter()
            .map(|entry| open_pact_core::EntryWithProof {
                entry: entry.clone(),
                proof: open_pact_core::inclusion_proof(&leaves[..size], entry.index).unwrap(),
            })
            .collect(),
    })
    .unwrap()
}

pub(crate) fn put_gateway_in_enrolment(home: &Home, enrolment: &mut Enrolment, url: &str) {
    enrolment.gateway = url.to_string();
    home.write("enrolment.json", &serde_json::to_vec(enrolment).unwrap())
        .unwrap();
}

pub(crate) fn home_files(home: &Home) -> Vec<(String, Vec<u8>)> {
    let mut files = fs::read_dir(&home.0)
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            (
                path.file_name().unwrap().to_string_lossy().into_owned(),
                fs::read(path).unwrap(),
            )
        })
        .collect::<Vec<_>>();
    files.sort_by(|left, right| left.0.cmp(&right.0));
    files
}

/// A device enrolled at `gateway` under the demo manifest, with a certificate from an earlier check.
pub(crate) fn enrolled_home(dir: &Path, gateway: &str, company: &Company) -> Home {
    enrolled_home_with(dir, gateway, company, DEMO_MANIFEST)
}

pub(crate) fn enrolled_home_with(dir: &Path, gateway: &str, company: &Company, toml: &str) -> Home {
    let home = Home(dir.to_path_buf());
    let manifest = Manifest::parse(toml.as_bytes()).unwrap();
    let device = DeviceKey::load_or_create(dir, true).unwrap();
    let enrolment = Enrolment {
        gateway: gateway.into(),
        manifest: manifest.hash().clone(),
        device: Pseudonym::of(&device.public_key()),
        salt: "00".repeat(32),
        log_entries: None,
        last_status: None,
    };
    home.write("enrolment.json", &serde_json::to_vec(&enrolment).unwrap())
        .unwrap();
    home.write("manifest.toml", toml.as_bytes()).unwrap();
    Pins {
        company: company.fingerprint(),
        log: company.log.clone(),
    }
    .save(&home)
    .unwrap();
    home.write("ca.pem", b"earlier CA").unwrap();
    home.write("vpn-cert.pem", b"earlier certificate").unwrap();
    home
}

/// The demo manifest with only the cheap `os_supported` check and `witness` as its one witness.
pub(crate) fn witnessed_manifest(witness: &Witness) -> String {
    let manifest = DEMO_MANIFEST.replace("\r\n", "\n");
    let first = manifest.find("[[control]]").unwrap();
    let kept = manifest.find("[[control]]\nid = \"os_supported\"").unwrap();
    let log = manifest.find("[log]").unwrap();
    let end = manifest[kept + 1..log]
        .find("[[control]]")
        .map_or(log, |next| kept + 1 + next);
    let toml = format!(
        "{}{}{}",
        &manifest[..first],
        &manifest[kept..end],
        &manifest[log..]
    );
    let demo = toml
        .lines()
        .find(|l| l.starts_with("witnesses = "))
        .unwrap();
    toml.replace(
        demo,
        &format!(
            r#"witnesses = [{{ name = "witness.example.org/test", key = "{}" }}]"#,
            witness.key.vkey()
        ),
    )
}

/// Runs `check` against a gateway with an honest, witnessed log of the device's manifest and
/// enrolment that grows by one entry while the claim is processed. `response` gives the
/// `log_checkpoint` of the accepted claim response from the log's entries.
/// Returns the exit code, the files before the check, the files after it and the certificate
/// the response carried.
pub(crate) async fn check_with_response_checkpoint(
    response: impl FnOnce(&Company, &Witness, &[Entry], u64) -> Option<String>,
    pair: impl FnOnce(&KeyPair) -> VpnPair,
    device_config: Option<&str>,
) -> (
    Result<ExitCode>,
    BTreeMap<String, Vec<u8>>,
    BTreeMap<String, Vec<u8>>,
    VpnPair,
) {
    let (code, before, after, pair, _) =
        check_under(|signed| signed.to_string(), response, pair, device_config).await;
    (code, before, after, pair)
}

/// `check_with_response_checkpoint` for a gateway that enforces `enforced(signed manifest)`.
/// Also returns the body of the claim request.
pub(crate) async fn check_under(
    enforced: impl FnOnce(&str) -> String,
    response: impl FnOnce(&Company, &Witness, &[Entry], u64) -> Option<String>,
    pair: impl FnOnce(&KeyPair) -> VpnPair,
    device_config: Option<&str>,
) -> (
    Result<ExitCode>,
    BTreeMap<String, Vec<u8>>,
    BTreeMap<String, Vec<u8>>,
    VpnPair,
    String,
) {
    let (code, before, after, pair, claim, _) =
        check_under_previewed(false, enforced, response, pair, device_config).await;
    (code, before, after, pair, claim)
}

/// A device enrolled at a gateway with an honest, witnessed log. The claim sits in the gateway's
/// reply to `POST /v1/claim` unless `reply` gives another body.
pub(crate) struct ClaimFixture {
    pub(crate) dir: tempfile::TempDir,
    pub(crate) home: Home,
    pub(crate) gateway: FakeGateway,
    pub(crate) pair: VpnPair,
}

pub(crate) async fn claim_fixture_replying(
    reply: Option<&str>,
    enforced: impl FnOnce(&str) -> String,
    response: impl FnOnce(&Company, &Witness, &[Entry], u64) -> Option<String>,
    pair: impl FnOnce(&KeyPair) -> VpnPair,
    device_config: Option<&str>,
    schedule: Option<&str>,
) -> ClaimFixture {
    claim_fixture_slow(
        reply,
        enforced,
        response,
        pair,
        device_config,
        schedule,
        (Duration::ZERO, json!([])),
    )
    .await
}

/// `claim_fixture_replying`, whose gateway answers a consistency proof only after
/// `proof_delay`. The gateway also accepts a device's `accept`.
pub(crate) async fn claim_fixture_slow(
    reply: Option<&str>,
    enforced: impl FnOnce(&str) -> String,
    response: impl FnOnce(&Company, &Witness, &[Entry], u64) -> Option<String>,
    pair: impl FnOnce(&KeyPair) -> VpnPair,
    device_config: Option<&str>,
    schedule: Option<&str>,
    (proof_delay, warnings): (Duration, Value),
) -> ClaimFixture {
    let (company, witness) = (Company::new(), Witness::new());
    let toml = witnessed_manifest(&witness);
    let toml = match schedule {
        Some(table) => with_schedule(&toml, table),
        None => toml,
    };
    let manifest = Manifest::parse(toml.as_bytes()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let device = DeviceKey::load_or_create(dir.path(), true).unwrap();
    let mine = commitment(&Enrolment {
        gateway: String::new(),
        manifest: manifest.hash().clone(),
        device: Pseudonym::of(&device.public_key()),
        salt: "00".repeat(32),
        log_entries: None,
        last_status: None,
    })
    .unwrap();
    let entries = vec![
        Entry {
            index: 0,
            kind: EntryKind::ManifestPublished,
            data: json!({ "manifest": manifest.hash().as_str() }),
        },
        Entry {
            index: 1,
            kind: EntryKind::DeviceEnrolled,
            data: json!({ "commitment": mine }),
        },
        Entry {
            index: 2,
            kind: EntryKind::DeviceApproved,
            data: json!({ "device": "another" }),
        },
    ];
    let now = u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap();
    let mut before_claim = company.sign(&checkpoint_of(company.log.origin(), &entries, 2));
    witness.cosign(&mut before_claim, now);
    let before_claim = before_claim.to_string();
    let vpn_key = KeyPair::generate().unwrap();
    std::fs::write(dir.path().join("vpn-key.pem"), vpn_key.serialize_pem()).unwrap();
    let pair = pair(&vpn_key);
    let mut claim = json!({
        "status": "accepted",
        "warnings": warnings,
        "certificate_pem": pair.cert,
        "ca_pem": pair.ca,
    });
    if let Some(text) = response(&company, &witness, &entries, now) {
        claim["log_checkpoint"] = text.into();
    }
    let (published, log) = (
        Company::published(&enforced(&toml), &company.key),
        company.log.vkey(),
    );
    let (claim, stored) = (
        reply.map_or_else(|| claim.to_string(), str::to_owned),
        before_claim.clone(),
    );
    let leaves: Vec<_> = entries[..2].iter().map(Entry::leaf_hash).collect();
    let mine_response = serde_json::to_string(&MyEntries {
        checkpoint: before_claim.clone(),
        manifest: open_pact_core::EntryWithProof {
            entry: entries[0].clone(),
            proof: open_pact_core::inclusion_proof(&leaves, 0).unwrap(),
        },
        device: vec![open_pact_core::EntryWithProof {
            entry: entries[1].clone(),
            proof: open_pact_core::inclusion_proof(&leaves, 1).unwrap(),
        }],
    })
    .unwrap();
    let gateway = FakeGateway::start_with(move |line, _| {
        let (status, body) = match line {
            "GET /v1/manifest" => (200, published.clone()),
            "GET /v1/log/key" => (200, format!("{log}\n")),
            "GET /v1/log/checkpoint" => (200, stored.clone()),
            "POST /v1/nonce" => (200, r#"{"nonce":"n"}"#.into()),
            // The real gateway answers a denial with 403.
            "POST /v1/claim" => (
                if claim.contains(r#""status":"denied""#) {
                    403
                } else {
                    200
                },
                claim.clone(),
            ),
            "POST /v1/log/mine" => (200, mine_response.clone()),
            "POST /v1/device/accept" => (200, r#"{"status":"accepted","state":"approved"}"#.into()),
            _ => serve_log(&entries, line).unwrap_or_else(not_found),
        };
        let reply = Reply::new(status, body);
        if line.starts_with("GET /v1/log/proof/consistency") {
            reply.delayed(proof_delay)
        } else {
            reply
        }
    })
    .await;
    let home = enrolled_home_with(dir.path(), &gateway.url, &company, &toml);
    home.write(LOG_CHECKPOINT, before_claim.as_bytes()).unwrap();
    if let Some(config) = device_config {
        home.write(crate::device_config::FILE, config.as_bytes())
            .unwrap();
    }
    ClaimFixture {
        dir,
        home,
        gateway,
        pair,
    }
}

/// `check_under`, which also runs `check --dry-run` first when `preview` is set. The dry run
/// sends GET requests only and leaves the home as it was. Returns its request as the last value.
pub(crate) async fn check_under_previewed(
    preview: bool,
    enforced: impl FnOnce(&str) -> String,
    response: impl FnOnce(&Company, &Witness, &[Entry], u64) -> Option<String>,
    pair: impl FnOnce(&KeyPair) -> VpnPair,
    device_config: Option<&str>,
) -> (
    Result<ExitCode>,
    BTreeMap<String, Vec<u8>>,
    BTreeMap<String, Vec<u8>>,
    VpnPair,
    String,
    Option<Value>,
) {
    let ClaimFixture {
        dir,
        home,
        gateway,
        pair,
    } = claim_fixture_replying(None, enforced, response, pair, device_config, None).await;
    let mut expected_posts: Vec<&str> = Vec::new();
    let previewed = if preview {
        let before_preview = snapshot(dir.path());
        let claim::Preview::Request { request, .. } = check_preview(&home, false).await.unwrap()
        else {
            panic!("the dry run stopped where check would send");
        };
        assert_eq!(
            gateway.posts(),
            expected_posts,
            "the dry run sends no signed request"
        );
        assert!(
            gateway
                .requests()
                .iter()
                .all(|request| request.starts_with("GET ")),
            "the dry run sends GET requests only: {:?}",
            gateway.requests()
        );
        assert_eq!(snapshot(dir.path()), before_preview, "no file written");
        Some(request)
    } else {
        None
    };
    let before = snapshot(dir.path());

    let code = check(&home, false, &std::env::current_exe().unwrap()).await;
    #[cfg(windows)]
    if code.as_ref().is_err() || code.as_ref().is_ok_and(|code| *code != ExitCode::SUCCESS) {
        assert!(
            !home.file(VPN_DIR).exists(),
            "rejected response wrote VPN state"
        );
    }

    let posts = gateway.posts();
    expected_posts.extend([
        "POST /v1/nonce",
        "POST /v1/log/mine",
        "POST /v1/nonce",
        "POST /v1/claim",
    ]);
    assert_eq!(posts, expected_posts, "the claim was sent");
    let claim = gateway.bodies("POST /v1/claim").remove(0);
    (code, before, snapshot(dir.path()), pair, claim, previewed)
}

/// What the claim of `request`, the body `check` posted, says apart from the fields the
/// sender fills in at sending time.
pub(crate) fn sent_claim(request: &Value) -> Value {
    let jws = verify_claim(request["jws"].as_str().unwrap()).unwrap();
    let mut claim = serde_json::to_value(jws.claim()).unwrap();
    for field in ["nonce", "time", "csr_sha256"] {
        claim.as_object_mut().unwrap().remove(field);
    }
    claim
}

pub(crate) fn previewed_claim(preview: &Value) -> Value {
    let mut claim = preview["claim"].clone();
    for field in ["nonce", "time", "csr_sha256"] {
        assert!(
            claim[field]
                .as_str()
                .is_some_and(|text| text.starts_with('<')),
            "{field} is a placeholder"
        );
        claim.as_object_mut().unwrap().remove(field);
    }
    claim
}

pub(crate) const EARLIER_PAIR: [&[u8]; 2] = [b"earlier CA", b"earlier certificate"];

pub(crate) fn earlier_pair(fixture: &ClaimFixture) -> [Vec<u8>; 2] {
    ["ca.pem", "vpn-cert.pem"].map(|name| std::fs::read(fixture.home.file(name)).unwrap())
}

/// `toml` with its `[schedule]` table replaced by `table`.
pub(crate) fn with_schedule(toml: &str, table: &str) -> String {
    format!("{}\n{table}\n", &toml[..toml.find("\n[schedule]").unwrap()])
}

pub(crate) fn every_55_minutes() -> open_pact_core::Interval {
    open_pact_core::Interval::try_from("55m".to_owned()).unwrap()
}

pub(crate) fn vpn_schedule(probe: &str) -> open_pact_core::Schedule {
    open_pact_core::Schedule::legacy_vpn(
        open_pact_core::Probe {
            address: open_pact_core::ProbeAddress::try_from(probe.to_owned()).unwrap(),
            name: None,
        },
        every_55_minutes(),
    )
}

/// An address that accepts connections while the listener lives.
pub(crate) fn open_probe() -> (std::net::TcpListener, String) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    (listener, address)
}

/// The owner's saved agreement to automatic sending.
pub(crate) const AGREED: &str = r#"{"auto_send": true}"#;

pub(crate) fn vpn_table(probe: &str) -> String {
    format!("[schedule]\nmode = \"vpn\"\nvpn_probe = \"{probe}\"\ninterval = \"55m\"")
}

pub(crate) async fn tick_once(fixture: &ClaimFixture, probe: &str) -> Result<()> {
    tick_under(fixture, &vpn_schedule(probe)).await
}

pub(crate) async fn tick_under(
    fixture: &ClaimFixture,
    schedule: &open_pact_core::Schedule,
) -> Result<()> {
    let mut config = DeviceConfig::load(&fixture.home)?;
    config.auto_send = true;
    config.save(&fixture.home)?;
    let authorization = schedule::ScheduleAuthorization {
        manifest_hash: fixture.home.enrolment()?.manifest,
        schedule: schedule.clone(),
        owner_consented: config.auto_send,
        self_removal: false,
    };
    schedule::tick(
        &fixture.home,
        &Home(fixture.dir.path().to_path_buf()),
        &authorization,
        &std::env::current_exe().unwrap(),
        checks::EventMarkerReads::default,
    )
    .await
}

pub(crate) fn schedule_state(fixture: &ClaimFixture) -> Value {
    fixture
        .home
        .read_json("report-state.json")
        .unwrap()
        .expect("the tick saved its state")
}

pub(crate) fn claim_posts(fixture: &ClaimFixture) -> usize {
    fixture
        .gateway
        .posts()
        .iter()
        .filter(|line| *line == "POST /v1/claim")
        .count()
}

pub(crate) fn job_log_text(fixture: &ClaimFixture) -> String {
    std::fs::read_to_string(fixture.home.file("schedule.log")).unwrap_or_default()
}

pub(crate) fn unchanged(signed: &str) -> String {
    signed.to_string()
}

pub(crate) const PASSWORD_RULE: &str = r#"[[control]]
id = "password_min_length"
source = "company_policy"
check = "builtin:password_min_length@1"
output = { integer = { min = 0, max = 2147483647 }, values = ["none"] }
required = { macos = { min = 10 }, windows = { min = 10 }, linux = { min = 10 } }
grace = "1d"
"#;

/// `toml` with the password rule added before its log section.
pub(crate) fn with_password_rule(toml: &str) -> String {
    let at = toml.find("[log]").unwrap();
    format!("{}{PASSWORD_RULE}\n{}", &toml[..at], &toml[at..])
}

pub(crate) fn accept_home(
    gateway: &str,
    company: &Company,
    toml: &str,
) -> (tempfile::TempDir, open_pact_core::SigningKey) {
    let dir = tempfile::tempdir().unwrap();
    enrolled_home_with(dir.path(), gateway, company, toml);
    let owner = dev_key::generate();
    dev_key::save(&dir.path().join("owner-dev.pem"), &owner).unwrap();
    (dir, owner)
}

/// A checkpoint of the empty log that `witness` has cosigned, as the gateway serves it.
pub(crate) fn cosigned_empty_checkpoint(company: &Company, witness: &Witness) -> String {
    let mut checkpoint = Note::parse(&company.empty_checkpoint()).unwrap();
    witness.cosign(
        &mut checkpoint,
        u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap(),
    );
    checkpoint.to_string()
}

/// A VPN certificate and the CA a claim response carries.
pub(crate) struct VpnPair {
    pub(crate) cert: Option<String>,
    pub(crate) ca: String,
}

/// A fictional VPN CA as the gateway makes it: a CA that signs certificates, unless `is_ca`
/// is false.
pub(crate) fn test_ca(is_ca: bool) -> (CertificateParams, KeyPair) {
    test_ca_with(is_ca, |_| {})
}

pub(crate) fn test_ca_with(
    is_ca: bool,
    edit: impl FnOnce(&mut CertificateParams),
) -> (CertificateParams, KeyPair) {
    let mut params = CertificateParams::new(vec![]).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "fictional VPN CA");
    if is_ca {
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
    }
    edit(&mut params);
    (params, KeyPair::generate().unwrap())
}

pub(crate) fn ca_pem((params, key): &(CertificateParams, KeyPair)) -> String {
    params.self_signed(key).unwrap().pem()
}

/// A client certificate for `key` issued by `ca` as the gateway issues it, expired since 2020
/// if `expired`.
pub(crate) fn issue_to(key: &KeyPair, ca: &(CertificateParams, KeyPair), expired: bool) -> String {
    issue_with(key, ca, |leaf| {
        if expired {
            leaf.not_before = rcgen::date_time_ymd(2020, 1, 1);
            leaf.not_after = rcgen::date_time_ymd(2020, 2, 1);
        }
    })
}

pub(crate) fn issue_with(
    key: &KeyPair,
    (params, ca_key): &(CertificateParams, KeyPair),
    edit: impl FnOnce(&mut CertificateParams),
) -> String {
    let mut leaf = CertificateParams::new(vec![]).unwrap();
    leaf.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    leaf.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    edit(&mut leaf);
    leaf.signed_by(key, &rcgen::Issuer::from_params(params, ca_key))
        .unwrap()
        .pem()
}

/// A certificate for the device's VPN key, issued by the CA that comes with it.
pub(crate) fn valid_pair(vpn: &KeyPair) -> VpnPair {
    let ca = test_ca(true);
    VpnPair {
        cert: Some(issue_to(vpn, &ca, false)),
        ca: ca_pem(&ca),
    }
}

pub(crate) fn grown_checkpoint(
    company: &Company,
    witness: &Witness,
    entries: &[Entry],
    now: u64,
) -> Option<String> {
    let mut grown = company.sign(&checkpoint_of(company.log.origin(), entries, 3));
    witness.cosign(&mut grown, now);
    Some(grown.to_string())
}

pub(crate) fn demo_manifest() -> String {
    DEMO_MANIFEST.replace("\r\n", "\n")
}

pub(crate) fn without_schedule() -> String {
    let toml = demo_manifest();
    toml[..toml.find("\n[schedule]").unwrap()].to_owned()
}

pub(crate) fn always_schedule() -> String {
    with_schedule(
        &demo_manifest(),
        "[schedule]\nmode = \"always\"\ninterval = \"1h\"",
    )
}

// ----- JSON output for the desktop apps -----

pub(crate) fn json_capture() -> (json_out::testing::Capture, std::sync::Arc<json_out::Json>) {
    let capture = json_out::testing::Capture::default();
    let json = json_out::Json::new(capture.clone(), json_out::Answers::default());
    (capture, json)
}

/// A gateway that serves the demo manifest signed by `company`, and an invitation to it.
pub(crate) async fn preview_gateway(company: &Company, toml: &str) -> (FakeGateway, Invitation) {
    let published = Company::published(toml, &company.key);
    let log = company.log.vkey();
    let gateway = FakeGateway::start(move |line, _| match line {
        "GET /v1/manifest" => (200, published.clone()),
        "GET /v1/log/key" => (200, format!("{log}\n")),
        _ => not_found(),
    })
    .await;
    let invitation = Invitation::new(
        &gateway.url,
        &PublicKey::from(&company.key),
        &company.log,
        open_pact_core::InvitationCode::from_bytes([7; 32]),
    );
    (gateway, invitation)
}

pub(crate) fn plan_inputs<'a>(
    home: &'a Home,
    manifest: &'a Manifest,
    current: &'a DeviceConfig,
    os: Os,
) -> PlanInputs<'a> {
    PlanInputs {
        home,
        manifest,
        gateway: "https://pact.example.com",
        os,
        elevated: false,
        software_key: false,
        tpm_open: true,
        auto_send: true,
        current,
        stop: None,
        waits: true,
        finishes: true,
    }
}

#[cfg(unix)]
pub(crate) fn action_names(plan: &[JoinAction]) -> Vec<String> {
    plan.iter()
        .map(|action| serde_json::to_value(action).unwrap()["action"].to_string())
        .collect()
}

pub(crate) fn counting_host(
    answers: &'static str,
    asked: &std::sync::Arc<std::sync::atomic::AtomicUsize>,
) -> Host {
    answering_host(vec![answers], asked)
}

/// A host that counts its questions and gives the first question the first answer, the second
/// question the second, and every later question the last.
pub(crate) fn answering_host(
    answers: Vec<&'static str>,
    asked: &std::sync::Arc<std::sync::atomic::AtomicUsize>,
) -> Host {
    let asked = asked.clone();
    Host::new(
        move || {
            let before = asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::new(std::io::Cursor::new(answers[before.min(answers.len() - 1)]))
        },
        true,
        || Box::pin(std::future::pending()),
    )
}

/// What the owner approved when they signed, as join keeps it for a later run.
pub(crate) fn save_approval(home: &Home, auto_send: bool) {
    std::fs::create_dir_all(&home.0).unwrap();
    DeviceConfig {
        join_approval: Some(device_config::JoinApproval {
            manifest: home.signed_manifest().ok().map(|m| m.hash().clone()),
            auto_send,
            run_as: device_config::RunAs::User,
            stops_job: None,
            _legacy_folders: Default::default(),
        }),
        ..DeviceConfig::load(home).unwrap()
    }
    .save(home)
    .unwrap();
}

pub(crate) fn executable() -> PathBuf {
    std::env::current_exe().unwrap()
}

/// Runs step 5 with `answers` as a caller of `join --json` gives them.
pub(crate) async fn step_5_with(
    fixture: &ClaimFixture,
    answers: json_out::Answers,
) -> Result<ExitCode> {
    json_out::scope(
        json_out::Json::observed(answers, |_| {}),
        setup_device(&fixture.home, false, &executable()),
    )
    .await
}

pub(crate) async fn claim_fixture() -> ClaimFixture {
    claim_fixture_replying(
        None,
        |signed| signed.to_string(),
        grown_checkpoint,
        valid_pair,
        None,
        None,
    )
    .await
}

/// A device that finished step 5 and whose first send has not happened. `approved_for` is the
/// manifest that the saved approval names; `None` leaves no approval, as an older client did.
pub(crate) async fn first_send_pending(approved_for: Option<ManifestHash>) -> ClaimFixture {
    let fixture = claim_fixture_replying(
        None,
        |signed| signed.to_string(),
        grown_checkpoint,
        valid_pair,
        None,
        None,
    )
    .await;
    let mut config = DeviceConfig::load(&fixture.home).unwrap();
    config.setup_answered = true;
    config.join_approval = approved_for.map(|manifest| device_config::JoinApproval {
        manifest: Some(manifest),
        auto_send: false,
        run_as: device_config::RunAs::User,
        stops_job: None,

        _legacy_folders: Default::default(),
    });
    config.save(&fixture.home).unwrap();
    fixture
}

/// Every file below `root` with its content: a read of the folder that the test compares.
pub(crate) fn listing(root: &Path) -> Vec<(String, Vec<u8>)> {
    fn walk(root: &Path, path: &Path, found: &mut Vec<(String, Vec<u8>)>) {
        let mut entries: Vec<_> = std::fs::read_dir(path)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        entries.sort();
        for path in entries {
            let name = path.strip_prefix(root).unwrap().display().to_string();
            if path.is_dir() {
                found.push((format!("{name}/"), Vec::new()));
                walk(root, &path, found);
            } else {
                found.push((name, std::fs::read(&path).unwrap_or_default()));
            }
        }
    }
    let mut found = Vec::new();
    walk(root, root, &mut found);
    found
}

/// A gateway that serves a witnessed manifest and enrols a device as pending, and an invitation to it.
pub(crate) async fn witnessed_join_fixture() -> (FakeGateway, String) {
    join_fixture(false).await
}

/// `waiting`: the gateway answers the status calls of a device that IT has not approved yet.
pub(crate) async fn join_fixture(waiting: bool) -> (FakeGateway, String) {
    let witness = Witness::new();
    let toml = witnessed_manifest(&witness);
    let company = Company::new();
    let published = Company::published(&toml, &company.key);
    let log = company.log.vkey();
    let mut checkpoint = company.sign(&Checkpoint {
        origin: company.log.origin().into(),
        size: 1,
        root: LogHash([3; 32]),
    });
    witness.cosign(
        &mut checkpoint,
        u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap(),
    );
    let checkpoint = checkpoint.to_string();
    let gateway = FakeGateway::start(move |line, _| match line {
        "GET /v1/manifest" => (200, published.clone()),
        "GET /v1/log/key" => (200, format!("{log}\n")),
        "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
        "POST /v1/enroll" => (
            200,
            json!({"salt":"11".repeat(32),"state":"pending"}).to_string(),
        ),
        "POST /v1/nonce" if waiting => (200, json!({"nonce":"waiting"}).to_string()),
        "POST /v1/device/status" if waiting => (200, json!({"state":"pending"}).to_string()),
        _ => not_found(),
    })
    .await;
    let invitation = Invitation::new(
        &gateway.url,
        &PublicKey::from(&company.key),
        &company.log,
        open_pact_core::InvitationCode::from_bytes([7; 32]),
    )
    .encode();
    (gateway, invitation)
}

// ----- The typed API for apps -----

pub(crate) fn session_of(home: &Home) -> Session {
    Session::open(Some(home.0.clone()), std::env::current_exe().unwrap()).unwrap()
}

pub(crate) fn step_log() -> (
    std::sync::Arc<std::sync::Mutex<Vec<JoinStep>>>,
    impl FnMut(JoinStep) + Send + 'static,
) {
    let steps = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = steps.clone();
    (steps, move |step| seen.lock().unwrap().push(step))
}
