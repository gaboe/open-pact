//! Pass 1 Tear model test: a real client and a real gateway, claim to certificate.
//!
//! The host runs the real gateway binary (its own PostgreSQL database) and the real client binary
//! (join, check, accept). Controls that the machine cannot fail on demand are sent by a claim that
//! this host builds and signs with open-pact-core and the device key of the real join. Tear owns the
//! choices and its clock; the host moves the clock of the gateway by backdating the stored starts
//! of graces, as the gateway's own tests do. The invariants are in README.md.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use open_pact_core::{
    Claim, ControlValue, CsrHash, Manifest, Os, Pseudonym, PublicKey, SigningKey, TrustLevel,
    dev_key, sign_claim,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tear_host::{
    Choice, Failure, Host, HostCtx, Hosts, Sent, Test, TestInfo, World, expect_eq, serve_tests,
};

/// The manifest every trial starts with. Fictional company.
const MANIFEST_V1: &str = r#"manifest_version = 1
issuer = "company.example"
valid_from = "2026-10-01"
claim_max_age = "6h"
claim_retention = "12mo"
claim_recipients = ["Company IT security"]
disclosed_metadata = ["manifest_hash", "device_pseudonym", "device_key", "nonce", "time", "client_version", "os", "trust_level", "vpn_certificate_request", "log_checkpoint"]
data_controller = "Company Ltd., dpo@company.example"
min_trust_level = "L0"
unknown_grace = "7d"

[[control]]
id = "firewall"
source = "company_policy"
check = "builtin:firewall@1"
output = ["on", "off", "unknown"]
required = { macos = "on", windows = "on", linux = "on" }
grace = "1d"

[[control]]
id = "os_supported"
source = "standard"
check = "builtin:os_supported@1"
output = ["yes", "no", "unknown"]
required = { macos = "yes", windows = "yes", linux = "yes" }
grace = "14d"

[log]
witnesses = []
witness_quorum = 0
allow_split_views = true
checkpoint_max_age = "1h"
"#;

/// The control that the operator adds in the second manifest.
const EXTRA_CONTROL: &str = r#"[[control]]
id = "uptime_days"
source = "company_policy"
check = "builtin:uptime_days@1"
output = { integer = { min = 0, max = 2147483647 } }
required = { macos = { max = 3650 }, windows = { max = 3650 }, linux = { max = 3650 } }
grace = "1d"

"#;

const DAY: i64 = 86_400;
const FIREWALL_GRACE: i64 = DAY;
const OS_GRACE: i64 = 14 * DAY;
const UNKNOWN_GRACE: i64 = 7 * DAY;
const EXTRA_GRACE: i64 = DAY;
const CLAIM_MAX_AGE: i64 = 6 * 3600;
/// What one trial may differ from the real clock by, in seconds: process starts and HTTP calls.
const SLACK: i64 = 30;

fn grace_of(control: &str) -> i64 {
    match control {
        "firewall" => FIREWALL_GRACE,
        "os_supported" => OS_GRACE,
        _ => EXTRA_GRACE,
    }
}

// ---------------------------------------------------------------------------------------------
// The host: the real gateway and the real client.
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Act {
    /// A claim that this host builds and signs, with chosen values. A positive future_secs puts the
    /// claim time that far ahead of the device clock.
    Claim {
        firewall: String,
        os_supported: String,
        future_secs: i64,
    },
    /// The real client: check, with the values of this machine.
    Check,
    /// Moves the clock of the gateway forward.
    Advance { secs: i64 },
    /// The operator sets the second manifest and restarts the gateway.
    ChangeManifest,
    /// The real client: accept, as the owner.
    Accept,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Device {
    manifest_hash: String,
    last_result: Option<String>,
    /// (control, first_failed_at) with times on the virtual clock of the trial.
    failing: Vec<(String, i64)>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Reply {
    /// The virtual time of the send, in seconds since the trial began.
    t: i64,
    /// What the claim carried: control and value.
    results: BTreeMap<String, String>,
    /// The claim time was ahead of the gateway clock by more than the gateway allows.
    future: bool,
    sent: bool,
    /// accepted, accepted_with_warnings, denied, or another word of the gateway.
    status: String,
    reasons: Vec<String>,
    /// The end of the certificate, on the virtual clock.
    cert_end: Option<i64>,
    /// The real client printed ACCEPTED.
    client_shows_accepted: Option<bool>,
    /// The certificate file of the client changed during this action.
    cert_changed: Option<bool>,
    exit: Option<i32>,
    device: Device,
    /// The device before the action, for a claim that must change nothing.
    device_before: Option<Device>,
    note: String,
}

struct Sys {
    pg: postgres::Client,
    db: String,
    pg_addr: String,
    dir: tempfile::TempDir,
    home: PathBuf,
    gateway_bin: PathBuf,
    client_bin: PathBuf,
    port: u16,
    child: Option<Child>,
    key: SigningKey,
    csr_pem: String,
    csr_hash: CsrHash,
    epoch0: i64,
    shift: i64,
    changed: bool,
}

impl Drop for Sys {
    fn drop(&mut self) {
        self.stop_gateway();
        let drop_db = format!("DROP DATABASE IF EXISTS {} WITH (FORCE)", self.db);
        let _ = self.pg.batch_execute(&drop_db);
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
}

fn failure(name: &str, message: impl Into<String>) -> Failure {
    Failure::assert(name, message)
}

fn sibling(name: &str) -> Result<PathBuf, String> {
    let var = format!("{}_BIN", name.to_uppercase().replace('-', "_"));
    if let Ok(path) = std::env::var(&var) {
        return Ok(PathBuf::from(path));
    }
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let dir = exe.parent().ok_or("no parent of the test binary")?;
    let path = dir.join(name);
    if path.exists() {
        Ok(path)
    } else {
        Err(format!(
            "{} is missing: run 'cargo build -p {name}' in the repository root first",
            path.display()
        ))
    }
}

struct Ran {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Ran {
    fn all(&self) -> String {
        format!("{}{}", self.stdout, self.stderr)
    }
}

fn run(
    program: &Path,
    args: &[&str],
    envs: &[(&str, String)],
    stdin: Option<&str>,
) -> Result<Ran, String> {
    let mut command = Command::new(program);
    command
        .args(args)
        .envs(envs.iter().map(|(k, v)| (*k, v.as_str())))
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|e| format!("start {}: {e}", program.display()))?;
    if let (Some(text), Some(mut pipe)) = (stdin, child.stdin.take()) {
        pipe.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    Ok(Ran {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

fn http_post(port: u16, path: &str, body: &str) -> Result<(u16, String), String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    let timeout = Some(Duration::from_secs(60));
    stream
        .set_read_timeout(timeout)
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(timeout)
        .map_err(|e| e.to_string())?;
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").ok_or("no HTTP head")?;
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or("no HTTP status")?;
    let chunked = head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    Ok((
        status,
        if chunked {
            dechunk(body)
        } else {
            body.to_owned()
        },
    ))
}

fn dechunk(body: &str) -> String {
    let mut out = String::new();
    let mut rest = body;
    while let Some((size, tail)) = rest.split_once("\r\n") {
        let Ok(n) = usize::from_str_radix(size.trim(), 16) else {
            break;
        };
        if n == 0 || tail.len() < n {
            break;
        }
        out.push_str(&tail[..n]);
        rest = tail[n..].trim_start_matches("\r\n");
    }
    out
}

fn free_port() -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    Ok(listener.local_addr().map_err(|e| e.to_string())?.port())
}

fn rfc3339(text: &str) -> Option<i64> {
    time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339)
        .ok()
        .map(time::OffsetDateTime::unix_timestamp)
}

fn current_os() -> Os {
    if cfg!(target_os = "macos") {
        Os::Macos
    } else if cfg!(target_os = "windows") {
        Os::Windows
    } else {
        Os::Linux
    }
}

impl Sys {
    fn open(seed: u64) -> Result<Sys, String> {
        let pg_addr = std::env::var("TEAR_MODEL_PG")
            .map_err(|_| "TEAR_MODEL_PG (host:port of the throwaway PostgreSQL, user and password pact) is not set")?;
        let (host, port) = pg_addr
            .split_once(':')
            .ok_or("TEAR_MODEL_PG is host:port")?;
        let mut pg = postgres::Client::connect(
            &format!("host={host} port={port} user=pact password=pact dbname=postgres"),
            postgres::NoTls,
        )
        .map_err(|e| format!("connect to PostgreSQL: {e}"))?;
        let db = format!("tear_{}_{seed}", std::process::id());
        pg.batch_execute(&format!("CREATE DATABASE {db}"))
            .map_err(|e| e.to_string())?;
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let home = dir.path().join("home");
        let epoch0 = unix_now();
        let (csr_pem, csr_hash) = make_csr()?;
        let mut sys = Sys {
            pg,
            db,
            pg_addr,
            dir,
            home,
            gateway_bin: sibling("open-pact-gateway")?,
            client_bin: sibling("open-pact-client")?,
            port: free_port()?,
            child: None,
            key: dev_key::from_pem(&make_placeholder_key()?).map_err(|e| e.to_string())?,
            csr_pem,
            csr_hash,
            epoch0,
            shift: 0,
            changed: false,
        };
        std::fs::write(sys.manifest_file(), MANIFEST_V1).map_err(|e| e.to_string())?;
        let invite = run(
            &sys.gateway_bin,
            &["invite", "--json", "--url", &sys.url()],
            &sys.gateway_env(),
            None,
        )?;
        if invite.code != 0 {
            return Err(format!("gateway invite failed: {}", invite.all()));
        }
        let json_start = invite.stdout.find('{').ok_or("no JSON from invite")?;
        let invitation = serde_json::from_str::<Value>(&invite.stdout[json_start..])
            .map_err(|e| e.to_string())?["invitation"]
            .as_str()
            .ok_or("no invitation")?
            .to_owned();
        sys.start_gateway()?;
        let home = sys.home.to_string_lossy().into_owned();
        let join = run(
            &sys.client_bin,
            &[
                "join",
                "--home",
                &home,
                "--insecure-dev",
                "--yes",
                "--software-key",
                "--auto-send",
                "off",
                &invitation,
            ],
            &[],
            None,
        )?;
        if join.code != 0 {
            return Err(format!("client join failed: {}", join.all()));
        }
        let pem =
            std::fs::read_to_string(sys.home.join("device-dev.pem")).map_err(|e| e.to_string())?;
        sys.key = dev_key::from_pem(&pem).map_err(|e| e.to_string())?;
        Ok(sys)
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn manifest_file(&self) -> PathBuf {
        self.dir.path().join("manifest.toml")
    }

    fn gateway_env(&self) -> Vec<(&'static str, String)> {
        let (host, port) = self
            .pg_addr
            .split_once(':')
            .unwrap_or(("127.0.0.1", "5432"));
        vec![
            (
                "DATABASE_URL",
                format!("postgres://pact:pact@{host}:{port}/{}", self.db),
            ),
            ("DEV_INSECURE_KEK", "1".into()),
            ("LOG_ORIGIN", "pact.example.com/log".into()),
            (
                "MANIFEST_PATH",
                self.manifest_file().to_string_lossy().into_owned(),
            ),
            ("PUBLIC_URL", self.url()),
            ("LISTEN_ADDR", format!("127.0.0.1:{}", self.port)),
            ("AUTO_APPROVE", "true".into()),
        ]
    }

    fn start_gateway(&mut self) -> Result<(), String> {
        let mut command = Command::new(&self.gateway_bin);
        command
            .arg("serve")
            .envs(self.gateway_env())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        self.child = Some(command.spawn().map_err(|e| format!("start gateway: {e}"))?);
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(30) {
            if TcpStream::connect(("127.0.0.1", self.port)).is_ok() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Err("the gateway did not listen within 30 s".into())
    }

    fn stop_gateway(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn virtual_of(&self, real: i64) -> i64 {
        real - self.epoch0 + self.shift
    }

    fn now_virtual(&self) -> i64 {
        self.virtual_of(unix_now())
    }

    /// The devices of the gateway, read through its own command.
    fn device(&self) -> Result<Device, String> {
        let ran = run(
            &self.gateway_bin,
            &["devices", "list", "--json"],
            &self.gateway_env(),
            None,
        )?;
        let start = ran
            .stdout
            .find('[')
            .ok_or_else(|| format!("devices list: {}", ran.all()))?;
        let list: Vec<Value> =
            serde_json::from_str(&ran.stdout[start..]).map_err(|e| e.to_string())?;
        let item = list.first().ok_or("no device")?;
        let mut failing: Vec<(String, i64)> = item["failing"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|f| {
                        Some((
                            f["control"].as_str()?.to_owned(),
                            self.virtual_of(rfc3339(f["first_failed_at"].as_str()?)?),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        failing.sort();
        Ok(Device {
            manifest_hash: item["manifest_hash"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            last_result: item["last_result"].as_str().map(str::to_owned),
            failing,
        })
    }

    fn signed_manifest(&self) -> Result<Manifest, String> {
        let bytes = std::fs::read(self.home.join("manifest.toml")).map_err(|e| e.to_string())?;
        Manifest::parse(&bytes).map_err(|e| e.to_string())
    }

    fn cert_text(&self) -> Option<String> {
        std::fs::read_to_string(self.home.join("vpn-cert.pem")).ok()
    }

    fn claim(
        &mut self,
        firewall: &str,
        os_supported: &str,
        future_secs: i64,
    ) -> Result<Reply, String> {
        let manifest = self.signed_manifest()?;
        let mut results = BTreeMap::new();
        for control in &manifest.body().controls {
            let value = match control.id.as_str() {
                "firewall" => firewall.to_owned(),
                "os_supported" => os_supported.to_owned(),
                _ => "1".to_owned(),
            };
            results.insert(control.id.clone(), value);
        }
        let mut reply = Reply {
            t: self.now_virtual(),
            results: results.clone(),
            future: future_secs > 0,
            ..Reply::default()
        };
        if future_secs > 0 {
            reply.device_before = Some(self.device()?);
        }
        let (_, nonce_body) = http_post(self.port, "/v1/nonce", "")?;
        let nonce = serde_json::from_str::<Value>(&nonce_body)
            .map_err(|e| format!("nonce: {e}: {nonce_body}"))?["nonce"]
            .as_str()
            .ok_or("no nonce")?
            .to_owned();
        let key = PublicKey::from(&self.key);
        let claim = Claim {
            manifest: manifest.hash().clone(),
            device: Pseudonym::of(&key),
            device_key: key,
            nonce,
            time: time::OffsetDateTime::from_unix_timestamp(unix_now() + future_secs)
                .map_err(|e| e.to_string())?,
            client: "open-pact-client 0.13.0".into(),
            os: current_os(),
            trust_level: TrustLevel::L0,
            virtualized: None,
            results: results
                .iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        v.parse::<i32>()
                            .map_or_else(|_| ControlValue::from(v.as_str()), ControlValue::Integer),
                    )
                })
                .collect(),
            csr_sha256: Some(self.csr_hash.clone()),
            log_checkpoint: None,
        };
        let jws = sign_claim(&claim, &self.key).map_err(|e| e.to_string())?;
        let mut request = json!({ "jws": jws, "csr_pem": self.csr_pem });
        if self.changed
            && !manifest
                .body()
                .controls
                .iter()
                .any(|c| c.id == "uptime_days")
        {
            request["manifest_toml"] = std::fs::read_to_string(self.home.join("manifest.toml"))
                .map_err(|e| e.to_string())?
                .into();
        }
        reply.sent = true;
        let (_, body) = http_post(self.port, "/v1/claim", &request.to_string())?;
        self.read_answer(&mut reply, &body)?;
        reply.device = self.device()?;
        Ok(reply)
    }

    fn read_answer(&self, reply: &mut Reply, body: &str) -> Result<(), String> {
        let answer: Value =
            serde_json::from_str(body).map_err(|e| format!("claim answer: {e}: {body}"))?;
        reply.status = answer["status"].as_str().unwrap_or("unparsed").to_owned();
        reply.reasons = answer["reasons"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|r| r.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        if let Some(pem) = answer["certificate_pem"].as_str() {
            reply.cert_end = Some(self.virtual_of(cert_not_after(pem)?));
        }
        Ok(())
    }

    fn check(&mut self) -> Result<Reply, String> {
        let before_cert = self.cert_text();
        let before_lines = self.claim_lines();
        let t = self.now_virtual();
        let home = self.home.to_string_lossy().into_owned();
        let ran = run(
            &self.client_bin,
            &["check", "--home", &home, "--insecure-dev"],
            &[],
            None,
        )?;
        let mut reply = Reply {
            t,
            exit: Some(ran.code),
            ..Reply::default()
        };
        let lines = self.claim_lines();
        if lines.len() > before_lines.len() {
            reply.sent = true;
            if let Some(last) = lines.last() {
                self.read_record(&mut reply, last)?;
            }
        } else {
            reply.note = format!("the client sent nothing: {}", tail(&ran.all()));
        }
        reply.client_shows_accepted = Some(ran.code == 0 && ran.all().contains("ACCEPTED"));
        reply.cert_changed = Some(self.cert_text() != before_cert);
        reply.device = self.device()?;
        Ok(reply)
    }

    fn claim_lines(&self) -> Vec<String> {
        std::fs::read_to_string(self.home.join("claims.jsonl"))
            .map(|t| t.lines().map(str::to_owned).collect())
            .unwrap_or_default()
    }

    /// The claim the real client sent and the answer it kept.
    fn read_record(&self, reply: &mut Reply, line: &str) -> Result<(), String> {
        let record: Value = serde_json::from_str(line).map_err(|e| e.to_string())?;
        let sent = STANDARD
            .decode(record["sent_b64"].as_str().ok_or("no sent_b64")?)
            .map_err(|e| e.to_string())?;
        let sent: Value = serde_json::from_slice(&sent).map_err(|e| e.to_string())?;
        let jws = sent["jws"].as_str().ok_or("no jws")?;
        let payload = jws.split('.').nth(1).ok_or("jws has no payload")?;
        let claim: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        if let Some(results) = claim["results"].as_object() {
            for (k, v) in results {
                reply.results.insert(
                    k.clone(),
                    v.as_str().map_or_else(|| v.to_string(), str::to_owned),
                );
            }
        }
        let answer = STANDARD
            .decode(record["response_b64"].as_str().ok_or("no response_b64")?)
            .map_err(|e| e.to_string())?;
        self.read_answer(reply, &String::from_utf8_lossy(&answer))
    }

    fn advance(&mut self, secs: i64) -> Result<Reply, String> {
        let interval = format!("{secs} seconds");
        let statements = [
            "UPDATE control_failures SET first_failed_at = first_failed_at - $1::text::interval, grace_ends_at = grace_ends_at - $1::text::interval",
            "UPDATE known_failures SET first_failed_at = first_failed_at - $1::text::interval",
            "UPDATE control_omissions SET missing_since = missing_since - $1::text::interval, seen_at = seen_at - $1::text::interval",
            "UPDATE devices SET consent_until = consent_until - $1::text::interval",
        ];
        let (host, port) = self
            .pg_addr
            .split_once(':')
            .unwrap_or(("127.0.0.1", "5432"));
        let mut conn = postgres::Client::connect(
            &format!(
                "host={host} port={port} user=pact password=pact dbname={}",
                self.db
            ),
            postgres::NoTls,
        )
        .map_err(|e| e.to_string())?;
        for statement in statements {
            conn.execute(statement, &[&interval])
                .map_err(|e| format!("{statement}: {e}"))?;
        }
        self.shift += secs;
        Ok(Reply {
            t: self.now_virtual(),
            device: self.device()?,
            ..Reply::default()
        })
    }

    fn change_manifest(&mut self) -> Result<Reply, String> {
        let v2 = MANIFEST_V1.replace("[log]", &format!("{EXTRA_CONTROL}[log]"));
        let ran = run(
            &self.gateway_bin,
            &["manifest", "set"],
            &self.gateway_env(),
            Some(&v2),
        )?;
        if ran.code != 0 {
            return Err(format!("manifest set: {}", ran.all()));
        }
        self.stop_gateway();
        self.start_gateway()?;
        self.changed = true;
        Ok(Reply {
            t: self.now_virtual(),
            device: self.device()?,
            ..Reply::default()
        })
    }

    fn accept(&mut self) -> Result<Reply, String> {
        let home = self.home.to_string_lossy().into_owned();
        let t = self.now_virtual();
        let ran = run(
            &self.client_bin,
            &["accept", "--home", &home, "--insecure-dev", "--yes"],
            &[],
            None,
        )?;
        Ok(Reply {
            t,
            exit: Some(ran.code),
            note: tail(&ran.all()),
            device: self.device()?,
            ..Reply::default()
        })
    }
}

fn tail(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(4)..].join(" | ")
}

fn make_csr() -> Result<(String, CsrHash), String> {
    let key = rcgen::KeyPair::generate().map_err(|e| e.to_string())?;
    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    let csr = params.serialize_request(&key).map_err(|e| e.to_string())?;
    Ok((
        csr.pem().map_err(|e| e.to_string())?,
        CsrHash::of(csr.der()),
    ))
}

/// A key that stands in until the join writes the real device key.
fn make_placeholder_key() -> Result<String, String> {
    let key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| e.to_string())?;
    Ok(key.serialize_pem())
}

fn cert_not_after(pem: &str) -> Result<i64, String> {
    let (_, block) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).map_err(|e| e.to_string())?;
    let cert = block.parse_x509().map_err(|e| e.to_string())?;
    Ok(cert.validity().not_after.timestamp())
}

struct SysHost;

impl Host for SysHost {
    type App = Sys;
    type Action = Act;
    type Reply = Reply;
    type Snap = Value;

    fn open(&self, ctx: &HostCtx) -> Result<Sys, Failure> {
        Sys::open(ctx.seed).map_err(|e| failure("host-open", e))
    }

    fn act(&self, app: &mut Sys, action: Act, _ctx: &HostCtx) -> Result<Reply, Failure> {
        let outcome = match action {
            Act::Claim {
                firewall,
                os_supported,
                future_secs,
            } => app.claim(&firewall, &os_supported, future_secs),
            Act::Check => app.check(),
            Act::Advance { secs } => app.advance(secs),
            Act::ChangeManifest => app.change_manifest(),
            Act::Accept => app.accept(),
        };
        outcome.map_err(|e| failure("host-act", e))
    }

    fn close(&self, app: Sys, _ctx: &HostCtx) {
        drop(app);
    }
}

// ---------------------------------------------------------------------------------------------
// The test: actions and the six invariants.
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize)]
struct Fail {
    /// The start of the failure, on the virtual clock.
    since: i64,
    /// A known failing value was seen for this start. Only a passing value takes it back.
    known: bool,
}

#[derive(Clone, Debug, Default, Serialize)]
struct Oracle {
    changed: bool,
    accepted: bool,
    failing: BTreeMap<String, Fail>,
    consent_since: Option<i64>,
    first_accept_exit: Option<i32>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    Pass,
    Fail,
    Unknown,
}

fn classify(control: &str, value: &str) -> Class {
    if value == "unknown" {
        return Class::Unknown;
    }
    let pass = match control {
        "firewall" => value == "on",
        "os_supported" => value == "yes",
        _ => value.parse::<i64>().is_ok_and(|n| n <= 3650),
    };
    if pass { Class::Pass } else { Class::Fail }
}

impl Oracle {
    /// The end of the grace of a failing control (docs/gateway.md): the control's own grace when a
    /// known failing value was seen for the start, else unknown_grace.
    fn deadline(&self, control: &str) -> Option<i64> {
        let fail = self.failing.get(control)?;
        Some(
            fail.since
                + if fail.known {
                    grace_of(control)
                } else {
                    UNKNOWN_GRACE
                },
        )
    }

    /// The same, as the claim with this value would find it: a known failing value in the claim
    /// itself also gives the control's own grace, from the start that was running.
    fn deadline_for(&self, control: &str, class: Class) -> Option<i64> {
        let fail = self.failing.get(control)?;
        let known = fail.known || class == Class::Fail;
        Some(
            fail.since
                + if known {
                    grace_of(control)
                } else {
                    UNKNOWN_GRACE
                },
        )
    }

    fn apply(&mut self, t: i64, results: &BTreeMap<String, String>) {
        for (control, value) in results {
            match classify(control, value) {
                Class::Pass => {
                    self.failing.remove(control);
                }
                Class::Fail => {
                    self.failing
                        .entry(control.clone())
                        .or_insert(Fail {
                            since: t,
                            known: true,
                        })
                        .known = true;
                }
                Class::Unknown => {
                    self.failing.entry(control.clone()).or_insert(Fail {
                        since: t,
                        known: false,
                    });
                }
            }
        }
    }
}

struct Model;

impl Test for Model {
    type State = Oracle;
    type Action = Act;

    fn info(&self) -> TestInfo {
        TestInfo {
            id: "claim-gateway-certificate".to_owned(),
            description: Some(
                "Real client and real gateway: claims, graces, consent, certificate end".to_owned(),
            ),
            max_steps: Some(12),
            bug: None,
            services: None,
            hosts: vec!["sys".to_owned()],
            concurrency: None,
            allow_pending: None,
            processes: None,
        }
    }

    fn hosts(&self) -> Hosts {
        Hosts::new().host("sys", SysHost)
    }

    fn state(&self) -> Oracle {
        Oracle::default()
    }

    fn choices(&self, w: &World<'_, Oracle>) -> Vec<Choice<Act>> {
        // Steer toward the transitions the invariants are about: an unknown value for a control
        // that already failed with a known value, and time passing while something fails.
        let known = |control: &str| w.state.failing.get(control).is_some_and(|f| f.known);
        let mut choices = Vec::new();
        for firewall in ["on", "off", "unknown"] {
            for os_supported in ["yes", "no", "unknown"] {
                let mut weight = if firewall == "on" && os_supported == "yes" {
                    2
                } else {
                    1
                };
                if (firewall == "unknown" && known("firewall"))
                    || (os_supported == "unknown" && known("os_supported"))
                {
                    weight += 3;
                }
                choices.push(
                    Choice::exact(Act::Claim {
                        firewall: firewall.into(),
                        os_supported: os_supported.into(),
                        future_secs: 0,
                    })
                    .weight(weight),
                );
            }
        }
        for firewall in ["off", "unknown", "on"] {
            choices.push(Choice::exact(Act::Claim {
                firewall: firewall.into(),
                os_supported: "yes".into(),
                future_secs: 600,
            }));
        }
        let advance_weight = if w.state.failing.is_empty() { 2 } else { 4 };
        for secs in [3_600, 21_600, 90_000, 700_000] {
            choices.push(Choice::exact(Act::Advance { secs }).weight(advance_weight));
        }
        choices.push(Choice::exact(Act::Check));
        if w.state.changed {
            choices.push(Choice::exact(Act::Accept));
        } else {
            choices.push(Choice::exact(Act::ChangeManifest));
        }
        choices
    }

    fn act(&self, w: &mut World<'_, Oracle>, action: Act) -> Result<(), Failure> {
        match &action {
            Act::Advance { secs } => {
                w.env.advance(u64::try_from(*secs).unwrap_or(0) * 1000);
            }
            Act::ChangeManifest => w.state.changed = true,
            _ => {}
        }
        w.send("sys", action);
        Ok(())
    }

    fn reply(
        &self,
        w: &mut World<'_, Oracle>,
        sent: &Sent,
        reply: serde_json::Value,
    ) -> Result<(), Failure> {
        let action: Act = sent
            .decode()
            .map_err(|e| failure("decode", e.to_string()))?;
        let reply: Reply =
            serde_json::from_value(reply).map_err(|e| failure("decode", e.to_string()))?;
        match action {
            Act::Claim { .. } | Act::Check => judge_claim(&mut *w.state, &reply),
            Act::Accept => judge_accept(&mut *w.state, &reply),
            Act::Advance { .. } | Act::ChangeManifest => Ok(()),
        }
    }
}

fn accepted(status: &str) -> bool {
    status == "accepted" || status == "accepted_with_warnings"
}

/// I6, and the whole evaluation of one claim: I1 to I5.
fn judge_claim(o: &mut Oracle, r: &Reply) -> Result<(), Failure> {
    if r.client_shows_accepted == Some(true) {
        let gateway_accepted = r.device.last_result.as_deref().is_some_and(accepted);
        if !gateway_accepted {
            return Err(failure(
                "I6-client-shows-accepted-only-if-gateway-accepted",
                format!(
                    "the client printed ACCEPTED, the gateway last decision is {:?}",
                    r.device.last_result
                ),
            ));
        }
    }
    if r.client_shows_accepted == Some(false) && r.cert_changed == Some(true) {
        return Err(failure(
            "I6-no-certificate-without-acceptance",
            "the client replaced its certificate but did not show ACCEPTED",
        ));
    }
    if !r.sent {
        return Ok(());
    }
    if r.future {
        // I5: a claim from a clock too far ahead is refused before evaluation and touches no start.
        if accepted(&r.status) || r.cert_end.is_some() {
            return Err(failure(
                "I5-future-claim-refused",
                format!("status {} with a clock 10 min ahead", r.status),
            ));
        }
        if let Some(before) = &r.device_before {
            expect_eq!(
                "I5-future-claim-leaves-starts",
                r.device.failing,
                before.failing
            );
        }
        return Ok(());
    }
    if r.status == "unparsed" || r.reasons.iter().any(|x| x.contains("nonce")) {
        return Ok(());
    }
    let t = r.t;
    let consent_pending = o.changed && !o.accepted;
    let consent_over =
        consent_pending && o.consent_since.is_some_and(|s| t > s + EXTRA_GRACE + SLACK);
    let overdue = r.results.iter().any(|(control, value)| {
        let class = classify(control, value);
        class != Class::Pass
            && o.deadline_for(control, class)
                .is_some_and(|d| t > d + SLACK)
    });
    let all_pass = r.results.iter().all(|(c, v)| classify(c, v) == Class::Pass);
    let signed_is_enforced = !consent_pending;
    if (overdue || consent_over) && (accepted(&r.status) || r.cert_end.is_some()) {
        return Err(failure(
            "I2-claim-after-grace-denied",
            format!(
                "status {} at t={t} (overdue {overdue}, consent over {consent_over}) with {:?}",
                r.status, r.results
            ),
        ));
    }
    if all_pass && signed_is_enforced && !consent_over && !accepted(&r.status) {
        return Err(failure(
            "I4-clean-claim-under-accepted-manifest-accepted",
            format!(
                "status {} {:?} for a clean claim at t={t}",
                r.status, r.reasons
            ),
        ));
    }
    o.apply(t, &r.results);
    if consent_pending && o.consent_since.is_none() {
        o.consent_since = Some(t);
    }
    if let Some(end) = r.cert_end {
        let mut limit = t + CLAIM_MAX_AGE + SLACK;
        for control in o.failing.keys() {
            if let Some(deadline) = o.deadline(control) {
                limit = limit.min(deadline + SLACK);
            }
        }
        if let (true, Some(since)) = (consent_pending, o.consent_since) {
            limit = limit.min(since + EXTRA_GRACE + SLACK);
        }
        if end > limit {
            return Err(failure(
                "I1-certificate-ends-before-nearest-grace",
                format!(
                    "certificate ends at {end}, the limit is {limit} (t={t}, failing {:?})",
                    o.failing
                ),
            ));
        }
    }
    // I3: a failure stays until a passing value, and a passing value clears it.
    let listed: BTreeMap<&str, i64> = r
        .device
        .failing
        .iter()
        .map(|(c, s)| (c.as_str(), *s))
        .collect();
    for (control, fail) in &o.failing {
        match listed.get(control.as_str()) {
            None => {
                return Err(failure(
                    "I3-failure-kept-until-passing-value",
                    format!(
                        "{control} failing since {} is not listed after status {} with {:?}",
                        fail.since, r.status, r.results
                    ),
                ));
            }
            Some(start) if (start - fail.since).abs() > SLACK => {
                return Err(failure(
                    "I3-failure-start-kept",
                    format!(
                        "{control} started at {} but the gateway lists {start}",
                        fail.since
                    ),
                ));
            }
            Some(_) => {}
        }
    }
    for (control, _) in &r.device.failing {
        if r.results.contains_key(control) && !o.failing.contains_key(control) {
            return Err(failure(
                "I3-passing-value-clears",
                format!("{control} is still listed after a passing value"),
            ));
        }
    }
    Ok(())
}

/// I4: an accept ends the consent wait, and a repeat gets the same answer.
fn judge_accept(o: &mut Oracle, r: &Reply) -> Result<(), Failure> {
    let exit = r.exit.unwrap_or(-1);
    match o.first_accept_exit {
        None => o.first_accept_exit = Some(exit),
        Some(first) => {
            expect_eq!("I4-repeated-accept-same-answer", exit, first);
        }
    }
    if exit == 0 {
        o.accepted = true;
        o.consent_since = None;
    } else if o.first_accept_exit == Some(exit) && !o.accepted {
        return Err(failure(
            "I4-accept-succeeds",
            format!("accept exit {exit}: {}", r.note),
        ));
    }
    Ok(())
}

fn main() {
    if let Err(err) = serve_tests(vec![Box::new(Model)]) {
        // The host protocol owns stdout; a failure to serve goes to the exit code.
        std::process::exit(if err.kind() == std::io::ErrorKind::BrokenPipe {
            0
        } else {
            1
        });
    }
}
