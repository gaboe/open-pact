//! Pass 1 Tear model test: a real client and a real gateway, claim to certificate.
//!
//! The host runs the real gateway binary (its own PostgreSQL database) and the real client binary
//! (join, check, accept). Controls that the machine cannot fail on demand are sent by a claim that
//! this host builds and signs with open-pact-core and the device key of the real join. Tear owns the
//! choices and its clock; the host moves the clock of the gateway by backdating the stored starts
//! of graces, as the gateway's own tests do. A counting proxy sits between every client and the
//! gateway, so the host knows which requests the gateway received and when. The invariants are in
//! README.md.
#![cfg_attr(
    dylint_lib = "gmac_lints",
    allow(large_file, reason = "split pending; tracked by the 800-line cap")
)]

use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use open_pact_core::{
    Claim, ControlValue, CsrHash, Manifest, Os, Pseudonym, PublicKey, SigningKey, TrustLevel,
    dev_key, sign_claim,
};
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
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
/// What the model and the gateway may differ by, in seconds. Every time the model uses is a time the
/// gateway wrote itself (its record of the claim, whole seconds), so only the cut to whole seconds
/// shows up.
const SLACK: i64 = 2;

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
    /// The operator changes the manifest that the gateway enforces: it adds
    /// `[schedule.always] interval = "<minutes>m"`. The device never runs accept for it.
    SetInterval { minutes: i64 },
    /// The real client: check, and the proxy cuts the connection before the client gets the answer
    /// to its claim (the gateway has decided it).
    DropCheck,
    /// The real client starts a check, and the proxy holds the answer to its claim.
    HoldCheck,
    /// The proxy delivers the held answer.
    ReleaseCheck,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Device {
    manifest_hash: String,
    last_result: Option<String>,
    /// When the gateway decided the last claim, on the virtual clock of the trial.
    last_claim_at: Option<i64>,
    /// (control, first_failed_at) with times on the virtual clock of the trial.
    failing: Vec<(String, i64)>,
    /// The stored end of the grace of each failing control (`deadline` of `devices list --json`),
    /// on the virtual clock. `None` is a null: the gateway stores no end.
    deadlines: BTreeMap<String, Option<i64>>,
    /// The end of the last certificate of the enrolment (`access_until` of `devices list --json`),
    /// on the virtual clock.
    access_until: Option<i64>,
    /// The approval state of the enrolment: approved, pending or revoked.
    state: String,
    /// `last_reasons` of `devices list --json`: the warnings of an accepted claim or the reasons of a
    /// denied one.
    last_reasons: Vec<String>,
    /// `standing` of `devices list --json`.
    standing: String,
    /// How far the virtual clock of the trial is ahead of the real one. The gateway stores real
    /// times that no advance moves (`last_claim_at`, `access_until`), so they read later on the
    /// virtual clock after an advance.
    shift: i64,
}

/// A `manifest_accepted` entry of the transparency log: the manifest the device moved to and the
/// salted commitment of the device.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Logged {
    manifest: String,
    commitment: String,
}

/// What `log entries` holds that I4 reads.
struct LogView {
    accepted: Vec<Logged>,
    enrolled: Vec<String>,
}

/// One claim as the proxy saw it on its way to the gateway.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct ClaimSent {
    nonce: String,
    /// The manifest hash the claim names.
    manifest: String,
    /// What the claim carried: control and value.
    results: BTreeMap<String, String>,
    /// The controls whose value the claim carries as a JSON number, not as text.
    numeric: Vec<String>,
}

/// One control of a claim record (`claims show`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct RecControl {
    id: String,
    value: Option<String>,
    /// The value is a JSON number, not text.
    number: bool,
    /// What the manifest requires on this system (`required` of `claims show`); null when the
    /// gateway evaluated nothing.
    required: Option<String>,
    /// pass, fail, unknown or not_required.
    status: String,
    /// The start and the deadline the gateway holds, on the virtual clock.
    first_failed_at: Option<i64>,
    deadline: Option<i64>,
}

/// One row of `claims list --json`: the fields the list shares with the detail of the claim.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct ListRow {
    id: i64,
    at: i64,
    manifest_hash: String,
    result: Option<String>,
    access_until: Option<i64>,
    standing: String,
}

/// The gateway's own stored record of one claim (`claims show <id> --json`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Rec {
    id: i64,
    /// The id that `claims show` was asked for.
    asked: i64,
    /// The row of this claim in `claims list --json`.
    listed: ListRow,
    /// When the gateway decided the claim, on the virtual clock.
    at: i64,
    manifest_hash: String,
    /// accepted, warnings or denied.
    result: Option<String>,
    /// The end of the certificate this claim got, on the virtual clock.
    access_until: Option<i64>,
    /// `standing` of `claims show`.
    standing: String,
    controls: Vec<RecControl>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Reply {
    /// The virtual time at which the gateway decided the claim (its record), else the time of the
    /// action.
    t: i64,
    /// What the claim carried: control and value.
    results: BTreeMap<String, String>,
    /// The claim time was ahead of the gateway clock by more than the gateway allows.
    future: bool,
    /// The proxy forwarded a claim to the gateway during this action.
    sent: bool,
    /// Every claim the proxy forwarded during this action, read from the request itself.
    forwarded: Vec<ClaimSent>,
    /// Every record the gateway stored for them (the claims that are newer than the newest one
    /// before the action).
    records: Vec<Rec>,
    /// The HTTP status of the gateway answer, as the proxy saw it.
    http: Option<u16>,
    /// accepted, accepted_with_warnings, denied, or another word of the gateway. Empty when the
    /// answer has no status field.
    status: String,
    /// Why the real client cannot read the answer (its `Response` type), when it cannot.
    unreadable: Option<String>,
    /// The answer repeats a key, which the client's types refuse (the lenient read keeps the last
    /// value, so the status word of such an answer may look like a decision).
    repeats: Option<String>,
    reasons: Vec<String>,
    /// The `warnings` of the answer.
    warnings: Vec<String>,
    /// The end of the certificate in the answer, on the virtual clock.
    cert_end: Option<i64>,
    /// The real client printed ACCEPTED on a line of its own.
    client_shows_accepted: Option<bool>,
    /// The real client printed DENIED on a line of its own.
    client_shows_denied: Option<bool>,
    /// The certificate file of the client changed during this action.
    cert_changed: Option<bool>,
    /// The end of the certificate that the client holds after the action, on the virtual clock.
    stored_cert_end: Option<i64>,
    /// The proxy cut the connection instead of delivering the answer to the claim.
    dropped: bool,
    /// The serial number of the certificate in the claim answer.
    answer_serial: Option<String>,
    /// The serial number of the certificate the client holds after the action.
    stored_serial: Option<String>,
    /// The held client had printed ACCEPTED or DENIED (on a line of its own, on either pipe) before
    /// its answer was delivered.
    output_before_release: Option<bool>,
    /// The certificate file of the held client differs (bytes, length, mtime, inode, or a missing
    /// file) from its state before the client started.
    cert_before_release: Option<bool>,
    exit: Option<i32>,
    /// How many POST /v1/device/accept the proxy forwarded during an accept.
    accept_posts: Option<u64>,
    /// The HTTP status of the accept answer.
    accept_status: Option<u16>,
    /// The body of the accept answer, as the proxy saw it.
    answer: String,
    /// The hash of the manifest the gateway enforces, after a manifest change.
    manifest: String,
    /// The controls of the manifest that the claim names: every one needs a row in its record.
    claim_controls: Vec<String>,
    /// `manifest_accepted` entries of the transparency log before and after an accept, and the
    /// commitments of the `device_enrolled` entries (one per device of the trial).
    entries_before: Option<Vec<Logged>>,
    entries_after: Option<Vec<Logged>>,
    enrolled: Vec<String>,
    device: Device,
    /// The device before the action: for a claim that must change nothing, and for an accept.
    device_before: Option<Device>,
    note: String,
}

/// Drops the trial database that this trial created.
struct DbGuard {
    pg: postgres::Client,
    name: String,
}

impl Drop for DbGuard {
    fn drop(&mut self) {
        let drop_db = format!("DROP DATABASE IF EXISTS {} WITH (FORCE)", self.name);
        let _ = self.pg.batch_execute(&drop_db);
    }
}

/// One request that the proxy forwarded to the gateway, and the answer that the gateway gave.
#[derive(Clone, Debug)]
struct Exchange {
    method: String,
    path: String,
    request: Vec<u8>,
    status: Option<u16>,
    response: Option<Vec<u8>>,
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What the proxy saw. A request is written down before its last byte goes to the gateway, and an
/// answer before its last byte goes to the client, so the log is complete when the client has ended.
#[derive(Default)]
struct Seen {
    log: Mutex<Vec<Exchange>>,
    /// The fault for the next answer to a POST /v1/claim.
    fault: Mutex<Fault>,
    /// Set while the proxy holds an answer: sending on it delivers the answer.
    held: Mutex<Option<mpsc::Sender<()>>>,
    /// How many answers the proxy cut without writing a byte of them to the client.
    dropped: AtomicUsize,
}

/// What the proxy does to the answer of a claim. The gateway has decided the claim in both cases.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Fault {
    #[default]
    Off,
    /// The proxy cuts the connection: the client never gets the answer.
    Drop,
    /// The proxy keeps the answer until the host releases it.
    Hold,
}

impl Seen {
    fn arm(&self, fault: Fault) {
        *locked(&self.fault) = fault;
    }

    /// The fault for the answer to request `index`: only a claim takes it, and only once.
    fn take_fault(&self, index: usize) -> Fault {
        let is_claim = locked(&self.log)
            .get(index)
            .is_some_and(|e| e.method == "POST" && e.path == "/v1/claim");
        if is_claim {
            std::mem::take(&mut *locked(&self.fault))
        } else {
            Fault::Off
        }
    }

    fn park(&self) -> mpsc::Receiver<()> {
        let (tx, rx) = mpsc::channel();
        *locked(&self.held) = Some(tx);
        rx
    }

    fn is_held(&self) -> bool {
        locked(&self.held).is_some()
    }

    /// Delivers the held answer.
    fn release(&self) {
        if let Some(tx) = locked(&self.held).take() {
            let _ = tx.send(());
        }
    }

    fn mark(&self) -> usize {
        locked(&self.log).len()
    }

    fn since(&self, mark: usize) -> Vec<Exchange> {
        locked(&self.log).iter().skip(mark).cloned().collect()
    }

    fn push_request(&self, start: &str, body: Vec<u8>) -> usize {
        let mut words = start.split_whitespace();
        let method = words.next().unwrap_or_default().to_owned();
        let path = words.next().unwrap_or_default().to_owned();
        let mut log = locked(&self.log);
        log.push(Exchange {
            method,
            path,
            request: body,
            status: None,
            response: None,
        });
        log.len() - 1
    }

    fn set_response(&self, index: usize, start: &str, body: Vec<u8>) {
        let status = start
            .split_whitespace()
            .nth(1)
            .and_then(|word| word.parse().ok());
        if let Some(exchange) = locked(&self.log).get_mut(index) {
            exchange.status = status;
            exchange.response = Some(body);
        }
    }
}

fn find(hay: &[u8], pat: &[u8]) -> Option<usize> {
    hay.windows(pat.len()).position(|window| window == pat)
}

/// The body of a chunked message and the number of bytes it took, when it is complete.
fn dechunk_bytes(raw: &[u8]) -> Option<(Vec<u8>, usize)> {
    let mut out = Vec::new();
    let mut at = 0;
    loop {
        let line_end = at + find(&raw[at..], b"\r\n")?;
        let size_text = std::str::from_utf8(&raw[at..line_end]).ok()?;
        let size = usize::from_str_radix(size_text.split(';').next()?.trim(), 16).ok()?;
        let data = line_end + 2;
        if size == 0 {
            return (raw.len() >= data + 2).then_some((out, data + 2));
        }
        if raw.len() < data + size + 2 {
            return None;
        }
        out.extend_from_slice(&raw[data..data + size]);
        at = data + size + 2;
    }
}

/// One HTTP message: its first line and its body.
struct Frame {
    start: String,
    body: Vec<u8>,
    /// The bytes of the whole message as they came: head and body.
    raw: Vec<u8>,
}

/// Cuts a stream of HTTP/1.1 messages (requests or answers) into frames.
#[derive(Default)]
struct Framer {
    buf: Vec<u8>,
}

impl Framer {
    fn feed(&mut self, chunk: &[u8]) -> Vec<Frame> {
        self.buf.extend_from_slice(chunk);
        let mut frames = Vec::new();
        while let Some(frame) = self.take() {
            frames.push(frame);
        }
        frames
    }

    /// The bytes that do not make a whole message yet.
    fn rest(&self) -> &[u8] {
        &self.buf
    }

    fn take(&mut self) -> Option<Frame> {
        let head_end = find(&self.buf, b"\r\n\r\n")?;
        let head = String::from_utf8_lossy(&self.buf[..head_end]).into_owned();
        let lower = head.to_ascii_lowercase();
        let body_start = head_end + 4;
        let (body, used) = if lower.contains("transfer-encoding: chunked") {
            dechunk_bytes(&self.buf[body_start..])?
        } else {
            let length = lower
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .and_then(|value| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if self.buf.len() < body_start + length {
                return None;
            }
            (self.buf[body_start..body_start + length].to_vec(), length)
        };
        let raw: Vec<u8> = self.buf.drain(..body_start + used).collect();
        Some(Frame {
            start: head.lines().next().unwrap_or_default().to_owned(),
            body,
            raw,
        })
    }
}

fn pipe(client: TcpStream, target_port: u16, seen: Arc<Seen>) {
    let Ok(server) = TcpStream::connect(("127.0.0.1", target_port)) else {
        return;
    };
    let (Ok(mut from_client), Ok(mut to_server)) = (client.try_clone(), server.try_clone()) else {
        return;
    };
    // The requests that have no answer yet, oldest first.
    let pending = Arc::new(Mutex::new(VecDeque::<usize>::new()));
    let (seen_up, pending_up) = (Arc::clone(&seen), Arc::clone(&pending));
    let up = std::thread::spawn(move || {
        let mut framer = Framer::default();
        let mut buf = [0u8; 16 * 1024];
        while let Ok(n) = from_client.read(&mut buf) {
            if n == 0 {
                break;
            }
            for frame in framer.feed(&buf[..n]) {
                let index = seen_up.push_request(&frame.start, frame.body);
                locked(&pending_up).push_back(index);
            }
            if to_server.write_all(&buf[..n]).is_err() {
                break;
            }
        }
        let _ = to_server.shutdown(Shutdown::Write);
    });
    let (mut from_server, mut to_client) = (server, client);
    let mut framer = Framer::default();
    let mut buf = [0u8; 16 * 1024];
    // Set when the proxy cuts an answer; cleared when a byte of an answer goes to the client after it.
    let mut cut = false;
    'read: while let Ok(n) = from_server.read(&mut buf) {
        if n == 0 {
            break;
        }
        // The answers go on one message at a time, so a fault can keep or cut one whole message.
        for frame in framer.feed(&buf[..n]) {
            let interim = frame
                .start
                .split_whitespace()
                .nth(1)
                .is_some_and(|status| status.starts_with('1'));
            if !interim && let Some(index) = locked(&pending).pop_front() {
                seen.set_response(index, &frame.start, frame.body);
                match seen.take_fault(index) {
                    Fault::Off => {}
                    Fault::Drop => {
                        cut = true;
                        break 'read;
                    }
                    Fault::Hold => {
                        let release = seen.park();
                        let _ = release.recv_timeout(Duration::from_secs(120));
                    }
                }
            }
            if to_client.write_all(&frame.raw).is_err() {
                break 'read;
            }
            cut = false;
        }
    }
    if cut {
        // The count is made here, at the cut, before the client can see the connection end.
        seen.dropped.fetch_add(1, Ordering::SeqCst);
    } else {
        let _ = to_client.write_all(framer.rest());
    }
    let _ = to_client.shutdown(Shutdown::Both);
    let _ = from_server.shutdown(Shutdown::Both);
    let _ = up.join();
}

/// A TCP forwarder between every client and the gateway that writes down every request and answer.
struct Proxy {
    seen: Arc<Seen>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Proxy {
    fn start(listener: TcpListener, target_port: u16) -> Result<Proxy, String> {
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        let seen = Arc::new(Seen::default());
        let stop = Arc::new(AtomicBool::new(false));
        let (seen_in, stop_in) = (Arc::clone(&seen), Arc::clone(&stop));
        let thread = std::thread::spawn(move || {
            while !stop_in.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((client, _)) => {
                        let _ = client.set_nonblocking(false);
                        let seen = Arc::clone(&seen_in);
                        std::thread::spawn(move || pipe(client, target_port, seen));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Proxy {
            seen,
            stop,
            thread: Some(thread),
        })
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct Sys {
    /// Declared first: it is dropped after `Sys::drop` has stopped the gateway. None only in a unit
    /// test of the host that never reaches the gateway.
    db: Option<DbGuard>,
    pg_addr: String,
    dir: tempfile::TempDir,
    home: PathBuf,
    gateway_bin: PathBuf,
    client_bin: PathBuf,
    /// The port of the proxy: the public address of the gateway, which clients and the host use.
    port: u16,
    /// The port the gateway itself listens on.
    gateway_port: u16,
    proxy: Proxy,
    /// The hash of the manifest the gateway enforces: the one it must serve when it is ready.
    enforced: String,
    /// manifest.toml and enrolment.json of the client before its first accept.
    pre_accept: Option<(Vec<u8>, Vec<u8>)>,
    child: Option<Child>,
    key: SigningKey,
    csr_pem: String,
    csr_hash: CsrHash,
    /// The fingerprint of the company key that the invitation of this trial carries.
    company_fingerprint: String,
    epoch0: i64,
    shift: i64,
    /// A real client whose claim answer the proxy holds.
    held: Option<Held>,
    /// The enforced manifest has a [schedule]: this host never runs accept for it (it would
    /// install a job).
    scheduled: bool,
}

/// The state of the certificate file of the client: its bytes and what the file system says about
/// the file. A missing file and an unreadable one are two states of their own.
#[derive(Clone, Debug, PartialEq, Eq)]
enum CertFile {
    Missing,
    Unreadable(io::ErrorKind),
    Stored {
        bytes: Vec<u8>,
        len: u64,
        mtime: Option<SystemTime>,
        inode: u64,
    },
}

impl CertFile {
    fn read(path: &Path) -> CertFile {
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return CertFile::Missing,
            Err(e) => return CertFile::Unreadable(e.kind()),
        };
        match std::fs::metadata(path) {
            Ok(meta) => CertFile::Stored {
                bytes,
                len: meta.len(),
                mtime: meta.modified().ok(),
                inode: meta.ino(),
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => CertFile::Missing,
            Err(e) => CertFile::Unreadable(e.kind()),
        }
    }

    /// The PEM text, when the file holds UTF-8.
    fn text(&self) -> Option<String> {
        match self {
            CertFile::Stored { bytes, .. } => String::from_utf8(bytes.clone()).ok(),
            CertFile::Missing | CertFile::Unreadable(_) => None,
        }
    }
}

/// A client that waits for its held answer. Its output and error are pipes that never block: the
/// host reads what they hold now (`drain`), so no thread and no clock decides what came before the
/// answer.
struct Held {
    child: Child,
    stdout: Option<ChildStdout>,
    stderr: Option<ChildStderr>,
    /// Every byte read from the two pipes so far.
    out: Vec<u8>,
    err: Vec<u8>,
    /// The certificate file before the client started.
    cert_before: CertFile,
}

/// Reads what `pipe` holds now into `into` and returns at once when it holds no more.
fn drain_pipe(pipe: &mut impl Read, into: &mut Vec<u8>) {
    let mut buf = [0u8; 4096];
    loop {
        match pipe.read(&mut buf) {
            Ok(0) => return,
            Ok(n) => into.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

fn set_nonblocking(fd: impl AsFd) -> Result<(), String> {
    let flags = rustix::fs::fcntl_getfl(&fd).map_err(|e| e.to_string())?;
    rustix::fs::fcntl_setfl(&fd, flags | rustix::fs::OFlags::NONBLOCK).map_err(|e| e.to_string())
}

impl Held {
    /// Takes the output and the error of `child` (both piped) and makes them non-blocking. When it
    /// fails, the child is ended.
    fn new(mut child: Child, cert_before: CertFile) -> Result<Held, String> {
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let set = stdout
            .as_ref()
            .map_or(Ok(()), set_nonblocking)
            .and_then(|()| stderr.as_ref().map_or(Ok(()), set_nonblocking));
        if let Err(e) = set {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("make the pipes of the client non-blocking: {e}"));
        }
        Ok(Held {
            child,
            stdout,
            stderr,
            out: Vec::new(),
            err: Vec::new(),
            cert_before,
        })
    }

    /// Reads what both pipes hold now, without waiting.
    fn drain(&mut self) {
        if let Some(pipe) = self.stdout.as_mut() {
            drain_pipe(pipe, &mut self.out);
        }
        if let Some(pipe) = self.stderr.as_mut() {
            drain_pipe(pipe, &mut self.err);
        }
    }

    /// What the client printed so far, each stream as text: output, then error. Each stream is
    /// judged on its own lines, so a line never joins the end of one stream to the start of the
    /// other.
    fn streams(&self) -> [String; 2] {
        [
            String::from_utf8_lossy(&self.out).into_owned(),
            String::from_utf8_lossy(&self.err).into_owned(),
        ]
    }

    /// Everything the client printed so far, for the notes: output, then error.
    fn text(&self) -> String {
        self.streams().concat()
    }

    /// What the client showed or kept before its answer was delivered: a line ACCEPTED or DENIED
    /// among the bytes the pipes hold, and a certificate file that is not as it was before the client
    /// started (`cert_now` is read just before). Any other output is not judged: the real client
    /// prints a warning of the signed manifest before it sends its claim.
    fn before_the_answer(&mut self, cert_now: &CertFile) -> (bool, bool) {
        self.drain();
        let [out, err] = self.streams();
        let shown = [out.as_str(), err.as_str()]
            .iter()
            .any(|stream| shows_accepted(stream) || shows_denied(stream));
        (shown, *cert_now != self.cert_before)
    }
}

impl Drop for Sys {
    fn drop(&mut self) {
        if let Some(mut held) = self.held.take() {
            self.proxy.seen.release();
            let _ = held.child.kill();
            let _ = held.child.wait();
        }
        self.stop_gateway();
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
    http_request(port, "POST", path, body, Duration::from_secs(60))
}

/// One request. `wait` is the whole time the call may take to connect, send and read.
fn http_request(
    port: u16,
    method: &str,
    path: &str,
    body: &str,
    wait: Duration,
) -> Result<(u16, String), String> {
    let started = Instant::now();
    let mut stream =
        TcpStream::connect_timeout(&std::net::SocketAddr::from(([127, 0, 0, 1], port)), wait)
            .map_err(|e| e.to_string())?;
    let left = wait
        .saturating_sub(started.elapsed())
        .max(Duration::from_millis(1));
    stream
        .set_read_timeout(Some(left))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(left))
        .map_err(|e| e.to_string())?;
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        // A listener that sends a byte now and then still ends the call at `wait`.
        let left = wait.saturating_sub(started.elapsed());
        if left.is_zero() {
            return Err(format!("no complete answer within {} s", wait.as_secs()));
        }
        stream
            .set_read_timeout(Some(left))
            .map_err(|e| e.to_string())?;
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(e) => return Err(e.to_string()),
        }
    }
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

/// Reads the body of a claim answer twice: the strict reader the client's types use, then a lenient
/// one that keeps the last value of a repeated key. The strict reader runs first and its repeat
/// finding stands even when the lenient read fails (a number out of range in a later field): the
/// repeat is the finding of the answer, not "not JSON". `None` is a body that is no JSON at all.
fn read_claim_body(body: &str) -> Option<(Value, Option<String>)> {
    let strict = strict_json(body);
    let repeats = strict
        .as_ref()
        .err()
        .map(|e| format!("the client cannot read the answer: {e}"));
    let repeated = strict
        .as_ref()
        .err()
        .is_some_and(|e| e.contains("duplicate field"));
    match serde_json::from_str::<Value>(body) {
        Ok(answer) => Some((answer, repeats)),
        Err(_) if repeated => Some((Value::Null, repeats)),
        Err(_) => None,
    }
}

fn free_port() -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    Ok(listener.local_addr().map_err(|e| e.to_string())?.port())
}

fn manifest_hash(toml: &[u8]) -> Result<String, String> {
    let manifest = Manifest::parse(toml).map_err(|e| e.to_string())?;
    Ok(manifest.hash().as_str().to_owned())
}

fn rfc3339(text: &str) -> Option<i64> {
    time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339)
        .ok()
        .map(time::OffsetDateTime::unix_timestamp)
}

/// Reads a document of the gateway the way the client does: a repeated key is an error, never the
/// last value. Every output and answer of the gateway goes through here, so the model reads what the
/// client reads.
fn strict_json(text: &str) -> Result<Value, String> {
    serde_json::from_str::<Strict>(text)
        .map(|document| document.0)
        .map_err(|e| e.to_string())
}

struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(StrictVisitor).map(Strict)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        Ok(Value::from(v))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        Ok(Value::from(v))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("a number that is not finite"))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(Strict(item)) = seq.next_element()? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut object = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            let Strict(value) = map.next_value()?;
            if object.contains_key(&key) {
                return Err(de::Error::custom(format!("duplicate field `{key}`")));
            }
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }
}

/// A field the gateway always writes. A missing field is a finding of the gateway, never a default.
fn field<'a>(obj: &'a Value, key: &str, what: &str) -> Result<&'a Value, String> {
    obj.get(key)
        .ok_or_else(|| format!("{what}: {key} is missing"))
}

/// A field that holds text. Null, a number or a missing field is a finding.
fn text_of(obj: &Value, key: &str, what: &str) -> Result<String, String> {
    field(obj, key, what)?
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| format!("{what}: {key} is not text: {}", obj[key]))
}

/// A field that holds text or null. A number or a missing field is a finding.
fn opt_text_of(obj: &Value, key: &str, what: &str) -> Result<Option<String>, String> {
    match field(obj, key, what)? {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(s.clone())),
        other => Err(format!("{what}: {key} is not text or null: {other}")),
    }
}

/// A field that holds a whole number.
fn int_of(obj: &Value, key: &str, what: &str) -> Result<i64, String> {
    field(obj, key, what)?
        .as_i64()
        .ok_or_else(|| format!("{what}: {key} is not a whole number: {}", obj[key]))
}

fn time_text(text: &str, key: &str, what: &str) -> Result<i64, String> {
    rfc3339(text).ok_or_else(|| format!("{what}: {key} is not an RFC 3339 time: {text:?}"))
}

/// A field that holds a valid RFC 3339 time (unix seconds, the real clock). Null, another type, an
/// invalid time or a missing field is a finding.
fn time_of(obj: &Value, key: &str, what: &str) -> Result<i64, String> {
    time_text(&text_of(obj, key, what)?, key, what)
}

/// A field that holds a valid RFC 3339 time or null. An invalid time, another type or a missing
/// field is a finding.
fn opt_time_of(obj: &Value, key: &str, what: &str) -> Result<Option<i64>, String> {
    opt_text_of(obj, key, what)?
        .map(|text| time_text(&text, key, what))
        .transpose()
}

/// A field that holds a list of text.
fn texts_of(obj: &Value, key: &str, what: &str) -> Result<Vec<String>, String> {
    field(obj, key, what)?
        .as_array()
        .and_then(|a| {
            a.iter()
                .map(|s| s.as_str().map(str::to_owned))
                .collect::<Option<Vec<String>>>()
        })
        .ok_or_else(|| format!("{what}: {key} is missing or is not a list of text"))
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
        // The guard exists only once this trial has created its database, so it can only drop that
        // one: a failed CREATE (the name is taken) leaves the other database alone. It is built in
        // the next statement, so no failure falls between the two.
        let name = format!("tear_{}_{seed}", std::process::id());
        pg.batch_execute(&format!("CREATE DATABASE {name}"))
            .map_err(|e| e.to_string())?;
        let db = DbGuard { pg, name };
        let mut sys = Sys::bare(
            Some(db),
            pg_addr,
            sibling("open-pact-gateway")?,
            sibling("open-pact-client")?,
        )?;
        sys.invite_and_join()?;
        Ok(sys)
    }

    /// The host around its two binaries, with no gateway started and no device joined: what a unit
    /// test of the host needs. `db` is None only there.
    fn bare(
        db: Option<DbGuard>,
        pg_addr: String,
        gateway_bin: PathBuf,
        client_bin: PathBuf,
    ) -> Result<Sys, String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        // The client prints paths as they are: a line break in one could fake a line of its output.
        if dir.path().to_string_lossy().chars().any(char::is_control) {
            return Err(format!(
                "the trial folder {:?} has a control character: set TMPDIR to a plain path",
                dir.path()
            ));
        }
        let home = dir.path().join("home");
        let epoch0 = unix_now();
        let (csr_pem, csr_hash) = make_csr()?;
        // The proxy keeps its port bound, so the gateway port is another one.
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let gateway_port = free_port()?;
        Ok(Sys {
            db,
            pg_addr,
            dir,
            home,
            gateway_bin,
            client_bin,
            port,
            gateway_port,
            proxy: Proxy::start(listener, gateway_port)?,
            enforced: manifest_hash(MANIFEST_V1.as_bytes())?,
            pre_accept: None,
            child: None,
            key: dev_key::from_pem(&make_placeholder_key()?).map_err(|e| e.to_string())?,
            csr_pem,
            csr_hash,
            company_fingerprint: String::new(),
            epoch0,
            shift: 0,
            held: None,
            scheduled: false,
        })
    }

    fn invite_and_join(&mut self) -> Result<(), String> {
        let sys = self;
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
        let document = strict_json(&invite.stdout[json_start..])?;
        let invitation = document["invitation"]
            .as_str()
            .ok_or("no invitation")?
            .to_owned();
        sys.company_fingerprint = document["company_key_fingerprint"]
            .as_str()
            .ok_or("no company_key_fingerprint")?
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
        // The client reads every answer of the join with its own rule: a repeated key or a field
        // of another type in one of them is a finding, whatever the client then did.
        strict_answers(&sys.proxy.seen.since(0), |_| false)
            .map_err(|e| format!("client join: {e}"))?;
        let pem =
            std::fs::read_to_string(sys.home.join("device-dev.pem")).map_err(|e| e.to_string())?;
        sys.key = dev_key::from_pem(&pem).map_err(|e| e.to_string())?;
        Ok(())
    }

    fn db_name(&self) -> &str {
        self.db.as_ref().map_or("", |db| db.name.as_str())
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
                format!("postgres://pact:pact@{host}:{port}/{}", self.db_name()),
            ),
            ("DEV_INSECURE_KEK", "1".into()),
            ("LOG_ORIGIN", "pact.example.com/log".into()),
            (
                "MANIFEST_PATH",
                self.manifest_file().to_string_lossy().into_owned(),
            ),
            ("PUBLIC_URL", self.url()),
            ("LISTEN_ADDR", format!("127.0.0.1:{}", self.gateway_port)),
            ("AUTO_APPROVE", "true".into()),
        ]
    }

    fn start_gateway(&mut self) -> Result<(), String> {
        let log = std::fs::File::create(self.dir.path().join("gateway.log"))
            .map_err(|e| format!("gateway.log: {e}"))?;
        let log_err = log.try_clone().map_err(|e| e.to_string())?;
        let mut command = Command::new(&self.gateway_bin);
        command
            .arg("serve")
            .envs(self.gateway_env())
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(log_err));
        self.child = Some(command.spawn().map_err(|e| format!("start gateway: {e}"))?);
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(30) {
            // The gateway that we started must still run, and its port must serve the manifest that
            // this trial set (its hash): another process on a port that was free a moment ago
            // cannot.
            if let Some(child) = self.child.as_mut()
                && let Ok(Some(status)) = child.try_wait()
            {
                return Err(format!(
                    "the gateway exited ({status}) before it was ready: {}",
                    self.gateway_log_tail()
                ));
            }
            if let Ok((200, body)) = http_request(
                self.gateway_port,
                "GET",
                "/v1/manifest",
                "",
                Duration::from_secs(2)
                    .min(Duration::from_secs(30).saturating_sub(started.elapsed())),
            ) && self.serves_enforced(&body)?
            {
                // The process that answered must be ours: it still runs after it answered.
                if let Some(child) = self.child.as_mut()
                    && let Ok(Some(status)) = child.try_wait()
                {
                    return Err(format!(
                        "the gateway exited ({status}) as it answered: {}",
                        self.gateway_log_tail()
                    ));
                }
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Err(format!(
            "the gateway was not ready within 30 s: {}",
            self.gateway_log_tail()
        ))
    }

    /// Whether the answer is ours. An answer that is JSON but that the client cannot read (a
    /// repeated key) is an error, never a retry: a later answer must not hide it.
    fn serves_enforced(&self, body: &str) -> Result<bool, String> {
        let answer = match strict_json(body) {
            Ok(answer) => answer,
            Err(e) if serde_json::from_str::<Value>(body).is_ok() => {
                return Err(format!("GET /v1/manifest at start: {e}"));
            }
            Err(_) => return Ok(false),
        };
        // A JSON answer whose fields the client cannot read is an error, never a retry: a later
        // valid answer must not hide it.
        let (toml, key) =
            manifest_fields(&answer).map_err(|e| format!("GET /v1/manifest at start: {e}"))?;
        // The answer is ours when its manifest is the enforced one and the key that signed it is
        // the company key of this trial's invitation.
        let manifest = manifest_hash(toml.as_bytes()).ok();
        Ok(manifest.as_deref() == Some(self.enforced.as_str())
            && key.fingerprint() == self.company_fingerprint)
    }

    fn gateway_log_tail(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("gateway.log"))
            .map_or_else(|e| format!("no gateway.log: {e}"), |text| tail(&text))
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
        let list = strict_json(&ran.stdout[start..]).map_err(|e| format!("devices list: {e}"))?;
        let item = list
            .as_array()
            .ok_or("devices list: not a list")?
            .first()
            .ok_or("no device")?;
        let what = "devices list";
        let rows = field(item, "failing", what)?
            .as_array()
            .ok_or("devices list: failing is not a list")?;
        // Every row is read whole: a row without its start, with an invalid time or with a
        // deadline that is neither a time nor null is a finding, never a row that is left out.
        let mut failing: Vec<(String, i64)> = Vec::new();
        let mut deadlines = BTreeMap::new();
        for row in rows {
            let what = "devices list failing row";
            let control = text_of(row, "control", what)?;
            let start = self.virtual_of(time_of(row, "first_failed_at", what)?);
            let deadline = opt_time_of(row, "deadline", what)?.map(|real| self.virtual_of(real));
            deadlines.insert(control.clone(), deadline);
            failing.push((control, start));
        }
        failing.sort();
        let virtual_time = |t: Option<i64>| t.map(|real| self.virtual_of(real));
        Ok(Device {
            state: text_of(item, "state", what)?,
            last_reasons: texts_of(item, "last_reasons", what)?,
            standing: text_of(item, "standing", what)?,
            shift: self.shift,
            deadlines,
            access_until: virtual_time(opt_time_of(item, "access_until", what)?),
            manifest_hash: text_of(item, "manifest_hash", what)?,
            last_result: opt_text_of(item, "last_result", what)?,
            last_claim_at: virtual_time(opt_time_of(item, "last_claim_at", what)?),
            failing,
        })
    }

    fn signed_manifest(&self) -> Result<Manifest, String> {
        let bytes = std::fs::read(self.home.join("manifest.toml")).map_err(|e| e.to_string())?;
        Manifest::parse(&bytes).map_err(|e| e.to_string())
    }

    fn cert_file(&self) -> CertFile {
        CertFile::read(&self.home.join("vpn-cert.pem"))
    }

    /// A command of the gateway that prints one JSON document.
    fn gateway_json(&self, args: &[&str]) -> Result<Value, String> {
        let ran = run(&self.gateway_bin, args, &self.gateway_env(), None)?;
        let start = ran
            .stdout
            .find(['{', '['])
            .ok_or_else(|| format!("{}: {}", args.join(" "), ran.all()))?;
        strict_json(&ran.stdout[start..])
            .map_err(|e| format!("{}: {e}: {}", args.join(" "), ran.all()))
    }

    /// The rows of `claims list --json`. A list that is not there is a finding, and so is a row
    /// without an id.
    fn listed_claims(&self) -> Result<Vec<Value>, String> {
        let list = self.gateway_json(&["claims", "list", "--json", "--limit", "1000"])?;
        let rows = field(&list, "claims", "claims list")?
            .as_array()
            .ok_or("claims list: claims is not a list")?
            .clone();
        for row in &rows {
            int_of(row, "id", "claims list")?;
        }
        Ok(rows)
    }

    /// The highest id of the claims the gateway stored, 0 when it has none. The list is ordered by
    /// time, not by id, so the host takes the highest id of the list itself.
    fn newest_claim_id(&self) -> Result<i64, String> {
        let mut newest = 0;
        for row in self.listed_claims()? {
            newest = newest.max(int_of(&row, "id", "claims list")?);
        }
        Ok(newest)
    }

    /// The `manifest_accepted` entries of the transparency log, oldest first, and the commitments of
    /// its `device_enrolled` entries, read through the gateway.
    fn log_view(&self) -> Result<LogView, String> {
        let ran = run(
            &self.gateway_bin,
            &["log", "entries", "--from", "0", "--limit", "1000000"],
            &self.gateway_env(),
            None,
        )?;
        if ran.code != 0 {
            return Err(format!("log entries: {}", ran.all()));
        }
        // Every line of JSON is an entry. An entry of the two kinds holds the manifest and the
        // commitment as text: a missing one is a finding, not an empty text.
        let mut entries: Vec<Value> = Vec::new();
        for line in ran
            .stdout
            .lines()
            .filter(|l| l.trim_start().starts_with('{'))
        {
            entries.push(strict_json(line).map_err(|e| format!("log entries: {e}: {line}"))?);
        }
        let data_text = |entry: &Value, key: &str| -> Result<String, String> {
            let what = "log entries: data of an entry";
            let text = text_of(field(entry, "data", what)?, key, what)?;
            if text.is_empty() {
                return Err(format!("{what}: {key} is empty"));
            }
            Ok(text)
        };
        let mut accepted = Vec::new();
        let mut enrolled = Vec::new();
        for entry in &entries {
            match entry["kind"].as_str() {
                Some("manifest_accepted") => accepted.push(Logged {
                    manifest: data_text(entry, "manifest")?,
                    commitment: data_text(entry, "commitment")?,
                }),
                Some("device_enrolled") => enrolled.push(data_text(entry, "commitment")?),
                _ => {}
            }
        }
        Ok(LogView { accepted, enrolled })
    }

    /// The gateway's own records of the claims it stored after claim `after`, oldest first.
    fn records_since(&self, after: i64) -> Result<Vec<Rec>, String> {
        let list = self.listed_claims()?;
        let mut rows: Vec<(i64, &Value)> = Vec::new();
        for row in &list {
            rows.push((int_of(row, "id", "claims list")?, row));
        }
        rows.retain(|(id, _)| *id > after);
        rows.sort_unstable_by_key(|(id, _)| *id);
        rows.into_iter()
            .map(|(id, row)| {
                let shown = self.gateway_json(&["claims", "show", &id.to_string(), "--json"])?;
                self.read_rec(&shown, id, row)
            })
            .collect()
    }

    /// Reads the list row and the detail of one claim whole: a missing field, a wrong type and an
    /// invalid time are findings of the gateway, never defaults.
    fn read_rec(&self, shown: &Value, asked: i64, row: &Value) -> Result<Rec, String> {
        let time = |v: Option<i64>| v.map(|real| self.virtual_of(real));
        let list = "claims list";
        let show = "claims show";
        let listed = ListRow {
            id: int_of(row, "id", list)?,
            at: self.virtual_of(time_of(row, "received_at", list)?),
            manifest_hash: text_of(row, "manifest_hash", list)?,
            result: opt_text_of(row, "result", list)?,
            access_until: time(opt_time_of(row, "access_until", list)?),
            standing: text_of(row, "standing", list)?,
        };
        let mut controls = Vec::new();
        for c in field(shown, "controls", show)?
            .as_array()
            .ok_or("claims show: controls is not a list")?
        {
            let what = "claims show control";
            let value = field(c, "value", what)?;
            controls.push(RecControl {
                id: text_of(c, "id", what)?,
                value: match value {
                    Value::Null => None,
                    Value::String(s) => Some(s.clone()),
                    other => Some(other.to_string()),
                },
                number: value.is_number(),
                required: opt_text_of(c, "required", what)?,
                status: text_of(c, "status", what)?,
                first_failed_at: time(opt_time_of(c, "first_failed_at", what)?),
                deadline: time(opt_time_of(c, "deadline", what)?),
            });
        }
        Ok(Rec {
            asked,
            listed,
            id: int_of(shown, "id", show)?,
            at: self.virtual_of(time_of(shown, "received_at", show)?),
            manifest_hash: text_of(shown, "manifest_hash", show)?,
            result: opt_text_of(shown, "result", show)?,
            access_until: time(opt_time_of(shown, "access_until", show)?),
            standing: text_of(shown, "standing", show)?,
            controls,
        })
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
            results: results.clone(),
            future: future_secs > 0,
            ..Reply::default()
        };
        if future_secs > 0 {
            reply.device_before = Some(self.device()?);
        }
        let newest = self.newest_claim_id()?;
        let mark = self.proxy.seen.mark();
        let (nonce_status, nonce_body) = http_post(self.port, "/v1/nonce", "")?;
        if nonce_status != 200 {
            return Err(format!("nonce: HTTP {nonce_status}: {}", tail(&nonce_body)));
        }
        let nonce =
            strict_json(&nonce_body).map_err(|e| format!("nonce: {e}: {nonce_body}"))?["nonce"]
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
        if manifest.hash().as_str() != self.enforced {
            request["manifest_toml"] = std::fs::read_to_string(self.home.join("manifest.toml"))
                .map_err(|e| e.to_string())?
                .into();
        }
        http_post(self.port, "/v1/claim", &request.to_string())?;
        self.read_claims(&mut reply, mark, newest)?;
        reply.device = self.device()?;
        Ok(reply)
    }

    /// What the proxy forwarded since `mark`, the answer of the gateway, and the records the gateway
    /// stored since claim `newest`. None of it comes from the client.
    fn read_claims(&self, reply: &mut Reply, mark: usize, newest: i64) -> Result<(), String> {
        let seen = self.proxy.seen.since(mark);
        // The answer to the claim keeps its own finding (`read_answer`); every other answer that
        // the client or the host read is parsed here with the client's rule.
        strict_answers(&seen, |e| e.method == "POST" && e.path == "/v1/claim")?;
        let claims: Vec<Exchange> = seen
            .into_iter()
            .filter(|e| e.method == "POST" && e.path == "/v1/claim")
            .collect();
        for exchange in &claims {
            reply.forwarded.push(claim_sent(exchange)?);
        }
        reply.sent = !claims.is_empty();
        if let Some(last) = claims.last() {
            let body = last
                .response
                .as_deref()
                .map(|b| String::from_utf8_lossy(b).into_owned());
            match body {
                Some(body) => self.read_answer(reply, last.status, &body)?,
                None => reply.note = "the proxy saw no answer to the claim".into(),
            }
        }
        if let Some(sent) = reply.forwarded.last() {
            reply.results.clone_from(&sent.results);
        }
        reply.claim_controls = match (self.signed_manifest(), reply.forwarded.last()) {
            (Ok(manifest), Some(sent)) if manifest.hash().as_str() == sent.manifest => manifest
                .body()
                .controls
                .iter()
                .map(|c| c.id.clone())
                .collect(),
            _ => reply.results.keys().cloned().collect(),
        };
        reply.records = self.records_since(newest)?;
        reply.t = reply
            .records
            .last()
            .map_or_else(|| self.now_virtual(), |record| record.at);
        Ok(())
    }

    /// Reads the answer of a claim. It keeps the HTTP status: the judge decides whether the pair
    /// of status and body is a decision of the gateway.
    fn read_answer(&self, reply: &mut Reply, http: Option<u16>, body: &str) -> Result<(), String> {
        reply.http = http;
        let Some((answer, repeats)) = read_claim_body(body) else {
            reply.status = String::new();
            reply.note = format!("the answer is not JSON: {}", tail(body));
            return Ok(());
        };
        reply.status = answer["status"].as_str().unwrap_or_default().to_owned();
        reply.repeats = repeats;
        reply.unreadable = client_cannot_read(&answer);
        // A repeated key is the finding of this answer: the last value of a repeated
        // `certificate_pem` is not the one the client reads, so it is not parsed.
        if reply.repeats.is_some() {
            return Ok(());
        }
        let strings = |v: &Value| -> Vec<String> {
            v.as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|r| r.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default()
        };
        reply.reasons = strings(&answer["reasons"]);
        reply.warnings = strings(&answer["warnings"]);
        if let Some(pem) = answer["certificate_pem"].as_str() {
            reply.cert_end = Some(self.virtual_of(cert_not_after(pem)?));
            reply.answer_serial = Some(cert_serial(pem)?);
        }
        Ok(())
    }

    fn check(&mut self, fault: Fault) -> Result<Reply, String> {
        if self.held.is_some() {
            return Err("check while a reply is held".into());
        }
        let before_cert = self.cert_file();
        let newest = self.newest_claim_id()?;
        let mark = self.proxy.seen.mark();
        let dropped = self.proxy.seen.dropped.load(Ordering::SeqCst);
        let t = self.now_virtual();
        let home = self.home.to_string_lossy().into_owned();
        self.proxy.seen.arm(fault);
        let ran = run(
            &self.client_bin,
            &["check", "--home", &home, "--insecure-dev"],
            &[],
            None,
        );
        self.proxy.seen.arm(Fault::Off);
        let ran = ran?;
        let mut reply = Reply {
            t,
            ..Reply::default()
        };
        self.read_claims(&mut reply, mark, newest)?;
        reply.dropped = self.proxy.seen.dropped.load(Ordering::SeqCst) > dropped;
        self.fill_client(
            &mut reply,
            &[ran.stdout.as_str(), ran.stderr.as_str()],
            ran.code,
            &before_cert,
        );
        reply.device = self.device()?;
        Ok(reply)
    }

    /// What the real client did: its exit code, what it printed, and whether it kept a new
    /// certificate.
    fn fill_client(&self, reply: &mut Reply, streams: &[&str], exit: i32, before_cert: &CertFile) {
        reply.exit = Some(exit);
        if !reply.sent {
            reply.note = format!("the client sent nothing: {}", tail(&streams.concat()));
        }
        // The client prints ACCEPTED before it checks and stores the certificate, so a later
        // failure (exit code not 0) does not hide it. Each stream is judged on its own lines.
        reply.client_shows_accepted = Some(streams.iter().any(|stream| shows_accepted(stream)));
        reply.client_shows_denied = Some(streams.iter().any(|stream| shows_denied(stream)));
        let stored = self.cert_file();
        reply.cert_changed = Some(stored != *before_cert);
        let pem = stored.text();
        reply.stored_cert_end = pem
            .as_deref()
            .and_then(|pem| cert_not_after(pem).ok())
            .map(|real| self.virtual_of(real));
        reply.stored_serial = pem.as_deref().and_then(|pem| cert_serial(pem).ok());
    }

    /// The real client starts a check, and the proxy holds the answer to its claim once the gateway
    /// has decided it: the gateway side of the claim is read now, the client side at the release.
    /// The host also reads what the client has printed and kept so far: before its answer, it has
    /// neither (I6).
    fn hold_check(&mut self) -> Result<Reply, String> {
        if self.held.is_some() {
            return Err("hold while a reply is held".into());
        }
        let cert_before = self.cert_file();
        let newest = self.newest_claim_id()?;
        let mark = self.proxy.seen.mark();
        let t = self.now_virtual();
        let home = self.home.to_string_lossy().into_owned();
        self.proxy.seen.arm(Fault::Hold);
        let spawned = Command::new(&self.client_bin)
            .args(["check", "--home", &home, "--insecure-dev"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();
        let child = match spawned {
            Ok(child) => child,
            Err(e) => {
                self.proxy.seen.arm(Fault::Off);
                return Err(format!("start client: {e}"));
            }
        };
        let mut held = match Held::new(child, cert_before.clone()) {
            Ok(held) => held,
            Err(e) => {
                self.proxy.seen.arm(Fault::Off);
                return Err(e);
            }
        };
        let started = Instant::now();
        let ended = loop {
            // The client may print more than a pipe holds while it waits: both pipes are read at
            // every poll, so a chatty client never blocks on a full pipe.
            held.drain();
            if self.proxy.seen.is_held() {
                break None;
            }
            if let Some(status) = held.child.try_wait().map_err(|e| e.to_string())? {
                break Some(status);
            }
            if started.elapsed() > Duration::from_secs(30) {
                let _ = held.child.kill();
                let _ = held.child.wait();
                self.proxy.seen.arm(Fault::Off);
                return Err("the answer to the claim was not held within 30 s".into());
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        self.proxy.seen.arm(Fault::Off);
        let mut reply = Reply {
            t,
            ..Reply::default()
        };
        if let Some(status) = ended {
            // The client ended before it held an answer (it sent no claim): judged as a fault that
            // did not fire.
            held.drain();
            self.read_claims(&mut reply, mark, newest)?;
            reply.device = self.device()?;
            let [out, err] = held.streams();
            self.fill_client(
                &mut reply,
                &[out.as_str(), err.as_str()],
                status.code().unwrap_or(-1),
                &cert_before,
            );
            return Ok(reply);
        }
        // The host owns the client before any read below can fail: Sys::drop ends it.
        self.held = Some(held);
        self.read_claims(&mut reply, mark, newest)?;
        reply.device = self.device()?;
        // The last look of this action: what the client printed and kept while it waited. What it
        // does after this action and before the release is read at the release; what it does after
        // the last action of a run is not read at all (README, Unknown).
        let cert_now = self.cert_file();
        if let Some(held) = self.held.as_mut() {
            let (output, cert) = held.before_the_answer(&cert_now);
            reply.output_before_release = Some(output);
            reply.cert_before_release = Some(cert);
            if output {
                reply.note = format!("the client printed: {}", tail(&held.text()));
            }
        }
        Ok(reply)
    }

    /// The proxy delivers the held answer, and the client ends.
    fn release_check(&mut self) -> Result<Reply, String> {
        let Some(mut held) = self.held.take() else {
            return Ok(Reply {
                note: "nothing held".into(),
                ..Reply::default()
            });
        };
        // Read the pipes and the certificate file just before the delivery: whatever the client
        // printed or stored up to here came before its answer. No clock decides it.
        let cert_now = self.cert_file();
        let (output, cert) = held.before_the_answer(&cert_now);
        self.proxy.seen.release();
        let started = Instant::now();
        let status = loop {
            held.drain();
            if let Some(status) = held.child.try_wait().map_err(|e| e.to_string())? {
                break status;
            }
            if started.elapsed() > Duration::from_secs(60) {
                let _ = held.child.kill();
                let _ = held.child.wait();
                return Err("the client did not end within 60 s of the release".into());
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        // The client has ended: everything it wrote is in the pipes.
        held.drain();
        let [out, err] = held.streams();
        let mut reply = Reply {
            t: self.now_virtual(),
            sent: true,
            output_before_release: Some(output),
            cert_before_release: Some(cert),
            ..Reply::default()
        };
        self.fill_client(
            &mut reply,
            &[out.as_str(), err.as_str()],
            status.code().unwrap_or(-1),
            &held.cert_before,
        );
        reply.device = self.device()?;
        Ok(reply)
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
                self.db_name()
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

    /// The operator sets the manifest that the gateway enforces, and the gateway restarts.
    fn publish(&mut self, manifest: &str) -> Result<(), String> {
        if self.held.is_some() {
            return Err("manifest change while a reply is held".into());
        }
        let ran = run(
            &self.gateway_bin,
            &["manifest", "set"],
            &self.gateway_env(),
            Some(manifest),
        )?;
        if ran.code != 0 {
            return Err(format!("manifest set: {}", ran.all()));
        }
        self.stop_gateway();
        self.enforced = manifest_hash(manifest.as_bytes())?;
        self.start_gateway()
    }

    /// docs/gateway.md (VPN certificate lifetime): the gateway applies the schedule of the manifest
    /// it enforces at once, before the owner accepts. The device never runs accept for it.
    fn set_interval(&mut self, minutes: i64) -> Result<Reply, String> {
        self.scheduled = true;
        let v2 = MANIFEST_V1.replace(
            "[log]",
            &format!("[schedule.always]\ninterval = \"{minutes}m\"\n\n[log]"),
        );
        self.publish(&v2)?;
        Ok(Reply {
            t: self.now_virtual(),
            manifest: self.enforced.clone(),
            device: self.device()?,
            ..Reply::default()
        })
    }

    fn change_manifest(&mut self) -> Result<Reply, String> {
        let v2 = MANIFEST_V1.replace("[log]", &format!("{EXTRA_CONTROL}[log]"));
        self.publish(&v2)?;
        Ok(Reply {
            t: self.now_virtual(),
            manifest: self.enforced.clone(),
            device: self.device()?,
            ..Reply::default()
        })
    }

    fn accept(&mut self) -> Result<Reply, String> {
        if self.held.is_some() {
            return Err("accept while a reply is held".into());
        }
        // Accept of a manifest with a [schedule] installs a job. The model never offers it, and the
        // host refuses it for any caller, before any client starts.
        if self.scheduled {
            return Err("accept refused: the enforced manifest has a [schedule]".into());
        }
        let home = self.home.to_string_lossy().into_owned();
        let t = self.now_virtual();
        // A repeat of an accept must reach the gateway (docs/gateway.md: an acceptance that
        // stopped after the gateway recorded it is finished by running accept again). The client
        // ends such a repeat early when it already holds the new manifest, so the host puts back
        // the two files of the client from before its first accept, as a stopped acceptance leaves
        // them.
        let manifest_file = self.home.join("manifest.toml");
        let enrolment_file = self.home.join("enrolment.json");
        match self.pre_accept.clone() {
            None => {
                self.pre_accept = Some((
                    std::fs::read(&manifest_file).map_err(|e| e.to_string())?,
                    std::fs::read(&enrolment_file).map_err(|e| e.to_string())?,
                ));
            }
            Some((manifest, enrolment)) => {
                std::fs::write(&manifest_file, manifest).map_err(|e| e.to_string())?;
                std::fs::write(&enrolment_file, enrolment).map_err(|e| e.to_string())?;
            }
        }
        let before = self.device()?;
        let log_before = self.log_view()?;
        let mark = self.proxy.seen.mark();
        let ran = run(
            &self.client_bin,
            &["accept", "--home", &home, "--insecure-dev", "--yes"],
            &[],
            None,
        )?;
        let seen = self.proxy.seen.since(mark);
        strict_answers(&seen, |_| false)?;
        let posts: Vec<Exchange> = seen
            .into_iter()
            .filter(|e| e.method == "POST" && e.path == "/v1/device/accept")
            .collect();
        let last = posts.last();
        Ok(Reply {
            t,
            exit: Some(ran.code),
            accept_posts: Some(posts.len() as u64),
            accept_status: last.and_then(|e| e.status),
            answer: last
                .and_then(|e| e.response.as_deref())
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .unwrap_or_default(),
            note: tail(&ran.all()),
            device_before: Some(before),
            entries_before: Some(log_before.accepted),
            entries_after: Some(self.log_view()?.accepted),
            enrolled: log_before.enrolled,
            device: self.device()?,
            ..Reply::default()
        })
    }
}

/// The claim in a forwarded POST /v1/claim request: its nonce, its manifest and its values.
fn claim_sent(exchange: &Exchange) -> Result<ClaimSent, String> {
    let body: Value = serde_json::from_slice(&exchange.request)
        .map_err(|e| format!("the claim request is not JSON: {e}"))?;
    let jws = body["jws"].as_str().ok_or("the claim request has no jws")?;
    let payload = jws.split('.').nth(1).ok_or("jws has no payload")?;
    let claim: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    let results = claim["results"]
        .as_object()
        .map(|results| {
            results
                .iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        v.as_str().map_or_else(|| v.to_string(), str::to_owned),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let numeric = claim["results"]
        .as_object()
        .map(|results| {
            results
                .iter()
                .filter(|(_, v)| v.is_number())
                .map(|(k, _)| k.clone())
                .collect()
        })
        .unwrap_or_default();
    Ok(ClaimSent {
        nonce: claim["nonce"].as_str().unwrap_or_default().to_owned(),
        manifest: claim["manifest"].as_str().unwrap_or_default().to_owned(),
        results,
        numeric,
    })
}

/// What the client needs from the answer of `GET /v1/manifest`: the `toml` text and the company
/// key. A missing field, a field of another type and an explicit null are each an error.
fn manifest_fields(answer: &Value) -> Result<(&str, PublicKey), String> {
    let toml = answer["toml"]
        .as_str()
        .ok_or("toml is missing or not a text")?;
    let key = serde_json::from_value::<PublicKey>(answer["company"]["key"].clone())
        .map_err(|_| "company.key is missing or no key".to_owned())?;
    Ok((toml, key))
}

/// Reads every answer of the gateway in `seen` (but those `skip` names) the way the client does.
/// A repeated key is an error at any depth. An answer that the client reads as JSON (the nonce,
/// the manifest, the claim, the accept, any other answer with a 2xx status that is not a log text)
/// and that is no JSON is an error too, and so is a field the client needs that is missing or of
/// another type: the nonce text, the manifest text and the company key.
fn strict_answers(seen: &[Exchange], skip: impl Fn(&Exchange) -> bool) -> Result<(), String> {
    for exchange in seen.iter().filter(|e| !skip(e)) {
        let Some(bytes) = &exchange.response else {
            continue;
        };
        let text = String::from_utf8_lossy(bytes);
        let what = format!("{} {}", exchange.method, exchange.path);
        let path = exchange.path.split('?').next().unwrap_or_default();
        let ok = exchange.status.is_some_and(|s| (200..300).contains(&s));
        let answer = match strict_json(&text) {
            Ok(answer) => answer,
            Err(e) => {
                // A text answer (the log key, a checkpoint note) is no JSON and no finding; a
                // JSON text that repeats a key is, and so is a 2xx answer of a JSON route.
                let json = serde_json::from_str::<Value>(&text).is_ok();
                let json_route = matches!(
                    path,
                    "/v1/nonce" | "/v1/manifest" | "/v1/claim" | "/v1/device/accept"
                );
                if json || (ok && json_route) {
                    return Err(format!("{what}: the client cannot read the answer: {e}"));
                }
                continue;
            }
        };
        if ok {
            match path {
                "/v1/nonce" if !answer["nonce"].is_string() => {
                    return Err(format!("{what}: nonce is missing or not a text"));
                }
                "/v1/manifest" => {
                    manifest_fields(&answer).map_err(|e| format!("{what}: {e}"))?;
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// What the real client (`Response` of open-pact-client) needs from the answer of a claim: an
/// accepted answer has a `warnings` list and a `ca_pem` text, and its certificate and checkpoint are
/// text or absent; a denied answer has a `reasons` list, and `warnings` is a list or missing (never
/// null: the client's default covers a missing field only). None when
/// the client can read it.
fn client_cannot_read(answer: &Value) -> Option<String> {
    let texts = |v: &Value| {
        v.as_array()
            .is_some_and(|a| a.iter().all(|s| s.is_string()))
    };
    let optional_text = |v: &Value| v.is_null() || v.is_string();
    let readable = match answer["status"].as_str() {
        Some("accepted") => {
            texts(&answer["warnings"])
                && answer["ca_pem"].is_string()
                && optional_text(&answer["certificate_pem"])
                && optional_text(&answer["log_checkpoint"])
        }
        Some("denied") => {
            // `warnings` has a default for a missing field only: an explicit null is no list.
            texts(&answer["reasons"]) && answer.get("warnings").is_none_or(texts)
        }
        _ => false,
    };
    (!readable).then(|| {
        let fields: Vec<&str> = answer
            .as_object()
            .map(|o| o.keys().map(String::as_str).collect())
            .unwrap_or_default();
        format!(
            "the client reads only accepted and denied answers: status {}, fields {fields:?}",
            answer["status"]
        )
    })
}

/// The client prints the word ACCEPTED on a line of its own. A path that holds the word, in
/// another line, is not an acceptance.
fn shows_accepted(output: &str) -> bool {
    shows(output, "ACCEPTED")
}

/// The client prints DENIED on a line of its own for a denial.
fn shows_denied(output: &str) -> bool {
    shows(output, "DENIED")
}

fn shows(output: &str, word: &str) -> bool {
    output.lines().any(|line| {
        let mut plain = String::new();
        let mut in_escape = false;
        for c in line.chars() {
            match (in_escape, c) {
                (false, '\u{1b}') => in_escape = true,
                (true, 'm') => in_escape = false,
                (false, c) => plain.push(c),
                (true, _) => {}
            }
        }
        let plain = plain.trim();
        plain == word || plain.starts_with(&format!("{word},"))
    })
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

fn cert_serial(pem: &str) -> Result<String, String> {
    let (_, block) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).map_err(|e| e.to_string())?;
    let cert = block.parse_x509().map_err(|e| e.to_string())?;
    Ok(cert.raw_serial_as_string())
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
            Act::Check => app.check(Fault::Off),
            Act::DropCheck => app.check(Fault::Drop),
            Act::HoldCheck => app.hold_check(),
            Act::ReleaseCheck => app.release_check(),
            Act::Advance { secs } => app.advance(secs),
            Act::ChangeManifest => app.change_manifest(),
            Act::Accept => app.accept(),
            Act::SetInterval { minutes } => app.set_interval(minutes),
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

/// Why a control fails: the owner has not accepted the manifest that collects it (the accept ends
/// that), or its value fails or is unknown (only a passing value ends that).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
enum Cause {
    Consent,
    Value,
}

#[derive(Clone, Debug, Serialize)]
struct Fail {
    /// The start of the failure, on the virtual clock.
    since: i64,
    /// A known failing value was seen for this start. Only a passing value takes it back.
    known: bool,
    cause: Cause,
}

#[derive(Clone, Debug, Default, Serialize)]
struct Oracle {
    changed: bool,
    accepted: bool,
    /// The failing controls. While the new manifest waits for the owner, the control that the signed
    /// manifest does not collect (CONSENT) is in it, with the start of the consent grace.
    failing: BTreeMap<String, Fail>,
    /// How many accepts ran, and the answer body of the first one.
    accepts: u32,
    first_answer: String,
    /// The hash of the manifest the gateway enforces after the change.
    enforced: String,
    /// The `[schedule.always]` interval of the manifest the gateway enforces, in seconds.
    interval: Option<i64>,
    /// The claim whose answer the proxy holds.
    held: Option<Pending>,
    /// What the device row holds after the last claim the gateway decided.
    last: Option<Decision>,
}

/// A claim that the gateway decided and whose answer the proxy holds: what the client must show
/// when it gets the answer.
#[derive(Clone, Debug, Serialize)]
struct Pending {
    record: i64,
    allowed: bool,
    access_until: Option<i64>,
    /// The serial number of the certificate in the held answer.
    serial: Option<String>,
    /// A claim was decided after this one, so the held answer is older than the last decision.
    superseded: bool,
}

/// The decision of the last claim the gateway processed, as the device row holds it (docs/gateway.md:
/// `last_claim_at`, `last_result` and `last_reasons` are the gateway's decision on the last claim,
/// written in the transaction that decides it; `access_until` is the end of its certificate).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct Decision {
    result: Option<String>,
    at: Option<i64>,
    access_until: Option<i64>,
    reasons: Vec<String>,
}

impl Decision {
    fn of(device: &Device) -> Decision {
        Decision {
            result: device.last_result.clone(),
            at: device.last_claim_at.map(|t| t - device.shift),
            access_until: device.access_until.map(|t| t - device.shift),
            reasons: device.last_reasons.clone(),
        }
    }
}

/// The control the second manifest adds. It fails until the owner accepts the manifest.
const CONSENT: &str = "uptime_days";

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
    /// The longest a certificate lives from the decision, with no failing control: the shorter of
    /// `claim_max_age` and twice the interval (docs/gateway.md, VPN certificate lifetime).
    fn cap(&self) -> i64 {
        self.interval
            .map_or(CLAIM_MAX_AGE, |i| CLAIM_MAX_AGE.min(2 * i))
    }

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
                            cause: Cause::Value,
                        })
                        .known = true;
                }
                Class::Unknown => {
                    self.failing.entry(control.clone()).or_insert(Fail {
                        since: t,
                        known: false,
                        cause: Cause::Value,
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
        if w.state.held.is_some() {
            // One answer is held: the way out is the release. Nothing else touches the client or
            // restarts the gateway meanwhile.
            choices.push(Choice::exact(Act::ReleaseCheck).weight(8));
            return choices;
        }
        choices.push(Choice::exact(Act::Check));
        choices.push(Choice::exact(Act::DropCheck).weight(2));
        choices.push(Choice::exact(Act::HoldCheck).weight(3));
        if w.state.changed {
            // A repeat of the accept is the case I4 is about.
            choices.push(Choice::exact(Act::Accept).weight(2));
        } else if w.state.interval.is_none() {
            choices.push(Choice::exact(Act::ChangeManifest));
            // The 2x-interval limit of I1: a shorter limit than claim_max_age (6 h).
            for minutes in [30, 120] {
                choices.push(Choice::exact(Act::SetInterval { minutes }).weight(2));
            }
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
            Act::DropCheck => {
                judge_fault_fired(Fault::Drop, &reply)?;
                judge_claim(&mut *w.state, &reply)
            }
            Act::HoldCheck => {
                judge_fault_fired(Fault::Hold, &reply)?;
                judge_before_the_answer(&reply)?;
                judge_claim(&mut *w.state, &reply)?;
                if reply.sent
                    && reply.exit.is_none()
                    && let Some(record) = reply.records.last()
                {
                    w.state.held = Some(Pending {
                        record: record.id,
                        allowed: accepted(record.result.as_deref().unwrap_or_default()),
                        access_until: record.access_until.map(|t| t - reply.device.shift),
                        serial: reply.answer_serial.clone(),
                        superseded: false,
                    });
                }
                Ok(())
            }
            Act::ReleaseCheck => judge_release(&mut *w.state, &reply),
            Act::Accept => judge_accept(&mut *w.state, &reply),
            Act::ChangeManifest => {
                w.state.enforced = reply.manifest;
                Ok(())
            }
            Act::Advance { .. } => Ok(()),
            Act::SetInterval { minutes } => {
                w.state.interval = Some(minutes * 60);
                Ok(())
            }
        }
    }
}

fn accepted(result: &str) -> bool {
    matches!(result, "accepted" | "accepted_with_warnings" | "warnings")
}

/// The pairs of HTTP status and status word that are a decision of the gateway on a claim, in the
/// words the real client reads (`accepted`, also with warnings, and `denied`). Any other answer (a
/// 5xx, a rate limit, a body without a status, another status word) decided nothing.
fn is_decision(r: &Reply) -> bool {
    matches!(
        (r.http, r.status.as_str()),
        (Some(200), "accepted") | (Some(403), "denied")
    )
}

/// The control rows of the model: what the manifest requires of each control on every system.
fn required_of(control: &str) -> &'static str {
    match control {
        "firewall" => "on",
        "os_supported" => "yes",
        _ => "<= 3650",
    }
}

/// The controls a device row may list as failing: the controls of the two manifests of a trial.
const KNOWN_CONTROLS: [&str; 3] = ["firewall", "os_supported", CONSENT];

/// `devices list` lists each failing control once, and only a control of a manifest of the trial.
fn judge_failing_rows(r: &Reply) -> Result<(), Failure> {
    let rows = &r.device.failing;
    let mut seen: Vec<&str> = Vec::new();
    for (control, _) in rows {
        if !KNOWN_CONTROLS.contains(&control.as_str()) || seen.contains(&control.as_str()) {
            return Err(failure(
                "I3-failing-list-has-one-row-per-manifest-control",
                format!(
                    "devices list holds the failing rows {rows:?}: {control} is unknown or listed twice"
                ),
            ));
        }
        seen.push(control);
    }
    Ok(())
}

/// The gateway's own record of the one claim that the proxy forwarded during this action. The
/// record is found by what the gateway stored since the action began, and it must be this claim:
/// the same manifest hash and the same value for every control it lists. A gateway that answered
/// without storing a record did not evaluate the claim (it refused it before the evaluation).
fn record_of_claim(r: &Reply) -> Result<&Rec, (&'static str, String)> {
    let [sent] = r.forwarded.as_slice() else {
        return Err((
            "claim-forwarded-once",
            format!(
                "the proxy forwarded {} claims during this action",
                r.forwarded.len()
            ),
        ));
    };
    let [record] = r.records.as_slice() else {
        return Err((
            "claim-not-evaluated",
            format!(
                "the gateway stored {} records for the claim it received and answered HTTP {:?} {:?} {:?}",
                r.records.len(),
                r.http,
                r.status,
                r.reasons
            ),
        ));
    };
    if record.id != record.asked {
        return Err((
            "claim-record-is-another-claim",
            format!(
                "claims show {} answered with the record {}",
                record.asked, record.id
            ),
        ));
    }
    let row = &record.listed;
    if row.id != record.id
        || row.at != record.at
        || row.manifest_hash != record.manifest_hash
        || row.result != record.result
        || row.access_until != record.access_until
        || row.standing != record.standing
    {
        return Err((
            "claims-list-row-is-the-record",
            format!(
                "claims list holds {row:?}, claims show holds {} at {} under {} as {:?} until {:?}, standing {}",
                record.id,
                record.at,
                record.manifest_hash,
                record.result,
                record.access_until,
                record.standing
            ),
        ));
    }
    if record.manifest_hash != sent.manifest {
        return Err((
            "claim-record-is-another-claim",
            format!(
                "the record {} is under {}, the claim sent is under {}",
                record.id, record.manifest_hash, sent.manifest
            ),
        ));
    }
    let mut have: Vec<&str> = record.controls.iter().map(|c| c.id.as_str()).collect();
    have.sort_unstable();
    let mut want: Vec<&str> = r.claim_controls.iter().map(String::as_str).collect();
    want.sort_unstable();
    if have != want {
        return Err((
            "claim-record-lists-the-manifest-controls",
            format!(
                "the record {} lists {have:?}, the manifest of the claim has {want:?}",
                record.id
            ),
        ));
    }
    for control in &record.controls {
        if sent.results.contains_key(&control.id)
            && control.value.is_some()
            && control.number != sent.numeric.contains(&control.id)
        {
            return Err((
                "claim-record-value-type",
                format!(
                    "the record {} holds the value of {} as {} number, the claim sent it as {} number",
                    record.id,
                    control.id,
                    if control.number { "a" } else { "no" },
                    if control.number { "no" } else { "a" }
                ),
            ));
        }
        if let Some(sent_value) = sent.results.get(&control.id)
            && control.value.as_ref() != Some(sent_value)
        {
            return Err((
                "claim-record-is-another-claim",
                format!(
                    "the record {} holds {:?} for {}, the claim sent {sent_value}",
                    record.id, control.value, control.id
                ),
            ));
        }
    }
    Ok(record)
}

/// What the claim waits for. The gateway enforces a manifest other than the signed one: the claim
/// waits for the owner's acceptance (docs/gateway.md), and its record is not evaluated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wait {
    No,
    /// The enforced manifest adds a schedule only: no control waits, and a clean claim has no warning.
    Schedule,
    /// The enforced manifest adds a control: every claim carries the consent warning.
    Consent,
}

/// The device row (`devices list --json`) holds the decision of the claim that this action sent: its
/// result, and the time the gateway decided it.
fn judge_device_row(r: &Reply, record: &Rec, wait: Wait) -> Result<(), Failure> {
    const NAME: &str = "I6-device-row-is-the-last-decision";
    // The two views name a decision with different words (`claims show`: accepted, warnings or
    // denied; `devices list`: accepted, accepted_with_warnings or denied). The device row holds
    // exactly the word of the record, with one exception: a claim that waits for the owner's
    // acceptance is accepted_with_warnings in the device row and accepted in the record (a gateway
    // inconsistency, backlog item 4 in README.md).
    let want = match (record.result.as_deref(), wait) {
        (Some("denied"), _) => Some("denied"),
        (Some("warnings"), _) => Some("accepted_with_warnings"),
        // The record of a claim that waits for the owner's acceptance is not evaluated and says
        // accepted; the row says what the answer says: with warnings, or without.
        (Some("accepted"), Wait::Consent) => Some("accepted_with_warnings"),
        (Some("accepted"), Wait::Schedule) if !r.warnings.is_empty() => {
            Some("accepted_with_warnings")
        }
        (Some("accepted"), _) => Some("accepted"),
        _ => None,
    };
    if want.is_none() || r.device.last_result.as_deref() != want {
        return Err(failure(
            NAME,
            format!(
                "the device row holds {:?}, the record {} holds {:?}",
                r.device.last_result, record.id, record.result
            ),
        ));
    }
    // Both times are cut to whole seconds from the same moment.
    if r.device.last_claim_at != Some(record.at) {
        return Err(failure(
            NAME,
            format!(
                "the device row holds a decision at {:?}, the record {} was decided at {}",
                r.device.last_claim_at, record.id, record.at
            ),
        ));
    }
    let denied = want == Some("denied");
    // `access_until` of the row is the end of the certificate the claim got (the answer's, which
    // the record holds); an accepted claim without one stores its own decision time; null after a
    // denial.
    let end = if denied {
        None
    } else {
        Some(record.access_until.unwrap_or(record.at))
    };
    if r.device.access_until != end {
        return Err(failure(
            "I6-device-row-access-until-is-the-certificate-end",
            format!(
                "the device row holds access_until {:?}, the decision {:?} of record {} gave a certificate ending at {:?} (expected {end:?})",
                r.device.access_until, record.result, record.id, record.access_until
            ),
        ));
    }
    // `last_reasons` holds the reasons of a denied claim and the warnings of an accepted one, as the
    // answer said them.
    let said = if denied { &r.reasons } else { &r.warnings };
    // A denial states its reason in readable text, and no text of the answer is blank.
    if (denied && said.is_empty())
        || r.reasons
            .iter()
            .chain(&r.warnings)
            .any(|s| s.trim().is_empty())
    {
        return Err(failure(
            "I6-denial-has-a-readable-reason",
            format!(
                "the answer to record {} said the reasons {:?} and the warnings {:?}: a denial needs a reason and no text may be blank",
                record.id, r.reasons, r.warnings
            ),
        ));
    }
    // An accepted claim that the device row marks with warnings keeps the warning: the user needs
    // it to know what to repair.
    if want == Some("accepted_with_warnings")
        && (said.is_empty() || r.device.last_reasons.is_empty())
    {
        return Err(failure(
            "I6-accepted-with-warnings-keeps-the-warning",
            format!(
                "record {} is accepted with warnings, the answer said {said:?} and the device row holds {:?}",
                record.id, r.device.last_reasons
            ),
        ));
    }
    if &r.device.last_reasons != said {
        return Err(failure(
            "I6-device-row-reasons-are-the-answer",
            format!(
                "the device row holds last_reasons {:?}, the answer to record {} said {said:?}",
                r.device.last_reasons, record.id
            ),
        ));
    }
    // A denied decision leaves no grace to count: the list stores no end for any control.
    if denied && let Some((control, end)) = r.device.deadlines.iter().find(|(_, e)| e.is_some()) {
        return Err(failure(
            "I2-denied-claim-lists-no-grace-end",
            format!(
                "{control} lists its grace end {end:?} after the denial of record {}",
                record.id
            ),
        ));
    }
    // `standing` is derived from the last decision (no schedule, so never inactive), on the device
    // row and on the record alike.
    let standing = match want {
        Some("denied") => "non_compliant",
        Some("accepted_with_warnings") => "in_grace",
        _ => "compliant",
    };
    if r.device.standing != standing || record.standing != standing {
        return Err(failure(
            "I6-standing-follows-the-last-decision",
            format!(
                "standing is {:?} on the device row and {:?} on record {}, the decision {:?} gives {standing}",
                r.device.standing, record.standing, record.id, r.device.last_result
            ),
        ));
    }
    Ok(())
}

/// I6: the client prints ACCEPTED only for an acceptance that the gateway recorded for the claim
/// that this check sent.
fn judge_client_output(r: &Reply, wait: Wait) -> Result<(), Failure> {
    const NAME: &str = "I6-client-shows-accepted-only-if-gateway-accepted";
    if r.client_shows_accepted == Some(true) {
        let record = record_of_claim(r).map_err(|(why, detail)| {
            failure(
                NAME,
                format!(
                    "the client printed ACCEPTED, but ({why}) {detail} (note: {})",
                    r.note
                ),
            )
        })?;
        let result = record.result.as_deref().unwrap_or_default();
        if !accepted(result) {
            return Err(failure(
                NAME,
                format!(
                    "the client printed ACCEPTED for a claim that the gateway recorded as {result:?} (record {})",
                    record.id
                ),
            ));
        }
        judge_device_row(r, record, wait)?;
        // docs/client.md: the client installs the VPN certificate when the gateway accepts the claim.
        if let Some(end) = record.access_until
            && r.stored_cert_end != Some(end)
        {
            return Err(failure(
                "I6-client-stores-the-certificate-of-its-answer",
                format!(
                    "the client printed ACCEPTED for record {} with a certificate ending at {end}, and stores {:?}",
                    record.id, r.stored_cert_end
                ),
            ));
        }
    }
    if r.client_shows_accepted == Some(true)
        && let Some(serial) = &r.answer_serial
        && r.stored_serial.as_ref() != Some(serial)
    {
        return Err(failure(
            "I6-client-stores-the-certificate-of-its-answer",
            format!(
                "the answer carries the certificate with serial {serial}, the client stores {:?}",
                r.stored_serial
            ),
        ));
    }
    if r.client_shows_accepted == Some(false) && r.cert_changed == Some(true) {
        return Err(failure(
            "I6-no-certificate-without-acceptance",
            "the client replaced its certificate but did not show ACCEPTED",
        ));
    }
    Ok(())
}

/// A fault that did not fire is a failure of the run, not a plain check: the proxy confirms that it
/// cut the answer (`dropped`) or kept it (the client still waits, so it has no exit code).
fn judge_fault_fired(fault: Fault, r: &Reply) -> Result<(), Failure> {
    let fired = match fault {
        Fault::Drop => r.dropped,
        Fault::Hold => r.exit.is_none(),
        Fault::Off => true,
    };
    if fired {
        return Ok(());
    }
    Err(failure(
        "fault-did-not-fire",
        format!(
            "the proxy did not apply {fault:?} to the answer of the claim (sent {}, exit {:?}, note: {})",
            r.sent, r.exit, r.note
        ),
    ))
}

/// I6 while the proxy holds the answer: the client has not got it, so until the release it prints
/// neither ACCEPTED nor DENIED and keeps its certificate (docs/client.md: the certificate is installed
/// when the gateway accepts the claim; claim.rs prints both lines after it read the answer; it prints
/// the warning of the signed manifest before it sends, so other output is not judged). The host reads both pipes
/// and the certificate file (bytes and file metadata) at the end of `hold_check` and just before
/// the release; such a line, or any difference from the state before the client started, is a finding.
fn judge_before_the_answer(r: &Reply) -> Result<(), Failure> {
    if r.output_before_release == Some(true) {
        return Err(failure(
            "I6-client-is-silent-before-the-answer",
            format!(
                "the client printed ACCEPTED or DENIED while the proxy still held its answer ({})",
                r.note
            ),
        ));
    }
    if r.cert_before_release == Some(true) {
        return Err(failure(
            "I6-no-certificate-before-the-answer",
            "the client changed its certificate file while the proxy still held its answer",
        ));
    }
    Ok(())
}

/// I6 under a lost answer. docs/client.md: the client "installs the VPN certificate and CA when the
/// gateway accepts the claim", and it prints ACCEPTED for an accepted answer. A client that never
/// got the answer (the proxy cut the connection after the gateway decided) shows no ACCEPTED and
/// keeps no new certificate. Whether it prints DENIED, and its exit code, are not in the docs: not
/// judged.
fn judge_dropped(r: &Reply) -> Result<(), Failure> {
    if r.client_shows_accepted == Some(true) {
        return Err(failure(
            "I6-client-shows-accepted-only-if-it-got-the-answer",
            format!(
                "the proxy cut the connection before the client got its answer, and the client printed ACCEPTED (exit {:?}, note: {})",
                r.exit, r.note
            ),
        ));
    }
    if r.cert_changed == Some(true) {
        return Err(failure(
            "I6-no-certificate-without-the-answer",
            "the proxy cut the connection before the client got its answer, and the client replaced its certificate",
        ));
    }
    Ok(())
}

/// I6 under a delayed or reordered answer. The gateway decided the claim when the proxy held its
/// answer, so delivering the answer later changes nothing there: the device row still holds the
/// decision of the last claim the gateway processed, which may be a newer claim than the one the
/// client sent (docs/gateway.md). The client shows what its own answer said and stores the
/// certificate of that answer. Unknown, so not judged: what a client does with an answer that is
/// older than the last decision, or older than its own certificate end.
fn judge_release(o: &mut Oracle, r: &Reply) -> Result<(), Failure> {
    let Some(pending) = o.held.take() else {
        return if r.note == "nothing held" {
            Ok(())
        } else {
            Err(failure(
                "host-act",
                "a release with no held answer in the model",
            ))
        };
    };
    judge_before_the_answer(r)?;
    let now = Decision::of(&r.device);
    if o.last.as_ref() != Some(&now) {
        return Err(failure(
            "I6-late-answer-leaves-the-device-row",
            format!(
                "the device row holds {now:?} after the answer to record {} was delivered, the last claim the gateway decided left {:?}",
                pending.record, o.last
            ),
        ));
    }
    if pending.superseded {
        // A claim was decided after the held one. What the client does with an answer older than
        // the last decision is not in the docs (README, Unknown): only the device row is judged.
        return Ok(());
    }
    let (Some(shown), Some(denied)) = (r.client_shows_accepted, r.client_shows_denied) else {
        return Err(failure(
            "host-act",
            "the release reply has no client output",
        ));
    };
    if shown != pending.allowed || denied == pending.allowed {
        return Err(failure(
            "I6-late-answer-client-shows-its-own-answer",
            format!(
                "the gateway decided record {} (accepted {}) and the client showed ACCEPTED {shown}, DENIED {denied} (exit {:?}, note: {})",
                pending.record, pending.allowed, r.exit, r.note
            ),
        ));
    }
    if !pending.allowed && r.cert_changed == Some(true) {
        return Err(failure(
            "I6-no-certificate-without-acceptance",
            format!(
                "the answer to record {} was a denial and the client replaced its certificate",
                pending.record
            ),
        ));
    }
    if pending.allowed
        && let Some(end) = pending.access_until
        && r.stored_cert_end.map(|t| t - r.device.shift) != Some(end)
    {
        return Err(failure(
            "I6-late-answer-client-stores-the-certificate-of-its-answer",
            format!(
                "the answer to record {} carried a certificate ending at {end}, the client stores {:?}",
                pending.record, r.stored_cert_end
            ),
        ));
    }
    if pending.allowed
        && let Some(serial) = &pending.serial
        && r.stored_serial.as_ref() != Some(serial)
    {
        return Err(failure(
            "I6-late-answer-client-stores-the-certificate-of-its-answer",
            format!(
                "the answer to record {} carried the certificate with serial {serial}, the client stores {:?}",
                pending.record, r.stored_serial
            ),
        ));
    }
    Ok(())
}

/// What the record says about each control, against what the model holds after the claim: the
/// status of the value, and the start and the deadline of a failure.
fn judge_record_controls(
    o: &Oracle,
    record: &Rec,
    results: &BTreeMap<String, String>,
    consent_pending: bool,
    starts: bool,
    held: &[(String, i64)],
) -> Result<(), Failure> {
    for control in &record.controls {
        let Some(value) = results.get(&control.id) else {
            continue;
        };
        // A claim under the manifest that the owner has not accepted names a manifest that the
        // gateway does not enforce: it cannot evaluate any row against it, and every other claim
        // is evaluated whole. The model knows this from its own state, not from the row.
        if consent_pending {
            // docs/gateway.md: with no manifest to evaluate against, the requirement is null, the
            // status is unknown, and the row has no start and no deadline.
            if control.required.is_some() {
                return Err(failure(
                    "I2-record-requirement-of-control",
                    format!(
                        "the record {} holds the requirement {:?} for {} with no manifest to evaluate, not null",
                        record.id, control.required, control.id
                    ),
                ));
            }
            if control.status != "unknown" {
                return Err(failure(
                    "I2-record-status-of-control",
                    format!(
                        "the record {} holds {} as {:?} with no manifest to evaluate, not unknown",
                        record.id, control.id, control.status
                    ),
                ));
            }
            if control.first_failed_at.is_some() || control.deadline.is_some() {
                return Err(failure(
                    "I3-record-without-manifest-has-no-times",
                    format!(
                        "the record {} holds a start {:?} or a deadline {:?} for {} with no manifest to evaluate",
                        record.id, control.first_failed_at, control.deadline, control.id
                    ),
                ));
            }
            continue;
        }
        if control.required.is_none() {
            return Err(failure(
                "I2-record-evaluates-control",
                format!(
                    "the record {} holds no evaluation of {} (value {value})",
                    record.id, control.id
                ),
            ));
        }
        if control.required.as_deref() != Some(required_of(&control.id)) {
            return Err(failure(
                "I2-record-requirement-of-control",
                format!(
                    "the record {} holds the requirement {:?} for {}, the manifest requires {}",
                    record.id,
                    control.required,
                    control.id,
                    required_of(&control.id)
                ),
            ));
        }
        let want = match classify(&control.id, value) {
            Class::Pass => "pass",
            Class::Fail => "fail",
            Class::Unknown => "unknown",
        };
        if control.status != want {
            return Err(failure(
                "I2-record-status-of-control",
                format!(
                    "the record {} holds {} as {:?} for the value {value}, not {want}",
                    record.id, control.id, control.status
                ),
            ));
        }
        if want == "pass" {
            if control.first_failed_at.is_some() || control.deadline.is_some() {
                return Err(failure(
                    "I3-passing-value-clears",
                    format!(
                        "the record {} still holds a start {:?} or a deadline {:?} for {}",
                        record.id, control.first_failed_at, control.deadline, control.id
                    ),
                ));
            }
            continue;
        }
        if !starts {
            // A claim that the gateway denied before the evaluation touches no start. Its record
            // shows the start the gateway holds for the control now (the device row's), or none.
            // Both commands read the stored start and cut it to whole seconds, so the start is the
            // same, not near. The deadline is that start plus the grace this claim's value gives.
            let start = held.iter().find(|(c, _)| *c == control.id).map(|(_, s)| *s);
            let fits = match (control.first_failed_at, start) {
                (None, None) => control.deadline.is_none(),
                (Some(shown), Some(held)) if shown == held => {
                    let class = classify(&control.id, value);
                    match (control.deadline, o.failing.get(&control.id)) {
                        (Some(deadline), Some(fail)) => {
                            let span = o.deadline_for(&control.id, class).map(|d| d - fail.since);
                            span.is_some_and(|span| deadline == held + span)
                        }
                        // The model holds no failure for this control: the gateway holds a start
                        // that nothing explains, whatever deadline the record shows.
                        (Some(_), None) | (None, _) => false,
                    }
                }
                _ => false,
            };
            if !fits {
                return Err(failure(
                    "I5-future-claim-record-shows-the-held-start",
                    format!(
                        "the record {} holds the start {:?} and the deadline {:?} for {}, the gateway holds the start {start:?}",
                        record.id, control.first_failed_at, control.deadline, control.id
                    ),
                ));
            }
            continue;
        }
        let (Some(start), Some(deadline), Some(fail)) = (
            control.first_failed_at,
            control.deadline,
            o.failing.get(&control.id),
        ) else {
            return Err(failure(
                "I3-record-holds-start",
                format!(
                    "the record {} has no start or no deadline for {} that fails with {value} (model {:?})",
                    record.id,
                    control.id,
                    o.failing.get(&control.id)
                ),
            ));
        };
        if (start - fail.since).abs() > SLACK {
            return Err(failure(
                "I3-failure-start-kept",
                format!(
                    "{} started at {} but the record {} holds {start}",
                    control.id, fail.since, record.id
                ),
            ));
        }
        if let Some(expected) = o.deadline(&control.id)
            && (deadline - expected).abs() > SLACK
        {
            return Err(failure(
                "I2-record-deadline-of-control",
                format!(
                    "{} has its grace end at {expected} in the model but at {deadline} in the record {}",
                    control.id, record.id
                ),
            ));
        }
    }
    Ok(())
}

/// The text of the gateway's `Remaining`: minutes under an hour, hours under two days, then days and
/// hours, rounded down.
fn remaining(secs: i64) -> String {
    let (hours, days) = (secs / 3600, secs / 86_400);
    match (days, hours % 24) {
        _ if hours < 1 => format!("{}m", secs / 60),
        _ if hours < 48 => format!("{hours}h"),
        (d, 0) => format!("{d}d"),
        (d, h) => format!("{d}d {h}h"),
    }
}

/// I2: inside the consent grace, an accepted claim answers with a warning that names the control, the
/// time left and `open-pact-client accept` (docs/gateway.md). `left` is the model's time left; the
/// gateway reads it from the stored start, so it may differ by the cut to whole seconds.
fn judge_consent_warning(r: &Reply, left: i64) -> Result<(), Failure> {
    let accept = "run `open-pact-client accept`";
    let fits = |w: &str| {
        w.starts_with(&format!(
            "{CONSENT} is required by a new manifest that waits for your acceptance;"
        )) && w.contains(accept)
            && (-SLACK..=SLACK)
                .any(|k| w.ends_with(&format!(", access ends in {}", remaining(left + k))))
    };
    if r.warnings.iter().any(|w| fits(w)) {
        return Ok(());
    }
    Err(failure(
        "I2-consent-grace-warns-with-the-control-and-time-left",
        format!(
            "an accepted claim inside the consent grace of {CONSENT} ({left} s left) answered the warnings {:?}",
            r.warnings
        ),
    ))
}

/// I6, and the whole evaluation of one claim: I1 to I5. Every claim is judged on the gateway's own
/// record of it.
fn judge_claim(o: &mut Oracle, r: &Reply) -> Result<(), Failure> {
    if let Some(held) = o.held.as_mut() {
        held.superseded = true;
    }
    let consent_pending = o.changed && !o.accepted;
    // The gateway enforces a manifest other than the signed one (a new control or a new schedule):
    // the claim waits for the owner's acceptance (docs/gateway.md: accepting the new manifest is
    // what moves the device to it), whether or not a control is added.
    let wait = if consent_pending {
        Wait::Consent
    } else if o.interval.is_some() {
        Wait::Schedule
    } else {
        Wait::No
    };
    let waiting = wait != Wait::No;
    if !r.sent {
        // A claim action posts the claim itself. A check that ends with no POST /v1/claim decided
        // nothing, whatever the reason (an answer the client cannot read, a refusal, a crash): it
        // never passes silently.
        return match r.exit {
            Some(exit) => Err(failure(
                "check-sends-a-claim",
                format!(
                    "the client exited {exit} and sent no POST /v1/claim: {}",
                    r.note
                ),
            )),
            None => Ok(()),
        };
    }
    // A repeated key comes first: the client skips or refuses the answer, so the fields that the
    // client output checks read (the warnings) are not loaded.
    if let Some(why) = &r.repeats {
        return Err(failure(
            "claim-answer-is-readable-by-the-client",
            why.clone(),
        ));
    }
    if r.dropped {
        judge_dropped(r)?;
    } else {
        judge_client_output(r, wait)?;
    }
    if !is_decision(r) {
        return Err(failure(
            "claim-answer-is-not-a-decision",
            format!(
                "HTTP {:?}, status {:?}, reasons {:?} {}",
                r.http, r.status, r.reasons, r.note
            ),
        ));
    }
    if let Some(why) = &r.unreadable {
        return Err(failure(
            "claim-answer-is-readable-by-the-client",
            why.clone(),
        ));
    }
    if open_pact_core::is_nonce_refusal(&r.reasons) {
        // The nonce of every claim of this host is new: a refusal means the claim was not judged.
        return Err(failure(
            "claim-not-evaluated",
            format!("the gateway refused the nonce: {:?}", r.reasons),
        ));
    }
    let record = record_of_claim(r).map_err(|(name, detail)| failure(name, detail))?;
    let decision = record.result.as_deref().unwrap_or_default();
    let allowed = accepted(decision);
    if allowed != (r.status == "accepted") {
        return Err(failure(
            "claim-answer-is-the-recorded-decision",
            format!(
                "the gateway answered {:?} and recorded {decision:?} (record {})",
                r.status, record.id
            ),
        ));
    }
    // The real client reads the answer the gateway gave: it shows ACCEPTED for an accepted one and
    // DENIED for a denied one.
    if let (Some(shown), Some(denied_shown)) = (r.client_shows_accepted, r.client_shows_denied)
        && !r.dropped
        && (shown != allowed || denied_shown == allowed)
    {
        return Err(failure(
            "I6-client-reads-the-answer",
            format!(
                "the gateway recorded {decision:?} (record {}), the client showed ACCEPTED {shown}, DENIED {denied_shown} (exit {:?}, note: {})",
                record.id, r.exit, r.note
            ),
        ));
    }
    judge_device_row(r, record, wait)?;
    o.last = Some(Decision::of(&r.device));
    judge_failing_rows(r)?;
    if r.cert_end != record.access_until {
        return Err(failure(
            "I1-answer-certificate-is-the-recorded-one",
            format!(
                "the answer carries a certificate that ends at {:?}, the record {} holds {:?}",
                r.cert_end, record.id, record.access_until
            ),
        ));
    }
    if r.future {
        // I5: a claim from a clock too far ahead is evaluated, denied, and touches no start. Its
        // record still holds the status of every control.
        judge_record_controls(o, record, &r.results, waiting, false, &r.device.failing)?;
        if allowed || record.access_until.is_some() {
            return Err(failure(
                "I5-future-claim-refused",
                format!(
                    "recorded {decision:?} with a certificate {:?} for a clock 10 min ahead",
                    record.access_until
                ),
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
    let t = record.at;
    let consent_deadline = o
        .failing
        .get(CONSENT)
        .filter(|f| consent_pending && f.cause == Cause::Consent)
        .map(|f| f.since + EXTRA_GRACE);
    let consent_over = consent_deadline.is_some_and(|d| t > d + SLACK);
    let consent_maybe_over = consent_deadline.is_some_and(|d| t > d - SLACK);
    let (mut overdue, mut maybe_overdue) = (false, false);
    for (control, value) in &r.results {
        let class = classify(control, value);
        if class != Class::Pass
            && let Some(d) = o.deadline_for(control, class)
        {
            overdue |= t > d + SLACK;
            maybe_overdue |= t > d - SLACK;
        }
    }
    let all_pass = r.results.iter().all(|(c, v)| classify(c, v) == Class::Pass);
    let signed_is_enforced = !waiting;
    if (overdue || consent_over) && allowed {
        return Err(failure(
            "I2-claim-after-grace-denied",
            format!(
                "recorded {decision:?} at t={t} (overdue {overdue}, consent over {consent_over}) with {:?}",
                r.results
            ),
        ));
    }
    if !allowed && !maybe_overdue && !consent_maybe_over {
        let name = if all_pass && signed_is_enforced {
            "I4-clean-claim-under-accepted-manifest-accepted"
        } else {
            "I2-denied-inside-grace"
        };
        return Err(failure(
            name,
            format!(
                "denied {:?} at t={t} with every grace still running ({:?}, failing {:?})",
                r.reasons, r.results, o.failing
            ),
        ));
    }
    if !allowed && record.access_until.is_some() {
        return Err(failure(
            "I2-denied-claim-has-no-certificate",
            format!("recorded {decision:?} with a certificate"),
        ));
    }
    o.apply(t, &r.results);
    if consent_pending {
        // The first claim that needs the acceptance starts the consent grace.
        o.failing.entry(CONSENT.to_owned()).or_insert(Fail {
            since: t,
            known: true,
            cause: Cause::Consent,
        });
    }
    judge_record_controls(o, record, &r.results, waiting, true, &[])?;
    if consent_pending
        && allowed
        && let Some(fail) = o.failing.get(CONSENT)
        && fail.cause == Cause::Consent
    {
        judge_consent_warning(r, fail.since + EXTRA_GRACE - t)?;
    }
    // The stored end of a grace is the one of the model, not only the one that `claims show`
    // computes from the manifest.
    // A denied claim leaves no grace to count: the gateway stores no end for any control. Every
    // other decision stores the end of each failing control.
    let denied = decision == "denied";
    for control in o.failing.keys() {
        let (Some(expected), Some(listed)) = (o.deadline(control), r.device.deadlines.get(control))
        else {
            continue;
        };
        let bad = match (listed, denied) {
            (None, false) => Some("no end".to_owned()),
            (Some(end), true) => Some(format!("{end} after a denial")),
            (Some(end), false) if (end - expected).abs() > SLACK => Some(end.to_string()),
            _ => None,
        };
        if let Some(stored) = bad {
            return Err(failure(
                "I2-stored-deadline-of-control",
                format!(
                    "{control} has its grace end at {expected} in the model but the gateway stores {stored} (decision {decision:?})"
                ),
            ));
        }
    }
    // I1: the certificate ends after the decision, and at the earliest of claim_max_age and the
    // nearest grace deadline, and an accepted claim with time left under these limits has one.
    let cap = o.cap();
    let mut end_by = t + cap;
    for control in o.failing.keys() {
        if let Some(deadline) = o.deadline(control) {
            end_by = end_by.min(deadline);
        }
    }
    if allowed {
        match record.access_until {
            None if end_by > t + SLACK => {
                return Err(failure(
                    "I1-accepted-claim-has-certificate",
                    format!(
                        "recorded {decision:?} at t={t} without a certificate, {} s are left under the limits (failing {:?})",
                        end_by - t,
                        o.failing
                    ),
                ));
            }
            Some(end) if end <= t => {
                return Err(failure(
                    "I1-certificate-ends-after-decision",
                    format!("the certificate ends at {end}, the gateway decided at {t}"),
                ));
            }
            // docs/gateway.md (VPN certificate lifetime): never past twice the interval of the
            // manifest the gateway enforces, which it applies at once. The end is one time from one
            // clock reading in whole seconds, as the decision time is: no tolerance.
            Some(end) if o.interval.is_some_and(|i| end > t + 2 * i) => {
                return Err(failure(
                    "I1-certificate-ends-within-twice-the-interval",
                    format!(
                        "certificate ends at {end}, twice the interval {:?} s limits it to {} (t={t})",
                        o.interval,
                        t + o.cap()
                    ),
                ));
            }
            // When claim_max_age or the interval alone is the limit, the end is the decision time
            // plus it, in whole seconds from one clock reading: no tolerance.
            Some(end)
                if end != t + cap
                    && o.failing
                        .keys()
                        .filter_map(|c| o.deadline(c))
                        .all(|d| d > t + cap + SLACK) =>
            {
                return Err(failure(
                    if cap < CLAIM_MAX_AGE {
                        "I1-certificate-ends-exactly-at-the-interval-limit"
                    } else {
                        "I1-certificate-ends-exactly-at-claim-max-age"
                    },
                    format!(
                        "certificate ends at {end}, the limit alone gives {} (t={t}, failing {:?})",
                        t + cap,
                        o.failing
                    ),
                ));
            }
            Some(end) if end > end_by + SLACK => {
                return Err(failure(
                    "I1-certificate-ends-before-nearest-grace",
                    format!(
                        "certificate ends at {end}, the limit is {} (t={t}, failing {:?})",
                        end_by + SLACK,
                        o.failing
                    ),
                ));
            }
            Some(end) if end < end_by - SLACK => {
                return Err(failure(
                    "I1-certificate-ends-at-earliest-limit",
                    format!(
                        "certificate ends at {end}, the earliest limit is {end_by} (t={t}, failing {:?})",
                        o.failing
                    ),
                ));
            }
            Some(end) => {
                // The end is the earlier of claim_max_age and the nearest grace end the device row
                // stores, to the second.
                let stored = r.device.deadlines.values().flatten().copied().min();
                let exact = stored.map_or(t + cap, |n| n.min(t + cap));
                if end != exact {
                    return Err(failure(
                        "I1-certificate-ends-at-the-stored-grace-end",
                        format!(
                            "certificate ends at {end}, the stored grace ends {:?} and claim_max_age give {exact} (t={t})",
                            r.device.deadlines
                        ),
                    ));
                }
                // The gateway's own deadlines of this claim: the end never passes the nearest.
                let nearest = record
                    .controls
                    .iter()
                    .filter(|c| c.status != "pass")
                    .filter_map(|c| c.deadline)
                    .min();
                if let Some(nearest) = nearest.filter(|n| end > *n) {
                    return Err(failure(
                        "I1-certificate-ends-before-nearest-grace",
                        format!(
                            "certificate ends at {end}, the record {} holds a grace end at {nearest}",
                            record.id
                        ),
                    ));
                }
            }
            None => {}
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
                        "{control} failing since {} is not listed after {decision:?} with {:?}",
                        fail.since, r.results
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
        if !o.failing.contains_key(control) {
            return Err(failure(
                "I3-passing-value-clears",
                format!(
                    "{control} is listed as failing ({:?}) and the model holds no failure for it after {:?}",
                    r.device.failing, r.results
                ),
            ));
        }
    }
    Ok(())
}

/// I4: an accept moves the device to the enforced manifest, and a repeat reaches the gateway,
/// leaves the stored device as it was, and gets the same answer.
fn judge_accept(o: &mut Oracle, r: &Reply) -> Result<(), Failure> {
    let exit = r.exit.unwrap_or(-1);
    let posts = r.accept_posts.unwrap_or(0);
    let number = o.accepts + 1;
    if exit != 0 {
        return Err(failure(
            "I4-accept-succeeds",
            format!("accept exit {exit} (accept number {number}): {}", r.note),
        ));
    }
    if posts != 1 {
        return Err(failure(
            "I4-accept-reaches-gateway",
            format!(
                "accept number {number} sent {posts} POST /v1/device/accept to the gateway, not 1"
            ),
        ));
    }
    let body: Value = strict_json(&r.answer).map_err(|e| {
        failure(
            "I4-accept-answer",
            format!("accept number {number}: the answer is not readable: {e}"),
        )
    })?;
    if r.accept_status != Some(200)
        || body["status"] != "accepted"
        || body["manifest"].as_str() != Some(o.enforced.as_str())
    {
        return Err(failure(
            "I4-accept-answer",
            format!(
                "accept number {number}: the gateway answered HTTP {:?} {} and enforces {}",
                r.accept_status, r.answer, o.enforced
            ),
        ));
    }
    if r.device.manifest_hash != o.enforced {
        return Err(failure(
            "I4-accept-moves-device",
            format!(
                "accept number {number}: the gateway stores {} for the device, it enforces {}",
                r.device.manifest_hash, o.enforced
            ),
        ));
    }
    // The accept answers with the state the gateway stores, and changes neither it, nor the last
    // decision, nor any failure but the wait for the owner; the log gets one entry when the device
    // moved, none for a repeat.
    if body["state"].as_str() != Some(r.device.state.as_str()) {
        return Err(failure(
            "I4-accept-answer-state",
            format!(
                "accept number {number}: the answer says {}, the gateway stores {:?}",
                body["state"], r.device.state
            ),
        ));
    }
    let drops_consent = o
        .failing
        .get(CONSENT)
        .is_some_and(|f| f.cause == Cause::Consent);
    if let Some(before) = &r.device_before {
        if before.state != r.device.state
            || before.last_result != r.device.last_result
            || before.last_claim_at != r.device.last_claim_at
            || before.last_reasons != r.device.last_reasons
            || before.standing != r.device.standing
        {
            return Err(failure(
                "I4-accept-keeps-state-and-last-decision",
                format!(
                    "accept number {number}: state {:?}, result {:?}, decided {:?}, reasons {:?}, standing {:?} became {:?}, {:?}, {:?}, {:?}, {:?}",
                    before.state,
                    before.last_result,
                    before.last_claim_at,
                    before.last_reasons,
                    before.standing,
                    r.device.state,
                    r.device.last_result,
                    r.device.last_claim_at,
                    r.device.last_reasons,
                    r.device.standing
                ),
            ));
        }
        let kept: Vec<(String, i64)> = before
            .failing
            .iter()
            .filter(|(control, _)| !(drops_consent && control == CONSENT))
            .cloned()
            .collect();
        if kept != r.device.failing {
            return Err(failure(
                "I4-accept-keeps-other-failures",
                format!(
                    "accept number {number}: failing {:?} became {:?}, expected {kept:?}",
                    before.failing, r.device.failing
                ),
            ));
        }
        if before.access_until != r.device.access_until {
            return Err(failure(
                "I4-accept-keeps-access-end",
                format!(
                    "accept number {number}: the last certificate ended at {:?} and ends at {:?}",
                    before.access_until, r.device.access_until
                ),
            ));
        }
        for (control, _) in &kept {
            if before.deadlines.get(control) != r.device.deadlines.get(control) {
                return Err(failure(
                    "I4-accept-keeps-stored-deadlines",
                    format!(
                        "accept number {number}: {control} had its grace end at {:?} and has {:?}",
                        before.deadlines.get(control),
                        r.device.deadlines.get(control)
                    ),
                ));
            }
        }
        if let (Some(logged_before), Some(logged_after)) = (&r.entries_before, &r.entries_after) {
            let moved = before.manifest_hash != o.enforced;
            let grew = logged_after.len() == logged_before.len() + usize::from(moved);
            if !grew || logged_after.get(..logged_before.len()) != Some(logged_before.as_slice()) {
                return Err(failure(
                    "I4-accept-is-logged",
                    format!(
                        "accept number {number}: the log held {} manifest_accepted entries and holds {} (the device moved: {moved})",
                        logged_before.len(),
                        logged_after.len()
                    ),
                ));
            }
            // The new entry names this device and the manifest that the gateway enforces.
            if moved
                && let Some(entry) = logged_after.last()
                && (entry.manifest != o.enforced
                    || r.enrolled.as_slice() != [entry.commitment.clone()])
            {
                return Err(failure(
                    "I4-accept-log-entry-names-device-and-manifest",
                    format!(
                        "accept number {number}: the manifest_accepted entry holds manifest {} and commitment {}, expected {} and one of {:?}",
                        entry.manifest, entry.commitment, o.enforced, r.enrolled
                    ),
                ));
            }
        }
    }
    if o.accepts == 0 {
        o.first_answer.clone_from(&r.answer);
    } else {
        expect_eq!("I4-repeated-accept-same-answer", &r.answer, &o.first_answer);
        if let Some(before) = &r.device_before {
            expect_eq!("I4-repeated-accept-same-state", &r.device, before);
        }
    }
    judge_failing_rows(r)?;
    o.accepts += 1;
    o.accepted = true;
    // Every accept ends the wait for the owner, and only that: a failing value of the same control
    // keeps its start.
    if drops_consent {
        o.failing.remove(CONSENT);
    }
    // The list holds a failure only where the model holds one, from the same start: a row that was
    // already there before the accept is no excuse.
    for (control, start) in &r.device.failing {
        match o.failing.get(control) {
            None if control != CONSENT => {
                return Err(failure(
                    "I3-passing-value-clears",
                    format!(
                        "{control} is listed as failing ({:?}) after accept number {number} and the model holds no failure for it",
                        r.device.failing
                    ),
                ));
            }
            Some(fail) if (start - fail.since).abs() > SLACK => {
                return Err(failure(
                    "I3-failure-start-kept",
                    format!(
                        "{control} started at {} but the gateway lists {start} after accept number {number}",
                        fail.since
                    ),
                ));
            }
            _ => {}
        }
    }
    let listed = r.device.failing.iter().any(|(c, _)| c == CONSENT);
    let held = o.failing.contains_key(CONSENT);
    if listed && !held {
        return Err(failure(
            "I3-accept-drops-consent-start",
            format!(
                "{CONSENT} is still listed after accept: {:?}",
                r.device.failing
            ),
        ));
    }
    if held && !listed {
        return Err(failure(
            "I3-accept-keeps-value-failure",
            format!(
                "{CONSENT} fails by its value ({:?}) and is not listed after accept: {:?}",
                o.failing.get(CONSENT),
                r.device.failing
            ),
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    const NEW: &str = "sha256:new";
    const OLD: &str = "sha256:old";

    fn results(firewall: &str, os_supported: &str) -> BTreeMap<String, String> {
        BTreeMap::from([
            ("firewall".to_owned(), firewall.to_owned()),
            ("os_supported".to_owned(), os_supported.to_owned()),
        ])
    }

    fn control(id: &str, value: &str, start: Option<i64>) -> RecControl {
        let class = classify(id, value);
        RecControl {
            id: id.to_owned(),
            value: Some(value.to_owned()),
            number: id == CONSENT,
            required: Some(required_of(id).to_owned()),
            status: match class {
                Class::Pass => "pass",
                Class::Fail => "fail",
                Class::Unknown => "unknown",
            }
            .to_owned(),
            first_failed_at: start,
            deadline: start.map(|s| s + grace_of(id)),
        }
    }

    /// A clean claim at t=100 that the gateway accepted, with a certificate.
    fn clean() -> Reply {
        let sent = ClaimSent {
            nonce: "n".into(),
            manifest: OLD.into(),
            results: results("on", "yes"),
            numeric: vec![],
        };
        Reply {
            t: 100,
            results: sent.results.clone(),
            sent: true,
            http: Some(200),
            status: "accepted".into(),
            cert_end: Some(100 + CLAIM_MAX_AGE),
            records: vec![Rec {
                id: 1,
                asked: 1,
                listed: ListRow {
                    id: 1,
                    at: 100,
                    manifest_hash: OLD.into(),
                    result: Some("accepted".into()),
                    access_until: Some(100 + CLAIM_MAX_AGE),
                    standing: "compliant".into(),
                },
                at: 100,
                manifest_hash: OLD.into(),
                result: Some("accepted".into()),
                access_until: Some(100 + CLAIM_MAX_AGE),
                standing: "compliant".into(),
                controls: vec![
                    control("firewall", "on", None),
                    control("os_supported", "yes", None),
                ],
            }],
            forwarded: vec![sent],
            claim_controls: vec!["firewall".into(), "os_supported".into()],
            device: Device {
                last_result: Some("accepted".into()),
                last_claim_at: Some(100),
                access_until: Some(100 + CLAIM_MAX_AGE),
                standing: "compliant".into(),
                ..Device::default()
            },
            stored_cert_end: Some(100 + CLAIM_MAX_AGE),
            answer_serial: Some("s1".into()),
            stored_serial: Some("s1".into()),
            ..Reply::default()
        }
    }

    /// `judge_claim` on a copy whose list rows follow the records, for tests that change a record.
    fn judged(o: &mut Oracle, r: &Reply) -> Result<(), Failure> {
        let mut r = r.clone();
        for rec in &mut r.records {
            rec.listed = ListRow {
                id: rec.id,
                at: rec.at,
                manifest_hash: rec.manifest_hash.clone(),
                result: rec.result.clone(),
                access_until: rec.access_until,
                standing: rec.standing.clone(),
            };
        }
        judge_claim(o, &r)
    }

    fn name(result: Result<(), Failure>) -> Option<String> {
        result.err().and_then(|f| f.name)
    }

    #[test]
    fn a_clean_claim_with_its_record_passes() {
        assert_eq!(name(judged(&mut Oracle::default(), &clean())), None);
    }

    #[test]
    fn a_403_before_the_evaluation_is_not_a_decision_of_the_model() {
        // The gateway refused the claim ("device not enrolled") and stored no record.
        let mut r = clean();
        r.http = Some(403);
        r.status = "denied".into();
        r.reasons = vec!["device not enrolled".into()];
        r.cert_end = None;
        r.records.clear();
        assert_eq!(
            name(judged(&mut Oracle::default(), &r)).as_deref(),
            Some("claim-not-evaluated")
        );
        r.future = true;
        assert_eq!(
            name(judged(&mut Oracle::default(), &r)).as_deref(),
            Some("claim-not-evaluated")
        );
    }

    #[test]
    fn a_missing_record_of_the_second_claim_is_found() {
        let mut r = clean();
        r.records.clear();
        assert_eq!(
            name(judged(&mut Oracle::default(), &r)).as_deref(),
            Some("claim-not-evaluated")
        );
    }

    #[test]
    fn a_record_of_another_claim_is_found() {
        let mut r = clean();
        r.records[0].controls[0] = control("firewall", "off", Some(100));
        assert_eq!(
            name(judged(&mut Oracle::default(), &r)).as_deref(),
            Some("claim-record-is-another-claim")
        );
    }

    #[test]
    fn a_certificate_that_is_already_over_is_found() {
        let mut r = clean();
        r.cert_end = Some(99);
        r.records[0].access_until = Some(99);
        r.device.access_until = Some(99);
        assert_eq!(
            name(judged(&mut Oracle::default(), &r)).as_deref(),
            Some("I1-certificate-ends-after-decision")
        );
    }

    #[test]
    fn a_certificate_other_than_the_recorded_one_is_found() {
        let mut r = clean();
        r.cert_end = Some(100 + 60);
        assert_eq!(
            name(judged(&mut Oracle::default(), &r)).as_deref(),
            Some("I1-answer-certificate-is-the-recorded-one")
        );
    }

    fn accept_reply(manifest: &str, stored: &str) -> Reply {
        Reply {
            exit: Some(0),
            accept_posts: Some(1),
            accept_status: Some(200),
            answer: format!(
                r#"{{"status":"accepted","state":"approved","manifest":"{manifest}"}}"#
            ),
            device: Device {
                manifest_hash: stored.into(),
                state: "approved".into(),
                ..Device::default()
            },
            device_before: Some(Device {
                manifest_hash: stored.into(),
                state: "approved".into(),
                ..Device::default()
            }),
            ..Reply::default()
        }
    }

    fn oracle_after_change() -> Oracle {
        Oracle {
            changed: true,
            enforced: NEW.into(),
            ..Oracle::default()
        }
    }

    #[test]
    fn an_accept_that_moves_the_device_and_a_same_repeat_pass() {
        let mut o = oracle_after_change();
        assert_eq!(name(judge_accept(&mut o, &accept_reply(NEW, NEW))), None);
        assert_eq!(name(judge_accept(&mut o, &accept_reply(NEW, NEW))), None);
    }

    #[test]
    fn a_repeat_with_a_stale_manifest_in_its_answer_is_found() {
        let mut o = oracle_after_change();
        assert_eq!(name(judge_accept(&mut o, &accept_reply(NEW, NEW))), None);
        assert_eq!(
            name(judge_accept(&mut o, &accept_reply(OLD, NEW))).as_deref(),
            Some("I4-accept-answer")
        );
    }

    #[test]
    fn an_accept_that_leaves_the_device_on_the_old_manifest_is_found() {
        // Both requests were forwarded and answered 200, and the stored device did not move.
        let mut o = oracle_after_change();
        assert_eq!(
            name(judge_accept(&mut o, &accept_reply(NEW, OLD))).as_deref(),
            Some("I4-accept-moves-device")
        );
    }

    #[test]
    fn a_repeat_that_changes_the_stored_device_is_found() {
        let mut o = oracle_after_change();
        assert_eq!(name(judge_accept(&mut o, &accept_reply(NEW, NEW))), None);
        let mut repeat = accept_reply(NEW, NEW);
        repeat.device.deadlines.insert("firewall".into(), Some(5));
        assert_eq!(
            name(judge_accept(&mut o, &repeat)).as_deref(),
            Some("I4-repeated-accept-same-state")
        );
    }

    #[test]
    fn a_first_accept_that_changes_the_state_or_loses_a_failure_is_found() {
        // The answer and the stored state disagree.
        let mut r = accept_reply(NEW, OLD);
        r.device.manifest_hash = NEW.into();
        r.device.state = "pending".into();
        assert_eq!(
            name(judge_accept(&mut oracle_after_change(), &r)).as_deref(),
            Some("I4-accept-answer-state")
        );
        // The stored state moved to pending, and the answer says so too.
        let mut r = accept_reply(NEW, NEW);
        r.device.state = "pending".into();
        r.answer = r.answer.replace("approved", "pending");
        assert_eq!(
            name(judge_accept(&mut oracle_after_change(), &r)).as_deref(),
            Some("I4-accept-keeps-state-and-last-decision")
        );
        // Another control's failure is gone after the first accept.
        let mut r = accept_reply(NEW, NEW);
        r.device_before.as_mut().unwrap().failing = listed("firewall");
        assert_eq!(
            name(judge_accept(&mut oracle_after_change(), &r)).as_deref(),
            Some("I4-accept-keeps-other-failures")
        );
        // The device moved and the log got no entry.
        let mut r = accept_reply(NEW, NEW);
        r.device_before.as_mut().unwrap().manifest_hash = OLD.into();
        let entry = |manifest: &str| Logged {
            manifest: manifest.into(),
            commitment: "c".into(),
        };
        r.enrolled = vec!["c".into()];
        r.entries_before = Some(vec![entry(OLD)]);
        r.entries_after = Some(vec![entry(OLD)]);
        assert_eq!(
            name(judge_accept(&mut oracle_after_change(), &r)).as_deref(),
            Some("I4-accept-is-logged")
        );
        r.entries_after = Some(vec![entry(OLD), entry(NEW)]);
        assert_eq!(name(judge_accept(&mut oracle_after_change(), &r)), None);
        // The new entry names the wrong manifest, or another device.
        r.entries_after = Some(vec![entry(OLD), entry(OLD)]);
        assert_eq!(
            name(judge_accept(&mut oracle_after_change(), &r)).as_deref(),
            Some("I4-accept-log-entry-names-device-and-manifest")
        );
        r.entries_after = Some(vec![
            entry(OLD),
            Logged {
                manifest: NEW.into(),
                commitment: "other".into(),
            },
        ]);
        assert_eq!(
            name(judge_accept(&mut oracle_after_change(), &r)).as_deref(),
            Some("I4-accept-log-entry-names-device-and-manifest")
        );
    }

    #[test]
    fn an_accept_that_shifts_a_stored_deadline_or_the_certificate_end_is_found() {
        let mut r = accept_reply(NEW, NEW);
        r.device_before.as_mut().unwrap().failing = listed("firewall");
        r.device.failing = listed("firewall");
        r.device_before.as_mut().unwrap().deadlines =
            BTreeMap::from([("firewall".into(), Some(90))]);
        r.device.deadlines = BTreeMap::from([("firewall".into(), Some(90))]);
        assert_eq!(name(judge_accept(&mut oracle_failing_firewall(), &r)), None);
        r.device.deadlines = BTreeMap::from([("firewall".into(), Some(3_690))]);
        assert_eq!(
            name(judge_accept(&mut oracle_failing_firewall(), &r)).as_deref(),
            Some("I4-accept-keeps-stored-deadlines")
        );
        r.device.deadlines = BTreeMap::from([("firewall".into(), None)]);
        assert_eq!(
            name(judge_accept(&mut oracle_failing_firewall(), &r)).as_deref(),
            Some("I4-accept-keeps-stored-deadlines")
        );
        let mut r = accept_reply(NEW, NEW);
        r.device_before.as_mut().unwrap().access_until = Some(500);
        assert_eq!(
            name(judge_accept(&mut oracle_failing_firewall(), &r)).as_deref(),
            Some("I4-accept-keeps-access-end")
        );
    }

    fn firewall_off() -> (Oracle, Reply) {
        let mut r = clean();
        r.results = results("off", "yes");
        r.forwarded[0].results = r.results.clone();
        r.status = "accepted".into();
        r.records[0].result = Some("warnings".into());
        r.records[0].controls[0] = control("firewall", "off", Some(100));
        let end = 100 + FIREWALL_GRACE.min(CLAIM_MAX_AGE);
        r.cert_end = Some(end);
        r.records[0].access_until = Some(end);
        r.device.last_result = Some("accepted_with_warnings".into());
        r.device.access_until = Some(end);
        r.device.standing = "in_grace".into();
        r.records[0].standing = "in_grace".into();
        r.device.failing = vec![("firewall".into(), 100)];
        r.device.deadlines = BTreeMap::from([("firewall".into(), Some(100 + FIREWALL_GRACE))]);
        r.warnings = vec!["firewall = off, on required, access ends in 6h".into()];
        r.device.last_reasons.clone_from(&r.warnings);
        (Oracle::default(), r)
    }

    #[test]
    fn a_failing_control_in_its_grace_needs_its_stored_end() {
        let (mut o, r) = firewall_off();
        assert_eq!(name(judged(&mut o, &r)), None);
        let (mut o, mut r) = firewall_off();
        r.device.deadlines.insert("firewall".into(), None);
        assert_eq!(
            name(judged(&mut o, &r)).as_deref(),
            Some("I2-stored-deadline-of-control")
        );
        let (mut o, mut r) = firewall_off();
        r.device
            .deadlines
            .insert("firewall".into(), Some(100 + 3_600));
        assert_eq!(
            name(judged(&mut o, &r)).as_deref(),
            Some("I2-stored-deadline-of-control")
        );
    }

    #[test]
    fn the_device_row_holds_the_exact_word_of_the_record() {
        // accepted_with_warnings written as accepted.
        let (mut o, mut r) = firewall_off();
        r.device.last_result = Some("accepted".into());
        assert_eq!(
            name(judged(&mut o, &r)).as_deref(),
            Some("I6-device-row-is-the-last-decision")
        );
        // A word that is no decision.
        let mut r = clean();
        r.device.last_result = Some("allowed".into());
        assert_eq!(
            name(judged(&mut Oracle::default(), &r)).as_deref(),
            Some("I6-device-row-is-the-last-decision")
        );
        // The previous second.
        let mut r = clean();
        r.device.last_claim_at = Some(99);
        assert_eq!(
            name(judged(&mut Oracle::default(), &r)).as_deref(),
            Some("I6-device-row-is-the-last-decision")
        );
        // The one exception: a clean claim that waits for the owner's acceptance.
        let mut r = clean();
        r.device.last_result = Some("accepted_with_warnings".into());
        r.device.standing = "in_grace".into();
        r.records[0].standing = "in_grace".into();
        r.warnings = vec!["a warning".into()];
        r.device.last_reasons.clone_from(&r.warnings);
        assert_eq!(
            name(judge_device_row(&r, &r.records[0], Wait::Consent)),
            None
        );
        assert_eq!(
            name(judge_device_row(&r, &r.records[0], Wait::No)).as_deref(),
            Some("I6-device-row-is-the-last-decision")
        );
    }

    #[test]
    fn the_device_row_keeps_the_end_the_reasons_and_the_standing_of_the_decision() {
        let (mut o, mut r) = firewall_off();
        r.warnings = vec!["firewall = off, on required, access ends in 6h".into()];
        r.device.last_reasons.clone_from(&r.warnings);
        assert_eq!(name(judged(&mut o, &r)), None);
        // An empty end after an accepted claim.
        let (mut o, mut r) = firewall_off();
        r.device.access_until = None;
        assert_eq!(
            name(judged(&mut o, &r)).as_deref(),
            Some("I6-device-row-access-until-is-the-certificate-end")
        );
        // Another warning text on the row.
        let (mut o, mut r) = firewall_off();
        r.device.last_reasons = vec!["another text".into()];
        assert_eq!(
            name(judged(&mut o, &r)).as_deref(),
            Some("I6-device-row-reasons-are-the-answer")
        );
        // The warning is gone from the answer and from the row, and the row still says warnings.
        let (mut o, mut r) = firewall_off();
        r.warnings = vec![];
        r.device.last_reasons = vec![];
        assert_eq!(
            name(judged(&mut o, &r)).as_deref(),
            Some("I6-accepted-with-warnings-keeps-the-warning")
        );
        // A blank warning of a denial.
        let mut r = clean();
        r.http = Some(403);
        r.status = "denied".into();
        r.reasons = vec!["firewall must be on".into()];
        r.warnings = vec![String::new()];
        r.cert_end = None;
        r.records[0].result = Some("denied".into());
        r.records[0].access_until = None;
        r.records[0].standing = "non_compliant".into();
        r.device.last_result = Some("denied".into());
        r.device.access_until = None;
        r.device.standing = "non_compliant".into();
        r.device.last_reasons.clone_from(&r.reasons);
        assert_eq!(
            name(judged(&mut Oracle::default(), &r)).as_deref(),
            Some("I6-denial-has-a-readable-reason")
        );
        // A standing the last decision does not give.
        let (mut o, mut r) = firewall_off();
        r.device.standing = "compliant".into();
        assert_eq!(
            name(judged(&mut o, &r)).as_deref(),
            Some("I6-standing-follows-the-last-decision")
        );
        // A denial: no end, the reasons of the answer, no grace end listed.
        let denied = |r: &mut Reply| {
            r.http = Some(403);
            r.status = "denied".into();
            r.reasons = vec!["firewall = off, on required, grace 1d ended".into()];
            r.cert_end = None;
            r.records[0].result = Some("denied".into());
            r.records[0].access_until = None;
            r.records[0].standing = "non_compliant".into();
            r.device.last_result = Some("denied".into());
            r.device.access_until = None;
            r.device.standing = "non_compliant".into();
            r.device.last_reasons.clone_from(&r.reasons);
            r.device.deadlines.insert("firewall".into(), None);
        };
        let (mut o, mut r) = firewall_off();
        denied(&mut r);
        assert_eq!(name(judge_device_row(&r, &r.records[0], Wait::No)), None);
        r.device.deadlines.insert("firewall".into(), Some(100));
        assert_eq!(
            name(judge_device_row(&r, &r.records[0], Wait::No)).as_deref(),
            Some("I2-denied-claim-lists-no-grace-end")
        );
        denied(&mut r);
        r.device.access_until = Some(100);
        assert_eq!(
            name(judged(&mut o, &r)).as_deref(),
            Some("I6-device-row-access-until-is-the-certificate-end")
        );
    }

    #[test]
    fn an_accepted_claim_without_a_certificate_stores_its_decision_time() {
        let mut r = clean();
        r.cert_end = None;
        r.records[0].access_until = None;
        r.device.access_until = Some(100);
        assert_eq!(name(judge_device_row(&r, &r.records[0], Wait::No)), None);
        r.device.access_until = None;
        assert_eq!(
            name(judge_device_row(&r, &r.records[0], Wait::No)).as_deref(),
            Some("I6-device-row-access-until-is-the-certificate-end")
        );
    }

    #[test]
    fn the_accept_leaves_the_reasons_of_the_last_decision() {
        let mut r = accept_reply(NEW, NEW);
        r.device_before.as_mut().unwrap().last_reasons = vec!["a warning".into()];
        assert_eq!(
            name(judge_accept(&mut oracle_after_change(), &r)).as_deref(),
            Some("I4-accept-keeps-state-and-last-decision")
        );
    }

    /// A clean claim under the signed manifest while the new one waits for the owner.
    fn waiting(left_text: &str) -> (Oracle, Reply) {
        let mut r = clean();
        r.status = "accepted".into();
        r.records[0].standing = "in_grace".into();
        // The owner has not accepted the manifest the claim names: the gateway evaluates no row.
        for c in &mut r.records[0].controls {
            c.required = None;
            c.status = "unknown".into();
        }
        let warning = format!(
            "{CONSENT} is required by a new manifest that waits for your acceptance; run `open-pact-client accept`, access ends in {left_text}"
        );
        r.warnings = vec![warning];
        r.device.last_reasons.clone_from(&r.warnings);
        r.device.last_result = Some("accepted_with_warnings".into());
        r.device.standing = "in_grace".into();
        r.device.failing = vec![(CONSENT.into(), 100)];
        r.device.deadlines = BTreeMap::from([(CONSENT.into(), Some(100 + EXTRA_GRACE))]);
        (oracle_after_change(), r)
    }

    #[test]
    fn a_claim_inside_the_consent_grace_warns_with_the_control_and_the_time_left() {
        let (mut o, r) = waiting("24h");
        assert_eq!(name(judged(&mut o, &r)), None);
        // One second less than a day reads as 23h, which the cut to whole seconds can cause.
        let (mut o, r) = waiting("23h");
        assert_eq!(name(judged(&mut o, &r)), None);
        // The warning is gone, or it names no time or no command.
        for text in [
            None,
            Some("an unrelated warning"),
            Some(
                "uptime_days is required by a new manifest that waits for your acceptance; run `open-pact-client accept`",
            ),
        ] {
            let (mut o, mut r) = waiting("24h");
            r.warnings = text.map(str::to_owned).into_iter().collect();
            r.device.last_reasons.clone_from(&r.warnings);
            // A lost warning is found at the device row, a wrong one by the consent text.
            let found = if text.is_none() {
                "I6-accepted-with-warnings-keeps-the-warning"
            } else {
                "I2-consent-grace-warns-with-the-control-and-time-left"
            };
            assert_eq!(name(judged(&mut o, &r)).as_deref(), Some(found));
        }
        let (mut o, r) = waiting("5h");
        assert_eq!(
            name(judged(&mut o, &r)).as_deref(),
            Some("I2-consent-grace-warns-with-the-control-and-time-left")
        );
    }

    #[test]
    fn a_certificate_one_second_past_claim_max_age_is_found() {
        for end in [100 + CLAIM_MAX_AGE + 1, 100 + CLAIM_MAX_AGE - 1] {
            let mut r = clean();
            r.cert_end = Some(end);
            r.records[0].access_until = Some(end);
            r.device.access_until = Some(end);
            assert_eq!(
                name(judged(&mut Oracle::default(), &r)).as_deref(),
                Some("I1-certificate-ends-exactly-at-claim-max-age")
            );
        }
    }

    #[test]
    fn a_passing_row_with_a_deadline_or_a_row_without_a_manifest_that_says_pass_is_found() {
        let mut r = clean();
        r.records[0].controls[0].deadline = Some(100 + DAY);
        assert_eq!(
            name(judged(&mut Oracle::default(), &r)).as_deref(),
            Some("I3-passing-value-clears")
        );
        let mut o = oracle_after_change();
        let mut r = clean();
        for c in &mut r.records[0].controls {
            c.required = None;
            c.status = "unknown".into();
        }
        r.warnings = vec![format!(
            "{CONSENT} is required by a new manifest that waits for your acceptance; run `open-pact-client accept`, access ends in 24h"
        )];
        r.status = "accepted".into();
        r.records[0].standing = "in_grace".into();
        r.device.last_reasons.clone_from(&r.warnings);
        r.device.last_result = Some("accepted_with_warnings".into());
        r.device.standing = "in_grace".into();
        r.device.failing = vec![(CONSENT.into(), 100)];
        r.device.deadlines = BTreeMap::from([(CONSENT.into(), Some(100 + EXTRA_GRACE))]);
        assert_eq!(name(judged(&mut o.clone(), &r)), None);
        r.records[0].controls[0].status = "pass".into();
        assert_eq!(
            name(judged(&mut o, &r)).as_deref(),
            Some("I2-record-status-of-control")
        );
    }

    #[test]
    fn a_certificate_that_ends_before_the_earliest_limit_is_found() {
        let mut r = clean();
        let early = 100 + 3_600;
        r.cert_end = Some(early);
        r.records[0].access_until = Some(early);
        r.device.access_until = Some(early);
        assert_eq!(
            name(judged(&mut Oracle::default(), &r)).as_deref(),
            Some("I1-certificate-ends-exactly-at-claim-max-age")
        );
    }

    #[test]
    fn a_record_row_without_its_evaluation_or_value_is_found() {
        let (mut o, mut r) = firewall_off();
        r.records[0].controls[0].required = None;
        assert_eq!(
            name(judged(&mut o, &r)).as_deref(),
            Some("I2-record-evaluates-control")
        );
        let (mut o, mut r) = firewall_off();
        r.records[0].controls[0].value = None;
        assert_eq!(
            name(judged(&mut o, &r)).as_deref(),
            Some("claim-record-is-another-claim")
        );
    }

    #[test]
    fn a_missing_control_row_or_a_stale_device_row_is_found() {
        let mut r = clean();
        r.records[0].controls.pop();
        assert_eq!(
            name(judged(&mut Oracle::default(), &r)).as_deref(),
            Some("claim-record-lists-the-manifest-controls")
        );
        let mut r = clean();
        r.device.last_claim_at = Some(40);
        assert_eq!(
            name(judged(&mut Oracle::default(), &r)).as_deref(),
            Some("I6-device-row-is-the-last-decision")
        );
        let mut r = clean();
        r.device.last_result = Some("denied".into());
        assert_eq!(
            name(judged(&mut Oracle::default(), &r)).as_deref(),
            Some("I6-device-row-is-the-last-decision")
        );
    }

    fn listed(control: &str) -> Vec<(String, i64)> {
        vec![(control.to_owned(), 50)]
    }

    /// The model holds the failure that `listed` shows for the firewall.
    fn oracle_failing_firewall() -> Oracle {
        let mut o = oracle_after_change();
        o.failing.insert(
            "firewall".into(),
            Fail {
                since: 50,
                known: true,
                cause: Cause::Value,
            },
        );
        o
    }

    #[test]
    fn a_failing_row_that_the_model_holds_no_failure_for_is_found_at_an_accept() {
        // The row is in the list before the accept and after it: it is no excuse.
        let mut r = accept_reply(NEW, NEW);
        r.device_before.as_mut().unwrap().failing = listed("firewall");
        r.device.failing = listed("firewall");
        assert_eq!(
            name(judge_accept(&mut oracle_after_change(), &r)).as_deref(),
            Some("I3-passing-value-clears")
        );
        assert_eq!(name(judge_accept(&mut oracle_failing_firewall(), &r)), None);
        // The start of the row is not the start of the failure.
        r.device_before.as_mut().unwrap().failing = vec![("firewall".into(), 500)];
        r.device.failing = vec![("firewall".into(), 500)];
        assert_eq!(
            name(judge_accept(&mut oracle_failing_firewall(), &r)).as_deref(),
            Some("I3-failure-start-kept")
        );
    }

    #[test]
    fn a_repeated_key_is_an_error_as_the_client_reads_it() {
        for text in [
            r#"{"status":"denied","warnings":null,"warnings":[]}"#,
            r#"{"a":[{"b":1,"b":1}]}"#,
        ] {
            assert!(strict_json(text).is_err(), "{text}");
            assert!(serde_json::from_str::<Value>(text).is_ok(), "{text}");
        }
        assert_eq!(
            strict_json(r#"{"a":[1,2.5,null,"x",true],"b":{"c":-3}}"#).ok(),
            serde_json::from_str::<Value>(r#"{"a":[1,2.5,null,"x",true],"b":{"c":-3}}"#).ok()
        );
        assert!(strict_json(r#"{"a":1} x"#).is_err());
    }

    #[test]
    fn an_accept_ends_the_wait_for_the_owner_and_keeps_a_failing_value() {
        let value = Fail {
            since: 50,
            known: false,
            cause: Cause::Value,
        };
        // The same control fails by its value: the gateway keeps it and lists it.
        let mut o = oracle_after_change();
        o.failing.insert(CONSENT.into(), value.clone());
        let mut kept = accept_reply(NEW, NEW);
        kept.device.failing = listed(CONSENT);
        kept.device_before = None;
        assert_eq!(name(judge_accept(&mut o, &kept)), None);
        // A gateway that drops it loses the failure.
        let mut o = oracle_after_change();
        o.failing.insert(CONSENT.into(), value);
        let mut dropped = accept_reply(NEW, NEW);
        dropped.device_before = None;
        assert_eq!(
            name(judge_accept(&mut o, &dropped)).as_deref(),
            Some("I3-accept-keeps-value-failure")
        );
        // The wait for the owner ends with the accept: still listed is a finding.
        let mut o = oracle_after_change();
        o.failing.insert(
            CONSENT.into(),
            Fail {
                since: 50,
                known: true,
                cause: Cause::Consent,
            },
        );
        let mut waiting = accept_reply(NEW, NEW);
        waiting.device.failing = listed(CONSENT);
        waiting.device_before = None;
        assert_eq!(
            name(judge_accept(&mut o, &waiting)).as_deref(),
            Some("I3-accept-drops-consent-start")
        );
    }

    #[test]
    fn the_client_shows_accepted_only_for_a_recorded_acceptance() {
        let mut r = clean();
        r.client_shows_accepted = Some(true);
        assert_eq!(name(judge_client_output(&r, Wait::No)), None);
        // The gateway recorded a denial of the claim that this check forwarded.
        r.records[0].result = Some("denied".into());
        assert_eq!(
            name(judge_client_output(&r, Wait::No)).as_deref(),
            Some("I6-client-shows-accepted-only-if-gateway-accepted")
        );
        // The gateway stored no record for it (the old record of another claim is not used).
        r.records.clear();
        assert_eq!(
            name(judge_client_output(&r, Wait::No)).as_deref(),
            Some("I6-client-shows-accepted-only-if-gateway-accepted")
        );
        // The check forwarded no claim.
        let mut none = clean();
        none.client_shows_accepted = Some(true);
        none.forwarded.clear();
        none.records.clear();
        assert_eq!(
            name(judge_client_output(&none, Wait::No)).as_deref(),
            Some("I6-client-shows-accepted-only-if-gateway-accepted")
        );
    }

    #[test]
    fn accepted_in_a_path_is_not_an_acceptance() {
        assert!(!shows_accepted(
            "DENIED\n  VPN certificate /tmp/ACCEPTED/claims.jsonl (x)\nNext: fix"
        ));
        assert!(shows_accepted("ACCEPTED\nVPN certificate /tmp/a"));
        assert!(shows_accepted("\u{1b}[1mACCEPTED\u{1b}[0m"));
        assert!(shows_accepted(
            "ACCEPTED, but the response failed log verification"
        ));
    }

    #[test]
    fn an_answer_status_the_client_does_not_read_is_found() {
        let mut r = clean();
        r.status = "accepted_with_warnings".into();
        assert_eq!(
            name(judge_claim(&mut Oracle::default(), &r)).as_deref(),
            Some("claim-answer-is-not-a-decision")
        );
        let mut r = clean();
        r.unreadable = Some("no ca_pem".into());
        assert_eq!(
            name(judge_claim(&mut Oracle::default(), &r)).as_deref(),
            Some("claim-answer-is-readable-by-the-client")
        );
        let ok = json!({"status":"accepted","warnings":[],"ca_pem":"x","certificate_pem":null,"log_checkpoint":"c"});
        assert_eq!(client_cannot_read(&ok), None);
        for bad in [
            json!({"status":"accepted_with_warnings","warnings":[],"ca_pem":"x"}),
            json!({"status":"accepted","ca_pem":"x"}),
            json!({"status":"accepted","warnings":[]}),
            json!({"status":"denied"}),
            json!({"status":"denied","reasons":["a"],"warnings":"b"}),
        ] {
            assert!(client_cannot_read(&bad).is_some(), "{bad}");
        }
        assert_eq!(
            client_cannot_read(&json!({"status":"denied","reasons":["a"]})),
            None
        );
    }

    #[test]
    fn a_check_whose_client_does_not_show_the_answer_is_found() {
        let mut r = clean();
        r.client_shows_accepted = Some(true);
        r.client_shows_denied = Some(false);
        assert_eq!(name(judge_claim(&mut Oracle::default(), &r)), None);
        // The gateway accepted; the client failed to read the answer and shows neither word.
        r.client_shows_accepted = Some(false);
        assert_eq!(
            name(judge_claim(&mut Oracle::default(), &r)).as_deref(),
            Some("I6-client-reads-the-answer")
        );
        assert!(shows_denied(
            "Sent 2 results:\nDENIED\n  firewall must be on"
        ));
        assert!(!shows_denied("DENIED by nobody"));
    }

    #[test]
    fn a_warning_names_the_control_as_a_whole_word() {
        let (mut o, mut r) = waiting("24h");
        r.warnings = vec![format!(
            "{CONSENT}_extra is required by a new manifest that waits for your acceptance; run `open-pact-client accept`, access ends in 24h"
        )];
        r.device.last_reasons.clone_from(&r.warnings);
        assert_eq!(
            name(judged(&mut o, &r)).as_deref(),
            Some("I2-consent-grace-warns-with-the-control-and-time-left")
        );
    }

    #[test]
    fn a_denial_without_a_readable_reason_is_found() {
        let (o, mut r) = firewall_off();
        r.http = Some(403);
        r.status = "denied".into();
        r.cert_end = None;
        r.records[0].result = Some("denied".into());
        r.records[0].access_until = None;
        r.records[0].standing = "non_compliant".into();
        r.device.last_result = Some("denied".into());
        r.device.access_until = None;
        r.device.standing = "non_compliant".into();
        r.device.deadlines.insert("firewall".into(), None);
        for reasons in [vec![], vec![String::new()], vec!["  ".to_owned()]] {
            r.reasons.clone_from(&reasons);
            r.device.last_reasons = reasons;
            assert_eq!(
                name(judged(&mut o.clone(), &r)).as_deref(),
                Some("I6-denial-has-a-readable-reason")
            );
        }
        r.reasons = vec!["firewall = off, on required, grace 1d ended".into()];
        r.device.last_reasons.clone_from(&r.reasons);
        assert_eq!(name(judge_device_row(&r, &r.records[0], Wait::No)), None);
    }

    #[test]
    fn a_list_row_or_a_detail_that_is_not_the_claim_is_found() {
        type Change = fn(&mut Rec);
        let changes: [Change; 6] = [
            |rec| rec.listed.at += 1,
            |rec| rec.listed.manifest_hash = "sha256:other".into(),
            |rec| rec.listed.result = Some("denied".into()),
            |rec| rec.listed.access_until = None,
            |rec| rec.listed.standing = "non_compliant".into(),
            |rec| rec.listed.id += 1,
        ];
        for change in changes {
            let mut r = clean();
            change(&mut r.records[0]);
            assert_eq!(
                name(judge_claim(&mut Oracle::default(), &r)).as_deref(),
                Some("claims-list-row-is-the-record")
            );
        }
        let mut r = clean();
        r.records[0].id = 2;
        r.records[0].listed.id = 2;
        assert_eq!(
            name(judge_claim(&mut Oracle::default(), &r)).as_deref(),
            Some("claim-record-is-another-claim")
        );
    }

    #[test]
    fn a_detail_with_another_requirement_or_value_type_is_found() {
        let mut r = clean();
        r.records[0].controls[0].required = Some("off".into());
        assert_eq!(
            name(judge_claim(&mut Oracle::default(), &r)).as_deref(),
            Some("I2-record-requirement-of-control")
        );
        let mut r = clean();
        r.records[0].controls[0].number = true;
        assert_eq!(
            name(judge_claim(&mut Oracle::default(), &r)).as_deref(),
            Some("claim-record-value-type")
        );
    }

    #[test]
    fn a_row_without_a_manifest_holds_no_times_and_a_future_claim_keeps_its_statuses() {
        let mut o = oracle_after_change();
        let mut r = clean();
        for c in &mut r.records[0].controls {
            c.required = None;
            c.status = "unknown".into();
        }
        r.warnings = vec![format!(
            "{CONSENT} is required by a new manifest that waits for your acceptance; run `open-pact-client accept`, access ends in 24h"
        )];
        r.records[0].standing = "in_grace".into();
        r.device.last_reasons.clone_from(&r.warnings);
        r.device.last_result = Some("accepted_with_warnings".into());
        r.device.standing = "in_grace".into();
        r.device.failing = vec![(CONSENT.into(), 100)];
        r.device.deadlines = BTreeMap::from([(CONSENT.into(), Some(100 + EXTRA_GRACE))]);
        assert_eq!(name(judged(&mut o.clone(), &r)), None);
        r.records[0].controls[0].first_failed_at = Some(100);
        r.records[0].controls[0].deadline = Some(100 + 2 * DAY);
        assert_eq!(
            name(judged(&mut o, &r)).as_deref(),
            Some("I3-record-without-manifest-has-no-times")
        );
        // A future claim is denied, and the record still says fail for a failing value.
        let mut r = clean();
        r.future = true;
        r.results = results("off", "yes");
        r.forwarded[0].results = r.results.clone();
        r.http = Some(403);
        r.status = "denied".into();
        r.reasons = vec!["claim time is more than 5 minutes in the future".into()];
        r.cert_end = None;
        r.records[0].result = Some("denied".into());
        r.records[0].access_until = None;
        r.records[0].standing = "non_compliant".into();
        r.records[0].controls[0] = control("firewall", "off", Some(100));
        r.device.last_result = Some("denied".into());
        r.device.access_until = None;
        r.device.standing = "non_compliant".into();
        r.device.last_reasons.clone_from(&r.reasons);
        r.device.failing = vec![("firewall".into(), 100)];
        // The gateway holds a start for the control and the model holds no failure for it.
        assert_eq!(
            name(judged(&mut Oracle::default(), &r)).as_deref(),
            Some("I5-future-claim-record-shows-the-held-start")
        );
        // The record shows a start the gateway does not hold, or another one.
        r.device.failing = vec![];
        assert_eq!(
            name(judged(&mut Oracle::default(), &r)).as_deref(),
            Some("I5-future-claim-record-shows-the-held-start")
        );
        r.device.failing = vec![("firewall".into(), 100)];
        r.records[0].controls[0].first_failed_at = Some(500);
        assert_eq!(
            name(judged(&mut Oracle::default(), &r)).as_deref(),
            Some("I5-future-claim-record-shows-the-held-start")
        );
        // The model holds the start too: the same start, and the deadline of the grace of the value.
        let held = || {
            let mut o = Oracle::default();
            o.failing.insert(
                "firewall".into(),
                Fail {
                    since: 100,
                    known: true,
                    cause: Cause::Value,
                },
            );
            o
        };
        r.device.failing = vec![("firewall".into(), 100)];
        r.records[0].controls[0].first_failed_at = Some(100);
        r.records[0].controls[0].deadline = Some(100 + FIREWALL_GRACE);
        assert_eq!(name(judged(&mut held(), &r)), None);
        for deadline in [None, Some(100 + 5), Some(100 + 2 * DAY)] {
            r.records[0].controls[0].deadline = deadline;
            assert_eq!(
                name(judged(&mut held(), &r)).as_deref(),
                Some("I5-future-claim-record-shows-the-held-start"),
                "{deadline:?}"
            );
        }
        r.records[0].controls[0].deadline = Some(100 + FIREWALL_GRACE);
        r.records[0].controls[0].first_failed_at = Some(101);
        assert_eq!(
            name(judged(&mut held(), &r)).as_deref(),
            Some("I5-future-claim-record-shows-the-held-start")
        );
        r.records[0].controls[0].first_failed_at = Some(100);
        r.records[0].controls[0].status = "pass".into();
        assert_eq!(
            name(judged(&mut Oracle::default(), &r)).as_deref(),
            Some("I2-record-status-of-control")
        );
    }

    #[test]
    fn a_denial_with_null_warnings_is_not_readable_by_the_client() {
        let denied = |warnings: Value| {
            let mut answer = json!({ "status": "denied", "reasons": ["firewall must be on"] });
            if !warnings.is_null() {
                answer["warnings"] = warnings;
            }
            client_cannot_read(&answer)
        };
        assert!(denied(Value::Null).is_none());
        assert!(denied(json!(["a"])).is_none());
        let null = json!({ "status": "denied", "reasons": ["x"], "warnings": null });
        assert!(client_cannot_read(&null).is_some());
    }

    #[test]
    fn a_field_that_is_missing_null_or_of_another_type_is_a_finding() {
        let row = json!({ "at": "2026-01-01T00:00:00Z", "bad": "invalid", "n": 1, "none": null });
        assert!(time_of(&row, "at", "t").is_ok());
        for key in ["bad", "n", "none", "absent"] {
            assert!(time_of(&row, key, "t").is_err(), "{key}");
        }
        assert_eq!(opt_time_of(&row, "none", "t"), Ok(None));
        for key in ["bad", "n", "absent"] {
            assert!(opt_time_of(&row, key, "t").is_err(), "{key}");
        }
        assert!(text_of(&row, "none", "t").is_err());
        assert!(opt_text_of(&row, "n", "t").is_err());
        assert!(texts_of(&json!({ "a": null }), "a", "t").is_err());
        assert!(texts_of(&json!({ "a": [1] }), "a", "t").is_err());
    }

    #[test]
    fn a_row_of_a_claim_that_waits_for_the_owner_is_not_evaluated() {
        let mut o = oracle_after_change();
        let (_, mut r) = waiting("24h");
        assert_eq!(name(judged(&mut o.clone(), &r)), None);
        // One row pretends an evaluation of a manifest the gateway does not know.
        r.records[0].controls[0].required = Some("on".into());
        r.records[0].controls[0].status = "pass".into();
        assert_eq!(
            name(judged(&mut o, &r)).as_deref(),
            Some("I2-record-requirement-of-control")
        );
    }

    #[test]
    fn a_failing_row_the_model_does_not_hold_is_found() {
        let mut r = clean();
        r.device.failing = vec![(CONSENT.into(), 100)];
        assert_eq!(
            name(judged(&mut Oracle::default(), &r)).as_deref(),
            Some("I3-passing-value-clears")
        );
    }

    #[test]
    fn a_failing_list_holds_each_manifest_control_once() {
        let (mut o, mut r) = firewall_off();
        r.device.failing.push(("firewall".into(), 100));
        assert_eq!(
            name(judged(&mut o, &r)).as_deref(),
            Some("I3-failing-list-has-one-row-per-manifest-control")
        );
        let (mut o, mut r) = firewall_off();
        r.device.failing.push(("invented_control".into(), 100));
        assert_eq!(
            name(judged(&mut o, &r)).as_deref(),
            Some("I3-failing-list-has-one-row-per-manifest-control")
        );
    }

    #[test]
    fn the_accept_leaves_the_standing_of_the_last_decision() {
        let mut r = accept_reply(NEW, NEW);
        r.device_before.as_mut().unwrap().standing = "in_grace".into();
        r.device.standing = "compliant".into();
        assert_eq!(
            name(judge_accept(&mut oracle_after_change(), &r)).as_deref(),
            Some("I4-accept-keeps-state-and-last-decision")
        );
    }

    #[test]
    fn the_proxy_cuts_messages_that_arrive_in_pieces() {
        let mut framer = Framer::default();
        let request = b"POST /v1/claim HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello";
        assert!(framer.feed(&request[..30]).is_empty());
        assert!(framer.feed(&request[30..request.len() - 2]).is_empty());
        let frames = framer.feed(&request[request.len() - 2..]);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].start, "POST /v1/claim HTTP/1.1");
        assert_eq!(frames[0].body, b"hello");
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\nHTTP/1.1 403 Forbidden\r\nContent-Length: 1\r\n\r\nx";
        let frames = framer.feed(chunked);
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].body, b"abcde");
        assert_eq!(frames[1].body, b"x");
    }

    fn answered(method: &str, path: &str, status: u16, body: &str) -> Exchange {
        Exchange {
            method: method.into(),
            path: path.into(),
            request: Vec::new(),
            status: Some(status),
            response: Some(body.as_bytes().to_vec()),
        }
    }

    #[test]
    fn every_answer_the_client_reads_is_read_whole() {
        let key = serde_json::to_value(PublicKey::from(
            &SigningKey::from_bytes((&[7u8; 32]).into()).expect("signing key"),
        ))
        .expect("key");
        let manifest = json!({"toml": "x", "company": {"key": key}}).to_string();
        let none = |_: &Exchange| false;
        let one = |e: Exchange| strict_answers(&[e], none);
        assert!(one(answered("POST", "/v1/nonce", 200, r#"{"nonce":"n"}"#)).is_ok());
        assert!(one(answered("GET", "/v1/manifest", 200, &manifest)).is_ok());
        assert!(one(answered("GET", "/v1/log/key", 200, "-----text-----")).is_ok());
        assert!(one(answered("POST", "/v1/enroll", 409, "gone")).is_ok());
        for (method, path, status, body) in [
            ("POST", "/v1/nonce", 200, r#"{"nonce":"n","nonce":"n"}"#),
            ("POST", "/v1/nonce", 200, r#"{"nonce":null}"#),
            ("POST", "/v1/nonce", 200, r#"{"nonce":5}"#),
            ("POST", "/v1/nonce", 200, "nonce"),
            (
                "POST",
                "/v1/device/accept",
                200,
                r#"{"state":"a","state":"a"}"#,
            ),
            ("GET", "/v1/manifest", 200, r#"{"toml":"x","toml":"x"}"#),
            ("GET", "/v1/manifest", 200, r#"{"toml":null,"company":{}}"#),
            (
                "GET",
                "/v1/manifest",
                200,
                r#"{"toml":"x","company":{"key":5}}"#,
            ),
            ("POST", "/v1/enroll", 400, r#"{"a":1,"a":2}"#),
            (
                "GET",
                "/v1/log/checkpoint?x=1",
                200,
                r#"{"a":[{"b":1,"b":2}]}"#,
            ),
        ] {
            assert!(
                one(answered(method, path, status, body)).is_err(),
                "{method} {path} {body}"
            );
        }
        // The answer of the claim has its own finding.
        let claim = answered("POST", "/v1/claim", 200, r#"{"status":"a","status":"a"}"#);
        assert!(strict_answers(&[claim], |e| e.path == "/v1/claim").is_ok());
    }

    #[test]
    fn the_manifest_answer_needs_its_fields_at_start_too() {
        let key = serde_json::to_value(PublicKey::from(
            &SigningKey::from_bytes((&[7u8; 32]).into()).expect("signing key"),
        ))
        .expect("key");
        assert!(manifest_fields(&json!({"toml": "x", "company": {"key": key}})).is_ok());
        for bad in [
            json!({"toml": null, "company": {"key": key}}),
            json!({"toml": 5, "company": {"key": key}}),
            json!({"company": {"key": key}}),
            json!({"toml": "x", "company": {"key": 5}}),
            json!({"toml": "x", "company": {"key": null}}),
            json!({"toml": "x", "company": {}}),
            json!({"toml": "x"}),
        ] {
            assert!(manifest_fields(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_repeated_key_is_read_before_a_number_out_of_range() {
        let ok = r#"{"status":"accepted","warnings":[]}"#;
        assert!(matches!(read_claim_body(ok), Some((_, None))));
        let both = r#"{"status":"accepted","_p":1,"_p":2,"_l":1e400}"#;
        let (_, repeats) = read_claim_body(both).expect("a repeat is not 'not JSON'");
        assert!(repeats.is_some_and(|r| r.contains("duplicate field")));
        assert!(read_claim_body("<html>").is_none());
        assert!(read_claim_body(r#"{"status":"accepted","_l":1e400}"#).is_none());
    }

    #[test]
    fn a_check_that_sends_no_claim_is_found() {
        let mut r = Reply {
            exit: Some(1),
            note: "stopped".into(),
            ..Reply::default()
        };
        assert_eq!(
            name(judge_claim(&mut Oracle::default(), &r)).as_deref(),
            Some("check-sends-a-claim")
        );
        r.exit = None;
        assert_eq!(name(judge_claim(&mut Oracle::default(), &r)), None);
        // A client output that shows ACCEPTED does not hide a check that sent no claim.
        let r = Reply {
            exit: Some(0),
            client_shows_accepted: Some(true),
            note: "stopped".into(),
            ..Reply::default()
        };
        assert_eq!(
            name(judge_claim(&mut Oracle::default(), &r)).as_deref(),
            Some("check-sends-a-claim")
        );
        let mut r = clean();
        r.repeats = Some("duplicate field `status`".into());
        r.status = String::new();
        assert_eq!(
            name(judge_claim(&mut Oracle::default(), &r)).as_deref(),
            Some("claim-answer-is-readable-by-the-client")
        );
        // The client skips an unknown repeated key and prints ACCEPTED, and the answer holds
        // warnings that were not loaded: the repeat is still the finding, not an I6 one.
        let mut r = clean();
        r.repeats = Some("duplicate field `_tear_probe`".into());
        r.client_shows_accepted = Some(true);
        r.client_shows_denied = Some(false);
        r.device.last_reasons = vec!["w".into()];
        assert_eq!(
            name(judge_claim(&mut Oracle::default(), &r)).as_deref(),
            Some("claim-answer-is-readable-by-the-client")
        );
    }

    #[test]
    fn a_certificate_past_twice_the_interval_is_found() {
        // A schedule that the signed manifest lacks: the claim waits, its rows are not evaluated.
        let mut r = clean();
        for control in &mut r.records[0].controls {
            control.required = None;
            control.status = "unknown".into();
        }
        let set = |r: &mut Reply, end: i64| {
            r.cert_end = Some(end);
            r.records[0].access_until = Some(end);
            r.device.access_until = Some(end);
        };
        let oracle = || Oracle {
            interval: Some(1800),
            ..Oracle::default()
        };
        set(&mut r, 100 + CLAIM_MAX_AGE);
        assert_eq!(
            name(judged(&mut oracle(), &r)).as_deref(),
            Some("I1-certificate-ends-within-twice-the-interval")
        );
        set(&mut r, 100 + 3_600);
        assert_eq!(name(judged(&mut oracle(), &r)), None);
        // Shorter than the limit alone gives, with no grace to explain it.
        set(&mut r, 100 + 3_599);
        assert_eq!(
            name(judged(&mut oracle(), &r)).as_deref(),
            Some("I1-certificate-ends-exactly-at-the-interval-limit")
        );
    }

    #[test]
    fn a_client_that_got_no_answer_shows_no_acceptance_and_keeps_no_certificate() {
        let mut r = clean();
        r.dropped = true;
        r.client_shows_accepted = Some(false);
        r.client_shows_denied = Some(false);
        r.cert_changed = Some(false);
        assert_eq!(name(judged(&mut Oracle::default(), &r)), None);
        r.client_shows_accepted = Some(true);
        assert_eq!(
            name(judged(&mut Oracle::default(), &r)).as_deref(),
            Some("I6-client-shows-accepted-only-if-it-got-the-answer")
        );
        r.client_shows_accepted = Some(false);
        r.cert_changed = Some(true);
        assert_eq!(
            name(judged(&mut Oracle::default(), &r)).as_deref(),
            Some("I6-no-certificate-without-the-answer")
        );
    }

    #[test]
    fn a_late_answer_changes_neither_the_device_row_nor_what_the_client_shows() {
        let held = Pending {
            record: 1,
            allowed: true,
            access_until: Some(500),
            serial: Some("a".into()),
            superseded: false,
        };
        let device = Device {
            last_result: Some("accepted".into()),
            last_claim_at: Some(100),
            access_until: Some(500),
            ..Device::default()
        };
        let oracle = || Oracle {
            held: Some(held.clone()),
            last: Some(Decision::of(&device)),
            ..Oracle::default()
        };
        let release = || Reply {
            client_shows_accepted: Some(true),
            client_shows_denied: Some(false),
            cert_changed: Some(true),
            stored_cert_end: Some(500),
            stored_serial: Some("a".into()),
            device: device.clone(),
            ..Reply::default()
        };
        assert_eq!(name(judge_release(&mut oracle(), &release())), None);
        let mut r = release();
        r.device.last_result = Some("denied".into());
        assert_eq!(
            name(judge_release(&mut oracle(), &r)).as_deref(),
            Some("I6-late-answer-leaves-the-device-row")
        );
        let mut r = release();
        r.client_shows_accepted = Some(false);
        r.client_shows_denied = Some(true);
        assert_eq!(
            name(judge_release(&mut oracle(), &r)).as_deref(),
            Some("I6-late-answer-client-shows-its-own-answer")
        );
        let mut r = release();
        r.stored_cert_end = Some(499);
        assert_eq!(
            name(judge_release(&mut oracle(), &r)).as_deref(),
            Some("I6-late-answer-client-stores-the-certificate-of-its-answer")
        );
        // A release with nothing held in the model is a no-op only when the host says so.
        let mut none = Oracle::default();
        assert!(judge_release(&mut none, &release()).is_err());
        let noop = Reply {
            note: "nothing held".into(),
            ..Reply::default()
        };
        assert!(judge_release(&mut none, &noop).is_ok());
    }

    #[test]
    fn a_fault_that_did_not_fire_fails_the_run() {
        // A plain check where the proxy applied nothing.
        let plain = clean();
        assert_eq!(
            name(judge_fault_fired(Fault::Drop, &plain)),
            Some("fault-did-not-fire".to_owned())
        );
        // The client ended with an exit code: it held no answer.
        let mut ended = clean();
        ended.exit = Some(0);
        assert_eq!(
            name(judge_fault_fired(Fault::Hold, &ended)),
            Some("fault-did-not-fire".to_owned())
        );
        let mut dropped = clean();
        dropped.dropped = true;
        assert_eq!(name(judge_fault_fired(Fault::Drop, &dropped)), None);
        let mut held = clean();
        held.exit = None;
        assert_eq!(name(judge_fault_fired(Fault::Hold, &held)), None);
    }

    #[test]
    fn a_certificate_with_the_same_end_but_another_identity_is_caught() {
        let mut r = clean();
        r.client_shows_accepted = Some(true);
        r.client_shows_denied = Some(false);
        r.cert_changed = Some(false);
        r.stored_serial = Some("old".into());
        assert_eq!(
            name(judged(&mut Oracle::default(), &r)).as_deref(),
            Some("I6-client-stores-the-certificate-of-its-answer")
        );
        // A late answer: the held certificate has serial "a", the client keeps "b".
        let held = Pending {
            record: 1,
            allowed: true,
            access_until: Some(500),
            serial: Some("a".into()),
            superseded: false,
        };
        let device = Device {
            last_result: Some("accepted".into()),
            access_until: Some(500),
            ..Device::default()
        };
        let mut oracle = Oracle {
            held: Some(held),
            last: Some(Decision::of(&device)),
            ..Oracle::default()
        };
        let release = Reply {
            client_shows_accepted: Some(true),
            client_shows_denied: Some(false),
            cert_changed: Some(true),
            stored_cert_end: Some(500),
            stored_serial: Some("b".into()),
            device,
            ..Reply::default()
        };
        assert_eq!(
            name(judge_release(&mut oracle, &release)).as_deref(),
            Some("I6-late-answer-client-stores-the-certificate-of-its-answer")
        );
    }

    #[test]
    fn a_client_that_shows_or_keeps_something_before_its_answer_is_caught() {
        let mut r = Reply {
            output_before_release: Some(false),
            cert_before_release: Some(false),
            ..Reply::default()
        };
        assert_eq!(name(judge_before_the_answer(&r)), None);
        r.output_before_release = Some(true);
        assert_eq!(
            name(judge_before_the_answer(&r)).as_deref(),
            Some("I6-client-is-silent-before-the-answer")
        );
        r.output_before_release = Some(false);
        r.cert_before_release = Some(true);
        assert_eq!(
            name(judge_before_the_answer(&r)).as_deref(),
            Some("I6-no-certificate-before-the-answer")
        );
    }

    /// The release judges what the client showed or kept before it, even when the answer it then
    /// delivers is the right one.
    #[test]
    fn a_release_fails_when_the_client_showed_or_kept_something_before_it() {
        let device = Device {
            last_result: Some("accepted".into()),
            last_claim_at: Some(100),
            access_until: Some(500),
            ..Device::default()
        };
        let oracle = || Oracle {
            held: Some(Pending {
                record: 1,
                allowed: true,
                access_until: Some(500),
                serial: Some("a".into()),
                superseded: false,
            }),
            last: Some(Decision::of(&device)),
            ..Oracle::default()
        };
        let release = || Reply {
            client_shows_accepted: Some(true),
            client_shows_denied: Some(false),
            cert_changed: Some(true),
            stored_cert_end: Some(500),
            stored_serial: Some("a".into()),
            output_before_release: Some(false),
            cert_before_release: Some(false),
            device: device.clone(),
            ..Reply::default()
        };
        assert_eq!(name(judge_release(&mut oracle(), &release())), None);
        let mut early = release();
        early.output_before_release = Some(true);
        assert_eq!(
            name(judge_release(&mut oracle(), &early)).as_deref(),
            Some("I6-client-is-silent-before-the-answer")
        );
        let mut early = release();
        early.cert_before_release = Some(true);
        assert_eq!(
            name(judge_release(&mut oracle(), &early)).as_deref(),
            Some("I6-no-certificate-before-the-answer")
        );
    }

    /// A held client is read through pipes that never block: the pipes hold nothing while the client
    /// is silent, and everything it wrote once it has ended. Nothing here waits for a clock.
    #[test]
    fn a_held_client_is_read_through_non_blocking_pipes() {
        let child = Command::new("cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut held = Held::new(child, CertFile::Missing).unwrap();
        // cat prints nothing until it reads something: the host sees no output and does not block.
        assert_eq!(held.before_the_answer(&CertFile::Missing), (false, false));
        assert_eq!(held.text(), "");
        let mut stdin = held.child.stdin.take().unwrap();
        // A warning line is output but not an answer line.
        stdin.write_all(b"WARNING\n").unwrap();
        stdin.flush().unwrap();
        while held.out.is_empty() {
            held.drain();
            std::thread::yield_now();
        }
        assert_eq!(held.before_the_answer(&CertFile::Missing), (false, false));
        stdin.write_all(b"ACCEPTED\n").unwrap();
        drop(stdin);
        held.child.wait().unwrap();
        held.drain();
        assert_eq!(held.text(), "WARNING\nACCEPTED\n");
        // An answer line is early output, and a certificate file that is not the one before is a
        // change.
        let other = CertFile::Unreadable(io::ErrorKind::PermissionDenied);
        assert_eq!(held.before_the_answer(&other), (true, true));
    }

    #[test]
    fn a_held_client_that_wrote_an_answer_line_to_its_error_pipe_is_early() {
        let child = Command::new("sh")
            .args(["-c", "echo DENIED >&2"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut held = Held::new(child, CertFile::Missing).unwrap();
        held.child.wait().unwrap();
        assert_eq!(held.before_the_answer(&CertFile::Missing), (true, false));
    }

    /// The output and the error are judged apart. The three cases: an answer line on the error
    /// pipe after output with no newline is an answer; ACCE on the output and PTED on the error
    /// are two pieces and no answer; an answer on the last line of the error pipe, with no newline,
    /// is an answer.
    #[test]
    fn a_held_client_judges_each_stream_on_its_own_lines() {
        let cases = [
            ("printf diagnostic; printf 'ACCEPTED\\n' >&2", (true, false)),
            ("printf ACCE; printf 'PTED\\n' >&2", (false, false)),
            ("printf diagnostic; printf DENIED >&2", (true, false)),
        ];
        for (script, expected) in cases {
            let child = Command::new("sh")
                .args(["-c", script])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let mut held = Held::new(child, CertFile::Missing).unwrap();
            held.child.wait().unwrap();
            assert_eq!(
                held.before_the_answer(&CertFile::Missing),
                expected,
                "{script}"
            );
        }
    }

    /// The certificate file is compared as it is: a missing file, a file that is no text and a file
    /// that was replaced by another with the same bytes are three different states.
    #[test]
    fn a_certificate_file_state_tells_missing_unreadable_and_replaced_apart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vpn-cert.pem");
        assert_eq!(CertFile::read(&path), CertFile::Missing);
        std::fs::write(&path, [0xffu8]).unwrap();
        let invalid = CertFile::read(&path);
        assert_ne!(invalid, CertFile::Missing);
        assert_eq!(invalid.text(), None);
        assert_eq!(CertFile::read(&path), invalid);
        // The same bytes in another file (another inode) are a change.
        let replacement = dir.path().join("next.pem");
        std::fs::write(&replacement, [0xffu8]).unwrap();
        std::fs::rename(&replacement, &path).unwrap();
        assert_ne!(CertFile::read(&path), invalid);
        // Other bytes are a change too.
        std::fs::write(&path, b"-----BEGIN CERTIFICATE-----\n").unwrap();
        assert_ne!(CertFile::read(&path), invalid);
    }

    #[test]
    fn after_a_newer_decision_only_the_device_row_of_a_late_answer_is_judged() {
        let mut oracle = Oracle {
            held: Some(Pending {
                record: 1,
                allowed: false,
                access_until: None,
                serial: None,
                superseded: false,
            }),
            ..Oracle::default()
        };
        // A newer claim that the oracle judges to the end (a real reply, sent) while the answer is
        // held: it marks the held answer as older than the last decision.
        let newer = clean();
        assert_eq!(name(judged(&mut oracle, &newer)), None);
        assert!(oracle.held.as_ref().is_some_and(|p| p.superseded));
        // The held answer was a denial, and the client shows ACCEPTED and keeps a certificate: not
        // judged for an older answer. The device row is.
        let release = Reply {
            client_shows_accepted: Some(true),
            client_shows_denied: Some(false),
            device: newer.device.clone(),
            ..Reply::default()
        };
        assert_eq!(name(judge_release(&mut oracle.clone(), &release)), None);
        // The same release against a held answer that no newer claim superseded is judged.
        let mut fresh = oracle.clone();
        if let Some(p) = fresh.held.as_mut() {
            p.superseded = false;
        }
        assert_eq!(
            name(judge_release(&mut fresh, &release)).as_deref(),
            Some("I6-late-answer-client-shows-its-own-answer")
        );
        let mut overwritten = release;
        overwritten.device.last_result = Some("denied".into());
        assert_eq!(
            name(judge_release(&mut oracle, &overwritten)).as_deref(),
            Some("I6-late-answer-leaves-the-device-row")
        );
    }

    /// `Sys::accept` refuses once the enforced manifest has a [schedule], before any client starts:
    /// the stub client only writes its arguments, so a run of it would leave a file. The test needs
    /// no PostgreSQL and no gateway.
    #[test]
    fn accept_after_a_schedule_is_refused_before_a_client_starts() {
        use std::os::unix::fs::PermissionsExt;
        let tools = tempfile::tempdir().unwrap();
        let ran = tools.path().join("ran");
        let stub = tools.path().join("client");
        std::fs::write(
            &stub,
            format!("#!/bin/sh\necho \"$@\" >> '{}'\n", ran.display()),
        )
        .unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut sys = Sys::bare(
            None,
            String::new(),
            PathBuf::from("/nonexistent/gateway"),
            stub,
        )
        .unwrap();
        sys.scheduled = true;
        let err = sys.accept().expect_err("accept must be refused");
        assert!(err.contains("[schedule]"), "{err}");
        assert!(!ran.exists(), "the client ran");
        // Without the schedule the refusal does not apply: accept goes on and fails on the missing
        // files of the client (no join happened in this host).
        sys.scheduled = false;
        let err = sys.accept().expect_err("no join happened");
        assert!(!err.contains("[schedule]"), "{err}");
    }

    /// One claim through the real proxy to a fake gateway, with `fault` armed: what the client got
    /// back and how many cuts the proxy counted.
    fn through_the_proxy(fault: Fault) -> (Vec<u8>, usize, Result<(), String>) {
        let gateway = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = gateway.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut s, _) = gateway.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}")
                .unwrap();
            let _ = s.read(&mut buf);
        });
        let front = TcpListener::bind("127.0.0.1:0").unwrap();
        let front_port = front.local_addr().unwrap().port();
        let proxy = Proxy::start(front, port).unwrap();
        proxy.seen.arm(fault);
        let mut client = TcpStream::connect(("127.0.0.1", front_port)).unwrap();
        client
            .write_all(b"POST /v1/claim HTTP/1.1\r\ncontent-length: 2\r\n\r\n{}")
            .unwrap();
        let mut got = Vec::new();
        let _ = client.set_read_timeout(Some(Duration::from_secs(10)));
        // Read to the end of the connection: the proxy counts a cut before it closes. The result
        // says how the read ended: Ok at the end of the stream, Err on the timeout.
        let ended = client
            .read_to_end(&mut got)
            .map(|_| ())
            .map_err(|e| e.to_string());
        let dropped = proxy.seen.dropped.load(Ordering::SeqCst);
        drop(client);
        drop(proxy);
        server.join().unwrap();
        (got, dropped, ended)
    }

    #[test]
    fn the_proxy_counts_a_drop_only_when_it_wrote_nothing_of_the_answer() {
        let (got, dropped, ended) = through_the_proxy(Fault::Drop);
        // The cut ends the connection for the client: a timeout would hide a connection that the
        // proxy left open.
        assert_eq!(ended, Ok(()), "the cut must end the connection");
        assert!(got.is_empty(), "the client got {got:?}");
        assert_eq!(dropped, 1);
        // No fault: the answer is delivered and nothing is counted.
        let (got, dropped, _) = through_the_proxy(Fault::Off);
        assert!(got.starts_with(b"HTTP/1.1 200"), "the client got {got:?}");
        assert_eq!(dropped, 0);
    }
}
