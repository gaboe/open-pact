//! Smoke test of a running gateway: the whole enrolment flow through the real client, then the
//! attacks the gateway, the witness and the client must refuse. The helpers are shared with demo.
#![cfg_attr(
    dylint_lib = "gmac_lints",
    allow(large_file, reason = "split pending; tracked by the 800-line cap")
)]

use crate::{proc, repo};
use anyhow::{Context, Result, bail, ensure};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(clap::Args)]
pub struct Args {
    /// Gateway URL, such as http://localhost:8080
    pub gateway_url: String,
}

/// The claim results that pass every control of the fixture manifest.
pub(crate) const PASSING: &[&str] = &[
    "disk_encryption=full",
    "firewall=on",
    "screen_lock=le_5min",
    "os_supported=yes",
    "os_patch_age_days=14",
    "antimalware_active=yes",
    "preboot_auth=user_secret",
    "os_auto_updates=on",
    "antimalware_realtime=on",
    "antimalware_signature_age_days=0",
    "process_audit=n/a",
    "remote_wipe=n/a",
    "powershell_logging=n/a",
    "log_cleared=n/a",
    "password_min_length=12",
];

/// A scratch folder that goes away with this value.
pub(crate) struct Scratch(PathBuf);

impl Scratch {
    pub fn new() -> Result<Self> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let path = std::env::temp_dir().join(format!("pact-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A child process that is killed when this value goes away.
pub(crate) struct Killed(pub Child);

impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A program with leading arguments, such as the client with its --home.
pub(crate) struct Tool {
    program: String,
    lead: Vec<String>,
}

impl Tool {
    fn new(program: impl Into<String>, lead: &[&str]) -> Self {
        Self {
            program: program.into(),
            lead: lead.iter().map(ToString::to_string).collect(),
        }
    }

    fn command(&self, extra: &[&str]) -> Command {
        let mut command = Command::new(&self.program);
        command.args(&self.lead).args(extra);
        command
    }

    /// Stdout, trailing newlines cut like $(...); stderr stays on the terminal. Fails on a non-zero exit.
    pub fn capture(&self, extra: &[&str]) -> Result<String> {
        let out = self
            .command(extra)
            .stderr(Stdio::inherit())
            .output()
            .with_context(|| format!("start {}", self.program))?;
        ensure!(
            out.status.success(),
            "{} {} failed with {}",
            self.program,
            extra.join(" "),
            out.status
        );
        Ok(trim_newlines(&String::from_utf8_lossy(&out.stdout)))
    }

    /// Like capture, but the invitation text must not carry the stderr of the program.
    pub fn quiet(&self, extra: &[&str]) -> Result<String> {
        let mut command = self.command(extra);
        let out = command.stderr(Stdio::null()).output()?;
        ensure!(
            out.status.success(),
            "{} {} failed",
            self.program,
            extra.join(" ")
        );
        Ok(trim_newlines(&String::from_utf8_lossy(&out.stdout)))
    }

    /// Stdout and stderr together, and the exit code.
    pub fn merged(&self, extra: &[&str]) -> Result<(i32, String)> {
        let file = tempfile_path()?;
        let out = File::create(&file)?;
        let status = self
            .command(extra)
            .stdout(out.try_clone()?)
            .stderr(out)
            .status()
            .with_context(|| format!("start {}", self.program))?;
        let text = fs::read_to_string(&file).unwrap_or_default();
        let _ = fs::remove_file(&file);
        Ok((status.code().unwrap_or(-1), text))
    }

    /// Stdout dropped; the exit code and the stderr text.
    pub fn stderr_of(&self, extra: &[&str]) -> Result<(i32, String)> {
        let out = self.command(extra).stdout(Stdio::null()).output()?;
        Ok((
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ))
    }

    /// Stdout dropped, stderr on the terminal; returns the exit code.
    pub fn mute(&self, extra: &[&str]) -> Result<i32> {
        let status = self.command(extra).stdout(Stdio::null()).status()?;
        Ok(status.code().unwrap_or(-1))
    }

    /// Runs with the terminal; returns the exit code.
    pub fn inherit(&self, extra: &[&str]) -> Result<i32> {
        Ok(self.command(extra).status()?.code().unwrap_or(-1))
    }
}

fn tempfile_path() -> Result<PathBuf> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    Ok(std::env::temp_dir().join(format!("pact-out-{}-{nanos}", std::process::id())))
}

pub(crate) fn trim_newlines(text: &str) -> String {
    text.trim_end_matches('\n').to_string()
}

/// grep with the pattern kinds the scripts used; true when a line matches.
pub(crate) fn grep(text: &str, flags: &[&str], pattern: &str) -> bool {
    let mut child = Command::new("grep")
        .arg("-q")
        .args(flags)
        .arg("-e")
        .arg(pattern)
        .stdin(Stdio::piped())
        .spawn()
        .expect("start grep");
    let _ = child
        .stdin
        .take()
        .expect("stdin")
        .write_all(text.as_bytes());
    child.wait().map(|s| s.success()).unwrap_or(false)
}

/// The first part of the text that "grep -o PATTERN.*" prints.
fn grep_first(text: &str, pattern: &str) -> String {
    let out = Command::new("grep")
        .args(["-o", "-e"])
        .arg(pattern)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            child.stdin.take().unwrap().write_all(text.as_bytes())?;
            child.wait_with_output()
        });
    out.map(|o| {
        String::from_utf8_lossy(&o.stdout)
            .lines()
            .next()
            .unwrap_or("")
            .to_string()
    })
    .unwrap_or_default()
}

pub(crate) fn must_grep(text: &str, pattern: &str) -> Result<()> {
    ensure!(
        grep(text, &[], pattern),
        "no line matches {pattern:?} in:\n{text}"
    );
    Ok(())
}

pub(crate) fn read_trim(path: &Path) -> Result<String> {
    Ok(trim_newlines(&fs::read_to_string(path)?))
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Base64url without padding.
pub(crate) fn base64url_encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().fold(0u32, |n, b| (n << 8) | u32::from(*b)) << (8 * (3 - chunk.len()));
        for i in 0..=chunk.len() {
            out.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

/// Base64 or base64url, with or without padding.
pub(crate) fn base64_decode(text: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let (mut bits, mut count) = (0u32, 0);
    for c in text.trim().trim_end_matches('=').chars() {
        let value = match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            'a'..='z' => c as u32 - 'a' as u32 + 26,
            '0'..='9' => c as u32 - '0' as u32 + 52,
            '+' | '-' => 62,
            '/' | '_' => 63,
            _ => bail!("not base64: {c:?}"),
        };
        bits = (bits << 6) | value;
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    Ok(out)
}

/// Rewrites one field of an invitation. "flip" changes the last character of the current value.
fn tamper(invitation: &str, field: &str, value: &str) -> Result<String> {
    let body = invitation.strip_prefix("opi1:").unwrap_or(invitation);
    let mut json: serde_json::Value = serde_json::from_slice(&base64_decode(body)?)?;
    let new = if value == "flip" {
        let old = json[field].as_str().context("field is not text")?;
        let (head, last) = old.split_at(old.len() - 1);
        format!("{head}{}", if last != "0" { "0" } else { "1" })
    } else {
        value.to_string()
    };
    json[field] = serde_json::Value::String(new);
    Ok(format!(
        "opi1:{}",
        base64url_encode(json.to_string().as_bytes())
    ))
}

/// Edits one JSON file in place.
pub(crate) fn edit_json(path: &Path, change: impl FnOnce(&mut serde_json::Value)) -> Result<()> {
    let mut json: serde_json::Value = serde_json::from_slice(&fs::read(path)?)?;
    change(&mut json);
    fs::write(path, serde_json::to_vec(&json)?)?;
    Ok(())
}

/// Replaces line number n (1 based) of a file, like sed -i 'Ns/.*/TEXT/'.
pub(crate) fn replace_line(path: &Path, n: usize, text: &str) -> Result<()> {
    let old = fs::read_to_string(path)?;
    let mut lines: Vec<String> = old.split_inclusive('\n').map(String::from).collect();
    let line = lines.get_mut(n - 1).context("the file has too few lines")?;
    *line = format!("{text}{}", if line.ends_with('\n') { "\n" } else { "" });
    fs::write(path, lines.concat())?;
    Ok(())
}

pub(crate) fn curl_ok(url: &str) -> bool {
    Command::new("curl")
        .args(["-fsS", url])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

pub(crate) fn curl_text(url: &str) -> Result<String> {
    proc::output("curl", &["-fsS", url])
}

/// Waits up to a minute for a service that docker compose up -d has just started.
fn ready(url: &str) -> Result<()> {
    let health = format!("{url}/healthz");
    for _ in 0..60 {
        if curl_text(&health).is_ok_and(|t| t.lines().any(|l| l == "ok")) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    ensure!(
        curl_text(&health)?.lines().any(|l| l == "ok"),
        "{health} does not answer ok"
    );
    Ok(())
}

/// What the smoke test and the demo share: the built tools, the scratch folder and the witness.
pub(crate) struct Session {
    pub url: String,
    pub root: PathBuf,
    pub tmp: Scratch,
    pub home: PathBuf,
    pub client: Tool,
    pub dev_claim: PathBuf,
    pub attacks: PathBuf,
    pub witness: String,
    pub admin: Tool,
}

impl Session {
    /// Builds the client and the examples, then reads OPEN_PACT_WITNESS_URL and OPEN_PACT_ADMIN.
    pub fn new(gateway_url: &str, home_name: &str, wait_for_gateway: bool) -> Result<Self> {
        let url = gateway_url.trim_end_matches('/').to_string();
        let root = repo::root()?;
        let tmp = Scratch::new()?;
        let home = tmp.path(home_name);
        if wait_for_gateway {
            ready(&url)?;
            println!("healthz ok");
        }
        let manifest = root.join("Cargo.toml");
        proc::run(
            "cargo",
            &[
                "build".as_ref(),
                "-q".as_ref(),
                "--manifest-path".as_ref(),
                manifest.as_os_str(),
                "-p".as_ref(),
                "open-pact-client".as_ref(),
            ],
        )?;
        proc::run(
            "cargo",
            &[
                "build".as_ref(),
                "-q".as_ref(),
                "--manifest-path".as_ref(),
                manifest.as_os_str(),
                "-p".as_ref(),
                "open-pact-core".as_ref(),
                "--example".as_ref(),
                "dev_claim".as_ref(),
                "--example".as_ref(),
                "dev_attacks".as_ref(),
            ],
        )?;
        let debug = root.join("target/debug");
        let client_bin = debug.join("open-pact-client");
        let compose = root.join("compose.yaml");
        let compose = compose.to_string_lossy().into_owned();
        let witness = match std::env::var("OPEN_PACT_WITNESS_URL") {
            Ok(url) if !url.is_empty() => url,
            _ => format!(
                "http://{}",
                trim_newlines(&proc::output(
                    "docker",
                    &["compose", "-f", &compose, "port", "witness", "8080"]
                )?)
            ),
        };
        let admin = match std::env::var("OPEN_PACT_ADMIN") {
            Ok(text) if !text.is_empty() => {
                let mut words = text.split_whitespace();
                let program = words.next().context("OPEN_PACT_ADMIN is empty")?;
                Tool::new(program, &words.collect::<Vec<_>>())
            }
            _ => Tool::new(
                "docker",
                &[
                    "compose",
                    "-f",
                    &compose,
                    "exec",
                    "-T",
                    "gateway",
                    "open-pact-gateway",
                ],
            ),
        };
        Ok(Self {
            client: Tool::new(
                client_bin.to_string_lossy(),
                &["--home", &home.to_string_lossy()],
            ),
            dev_claim: debug.join("examples/dev_claim"),
            attacks: debug.join("examples/dev_attacks"),
            witness: witness.trim_end_matches('/').to_string(),
            admin,
            url,
            root,
            tmp,
            home,
        })
    }

    fn attacks_output(&self, args: &[&str]) -> Result<Vec<u8>> {
        let out = Command::new(&self.attacks)
            .args(args)
            .stderr(Stdio::inherit())
            .output()?;
        ensure!(
            out.status.success(),
            "dev_attacks {} failed",
            args.join(" ")
        );
        Ok(out.stdout)
    }

    /// Posts what dev_attacks prints to the witness; returns the status code. The answer goes to tmp/witnessed.
    pub fn add_checkpoint(&self, attacks_args: &[&str]) -> Result<String> {
        let note = self.attacks_output(attacks_args)?;
        let mut child = Command::new("curl")
            .args(["-sS", "-o"])
            .arg(self.tmp.path("witnessed"))
            .args(["-w", "%{http_code}", "--data-binary", "@-"])
            .arg(format!("{}/add-checkpoint", self.witness))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        child.stdin.take().unwrap().write_all(&note)?;
        let out = child.wait_with_output()?;
        ensure!(out.status.success(), "curl to the witness failed");
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// A dev_claim JWS for the fixture manifest.
    pub fn claim(
        &self,
        device: &Path,
        manifest: &str,
        nonce: &str,
        results: &[&str],
    ) -> Result<String> {
        let mut args = vec![&*device.to_string_lossy(), manifest, nonce, "linux"]
            .into_iter()
            .map(String::from)
            .collect::<Vec<_>>();
        args.extend(results.iter().map(ToString::to_string));
        let out = Command::new(&self.dev_claim)
            .args(&args)
            .stderr(Stdio::inherit())
            .output()?;
        ensure!(out.status.success(), "dev_claim failed");
        Ok(trim_newlines(&String::from_utf8_lossy(&out.stdout)))
    }

    pub fn nonce(&self) -> Result<String> {
        let text = proc::output(
            "curl",
            &["-fsS", "-X", "POST", &format!("{}/v1/nonce", self.url)],
        )?;
        Ok(extract(&text, "\"nonce\":\"")?.to_string())
    }

    /// Starts the checkpoint proxy on a free port; returns it and the file it serves.
    pub fn start_proxy(&self) -> Result<(Killed, u16, PathBuf)> {
        let port_file = self.tmp.path("proxy-port");
        let served = self.tmp.path("served");
        let child = Command::new(std::env::current_exe()?)
            .arg("checkpoint-proxy")
            .arg(&port_file)
            .arg(&self.url)
            .arg(&served)
            .spawn()?;
        let proxy = Killed(child);
        for _ in 0..50 {
            if fs::metadata(&port_file).is_ok_and(|m| m.len() > 0) {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let port = fs::read_to_string(&port_file)?.trim().parse()?;
        Ok((proxy, port, served))
    }
}

/// The text after the marker up to the next quote; sed would print the whole line without a match.
pub(crate) fn extract<'a>(text: &'a str, marker: &str) -> Result<&'a str> {
    let rest = text
        .rsplit_once(marker)
        .map(|(_, rest)| rest)
        .with_context(|| format!("no {marker} in {text}"))?;
    Ok(rest.split('"').next().unwrap_or(rest))
}

/// The enrolment code the client prints for IT.
pub(crate) fn device_code(join_output: &str) -> Option<String> {
    join_output.lines().find_map(|line| {
        let code = line
            .trim_start_matches(' ')
            .strip_prefix("Device code for IT: ")?;
        (code.len() == 12 && code.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
            .then(|| code.to_string())
    })
}

fn http_status(session: &Session, args: &[&str]) -> Result<String> {
    let mut all = vec!["-sS", "-o"];
    let body = session.tmp.path("body");
    let body_text = body.to_string_lossy().into_owned();
    all.push(&body_text);
    all.extend(["-w", "%{http_code}"]);
    all.extend(args);
    proc::output("curl", &all)
}

fn body(session: &Session) -> String {
    read_trim(&session.tmp.path("body")).unwrap_or_default()
}

fn post_claim(session: &Session, jws: &str) -> Result<String> {
    let data = format!("{{\"jws\":\"{jws}\"}}");
    http_status(
        session,
        &[
            "-X",
            "POST",
            "-H",
            "content-type: application/json",
            "-d",
            &data,
            &format!("{}/v1/claim", session.url),
        ],
    )
}

/// Posts a claim and checks the status code and a pattern of the answer.
fn expect(session: &Session, name: &str, status: &str, pattern: &str, jws: &str) -> Result<()> {
    let got = post_claim(session, jws)?;
    println!("{name}: {got} {}", body(session));
    ensure!(got == status, "{name}: want {status}, got {got}");
    must_grep(&body(session), pattern)
}

/// Runs the client check; the exit code and a pattern of its stderr must match.
fn expect_status(session: &Session, name: &str, want: i32, pattern: &str) -> Result<()> {
    let (got, err) = session.client.stderr_of(&["check"])?;
    if got != want {
        eprint!("{err}");
        bail!("{name}: exit {got}, want {want}");
    }
    must_grep(&err, pattern)?;
    println!("{name} (exit {got})");
    Ok(())
}

fn expect_alarm(session: &Session, name: &str, pattern: &str) -> Result<()> {
    let (got, err) = session.client.stderr_of(&["check"])?;
    if got != 2 {
        eprint!("{err}");
        bail!("{name}: exit {got}, want 2");
    }
    must_grep(&err, "TRANSPARENCY LOG ALARM")?;
    must_grep(&err, pattern)?;
    println!(
        "{name} (exit {got}): {}",
        grep_first(&err, &format!("{pattern}.*"))
    );
    Ok(())
}

fn run_status(tool: &Tool, args: &[&str]) -> Result<(i32, String)> {
    tool.merged(args)
}

/// Points the stored enrolment at the proxy, serves a changed checkpoint and checks the alarm.
pub(crate) fn proxy_home(session: &Session, port: u16) -> Result<PathBuf> {
    let real = session.tmp.path("real-enrolment");
    let enrolment = session.home.join("enrolment.json");
    fs::copy(&enrolment, &real)?;
    edit_json(&enrolment, |e| {
        e["gateway"] = format!("http://127.0.0.1:{port}").into()
    })?;
    Ok(real)
}

pub fn run(args: Args) -> Result<()> {
    let s = Session::new(&args.gateway_url, "home", true)?;
    let tmp = |name: &str| s.tmp.path(name);
    let home = &s.home;
    let client = &s.client;
    let url = &s.url;
    let witness = &s.witness;
    ready(witness)?;
    println!("witness ready at {witness}");

    let invite = |note: &str| {
        s.admin
            .quiet(&["invite", "--url", url, "--ttl", "1h", "--note", note])
    };
    let inv = invite("smoke owner")?;
    ensure!(inv.starts_with("opi1:"), "not an invitation: {inv}");
    println!("invitation created: {}...", &inv[..24]);

    let (got, out) = run_status(
        client,
        &[
            "join",
            &tamper(&inv, "company", "flip")?,
            "--yes",
            "--software-key",
            "--no-wait",
        ],
    )?;
    if got != 1 {
        print!("{out}");
        bail!("join with another company key exited {got}");
    }
    must_grep(
        &out,
        "is not the gateway in your invitation: the company key differs",
    )?;
    for file in ["company-key.txt", "log-key.txt", "enrolment.json"] {
        ensure!(
            !home.join(file).exists(),
            "{file} exists after a refused join"
        );
    }
    println!(
        "an invitation with another company key fingerprint is refused before anything is sent or pinned"
    );

    let (got, out) = run_status(
        client,
        &[
            "join",
            &tamper(&inv, "gateway", "http://pact.example.com")?,
            "--yes",
            "--software-key",
            "--no-wait",
        ],
    )?;
    ensure!(got == 1, "join to a remote http gateway exited {got}");
    must_grep(&out, "refusing plain http://")?;
    println!("plain http to a remote gateway is refused");

    let joined = client.capture(&["join", &inv, "--yes", "--software-key", "--no-wait"])?;
    for pattern in [
        "^  The gateway keys match your invitation",
        "^  Enrolled as  pseudonym:",
        "^  Read this code to IT. IT approves the device with it\\.",
        "^Next, after IT approves:",
    ] {
        must_grep(&joined, pattern)?;
    }
    for pattern in ["^Transparency log verified", "^Inclusion proofs verified:"] {
        ensure!(!grep(&joined, &[], pattern), "join printed {pattern}");
    }
    let code = device_code(&joined).context("no device code in the join output")?;
    let enrolled = joined
        .lines()
        .find_map(|l| l.strip_prefix("  Enrolled as  "))
        .unwrap_or("");
    println!(
        "join with the untouched invitation: enrolled as {enrolled}, pending, device code {code}"
    );

    let (got, out) = run_status(client, &["check"])?;
    ensure!(got == 1, "check before approval exited {got}");
    must_grep(&out, "This device waits for IT approval")?;
    println!("check before approval: denied, device awaiting IT approval");

    let head_before = client.capture(&["log", "head"])?;
    let rejoined = client.capture(&["join", &inv, "--yes", "--software-key", "--no-wait"])?;
    let enrolled_lines = |text: &str| {
        text.lines()
            .filter(|l| l.starts_with("Enrolled"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    ensure!(
        enrolled_lines(&joined) == enrolled_lines(&rejoined),
        "the re-join changed the enrolment"
    );
    ensure!(
        head_before == client.capture(&["log", "head"])?,
        "the re-join added a log entry"
    );
    println!("re-join with the same invitation is idempotent: same pseudonym, no new log entry");

    let other = Tool::new(
        client.program.clone(),
        &["--home", &tmp("other").to_string_lossy()],
    );
    let (got, out) = run_status(
        &other,
        &["join", &inv, "--yes", "--software-key", "--no-wait"],
    )?;
    ensure!(got == 1, "another device joined with a used invitation");
    must_grep(&out, "invalid or used invitation")?;
    println!(
        "another device cannot reuse the invitation: {}",
        grep_first(&out, "\"reasons\":\\[[^]]*\\]")
    );

    let race = invite("smoke race")?;
    let results: Vec<(i32, String)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (1..=3)
            .map(|i| {
                let race = &race;
                let home = tmp(&format!("race{i}"));
                let tool = Tool::new(client.program.clone(), &["--home", &home.to_string_lossy()]);
                scope.spawn(move || {
                    tool.merged(&["join", race, "--yes", "--software-key", "--no-wait"])
                        .unwrap_or((-1, String::new()))
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    if results.iter().filter(|(code, _)| *code == 0).count() != 1 {
        for (_, out) in &results {
            print!("{out}");
        }
        bail!("not exactly one device enrolled");
    }
    ensure!(
        results
            .iter()
            .filter(|(_, out)| out.contains("invalid or used invitation"))
            .count()
            == 2,
        "the other two did not hit the used invitation"
    );
    println!("three devices racing for one invitation: exactly one enrolled");

    let (got, out) = run_status(&s.admin, &["devices", "approve", "1234567"])?;
    ensure!(got != 0, "a short device code was approved");
    must_grep(&out, "at least 8")?;
    let approved = s.admin.capture(&["devices", "approve", &code])?;
    println!("{approved}");
    must_grep(&approved, &format!("^approved pseudonym:{code}"))?;
    let devices = s.admin.capture(&["devices", "list"])?;
    must_grep(
        &devices,
        &format!("^approved  *pseudonym:{code}.*smoke owner"),
    )?;
    println!("IT approved the device by its code; devices list shows it with the invitation note");

    let prove = client.capture(&["log", "prove"])?;
    println!("{prove}");
    must_grep(&prove, "^INCLUDED in the checkpoint")?;
    must_grep(&prove, "^This entry is your enrolment")?;
    must_grep(
        &client.capture(&["log", "prove", "0"])?,
        "\"kind\":\"manifest_published\"",
    )?;
    println!("inclusion proofs verify for this device's enrolment and for entry 0");

    let cosigned = curl_text(&format!("{url}/v1/log/checkpoint"))?;
    fs::write(tmp("cosigned"), &cosigned)?;
    let cosignature = "^— witness.example.org/demo ";
    must_grep(&cosigned, cosignature)?;
    println!("the gateway serves its checkpoint with the witness cosignature");

    let got = s.add_checkpoint(&["add", "0", "1"])?;
    let size: u64 = match got.as_str() {
        "200" => 1,
        "409" => read_trim(&tmp("witnessed"))?
            .parse()
            .context("the witness size is not a number")?,
        _ => bail!("witness: {got} {}", read_trim(&tmp("witnessed"))?),
    };
    ensure!(
        size < 64,
        "the witness test log is full; run docker compose down -v"
    );
    let next = size + 1;
    ensure!(
        s.add_checkpoint(&["add", &size.to_string(), &next.to_string()])? == "200",
        "the honest checkpoint was refused"
    );
    must_grep(&fs::read_to_string(tmp("witnessed"))?, cosignature)?;
    let got = s.add_checkpoint(&["fork", &next.to_string()])?;
    ensure!(
        got == "422",
        "fork: {got} {}",
        read_trim(&tmp("witnessed"))?
    );
    println!(
        "the witness refuses a log-signed fork at size {next}: {got} {}",
        read_trim(&tmp("witnessed"))?
    );
    ensure!(
        s.add_checkpoint(&["add", "0", &next.to_string()])? == "409",
        "a stale size was not answered with 409"
    );
    ensure!(
        read_trim(&tmp("witnessed"))? == next.to_string(),
        "the witness holds another size"
    );
    println!("the witness answers a stale old size with 409 and the size it holds");

    {
        let (_proxy, port, served) = s.start_proxy()?;
        let real = proxy_home(&s, port)?;
        let without: String = cosigned
            .split_inclusive('\n')
            .filter(|l| !l.starts_with("— witness.example.org/"))
            .collect();
        fs::write(&served, without)?;
        expect_alarm(
            &s,
            "a checkpoint without the witness cosignature (what a forking gateway can show) raises the alarm",
            "has 0 of the 1 witness cosignatures",
        )?;
        let stale_at = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() - 7200;
        let stale = Command::new(&s.attacks)
            .args(["stale", &stale_at.to_string()])
            .stdin(File::open(tmp("cosigned"))?)
            .stderr(Stdio::inherit())
            .output()?;
        ensure!(stale.status.success(), "dev_attacks stale failed");
        fs::write(&served, stale.stdout)?;
        expect_alarm(
            &s,
            "a replayed checkpoint whose cosignature is two hours old raises the alarm",
            "more than checkpoint_max_age 1h",
        )?;
        fs::copy(real, home.join("enrolment.json"))?;
    }

    for q in [
        "proof/consistency?from=0",
        "proof/consistency?from=2&to=1",
        "proof/consistency?from=1&to=99999",
    ] {
        let got = http_status(&s, &[&format!("{url}/v1/log/{q}")])?;
        ensure!(got == "400", "{q}: {got} {}", body(&s));
    }
    println!("out-of-range log requests answer 400");

    let got = http_status(&s, &[&format!("{url}/v1/log")])?;
    ensure!(got == "410", "the old endpoint answered {got}");
    println!("old hash-chain endpoint answers 410: {}", body(&s));

    let check = client.capture(&["check"])?;
    println!("{check}");
    ensure!(
        check.lines().any(|l| l == "ACCEPTED"),
        "check did not print ACCEPTED"
    );
    must_grep(&check, "^Transparency log verified")?;
    let cert = home.join("vpn-cert.pem").to_string_lossy().into_owned();
    proc::run(
        "openssl",
        &[
            "verify",
            "-purpose",
            "sslclient",
            "-CAfile",
            &home.join("ca.pem").to_string_lossy(),
            &cert,
        ],
    )?;
    must_grep(
        &proc::output(
            "openssl",
            &["x509", "-in", &cert, "-noout", "-ext", "extendedKeyUsage"],
        )?,
        "TLS Web Client Authentication",
    )?;
    println!("client certificate verifies against the gateway CA");

    let claims = fs::read_to_string(home.join("claims.jsonl"))?;
    let sent = extract(claims.lines().last().unwrap_or(""), "\"sent_b64\":\"")?;
    let replayed = tmp("replayed");
    fs::write(&replayed, base64_decode(sent)?)?;
    let got = http_status(
        &s,
        &[
            "-X",
            "POST",
            "-H",
            "content-type: application/json",
            "--data-binary",
            &format!("@{}", replayed.display()),
            &format!("{url}/v1/claim"),
        ],
    )?;
    println!("replayed client claim: {got} {}", body(&s));
    ensure!(got == "403", "the replay answered {got}");
    must_grep(&body(&s), "unknown or used nonce")?;

    let manifest = home.join("manifest.toml").to_string_lossy().into_owned();
    let device = home.join("device-dev.pem");
    let jws = s.claim(&device, &manifest, &s.nonce()?, PASSING)?;
    expect(&s, "compliant", "200", "\"accepted\"", &jws)?;
    expect(&s, "replay", "403", "unknown or used nonce", &jws)?;
    expect(
        &s,
        "unenrolled device",
        "403",
        "device not enrolled",
        &s.claim(&tmp("stranger.pem"), &manifest, &s.nonce()?, PASSING)?,
    )?;
    fn with(extra: &str) -> Vec<&str> {
        PASSING.iter().copied().chain([extra]).collect()
    }
    let claim =
        |extra: &str| -> Result<String> { s.claim(&device, &manifest, &s.nonce()?, &with(extra)) };
    expect(
        &s,
        "failing check",
        "403",
        "disk_encryption = none, full required",
        &claim("disk_encryption=none")?,
    )?;
    expect(
        &s,
        "grace starts at the first failure",
        "200",
        "firewall = off, on required, access ends in 2[34]h",
        &claim("firewall=off")?,
    )?;
    if std::env::var("OPEN_PACT_ADMIN")
        .unwrap_or_default()
        .is_empty()
    {
        proc::run(
            "docker",
            &[
                "compose",
                "-f",
                &s.root.join("compose.yaml").to_string_lossy(),
                "exec",
                "-T",
                "db",
                "psql",
                "-U",
                "pact",
                "-d",
                "pact",
                "-qc",
                "UPDATE control_failures SET first_failed_at = now() - interval '25 hours' WHERE control = 'firewall'",
            ],
        )?;
        expect(
            &s,
            "grace ended a day after the first failure",
            "403",
            "firewall = off, on required, grace 1d ended",
            &claim("firewall=off")?,
        )?;
    }
    expect(
        &s,
        "a passing claim clears the failure",
        "200",
        "\"warnings\":\\[\\]",
        &s.claim(&device, &manifest, &s.nonce()?, PASSING)?,
    )?;
    expect(
        &s,
        "undisclosed key",
        "403",
        "installed_apps is not in the manifest",
        &claim("installed_apps=slack")?,
    )?;
    let wrong = format!("sha256:{}", "0".repeat(64));
    expect(
        &s,
        "wrong manifest",
        "403",
        "claim is for manifest",
        &s.claim(
            &device,
            &wrong,
            &s.nonce()?,
            &[
                "disk_encryption=s:full",
                "firewall=s:on",
                "screen_lock=s:le_5min",
                "os_supported=s:yes",
                "os_patch_age_days=i:14",
            ],
        )?,
    )?;
    let genuine = s.claim(&device, &manifest, &s.nonce()?, PASSING)?;
    let parts: Vec<&str> = genuine.split('.').collect();
    let signature: String = parts[2].chars().collect();
    let tampered = format!(
        "{}.{}.{}AAAA{}",
        parts[0],
        parts[1],
        signature.chars().take(10).collect::<String>(),
        signature.chars().skip(14).collect::<String>()
    );
    expect(
        &s,
        "tampered signature",
        "403",
        "signature does not verify",
        &tampered,
    )?;
    let foreign = Command::new(&s.dev_claim)
        .args([&*device.to_string_lossy(), &manifest, &s.nonce()?, "linux"])
        .args(PASSING)
        .env(
            "DEV_CLAIM_LOG_CHECKPOINT",
            "999999 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        )
        .stderr(Stdio::inherit())
        .output()?;
    expect(
        &s,
        "log checkpoint the gateway never had",
        "403",
        "is not a state of this gateway's log",
        &trim_newlines(&String::from_utf8_lossy(&foreign.stdout)),
    )?;

    must_grep(&client.capture(&["log", "show"])?, "\"results\"")?;
    println!("local claim log shows what was sent");

    let checkpoint = home.join("log-checkpoint.txt");
    fs::copy(&checkpoint, tmp("good-checkpoint"))?;
    replace_line(
        &checkpoint,
        3,
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    )?;
    expect_status(
        &s,
        "a different root at the stored size (split view) raises the alarm",
        2,
        "TRANSPARENCY LOG ALARM",
    )?;
    fs::copy(tmp("good-checkpoint"), &checkpoint)?;
    replace_line(&checkpoint, 2, "9999")?;
    expect_status(
        &s,
        "a gateway behind the stored checkpoint (rollback) raises the alarm",
        2,
        "TRANSPARENCY LOG ALARM",
    )?;
    fs::copy(tmp("good-checkpoint"), &checkpoint)?;
    client.capture(&["check"])?;
    println!("the restored checkpoint verifies again");

    let enrolment = home.join("enrolment.json");
    fs::copy(&enrolment, tmp("good-enrolment"))?;
    edit_json(&enrolment, |e| {
        let salt = e["salt"].as_str().unwrap_or("0").to_string();
        let first = if salt.starts_with('1') { "2" } else { "1" };
        e["salt"] = format!("{first}{}", &salt[1..]).into();
    })?;
    expect_status(
        &s,
        "a log without this device's enrolment raises the alarm",
        2,
        "the gateway returned another device's entry",
    )?;
    fs::copy(tmp("good-enrolment"), &enrolment)?;
    edit_json(&enrolment, |e| {
        e["log_entries"]["manifest"] = e["log_entries"]["enrolment"].clone()
    })?;
    expect_status(
        &s,
        "a log without the signed manifest at its index raises the alarm",
        2,
        "the gateway changed this device's log entry indexes",
    )?;
    edit_json(&enrolment, |e| {
        e.as_object_mut().map(|o| o.remove("log_entries"));
    })?;
    let (got, found) = run_status(client, &["check"])?;
    ensure!(
        got == 0,
        "check without stored indexes exited {got}: {found}"
    );
    must_grep(&found, "^Inclusion proofs verified")?;
    must_grep(&fs::read_to_string(&enrolment)?, "\"log_entries\"")?;
    println!(
        "without stored indexes the client finds its entries, proves them and stores the indexes"
    );

    fs::remove_file(&checkpoint)?;
    fs::write(
        home.join("log-head.json"),
        "{\"index\": 3, \"hash\": \"00\"}\n",
    )?;
    expect_status(
        &s,
        "a v0.1.0 log head asks for re-join instead of an alarm",
        1,
        "log format was upgraded",
    )?;
    let rejoin = client.capture(&["join", &inv, "--yes", "--software-key", "--no-wait"])?;
    must_grep(
        &rejoin,
        "^  Read this code to IT. IT approves the device with it\\.",
    )?;
    ensure!(
        !grep(&rejoin, &[], "^Transparency log verified"),
        "the re-join verified the log"
    );
    ensure!(
        !home.join("log-head.json").exists(),
        "the old log head is still there"
    );
    println!("join replaces the old head with a checkpoint");

    let company = home.join("company-key.txt");
    fs::copy(&company, tmp("good-company-key"))?;
    fs::write(&company, format!("sha256:{}\n", "0".repeat(64)))?;
    expect_status(
        &s,
        "a different company key than the pinned one raises the alarm",
        2,
        "the company key changed",
    )?;
    fs::copy(tmp("good-company-key"), &company)?;

    let pseudonym = joined
        .lines()
        .find_map(|l| l.strip_prefix("  Enrolled as  "))
        .context("no pseudonym")?;
    ensure!(
        s.admin
            .capture(&["devices", "revoke", pseudonym])?
            .lines()
            .any(|l| l.starts_with("revoked ")),
        "revoke printed no revoked line"
    );
    let (got, out) = run_status(client, &["check"])?;
    ensure!(got == 1, "check of a revoked device exited {got}");
    must_grep(&out, "IT revoked this device")?;
    expect(
        &s,
        "revoked device",
        "403",
        "device revoked",
        &s.claim(&device, &manifest, &s.nonce()?, PASSING)?,
    )?;
    let (got, _) = run_status(&s.admin, &["devices", "approve", &code])?;
    ensure!(got != 0, "a revoked device was approved");
    let entries = s.admin.capture(&["log", "entries", "--limit", "10000"])?;
    ensure!(
        entries.matches("\"kind\":\"device_revoked\"").count() >= 1,
        "no device_revoked entry in the log"
    );
    println!("IT revoked the device: check denied, approval refused, revocation logged");

    println!("smoke passed");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trips_both_alphabets() {
        for bytes in [&b""[..], b"f", b"fo", b"foo", b"foob", b"\xfb\xff\xfe"] {
            let text = base64url_encode(bytes);
            assert_eq!(base64_decode(&text).unwrap(), bytes);
        }
        assert_eq!(base64_decode("+/8=").unwrap(), b"\xfb\xff");
    }

    #[test]
    fn tamper_flips_the_last_character_of_a_field() {
        let invitation = format!(
            "opi1:{}",
            base64url_encode(br#"{"company":"sha256:ab0","gateway":"http://x"}"#)
        );
        let flipped = tamper(&invitation, "company", "flip").unwrap();
        let json: serde_json::Value =
            serde_json::from_slice(&base64_decode(&flipped[5..]).unwrap()).unwrap();
        assert_eq!(json["company"], "sha256:ab1");
        assert_eq!(json["gateway"], "http://x");
    }

    #[test]
    fn the_device_code_is_twelve_hex_digits() {
        assert_eq!(
            device_code("  Device code for IT: 0123456789ab\n").as_deref(),
            Some("0123456789ab")
        );
        assert_eq!(device_code("Device code for IT: 0123456789a"), None);
        assert_eq!(device_code("Device code for IT: 0123456789AB"), None);
    }
}
