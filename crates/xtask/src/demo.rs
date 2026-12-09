//! Walks through the gateway demo. PAUSE=1 waits for Enter between steps.

use crate::proc;
use crate::smoke::{
    PASSING, Session, Tool, curl_ok, curl_text, device_code, proxy_home, read_trim, replace_line,
};
use anyhow::{Context, Result, ensure};
use std::fs::{self, File};
use std::io::{BufRead, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(clap::Args)]
pub struct Args {
    /// Gateway URL, such as http://localhost:8080
    pub gateway_url: String,
}

struct Steps {
    n: u32,
    pause: bool,
}

impl Steps {
    fn step(&mut self, title: &str) -> Result<()> {
        self.n += 1;
        if self.pause && self.n > 1 {
            eprint!("\n(press Enter)");
            let _ = std::io::stderr().flush();
            wait_for_enter(&mut std::io::stdin().lock())?;
        }
        print!("\n\x1b[1;36m== {}. {title}\x1b[0m\n\n", self.n);
        Ok(())
    }
}

/// Waits for a whole line. As with the shell's read, a last line without its newline is no Enter.
fn wait_for_enter(input: &mut impl BufRead) -> Result<()> {
    let mut line = String::new();
    input.read_line(&mut line)?;
    ensure!(line.ends_with('\n'), "end of input while waiting for Enter");
    Ok(())
}

/// The lines of the summary page that sed turns into "label: value".
fn summary(page: &str) -> Vec<String> {
    page.lines()
        .filter_map(|line| {
            line.rmatch_indices("<dt>").find_map(|(at, _)| {
                let rest = &line[at + 4..];
                let middle = rest.rfind("</dt><dd><code>")?;
                let end = rest.rfind("</code></dd>")?;
                (end >= middle + 15)
                    .then(|| format!("{}: {}", &rest[..middle], &rest[middle + 15..end]))
            })
        })
        .collect()
}

/// The line that "sed -E 's/.*: "(L[0-9])".*/Trust level in the signed claim: \1/'" prints.
fn trust_line(line: &str) -> String {
    for (at, _) in line.rmatch_indices(": \"L") {
        let level = &line[at + 3..];
        if level.len() >= 3 && level.as_bytes()[1].is_ascii_digit() && level.as_bytes()[2] == b'"' {
            return format!("Trust level in the signed claim: {}", &level[..2]);
        }
    }
    line.to_string()
}

fn check_or_note(client: &Tool) -> Result<()> {
    let code = client.inherit(&["check"])?;
    if code != 0 {
        println!("(check exited with status {code})");
    }
    Ok(())
}

fn quiet_check_or_note(client: &Tool) -> Result<()> {
    let code = client.mute(&["check"])?;
    if code != 0 {
        println!("(check exited with status {code})");
    }
    Ok(())
}

pub fn run(args: Args) -> Result<()> {
    let s = Session::new(&args.gateway_url, "open-pact", false)?;
    let mut steps = Steps {
        n: 0,
        pause: std::env::var("PAUSE").is_ok_and(|v| v == "1"),
    };
    let (url, home, client) = (&s.url, &s.home, &s.client);
    let tmp = |name: &str| s.tmp.path(name);

    steps.step(&format!("The company gateway at {url}"))?;
    for _ in 0..60 {
        if curl_ok(&format!("{url}/healthz")) {
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    curl_text(&format!("{url}/healthz"))?;
    for line in summary(&curl_text(&format!("{url}/")).unwrap_or_default()) {
        println!("{line}");
    }
    println!("Summary page: {url}/");
    for _ in 0..60 {
        if curl_ok(&format!("{}/healthz", s.witness)) {
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    println!(
        "Witness at {}: {}",
        s.witness,
        curl_text(&format!("{}/healthz", s.witness))
            .unwrap_or_default()
            .trim_end_matches('\n')
    );

    steps.step("IT creates a one-time invitation: gateway, company key and log key fingerprints, a 256-bit code")?;
    let invitation = s.admin.capture(&[
        "invite",
        "--url",
        url,
        "--ttl",
        "1h",
        "--note",
        "demo owner",
    ])?;
    println!("{invitation}");

    steps.step("The owner joins: the client checks the gateway's keys against the invitation, then shows the manifest")?;
    let joined = client.capture(&["join", &invitation, "--yes", "--no-wait"])?;
    println!("{joined}");
    ensure!(
        crate::smoke::grep(
            &joined,
            &[],
            "^  Read this code to IT. IT approves the device with it\\."
        ),
        "no device code notice"
    );
    ensure!(
        crate::smoke::grep(&joined, &[], "^Next, after IT approves:"),
        "no next-steps notice"
    );
    for pattern in ["^Transparency log verified", "^Inclusion proofs verified:"] {
        ensure!(
            !crate::smoke::grep(&joined, &[], pattern),
            "join printed {pattern}"
        );
    }

    steps.step("Until IT approves, the gateway refuses the device")?;
    check_or_note(client)?;

    steps.step("IT approves the device by the code the owner reads out")?;
    let code = device_code(&joined).unwrap_or_default();
    s.admin
        .inherit(&["devices", "approve", &code])
        .and_then(|c| {
            ensure!(c == 0, "approve exited {c}");
            Ok(())
        })?;

    steps.step("The device runs the checks and sends one signed claim")?;
    ensure!(client.inherit(&["check"])? == 0, "check was denied");
    let sent = client.capture(&["log", "show"])?;
    if let Some(line) = sent.lines().find(|l| l.contains("\"trust_level\"")) {
        println!("{}", trust_line(line));
    }

    steps.step("Any VPN that trusts the gateway CA accepts this short-lived certificate")?;
    let cert = home.join("vpn-cert.pem").to_string_lossy().into_owned();
    proc::run(
        "openssl",
        &[
            "x509",
            "-in",
            &cert,
            "-noout",
            "-subject",
            "-issuer",
            "-enddate",
            "-ext",
            "extendedKeyUsage",
        ],
    )?;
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

    steps.step("A captured claim cannot be replayed")?;
    let claims = fs::read_to_string(home.join("claims.jsonl"))?;
    let replayed = tmp("replayed");
    fs::write(
        &replayed,
        crate::smoke::base64_decode(crate::smoke::extract(
            claims.lines().last().unwrap_or(""),
            "\"sent_b64\":\"",
        )?)?,
    )?;
    Command::new("curl")
        .args([
            "-sS",
            "-X",
            "POST",
            "-H",
            "content-type: application/json",
            "--data-binary",
        ])
        .arg(format!("@{}", replayed.display()))
        .arg(format!("{url}/v1/claim"))
        .status()?
        .success()
        .then_some(())
        .context("curl failed")?;
    println!();

    steps.step("A device that never enrolled is refused, even with perfect results")?;
    let manifest = home.join("manifest.toml").to_string_lossy().into_owned();
    let jws = s.claim(&tmp("stranger.pem"), &manifest, &s.nonce()?, PASSING)?;
    Command::new("curl")
        .args([
            "-sS",
            "-X",
            "POST",
            "-H",
            "content-type: application/json",
            "-d",
        ])
        .arg(format!("{{\"jws\":\"{jws}\"}}"))
        .arg(format!("{url}/v1/claim"))
        .status()?
        .success()
        .then_some(())
        .context("curl failed")?;
    println!();

    steps.step("Everything that left the device, kept locally byte for byte")?;
    let shown = client.capture(&["log", "show"])?;
    for line in shown.lines() {
        println!("{line}");
        if line.starts_with("-- response") {
            break;
        }
    }

    steps.step("The transparency log checkpoint (Merkle tree size and root), signed by the gateway and cosigned by the witness")?;
    ensure!(client.inherit(&["log", "head"])? == 0, "log head failed");
    let cosigned = curl_text(&format!("{url}/v1/log/checkpoint"))?;
    fs::write(tmp("cosigned"), &cosigned)?;

    steps.step("A log signs a fork (another root for a size the witness already cosigned): the witness refuses it")?;
    println!("(a test log whose key this script holds plays the gateway)");
    let first = s.add_checkpoint(&["add", "0", "1"])?;
    if first == "404" {
        println!(
            "(skipped: this witness does not follow the test log; run the demo against compose to see it)"
        );
    } else {
        let size: u64 = if first == "409" {
            read_trim(&tmp("witnessed"))?
                .parse()
                .context("the witness size is not a number")?
        } else {
            1
        };
        let next = (size + 1).to_string();
        let honest = s.add_checkpoint(&["add", &size.to_string(), &next])?;
        println!("honest checkpoint of size {next}: {honest}");
        print!("{}", fs::read_to_string(tmp("witnessed"))?);
        let forked = s.add_checkpoint(&["fork", &next])?;
        println!("forked checkpoint of size {next}: {forked}");
        print!("{}", fs::read_to_string(tmp("witnessed"))?);
    }

    steps.step("So a forking gateway can show its victims only checkpoints without the cosignature: the client raises the alarm")?;
    let (proxy, port, served) = s.start_proxy()?;
    let real = proxy_home(&s, port)?;
    let log_sig = format!("— {} ", cosigned.lines().next().unwrap_or(""));
    let kept: String = cosigned
        .split_inclusive('\n')
        .filter(|l| !l.starts_with("— ") || l.starts_with(&log_sig))
        .collect();
    fs::write(&served, kept)?;
    quiet_check_or_note(client)?;

    steps.step(
        "A frozen checkpoint, replayed with a cosignature from two hours ago, raises the alarm too",
    )?;
    let stale_at = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() - 7200;
    let stale = Command::new(&s.attacks)
        .args(["stale", &stale_at.to_string()])
        .stdin(File::open(tmp("cosigned"))?)
        .stderr(Stdio::inherit())
        .output()?;
    ensure!(stale.status.success(), "dev_attacks stale failed");
    fs::write(&served, stale.stdout)?;
    quiet_check_or_note(client)?;
    fs::copy(real, home.join("enrolment.json"))?;
    drop(proxy);

    steps.step("The record of my enrolment is provably in the log")?;
    ensure!(client.inherit(&["log", "prove"])? == 0, "log prove failed");

    steps.step(
        "Simulated split view: this device holds a different root than the gateway now proves",
    )?;
    replace_line(
        &home.join("log-checkpoint.txt"),
        3,
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    )?;
    quiet_check_or_note(client)?;

    steps.step("Stopping")?;
    ensure!(client.inherit(&["stop"])? == 0, "client stop failed");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_prints_label_and_value_of_each_row() {
        let page = "<h1>x</h1>\n<dt>Company key</dt><dd><code>sha256:ab</code></dd>\n<p>no</p>";
        assert_eq!(summary(page), vec!["Company key: sha256:ab"]);
    }

    #[test]
    fn enter_needs_a_newline() {
        assert!(wait_for_enter(&mut &b"\n"[..]).is_ok());
        assert!(wait_for_enter(&mut &b"x"[..]).is_err());
        assert!(wait_for_enter(&mut &b""[..]).is_err());
    }

    #[test]
    fn trust_line_keeps_the_last_level_and_passes_other_lines() {
        assert_eq!(
            trust_line("  \"trust_level\": \"L2\","),
            "Trust level in the signed claim: L2"
        );
        assert_eq!(trust_line("no level"), "no level");
    }
}
