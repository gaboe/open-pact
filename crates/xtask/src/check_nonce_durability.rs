//! Nonce durability on a throwaway PostgreSQL 17 container with its own cluster. Not part of CI.
//!   1. Issuing waits for no WAL flush: 100 sequential issues add fewer than 50 WAL syncs
//!      (about 100 when every issue commits synchronously). The counter is cluster wide, so this
//!      cannot run next to other tests.
//!   2. Crash check: the pool starts with synchronous_commit = off. Issue 5 nonces (the cap holds),
//!      consume 1, issue 1 more, then kill -9 the database and start it again. The consumed nonce
//!      must stay gone, the 4 issued before the consume must survive (the consume commit flushed
//!      them), and the live count must not pass the cap. The last nonce may be lost; that is the
//!      documented contract.
//!
//! Needs docker and cargo.

use crate::check_helm::grep_out;
use crate::repo;
use crate::smoke::Scratch;
use anyhow::{Result, bail};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(clap::Args)]
pub struct Args {}

/// Removes the container and its volume when the check ends.
struct Container(String);

impl Drop for Container {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", "-v", &self.0])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn quiet(args: &[&str]) -> bool {
    Command::new("docker")
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn fail<T>(message: &str) -> Result<T> {
    println!("FAIL: {message}");
    bail!("{message}")
}

fn tail(text: &str, n: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(n)..].join("\n")
}

struct Probe {
    root: PathBuf,
    url: String,
    file: PathBuf,
}

impl Probe {
    /// Each phase runs once: the crash check issues its nonces in "before-crash".
    fn run(&self, phase: &str) -> Result<()> {
        let out = Command::new("cargo")
            .args([
                "test",
                "-q",
                "-p",
                "open-pact-gateway",
                "durability_probe",
                "--",
                "--ignored",
                "--nocapture",
            ])
            .current_dir(&self.root)
            .env("NONCE_PROBE", phase)
            .env("NONCE_PROBE_URL", &self.url)
            .env("NONCE_PROBE_FILE", &self.file)
            .output()?;
        let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&out.stderr));
        if !out.status.success() {
            println!("{}", tail(&text, 20));
            return fail(&format!("phase {phase}"));
        }
        // A filter that matches nothing still exits 0: require at least one passed test.
        if !grep_out(&text, &["-qE", "[1-9][0-9]* passed"]).0 {
            println!("{}", tail(&text, 20));
            return fail(&format!("phase {phase} ran no tests"));
        }
        print!(
            "{}",
            grep_out(&text, &["-E", "wal_sync|READY|after the crash"]).1
        );
        Ok(())
    }
}

fn psql(name: &str, sql: &str) -> bool {
    quiet(&[
        "exec",
        name,
        "psql",
        "-h",
        "127.0.0.1",
        "-U",
        "postgres",
        "-Atc",
        sql,
    ])
}

fn ready(name: &str) -> Result<()> {
    for _ in 0..60 {
        if psql(name, "select 1") {
            return Ok(());
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    fail("database not ready")
}

pub fn run(_args: Args) -> Result<()> {
    let root = repo::root()?;
    let name = format!("pact-nonce-check-{}", std::process::id());
    let tmp = Scratch::new()?;
    let container = Container(name.clone());

    let mut seed = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos() as u64;
    let mut port = None;
    for _ in 0..20 {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let candidate = 20000 + (seed >> 33) % 40000;
        if quiet(&[
            "run",
            "-d",
            "--name",
            &name,
            "-e",
            "POSTGRES_PASSWORD=probe",
            "-p",
            &format!("127.0.0.1:{candidate}:5432"),
            "postgres:17-alpine",
        ]) {
            port = Some(candidate);
            break;
        }
    }
    let Some(port) = port else {
        return fail("no free port");
    };
    let probe = Probe {
        root,
        url: format!("postgres://postgres:probe@127.0.0.1:{port}/postgres"),
        file: tmp.path("probe.txt"),
    };

    ready(&name)?;
    println!("== 1. issuing waits for no WAL flush");
    probe.run("wal-sync")?;

    // A long WAL writer delay keeps an unflushed commit unflushed until the kill.
    if !psql(&name, "ALTER SYSTEM SET wal_writer_delay = '10s'")
        || !psql(&name, "select pg_reload_conf()")
    {
        return fail("set wal_writer_delay");
    }
    println!("== 2. crash check");
    probe.run("before-crash")?;
    if !quiet(&["kill", "-s", "KILL", &name]) || !quiet(&["start", &name]) {
        return fail("restart the database container");
    }
    ready(&name)?;
    probe.run("after-restart")?;
    println!("ok");
    drop(container);
    Ok(())
}
