//! A chart upgrade must keep an existing Postgres volume: same size, same rows, pod Ready again.
//! Needs docker, helm, kind and kubectl; it installs helm and kind with brew when they are missing.

use crate::repo;
use crate::smoke::Scratch;
use anyhow::{Result, bail};
use std::process::{Command, Stdio};

#[derive(clap::Args)]
pub struct Args {}

/// Deletes the throwaway cluster when the check ends.
struct Cluster {
    name: String,
    kubeconfig: String,
}

impl Drop for Cluster {
    fn drop(&mut self) {
        let _ = Command::new("kind")
            .args([
                "delete",
                "cluster",
                "--name",
                &self.name,
                "--kubeconfig",
                &self.kubeconfig,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn exists(program: &str) -> bool {
    Command::new("sh")
        .args(["-c", &format!("command -v {program}")])
        .stdout(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn tool(kubeconfig: &str, program: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(program)
        .args(args)
        .env("KUBECONFIG", kubeconfig)
        .stderr(Stdio::inherit())
        .output()?;
    if !out.status.success() {
        bail!("{program} {} failed with {}", args.join(" "), out.status);
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Runs a tool with its output on the terminal.
fn show(kubeconfig: &str, program: &str, args: &[&str]) -> Result<()> {
    let status = Command::new(program)
        .args(args)
        .env("KUBECONFIG", kubeconfig)
        .status()?;
    if !status.success() {
        bail!("{program} {} failed with {status}", args.join(" "));
    }
    Ok(())
}

fn fail<T>(message: String) -> Result<T> {
    println!("FAIL: {message}");
    bail!("{message}")
}

pub fn run(_args: Args) -> Result<()> {
    let root = repo::root()?;
    let tmp = Scratch::new()?;
    let kubeconfig = tmp.path("kubeconfig").to_string_lossy().into_owned();
    let cluster = Cluster {
        name: format!("pact-upgrade-{}", std::process::id()),
        kubeconfig: kubeconfig.clone(),
    };
    for program in ["helm", "kind"] {
        if !exists(program) {
            crate::proc::run("brew", &["install", program])?;
        }
    }

    // The chart as it is on origin/main, so the upgrade starts from what users have installed.
    let archive = Command::new("git")
        .arg("-C")
        .arg(&root)
        .args(["archive", "origin/main", "deploy/helm/open-pact"])
        .output()?;
    if !archive.status.success() {
        bail!("git archive origin/main failed");
    }
    let unpacked = tmp.path("old");
    std::fs::create_dir_all(&unpacked)?;
    let mut untar = Command::new("tar")
        .arg("-x")
        .arg("-C")
        .arg(&unpacked)
        .stdin(Stdio::piped())
        .spawn()?;
    std::io::Write::write_all(&mut untar.stdin.take().unwrap(), &archive.stdout)?;
    if !untar.wait()?.success() {
        bail!("tar failed");
    }
    let old_chart = unpacked
        .join("deploy/helm/open-pact")
        .to_string_lossy()
        .into_owned();
    let new_chart = root
        .join("deploy/helm/open-pact")
        .to_string_lossy()
        .into_owned();

    show(
        &kubeconfig,
        "kind",
        &[
            "create",
            "cluster",
            "--name",
            &cluster.name,
            "--kubeconfig",
            &kubeconfig,
            "--wait",
            "180s",
        ],
    )?;
    let kek = tool(&kubeconfig, "openssl", &["rand", "-base64", "32"])?;
    show(
        &kubeconfig,
        "kubectl",
        &[
            "create",
            "secret",
            "generic",
            "pact-gateway-kek",
            &format!("--from-literal=kek={}", kek.trim_end()),
        ],
    )?;
    let values = [
        "--set",
        "gateway.kekSecret.name=pact-gateway-kek",
        "--set",
        "postgres.password=example-only",
    ];

    let helm = |chart: &str, verb: &str| -> Result<()> {
        let mut args = vec![verb, "pact", chart];
        args.extend(values);
        show(&kubeconfig, "helm", &args)
    };
    let rollout = || {
        show(
            &kubeconfig,
            "kubectl",
            &[
                "rollout",
                "status",
                "statefulset/pact-postgres",
                "--timeout=300s",
            ],
        )
    };
    helm(&old_chart, "install")?;
    rollout()?;
    show(
        &kubeconfig,
        "kubectl",
        &[
            "exec",
            "pact-postgres-0",
            "--",
            "psql",
            "-U",
            "pact",
            "-d",
            "pact",
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            "create table upgrade_check (v text); insert into upgrade_check values ('kept');",
        ],
    )?;

    let pvc_size = || {
        tool(
            &kubeconfig,
            "kubectl",
            &[
                "get",
                "pvc",
                "data-pact-postgres-0",
                "-o",
                "jsonpath={.spec.resources.requests.storage}",
            ],
        )
    };
    let before = pvc_size()?;
    if before != "5Gi" {
        return fail(format!(
            "the origin/main chart made a {before} volume, expected 5Gi"
        ));
    }

    helm(&new_chart, "upgrade")?;
    rollout()?;

    let after = pvc_size()?;
    if after != before {
        return fail(format!("the volume went from {before} to {after}"));
    }
    let printed = tool(
        &kubeconfig,
        "kubectl",
        &[
            "exec",
            "pact-postgres-0",
            "--",
            "psql",
            "-U",
            "pact",
            "-d",
            "pact",
            "-tA",
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            "select v from upgrade_check",
        ],
    )?;
    let rows = printed.trim_end_matches('\n');
    if rows != "kept" {
        return fail(format!("the row is gone, psql printed '{rows}'"));
    }
    println!(
        "the upgrade kept the {after} volume and its row, and the Postgres pod is Ready again"
    );
    Ok(())
}
