//! Runs the Linux container scenarios: a cache regression check of the Dockerfile, then Ubuntu
//! and Fedora scenarios, and on Ubuntu a privileged systemd container. Env: PLATFORM
//! (linux/amd64 or linux/arm64), DISTROS (default "ubuntu fedora"), SYSTEMD=0 to omit the systemd scenario.

use crate::{proc, repo};
use anyhow::{Result, bail, ensure};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(clap::Args)]
pub struct Args {}

/// A finished docker call.
struct Done {
    code: i32,
    out: String,
    err: String,
}

fn docker(args: &[&str], input: Option<&str>) -> Result<Done> {
    let mut child = Command::new("docker")
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(input) = input {
        child.stdin.take().unwrap().write_all(input.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    Ok(Done {
        code: out.status.code().unwrap_or(-1),
        out: String::from_utf8_lossy(&out.stdout).into_owned(),
        err: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

fn docker_ok(args: &[&str], input: Option<&str>) -> Result<Done> {
    let done = docker(args, input)?;
    ensure!(
        done.code == 0,
        "docker {} failed with {}: {}{}",
        args.join(" "),
        done.code,
        done.out,
        done.err
    );
    Ok(done)
}

/// Builds the Dockerfile's build stage on a tiny workspace twice, with the same file timestamp and
/// a changed source, and checks that the second build holds the changed source.
fn cache_regression(dockerfile: &Path, platform: &str) -> Result<()> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let image = format!("open-pact-cache-regression-{nanos:x}");
    let result = (|| -> Result<()> {
        let dir = crate::smoke::Scratch::new()?;
        let root = dir.path("fixture");
        let write = |name: &str, text: &str| -> Result<()> {
            let path = root.join(name);
            fs::create_dir_all(path.parent().unwrap())?;
            Ok(fs::write(path, text)?)
        };
        fs::create_dir_all(root.join("examples"))?;
        write("docs/controls.md", "fictional build context\n")?;
        write("PAPER.md", "")?;
        write("deploy/compose/demo-witness.key", "fictional\n")?;
        write("README.md", "")?;
        write("clippy.toml", "")?;
        write("tests/linux/expected.txt", "# fictional\n")?;
        write("desktop/crates/client/tests/gui_check/status.json", "{}\n")?;
        for name in [
            "desktop/Cargo.toml",
            "desktop/scripts/install-desktop.ps1",
            "desktop/scripts/sign-macos.sh",
            "desktop/scripts/build-macos-pkg.sh",
            "desktop/scripts/macos-pkg-postinstall",
            "desktop/crates/runner/src/update.rs",
            "desktop/crates/runner/src/client.rs",
            "packaging/windows/open-pact-client.wxs",
            "packaging/windows/tests/fail-late.wxs",
            "scripts/verify-client-release.sh",
            "scripts/packaging/install-wix.ps1",
            ".github/workflows/fixture.yml",
        ] {
            write(name, "fictional\n")?;
        }
        write(
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/open-pact-client\", \"crates/xtask\"]\nresolver = \"2\"\n",
        )?;
        write(
            "Cargo.lock",
            "version = 4\n\n[[package]]\nname = \"open-pact-client\"\nversion = \"0.0.0\"\n\n[[package]]\nname = \"xtask\"\nversion = \"0.0.0\"\n",
        )?;
        write(
            "crates/open-pact-client/src/lib.rs",
            "pub fn fixture() {}\n",
        )?;
        write(
            "crates/open-pact-client/Cargo.toml",
            "[package]\nname = \"open-pact-client\"\nversion = \"0.0.0\"\nedition = \"2021\"\n",
        )?;
        write(
            "crates/xtask/Cargo.toml",
            "[package]\nname = \"xtask\"\nversion = \"0.0.0\"\nedition = \"2021\"\n",
        )?;
        write("crates/xtask/src/bin/linux-scenarios.rs", "fn main() {}\n")?;
        let source = root.join("crates/open-pact-client/src/main.rs");
        for value in ["first", "second"] {
            fs::write(
                &source,
                format!("fn main() {{\n    println!(\"{value}\");\n}}\n"),
            )?;
            fs::File::options()
                .write(true)
                .open(&source)?
                .set_modified(UNIX_EPOCH + Duration::from_secs(1_600_000_000))?;
            docker_ok(
                &[
                    "build",
                    "--platform",
                    platform,
                    "--target",
                    "build",
                    "-f",
                    &dockerfile.to_string_lossy(),
                    "-t",
                    &image,
                    &root.to_string_lossy(),
                ],
                None,
            )?;
            let actual = docker_ok(
                &[
                    "run",
                    "--rm",
                    "--platform",
                    platform,
                    &image,
                    "/open-pact-client",
                ],
                None,
            )?
            .out
            .trim()
            .to_string();
            ensure!(actual == value, "{value:?} != {actual:?}");
            println!("PASS exact source with preserved timestamp: {actual}");
        }
        Ok(())
    })();
    let _ = docker(&["image", "rm", "-f", &image], None);
    result
}

/// Removes a container when the scenario ends.
struct Container(String);

impl Drop for Container {
    fn drop(&mut self) {
        let _ = docker(&["rm", "--force", &self.0], None);
    }
}

/// The systemd scenario in a privileged container. Returns what it printed; a host that cannot
/// start the manager prints the observed reason as SKIP.
fn systemd(image: &str, platform: &str) -> Result<String> {
    let mut log = String::new();
    let started = docker(
        &[
            "run",
            "--rm",
            "--detach",
            "--tty",
            "--env",
            "container=docker",
            "--privileged",
            "--cgroupns=private",
            "--platform",
            platform,
            "--tmpfs",
            "/run",
            "--tmpfs",
            "/run/lock",
            image,
            "/sbin/init",
        ],
        None,
    )?;
    if started.code != 0 {
        return Ok(format!("SKIP systemd container start: {}\n", started.err));
    }
    let container = Container(started.out.trim().to_string());
    let c = container.0.as_str();
    let execute = |log: &mut String, args: &[&str], check: bool| -> Result<Done> {
        let mut all = vec!["exec", c];
        all.extend(args);
        let done = docker(&all, None)?;
        if check && done.code != 0 {
            print!("{log}{}{}", done.out, done.err);
            bail!("docker exec {} failed with {}", args.join(" "), done.code);
        }
        log.push_str(&done.out);
        Ok(done)
    };
    let mut ready = false;
    for _ in 0..30 {
        if execute(
            &mut log,
            &["systemctl", "is-active", "multi-user.target"],
            false,
        )?
        .code
            == 0
        {
            ready = true;
            break;
        }
        if docker_ok(&["inspect", "--format", "{{.State.Running}}", c], None)?
            .out
            .trim()
            == "false"
        {
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    if !ready {
        let logs = docker(&["logs", c], None)?;
        let state = docker(&["inspect", "--format", "{{json .State}}", c], None)?;
        log.push_str(&format!(
            "SKIP systemd manager unavailable: {}{}{}\n",
            logs.out, logs.err, state.out
        ));
        return Ok(log);
    }
    if platform == "linux/amd64" && matches!(std::env::consts::ARCH, "aarch64" | "arm64") {
        // The emulator needs writable executable memory in these test-container services.
        for service in ["systemd-logind.service", "systemd-journald.service"] {
            let dir = format!("/etc/systemd/system/{service}.d");
            execute(
                &mut log,
                &[
                    "sh",
                    "-c",
                    &format!(
                        "mkdir -p {dir} && printf '[Service]\\nMemoryDenyWriteExecute=no\\n' > {dir}/fictional-emulation.conf"
                    ),
                ],
                true,
            )?;
        }
        execute(&mut log, &["systemctl", "daemon-reload"], true)?;
        execute(
            &mut log,
            &[
                "systemctl",
                "reset-failed",
                "systemd-logind.service",
                "systemd-journald.service",
            ],
            true,
        )?;
        execute(
            &mut log,
            &[
                "systemctl",
                "restart",
                "systemd-journald.service",
                "systemd-logind.service",
            ],
            true,
        )?;
        log.push_str("Test container: MemoryDenyWriteExecute=no for logind and journald under x86-on-ARM emulation\n");
    }
    execute(
        &mut log,
        &["useradd", "--create-home", "fictional-timer"],
        true,
    )?;
    let uid = execute(&mut log, &["id", "-u", "fictional-timer"], true)?
        .out
        .trim()
        .to_string();
    execute(
        &mut log,
        &["loginctl", "enable-linger", "fictional-timer"],
        true,
    )?;
    execute(
        &mut log,
        &["systemctl", "start", &format!("user@{uid}.service")],
        true,
    )?;
    let home = "/home/fictional-timer/pact";
    let runtime = format!("XDG_RUNTIME_DIR=/run/user/{uid}");
    let as_user = |rest: &[&str]| -> Vec<String> {
        let mut args: Vec<String> = ["runuser", "-u", "fictional-timer", "--", "env", &runtime]
            .iter()
            .map(ToString::to_string)
            .collect();
        args.extend(rest.iter().map(ToString::to_string));
        args
    };
    let user = |log: &mut String, rest: &[&str], check: bool| -> Result<Done> {
        let args = as_user(rest);
        execute(
            log,
            &args.iter().map(String::as_str).collect::<Vec<_>>(),
            check,
        )
    };
    let fixture = format!("OPEN_PACT_SCHEDULE_FIXTURE={home}");
    user(
        &mut log,
        &[
            &fixture,
            "open-pact-checks",
            "prepare_linux_schedule_home",
            "--ignored",
            "--nocapture",
        ],
        true,
    )?;
    // The fixture manifest defines [schedule] with a loopback probe; the owner only says yes.
    let installed = user(
        &mut log,
        &["open-pact-client", "--home", home, "schedule", "on"],
        true,
    )?
    .out;
    ensure!(installed.contains("schedule: install"), "{installed}");
    let digest: String = Sha256::digest(home.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let task = format!("org.open-pact.report.{}", &digest[..16]);
    ensure!(
        user(
            &mut log,
            &["systemctl", "--user", "is-active", &format!("{task}.timer")],
            true
        )?
        .out
        .trim()
            == "active",
        "the timer is not active"
    );
    user(
        &mut log,
        &["systemctl", "--user", "start", &format!("{task}.service")],
        true,
    )?;
    ensure!(
        user(
            &mut log,
            &[
                "systemctl",
                "--user",
                "show",
                &format!("{task}.service"),
                "--property=Result",
                "--value"
            ],
            true
        )?
        .out
        .trim()
            == "success",
        "the service did not succeed"
    );
    let removed = user(
        &mut log,
        &["open-pact-client", "--home", home, "schedule", "off"],
        true,
    )?
    .out;
    ensure!(removed.contains("schedule: remove"), "{removed}");
    ensure!(
        user(
            &mut log,
            &["systemctl", "--user", "is-active", &format!("{task}.timer")],
            false
        )?
        .code
            != 0,
        "the timer is still active"
    );
    ensure!(
        user(
            &mut log,
            &[
                "systemctl",
                "--user",
                "is-enabled",
                &format!("{task}.timer")
            ],
            false
        )?
        .code
            != 0,
        "the timer is still enabled"
    );
    log.push_str("PASS native systemd user timer install, run off VPN, and uninstall\n");

    let marker = |log: &mut String| -> Result<u64> {
        execute(log, &["journalctl", "--sync"], true)?;
        let out = execute(
            log,
            &[
                "open-pact-checks",
                "print_linux_detection_marker",
                "--ignored",
                "--nocapture",
            ],
            true,
        )?
        .out;
        let digits = out
            .split("linux_detection_marker = Read(Some(")
            .nth(1)
            .and_then(|r| {
                let digits: String = r.chars().take_while(char::is_ascii_digit).collect();
                r[digits.len()..].starts_with("))").then_some(digits)
            });
        match digits.and_then(|d| d.parse().ok()) {
            Some(value) => Ok(value),
            None => bail!("{out}"),
        }
    };
    let detection = |log: &mut String, message: &str| -> Result<()> {
        execute(
            log,
            &[
                "linux-scenarios",
                "journal-fixture",
                &format!("/fictional/{message}: Fictional.Test FOUND"),
            ],
            true,
        )
        .map(|_| ())
    };
    let initial = execute(
        &mut log,
        &[
            "open-pact-checks",
            "print_linux_detection_marker",
            "--ignored",
            "--nocapture",
        ],
        true,
    )?
    .out;
    ensure!(
        initial.contains("linux_detection_marker = Read(None)"),
        "{initial}"
    );
    detection(&mut log, "first")?;
    let first = marker(&mut log)?;
    detection(&mut log, "second")?;
    let second = marker(&mut log)?;
    ensure!(second > first, "{first} {second}");
    log.push_str("PASS trusted system journal detects advancing ClamAV fixture records\n");
    Ok(log)
}

/// A failed systemd start must print its reason and leave no container behind.
fn failed_start(image: &str, platform: &str) -> Result<()> {
    let invalid = format!("{image}-fictional-invalid-init");
    docker_ok(
        &["build", "--platform", platform, "-t", &invalid, "-"],
        Some(&format!(
            "FROM {image}\nENTRYPOINT [\"/fictional/missing-init\"]\n"
        )),
    )?;
    let containers = || -> Result<Vec<String>> {
        Ok(docker_ok(
            &[
                "ps",
                "--all",
                "--filter",
                &format!("ancestor={invalid}"),
                "--format",
                "{{.ID}}",
            ],
            None,
        )?
        .out
        .split_whitespace()
        .map(String::from)
        .collect())
    };
    let result = (|| -> Result<()> {
        let out = systemd(&invalid, platform)?;
        print!("{out}");
        ensure!(out.contains("SKIP systemd container start"), "{out}");
        let left = containers()?;
        ensure!(left.is_empty(), "Failed start left containers: {left:?}");
        println!("PASS failed systemd start removes its container");
        Ok(())
    })();
    for container in containers().unwrap_or_default() {
        docker_ok(&["rm", "--force", &container], None)?;
    }
    docker_ok(&["image", "rm", &invalid], None)?;
    result
}

pub fn run(_args: Args) -> Result<()> {
    let root = repo::root()?;
    std::env::set_current_dir(&root)?;
    let platform = match std::env::var("PLATFORM") {
        Ok(platform) if !platform.is_empty() => platform,
        _ if matches!(std::env::consts::ARCH, "aarch64" | "arm64") => "linux/arm64".to_string(),
        _ => "linux/amd64".to_string(),
    };
    cache_regression(&root.join("tests/linux-docker/Dockerfile"), &platform)?;
    let mut systemd_result = "not run".to_string();
    let distros = std::env::var("DISTROS")
        .ok()
        .filter(|d| !d.is_empty())
        .unwrap_or_else(|| "ubuntu fedora".into());
    let with_systemd = std::env::var("SYSTEMD")
        .ok()
        .filter(|v| !v.is_empty())
        .is_none_or(|v| v == "1");
    for distro in distros.split_whitespace() {
        let image = format!("open-pact-linux-v31-{distro}");
        proc::run(
            "docker",
            &[
                "build",
                "--platform",
                &platform,
                "--target",
                distro,
                "-f",
                "tests/linux-docker/Dockerfile",
                "-t",
                &image,
                ".",
            ],
        )?;
        proc::run("docker", &["run", "--rm", "--platform", &platform, &image])?;
        if distro == "ubuntu" && with_systemd {
            let output = systemd(&image, &platform)?;
            print!("{output}");
            systemd_result = if output.contains("SKIP systemd") {
                "SKIP (see reason above)"
            } else {
                "PASS"
            }
            .to_string();
            failed_start(&image, &platform)?;
        }
    }
    println!("Linux Docker scenarios: PASS\nSystemd scenario: {systemd_result}");
    Ok(())
}
