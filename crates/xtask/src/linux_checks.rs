//! Runs the Linux checks for real inside Ubuntu and Fedora containers, one container per state
//! variant, and prints a distro/variant table. Fails when a container build or run exits
//! non-zero, a check panics, the run takes over LIMIT_MS, or any check differs from the value that
//! tests/linux/expected.txt lists for that distro and variant.

use crate::repo;
use anyhow::{Context, Result, bail};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

#[derive(clap::Args)]
pub struct Args {}

const COLS: &[&str] = &[
    "disk_encryption",
    "firewall",
    "screen_lock",
    "os_supported",
    "os_patch_age_days",
    "auto_login",
    "secure_boot",
    "antimalware_active",
];
pub(crate) const CHECKED: &[&str] = &[
    "disk_encryption",
    "firewall",
    "screen_lock",
    "os_supported",
    "os_patch_age_days",
    "auto_login",
    "secure_boot",
    "antimalware_active",
    "password_set",
];
pub(crate) const VARIANTS: &[&str] = &[
    "baseline",
    "firewalld-installed",
    "ufw-active",
    "ufw-active-disabled",
    "ufw-inactive",
    "gnome-default",
    "gnome-lock-5min",
    "gnome-lock-15min",
    "gnome-lock-off",
    "kde-5min",
    "kde-30min",
    "kde-off",
    "patch-real",
    "patch-stale",
    "patch-rotated",
    "patch-no-metadata",
    "patch-expired",
    "patch-apt-current",
    "patch-apt-pending",
    "patch-apt-no-packages",
    "patch-apt-orphan-release",
    "patch-apt-uncached-source",
    "patch-apt-multiarch-current",
    "patch-apt-foreign-missing",
    "patch-apt-empty-index",
    "patch-apt-empty-gzip",
    "patch-apt-older-index",
    "patch-apt-listed-empty",
    "eol",
    "autologin-gdm",
    "autologin-sddm",
    "autologin-lightdm",
    "autologin-off",
    "clamav-active",
    "clamav-inactive",
];
pub(crate) const DISTROS: &[&str] = &["ubuntu", "fedora"];

/// What a docker call printed (stdout and stderr together) and its exit code.
pub struct Output {
    pub code: i32,
    pub text: String,
}

/// The docker the checks talk to. The self test replaces it.
pub trait Docker {
    fn build(&self, platform: &str, apt_lists_date: &str, distro: &str) -> Result<bool>;
    fn run(&self, platform: &str, image: &str, variant: &str) -> Result<Output>;
}

struct RealDocker;

impl Docker for RealDocker {
    fn build(&self, platform: &str, apt_lists_date: &str, distro: &str) -> Result<bool> {
        let status = Command::new("docker")
            .args(["build", "--quiet", "--platform", platform, "--build-arg"])
            .arg(format!("APT_LISTS_DATE={apt_lists_date}"))
            .arg("-f")
            .arg(format!("tests/linux/Dockerfile.{distro}"))
            .args(["-t", &format!("open-pact-linux-{distro}"), "."])
            .stdout(Stdio::null())
            .status()?;
        Ok(status.success())
    }

    fn run(&self, platform: &str, image: &str, variant: &str) -> Result<Output> {
        let out = Command::new("docker")
            .args(["run", "--rm", "--platform", platform, image, variant])
            .output()?;
        let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&out.stderr));
        Ok(Output {
            code: out.status.code().unwrap_or(-1),
            text,
        })
    }
}

/// The allowed values ("a|b") for one cell of expected.txt. The most specific row wins: variant
/// over default, then exact distro over "*".
pub(crate) fn expected(table: &str, distro: &str, variant: &str, column: &str) -> String {
    let (mut best, mut value) = (0, String::new());
    for line in table.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if line.starts_with('#') || fields.len() < 3 {
            continue;
        }
        if (fields[0] == distro || fields[0] == "*")
            && (fields[1] == variant || fields[1] == "default")
        {
            let score = if fields[1] == variant { 10 } else { 0 } + i32::from(fields[0] == distro);
            for field in &fields[2..] {
                if field.split('=').next() == Some(column) && score > best {
                    best = score;
                    value = field[column.len() + 1..].to_string();
                }
            }
        }
    }
    value
}

/// True for a declared string value or an integer in an inclusive min..max range.
pub(crate) fn matches(value: &str, want: &str) -> bool {
    if let Some((low, high)) = want.split_once("..")
        && let (Ok(low), Ok(high)) = (low.parse::<u64>(), high.parse::<u64>())
    {
        let plain = value == "0" || (!value.starts_with('0') && value.len() <= 4);
        return plain
            && value.bytes().all(|b| b.is_ascii_digit())
            && !value.is_empty()
            && (low..=high).contains(&value.parse::<u64>().unwrap_or(u64::MAX));
    }
    !want.is_empty() && format!("|{want}|").contains(&format!("|{value}|"))
}

fn value_of(text: &str, key: &str) -> String {
    let prefix = format!("{key} = ");
    text.lines()
        .find_map(|l| l.strip_prefix(&prefix))
        .unwrap_or("")
        .to_string()
}

pub(crate) fn expected_table(root: &std::path::Path) -> Result<String> {
    let path = std::env::var_os("EXPECTED_FILE")
        .map_or_else(|| root.join("tests/linux/expected.txt"), PathBuf::from);
    Ok(std::fs::read_to_string(path)?)
}

/// Runs every variant; returns true when none failed.
pub fn check_all(
    docker: &dyn Docker,
    table: &str,
    platform: &str,
    limit_ms: i64,
    lists_date: &str,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<bool> {
    write!(out, "{:<8} {:<20}", "distro", "variant")?;
    for c in COLS {
        write!(out, " {:<12}", &c[..c.len().min(12)])?;
    }
    writeln!(out, " ms")?;
    let mut failed = false;
    for distro in DISTROS {
        if !docker.build(platform, lists_date, distro)? {
            writeln!(err, "build failed: {distro}")?;
            bail!("build failed: {distro}");
        }
        for variant in VARIANTS {
            let run = docker.run(platform, &format!("open-pact-linux-{distro}"), variant)?;
            let mut problems = String::new();
            if run.code != 0 {
                problems.push_str(&format!(" exit={}", run.code));
            }
            for c in CHECKED {
                let want = expected(table, distro, variant, c);
                let got = value_of(&run.text, c);
                if !matches(&got, &want) {
                    problems.push_str(&format!(" {c}={got}(want {want})"));
                }
            }
            let ms = value_of(&run.text, "elapsed_ms");
            let ms = if ms.is_empty() {
                "999999".to_string()
            } else {
                ms
            };
            if !ms.parse::<i64>().is_ok_and(|ms| ms <= limit_ms) {
                problems.push_str(" slow");
            }
            if !value_of(&run.text, "panic").is_empty() {
                problems.push_str(" panic");
            }
            write!(out, "{distro:<8} {variant:<20}")?;
            for c in COLS {
                write!(out, " {:<12}", value_of(&run.text, c))?;
            }
            writeln!(out, " {ms}")?;
            if !problems.is_empty() {
                writeln!(err, "  FAIL {distro}/{variant}:{problems}")?;
                failed = true;
            }
        }
    }
    Ok(!failed)
}

/// LIMIT_MS like ${LIMIT_MS:-3000}: unset or empty means 3000, a negative value fails every run.
pub fn limit_ms() -> Result<i64> {
    match std::env::var("LIMIT_MS") {
        Ok(v) if !v.is_empty() => v
            .trim()
            .parse()
            .with_context(|| format!("LIMIT_MS is not an integer: {v}")),
        _ => Ok(3000),
    }
}

pub fn run(_args: Args) -> Result<()> {
    let root = repo::root()?;
    std::env::set_current_dir(&root)?;
    let platform = match std::env::var("PLATFORM") {
        Ok(platform) if !platform.is_empty() => platform,
        _ if matches!(std::env::consts::ARCH, "aarch64" | "arm64") => "linux/arm64".to_string(),
        _ => "linux/amd64".to_string(),
    };
    let limit_ms = limit_ms()?;
    let date = crate::proc::output("date", &["+%F"])?;
    let passed = check_all(
        &RealDocker,
        &expected_table(&root)?,
        &platform,
        limit_ms,
        date.trim(),
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    )?;
    if !passed {
        bail!("some Linux checks failed");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TABLE: &str = "# comment\nubuntu default firewall=off os_patch_age_days=0..3650\n* ufw-active firewall=on\nubuntu ufw-active firewall=maybe\nfedora default firewall=unknown|off\n";

    #[test]
    fn the_most_specific_row_wins() {
        assert_eq!(expected(TABLE, "ubuntu", "baseline", "firewall"), "off");
        assert_eq!(expected(TABLE, "fedora", "ufw-active", "firewall"), "on");
        assert_eq!(expected(TABLE, "ubuntu", "ufw-active", "firewall"), "maybe");
        assert_eq!(expected(TABLE, "ubuntu", "baseline", "nothing"), "");
    }

    #[test]
    fn a_range_takes_only_plain_integers() {
        for value in ["0", "14", "3650"] {
            assert!(matches(value, "0..3650"), "{value}");
        }
        for value in [
            "-1",
            "3651",
            "unknown",
            "1.5",
            "01",
            "999999999999999999999999",
            "",
        ] {
            assert!(!matches(value, "0..3650"), "{value}");
        }
    }

    #[test]
    fn a_list_takes_one_declared_value() {
        assert!(matches("no", "yes|no"));
        assert!(!matches("maybe", "yes|no"));
        assert!(!matches("", ""));
    }
}
