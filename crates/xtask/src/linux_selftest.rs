//! Proves that linux-checks rejects wrong results and failed processes. A fake docker answers
//! every build and run, so no container starts.
//! Modes: ok (the expected values, exit 0), corrupt (one wrong cell, exit 0), unknowns (every
//! check "unknown", exit 0), exit77 (the expected values, exit 77).

use crate::linux_checks::{Docker, Output, check_all, expected, expected_table, limit_ms, matches};
use crate::repo;
use anyhow::{Result, bail};

#[derive(clap::Args)]
pub struct Args {}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Ok,
    Corrupt,
    Unknowns,
    Exit77,
}

struct Fake<'a> {
    table: &'a str,
    mode: Mode,
}

impl Docker for Fake<'_> {
    fn build(&self, _platform: &str, _lists_date: &str, _distro: &str) -> Result<bool> {
        Ok(true)
    }

    fn run(&self, _platform: &str, image: &str, variant: &str) -> Result<Output> {
        let distro = image.rsplit('-').next().unwrap_or("");
        let mut text = String::new();
        for c in [
            "disk_encryption",
            "firewall",
            "screen_lock",
            "os_supported",
            "os_patch_age_days",
            "password_set",
            "auto_login",
            "secure_boot",
            "antimalware_active",
            "remote_wipe",
        ] {
            let want = expected(self.table, distro, variant, c);
            let mut value = want
                .split('|')
                .next()
                .unwrap_or("")
                .split("..")
                .next()
                .unwrap_or("")
                .to_string();
            if self.mode == Mode::Unknowns {
                value = "unknown".into();
            }
            if self.mode == Mode::Corrupt
                && distro == "ubuntu"
                && variant == "ufw-active"
                && c == "firewall"
            {
                value = "off".into();
            }
            text.push_str(&format!("{c} = {value}\n"));
        }
        text.push_str("elapsed_ms = 10\n");
        Ok(Output {
            code: if self.mode == Mode::Exit77 { 77 } else { 0 },
            text,
        })
    }
}

/// The exit code that linux-checks would give for a mode: 0 when every check passed.
fn exit_of(table: &str, mode: Mode, limit_ms: i64) -> i32 {
    let fake = Fake { table, mode };
    match check_all(
        &fake,
        table,
        "linux/amd64",
        limit_ms,
        "2026-01-01",
        &mut std::io::sink(),
        &mut std::io::sink(),
    ) {
        Ok(true) => 0,
        _ => 1,
    }
}

pub fn run(_args: Args) -> Result<()> {
    let limit = limit_ms()?;
    let table = expected_table(&repo::root()?)?;
    let mut status = 0;
    for value in ["0", "14", "3650"] {
        if !matches(value, "0..3650") {
            status = 1;
        }
    }
    for value in [
        "-1",
        "3651",
        "unknown",
        "1.5",
        "01",
        "999999999999999999999999",
    ] {
        if matches(value, "0..3650") {
            println!("FAIL range accepted {value}");
            status = 1;
        }
    }
    for (name, mode, pass) in [
        ("ok", Mode::Ok, true),
        ("corrupt", Mode::Corrupt, false),
        ("unknowns", Mode::Unknowns, false),
        ("exit77", Mode::Exit77, false),
    ] {
        let rc = exit_of(&table, mode, limit);
        if (pass && rc == 0) || (!pass && rc != 0) {
            println!("ok   {name} -> exit {rc}");
        } else {
            println!(
                "FAIL {name} -> exit {rc}, wanted {}",
                if pass { "pass" } else { "fail" }
            );
            status = 1;
        }
    }
    if status != 0 {
        bail!("the linux-checks self test failed");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table() -> String {
        expected_table(&repo::root().unwrap()).unwrap()
    }

    #[test]
    fn the_expected_values_pass() {
        assert_eq!(exit_of(&table(), Mode::Ok, 3000), 0);
    }

    #[test]
    fn one_wrong_cell_fails() {
        assert_ne!(exit_of(&table(), Mode::Corrupt, 3000), 0);
    }

    #[test]
    fn all_unknown_results_fail() {
        assert_ne!(exit_of(&table(), Mode::Unknowns, 3000), 0);
    }

    #[test]
    fn a_failed_process_fails() {
        assert_ne!(exit_of(&table(), Mode::Exit77, 3000), 0);
    }
}
