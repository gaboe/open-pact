//! Temporary: compares the native Windows reads with the pinned windows.ps1. The coordinator deletes
//! this file, its `mod` line and .github/workflows/windows-parity.yml before the merge.
//!
//! Run on a Windows machine, as an administrator, a standard user and SYSTEM:
//! `OPEN_PACT_PARITY_REFERENCE=<windows.ps1 of the commit before the port> cargo test -p
//! open-pact-client windows_parity -- --ignored --nocapture`.
//! It runs the reference script, then `batch()`, and prints one row per key.

use std::collections::BTreeSet;
use std::time::Duration;

use super::{batch, parse_values};
use crate::checks::exec::capture_with_stdin;

const BOOTSTRAP: &str = "$r = New-Object IO.StreamReader([Console]::OpenStandardInput(), (New-Object Text.UTF8Encoding $false)); . ([scriptblock]::Create($r.ReadToEnd()))";
const RUN_SECTION: &str = "function RunSection([scriptblock]$work) { & $work }";
/// Times each section and names it by its first `Emit`; the line goes to stderr.
const TIMED_RUN_SECTION: &str = "function RunSection([scriptblock]$work) { $timer = [Diagnostics.Stopwatch]::StartNew(); & $work; $timer.Stop(); $name = [regex]::Match($work.ToString(), \"Emit '([a-z_]+)'\").Groups[1].Value; [Console]::Error.WriteLine('section_ms' + [char]9 + $name + [char]9 + $timer.ElapsedMilliseconds) }";

/// `browsers` is JSON whose key order and escapes differ between PowerShell and Rust, so it is
/// compared as a value.
fn same(key: &str, reference: &str, native: &str) -> bool {
    if reference == native {
        return true;
    }
    if key != "browsers" {
        return false;
    }
    match (
        serde_json::from_str::<serde_json::Value>(reference),
        serde_json::from_str::<serde_json::Value>(native),
    ) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

#[test]
#[ignore = "runs on a Windows machine against the pinned reference script"]
fn windows_parity() {
    let path = std::env::var("OPEN_PACT_PARITY_REFERENCE")
        .expect("OPEN_PACT_PARITY_REFERENCE names the windows.ps1 of the commit before the port");
    let script = std::fs::read_to_string(&path).expect("the reference script is readable");
    let timed = script.replace(RUN_SECTION, TIMED_RUN_SECTION);
    assert_ne!(
        timed, script,
        "the reference script has no RunSection definition"
    );
    let output = capture_with_stdin(
        &crate::machine::system_powershell().to_string_lossy(),
        &[
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            BOOTSTRAP,
        ],
        timed.as_bytes(),
        Duration::from_secs(180),
    )
    .expect("the reference script runs");
    let reference = parse_values(&output.stdout);
    for line in output.stderr.lines() {
        println!("reference|{line}");
    }
    let native = batch();
    for part in native.diagnostics.split("; ") {
        println!("native|{part}");
    }
    let keys: BTreeSet<&String> = reference.keys().chain(native.values.keys()).collect();
    let mut different = Vec::new();
    for key in keys {
        let left = reference.get(key).map(String::as_str);
        let right = native.values.get(key).map(String::as_str);
        let equal = matches!((left, right), (Some(l), Some(r)) if same(key, l, r));
        println!(
            "parity|{key}|reference={left:?}|native={right:?}|{}",
            if equal { "same" } else { "DIFFERENT" }
        );
        if !equal {
            different.push(key.clone());
        }
    }
    assert!(different.is_empty(), "keys that differ: {different:?}");
}
