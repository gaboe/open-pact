use anyhow::{Context, Result, bail};
use std::ffi::OsStr;
use std::process::Command;

fn command_line(program: &str, args: &[&OsStr]) -> String {
    let mut line = program.to_string();
    for arg in args {
        line.push(' ');
        line.push_str(&arg.to_string_lossy());
    }
    line
}

/// Runs a command and returns its stdout. The error names the command line and its stderr.
pub fn output<S: AsRef<OsStr>>(program: &str, args: &[S]) -> Result<String> {
    let args: Vec<&OsStr> = args.iter().map(AsRef::as_ref).collect();
    let line = command_line(program, &args);
    let out = Command::new(program)
        .args(&args)
        .output()
        .with_context(|| format!("start `{line}`"))?;
    if !out.status.success() {
        bail!(
            "`{line}` failed with {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Runs a command with the output of this process; fails on a non-zero exit.
pub fn run<S: AsRef<OsStr>>(program: &str, args: &[S]) -> Result<()> {
    let args: Vec<&OsStr> = args.iter().map(AsRef::as_ref).collect();
    let line = command_line(program, &args);
    let status = Command::new(program)
        .args(&args)
        .status()
        .with_context(|| format!("start `{line}`"))?;
    if !status.success() {
        bail!("`{line}` failed with {status}");
    }
    Ok(())
}

/// Calls the `gh` CLI, so its login and `GH_REPO` stay as they are today and tests can stub it.
pub fn gh<S: AsRef<OsStr>>(args: &[S]) -> Result<String> {
    output("gh", args)
}
