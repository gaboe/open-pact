//! Sets the minimum password length of a personal Mac with the one button of the issue view. The
//! app reads the global account policy, builds the new policy with the client library, and gives it
//! to `pwpolicy setaccountpolicies` through `osascript`, so that macOS asks for an administrator
//! password in its own prompt. Every command goes through the Runner, so the Terminal strip shows it.

use crate::{Runner, args, shell_quote};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

const PWPOLICY: &str = "/usr/bin/pwpolicy";
const OSASCRIPT: &str = "/usr/bin/osascript";
/// The file of the new policy, in the home of the client. It is made private and deleted after the call.
const POLICY_FILE: &str = "password-policy.plist";
/// The time the owner has to type the administrator password.
const PROMPT_TIME: Duration = Duration::from_secs(300);

/// How the call ended, when it did not fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Set {
    Changed,
    /// The owner closed the administrator prompt.
    Cancelled,
}

/// The AppleScript that runs the policy file as root, after the prompt of macOS.
pub fn administrator_script(policy: &Path) -> String {
    let line = format!(
        "{PWPOLICY} setaccountpolicies {}",
        shell_quote(&policy.to_string_lossy())
    );
    let escaped = line.replace('\\', "\\\\").replace('"', "\\\"");
    format!("do shell script \"{escaped}\" with administrator privileges")
}

/// `osascript` ends with error -128 when the owner cancels its prompt.
pub fn is_cancelled(error: &str) -> bool {
    error.contains("(-128)") || error.contains("User canceled")
}

#[cfg(target_os = "macos")]
fn policy_with(text: &str, min: i32) -> Result<String, String> {
    open_pact_client::password_policy_with_min_length(text, min)
}

#[cfg(not(target_os = "macos"))]
fn policy_with(_text: &str, _min: i32) -> Result<String, String> {
    Err("The password length is set only on a Mac.".into())
}

fn write_private(path: &Path, text: &str) -> Result<(), String> {
    let _ = std::fs::remove_file(path);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .open(path)
        .and_then(|mut file| file.write_all(text.as_bytes()))
        .map_err(|error| {
            format!(
                "The new policy could not be written to {}: {error}",
                path.display()
            )
        })
}

/// Reads the policy, builds the new one, and applies it as an administrator. The file is deleted
/// whatever the result is.
pub fn set_min_length(runner: &Runner, home: &Path, min: i32) -> Result<Set, String> {
    let read = runner.run(Path::new(PWPOLICY), &args(&["getaccountpolicies"]))?;
    let policy = policy_with(&read.stdout, min)?;
    let path: PathBuf = home.join(POLICY_FILE);
    write_private(&path, &policy)?;
    let script = administrator_script(&path);
    let applied = runner
        .with_timeout(PROMPT_TIME)
        .run(Path::new(OSASCRIPT), &["-e".to_owned(), script]);
    let _ = std::fs::remove_file(&path);
    match applied {
        Ok(_) => Ok(Set::Changed),
        Err(error) if is_cancelled(&error) => Ok(Set::Cancelled),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_script_runs_the_quoted_path_as_an_administrator() {
        let script =
            administrator_script(Path::new("/Users/ada lovelace/it's/password-policy.plist"));
        assert_eq!(
            script,
            "do shell script \"/usr/bin/pwpolicy setaccountpolicies '/Users/ada lovelace/it'\\\\''s/password-policy.plist'\" with administrator privileges"
        );
    }

    #[test]
    fn a_plain_path_stays_unquoted() {
        assert_eq!(
            administrator_script(Path::new("/home/a/password-policy.plist")),
            "do shell script \"/usr/bin/pwpolicy setaccountpolicies /home/a/password-policy.plist\" with administrator privileges"
        );
    }

    #[test]
    fn a_closed_prompt_is_not_a_failure() {
        assert!(is_cancelled(
            "0:100: execution error: User canceled. (-128)"
        ));
        assert!(!is_cancelled(
            "execution error: Authentication failed. (-60007)"
        ));
    }

    #[cfg(unix)]
    #[test]
    fn the_policy_file_is_private_and_replaced() {
        use std::os::unix::fs::PermissionsExt;
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join(POLICY_FILE);
        std::fs::write(&path, "old").unwrap();
        write_private(&path, "new").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
