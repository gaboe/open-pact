//! The one button of the issue view that raises the minimum password length of a personal Mac. The
//! app starts the hidden command `password-policy raise --min N` of the installed client through
//! `osascript`, so that macOS asks for an administrator password in its own prompt and the whole
//! read-modify-write runs as root in one step. The app writes no file for it. Every command goes
//! through the Runner, so the Terminal strip shows it.

use crate::{Runner, shell_quote};
use std::path::Path;
use std::time::Duration;

const OSASCRIPT: &str = "/usr/bin/osascript";
/// The time the owner has to type the administrator password.
const PROMPT_TIME: Duration = Duration::from_secs(300);

/// How the call ended, when it did not fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Set {
    /// The step ran: it raised the minimum, or the policy was already at least that long.
    Done,
    /// The owner closed the administrator prompt.
    Cancelled,
}

/// The AppleScript that runs the root step of the client after the prompt of macOS. The path of the
/// client is quoted for the shell first and for AppleScript second.
pub fn administrator_script(client: &Path, min: i32) -> String {
    let line = format!(
        "{} password-policy raise --min {min}",
        shell_quote(&client.to_string_lossy())
    );
    let escaped = line.replace('\\', "\\\\").replace('"', "\\\"");
    format!("do shell script \"{escaped}\" with administrator privileges")
}

/// osascript ends with error -128 when the owner cancels its prompt.
pub fn is_cancelled(error: &str) -> bool {
    error.contains("(-128)") || error.contains("User canceled")
}

/// Raises the minimum as an administrator. The check that follows shows the result.
pub fn raise_min_length(runner: &Runner, client: &Path, min: i32) -> Result<Set, String> {
    let script = administrator_script(client, min);
    match runner
        .with_timeout(PROMPT_TIME)
        .run(Path::new(OSASCRIPT), &["-e".to_owned(), script])
    {
        Ok(_) => Ok(Set::Done),
        Err(error) if is_cancelled(&error) => Ok(Set::Cancelled),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_script_runs_the_quoted_client_as_an_administrator() {
        let script =
            administrator_script(Path::new("/Users/ada lovelace/it's/open-pact-client"), 12);
        assert_eq!(
            script,
            "do shell script \"'/Users/ada lovelace/it'\\\\''s/open-pact-client' password-policy raise --min 12\" with administrator privileges"
        );
    }

    #[test]
    fn a_double_quote_and_a_backslash_in_the_path_are_escaped_for_applescript() {
        let script = administrator_script(Path::new("/tmp/a\"b\\c/open-pact-client"), 10);
        assert_eq!(
            script,
            "do shell script \"'/tmp/a\\\"b\\\\c/open-pact-client' password-policy raise --min 10\" with administrator privileges"
        );
    }

    #[test]
    fn a_plain_path_stays_unquoted() {
        assert_eq!(
            administrator_script(Path::new("/usr/local/bin/open-pact-client"), 8),
            "do shell script \"/usr/local/bin/open-pact-client password-policy raise --min 8\" with administrator privileges"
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
}
