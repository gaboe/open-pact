//! The one button of the issue view that raises the minimum password length of a personal Mac. The
//! app reads and edits the policy as the user (the library does), then hands macOS one shell script
//! through `osascript`, so that macOS asks for an administrator password in its own prompt. The
//! script runs only Apple system tools on data that it carries: it never starts a program of this
//! app or of the user. Every command goes through the Runner, so the Terminal strip shows it.

use crate::Runner;
use std::path::Path;
use std::time::Duration;

const OSASCRIPT: &str = "/usr/bin/osascript";
/// The time the owner has to type the administrator password.
const PROMPT_TIME: Duration = Duration::from_secs(300);
/// What the script prints when the policy changed after the app read it, and when another change
/// holds the lock. They are the words of the client library.
const POLICY_CHANGED: &str = "POLICY_CHANGED";
const ANOTHER_CHANGE: &str = "ANOTHER_CHANGE_RUNNING";

/// How the call ended, when it did not fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Set {
    /// The script ran and wrote the new policy.
    Done,
    /// The owner closed the administrator prompt.
    Cancelled,
    /// The policy was not the one that the app read, so the script wrote nothing.
    PolicyChanged,
    /// Another change of the password length was running.
    Busy,
}

/// The AppleScript that runs the root script after the prompt of macOS. Backslashes, double quotes
/// and line breaks of the script are escaped for AppleScript, and nothing else is changed.
pub fn administrator_script(shell_script: &str) -> String {
    let escaped = shell_script
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n");
    format!("do shell script \"{escaped}\" with administrator privileges")
}

/// osascript ends with error -128 when the owner cancels its prompt.
pub fn is_cancelled(error: &str) -> bool {
    error.contains("(-128)") || error.contains("User canceled")
}

/// Runs the root script of the client library as an administrator. The check that follows shows
/// the result.
pub fn run_as_administrator(runner: &Runner, shell_script: &str) -> Result<Set, String> {
    match runner.with_timeout(PROMPT_TIME).run(
        Path::new(OSASCRIPT),
        &["-e".to_owned(), administrator_script(shell_script)],
    ) {
        Ok(_) => Ok(Set::Done),
        Err(error) if is_cancelled(&error) => Ok(Set::Cancelled),
        Err(error) if error.contains(POLICY_CHANGED) => Ok(Set::PolicyChanged),
        Err(error) if error.contains(ANOTHER_CHANGE) => Ok(Set::Busy),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The reverse of the AppleScript escapes: what AppleScript reads from the string literal.
    fn unescape(literal: &str) -> String {
        let mut out = String::new();
        let mut chars = literal.chars();
        while let Some(c) = chars.next() {
            if c != '\\' {
                out.push(c);
                continue;
            }
            match chars.next() {
                Some('n') => out.push('\n'),
                Some(other) => out.push(other),
                None => panic!("a lone backslash ends the literal"),
            }
        }
        out
    }

    fn literal_of(script: &str) -> String {
        let inner = script
            .strip_prefix("do shell script \"")
            .and_then(|rest| rest.strip_suffix("\" with administrator privileges"))
            .expect("the shape of the AppleScript");
        // An unescaped double quote would end the literal early.
        let mut escaped = false;
        for c in inner.chars() {
            assert!(escaped || c != '"', "a bare double quote in {inner}");
            escaped = !escaped && c == '\\';
        }
        assert!(!inner.contains('\n'), "a raw line break in the literal");
        inner.to_owned()
    }

    #[test]
    fn the_script_text_round_trips_through_the_applescript_string() {
        let shell = "export PATH=/usr/bin\nd=$(/usr/bin/mktemp -d /private/var/tmp/x.XXXXXX)\n\
            echo \"a\\b\" 'it'\\''s' $$ `id`\n/usr/bin/base64 -D > \"$d/p\" <<'EOF'\nQUJDRA==\nEOF\n";
        let applescript = administrator_script(shell);
        assert_eq!(unescape(&literal_of(&applescript)), shell);
    }

    #[test]
    fn a_plain_script_is_wrapped_and_only_quotes_backslashes_and_breaks_change() {
        assert_eq!(
            administrator_script("echo hi"),
            "do shell script \"echo hi\" with administrator privileges"
        );
        assert_eq!(
            administrator_script("a\"b\\c\nd"),
            "do shell script \"a\\\"b\\\\c\\nd\" with administrator privileges"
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
