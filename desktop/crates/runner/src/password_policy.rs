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
/// The last line that the root script prints: the prefix and one result. They are the words of the
/// client library, which a test of the app checks.
const RESULT_PREFIX: &str = "OPEN_PACT_RESULT=";
const FAILED: &str = "failed:";
/// A failure of the write itself: the policy may or may not have changed.
const FAILED_WRITE: &str = "failed:write";
/// An interrupt after the write began: the policy may or may not have changed.
const FAILED_UNKNOWN: &str = "failed:unknown";

/// How the call ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Set {
    /// The script ran and wrote the new policy.
    Done,
    /// The owner closed the administrator prompt.
    Cancelled,
    /// The policy was not the one that the app read, so the script wrote nothing.
    PolicyChanged,
    /// Another change of the password length was running.
    Busy,
    /// The script stopped before the write, for this short reason: nothing was changed.
    Failed(String),
    /// The app cannot tell whether the policy changed: an error of the prompt that is not a
    /// cancel, a missing marker, or a write that failed. The policy is read again and the check
    /// runs.
    Unknown,
}

/// What the end of the output of the root script says. Only the last non-empty line counts, and it
/// must carry the marker; the text of an error is never read.
pub fn parse_result(stdout: &str) -> Set {
    let Some(line) = stdout.lines().map(str::trim).rfind(|line| !line.is_empty()) else {
        return Set::Unknown;
    };
    match line.strip_prefix(RESULT_PREFIX) {
        Some("ok") => Set::Done,
        Some("policy_changed") => Set::PolicyChanged,
        Some("busy") => Set::Busy,
        Some(FAILED_WRITE | FAILED_UNKNOWN) => Set::Unknown,
        Some(reason) if reason.starts_with(FAILED) => {
            Set::Failed(reason[FAILED.len()..].to_owned())
        }
        _ => Set::Unknown,
    }
}

/// The only environment of the administrator prompt: the system path, and the home and the language
/// of the user. Nothing else of this process, so that a variable that a user sets for the system is
/// not read by a script that runs as root.
pub fn administrator_env(home: Option<String>, lang: Option<String>) -> Vec<(String, String)> {
    let mut env = vec![(
        "PATH".to_owned(),
        "/usr/bin:/bin:/usr/sbin:/sbin".to_owned(),
    )];
    env.extend(home.map(|home| ("HOME".to_owned(), home)));
    env.extend(lang.map(|lang| ("LANG".to_owned(), lang)));
    env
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

/// Runs the root script of the client library as an administrator and reads its marker. The check
/// that follows shows the result.
pub fn run_as_administrator(runner: &Runner, shell_script: &str) -> Result<Set, String> {
    let runner = runner
        .with_timeout(PROMPT_TIME)
        .with_clean_env(&administrator_env(
            std::env::var("HOME").ok(),
            std::env::var("LANG").ok(),
        ));
    match runner.run(
        Path::new(OSASCRIPT),
        &["-e".to_owned(), administrator_script(shell_script)],
    ) {
        Ok(log) => Ok(parse_result(&log.stdout)),
        Err(error) if is_cancelled(&error) => Ok(Set::Cancelled),
        // Any other error of osascript, such as a wrong password or a timeout, says nothing about
        // the policy.
        Err(_) => Ok(Set::Unknown),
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

    #[test]
    fn the_last_line_is_the_answer_and_a_missing_marker_is_unknown() {
        assert_eq!(parse_result("OPEN_PACT_RESULT=ok\n"), Set::Done);
        assert_eq!(
            parse_result("noise\nOPEN_PACT_RESULT=policy_changed\n"),
            Set::PolicyChanged
        );
        assert_eq!(parse_result("OPEN_PACT_RESULT=busy"), Set::Busy);
        assert_eq!(
            parse_result("OPEN_PACT_RESULT=failed:scratch\n"),
            Set::Failed("scratch".into())
        );
        // A failed write may have changed the policy.
        assert_eq!(
            parse_result("OPEN_PACT_RESULT=failed:write\n"),
            Set::Unknown
        );
        assert_eq!(
            parse_result("OPEN_PACT_RESULT=failed:unknown\n"),
            Set::Unknown
        );
        assert_eq!(
            parse_result("OPEN_PACT_RESULT=failed:read\n"),
            Set::Failed("read".into())
        );
        // Only the last line counts: an earlier marker does not.
        assert_eq!(
            parse_result("OPEN_PACT_RESULT=ok\nsomething else\n"),
            Set::Unknown
        );
        for bad in [
            "",
            "\n",
            "ok",
            "OPEN_PACT_RESULT=",
            "OPEN_PACT_RESULT=other",
            "POLICY_CHANGED",
        ] {
            assert_eq!(parse_result(bad), Set::Unknown, "{bad}");
        }
    }

    #[test]
    fn the_prompt_gets_only_a_path_a_home_and_a_language() {
        let keys =
            |env: Vec<(String, String)>| env.into_iter().map(|(key, _)| key).collect::<Vec<_>>();
        assert_eq!(
            keys(administrator_env(
                Some("/Users/x".into()),
                Some("cs_CZ.UTF-8".into())
            )),
            ["PATH", "HOME", "LANG"]
        );
        assert_eq!(keys(administrator_env(None, None)), ["PATH"]);
        assert_eq!(
            administrator_env(None, None)[0].1,
            "/usr/bin:/bin:/usr/sbin:/sbin"
        );
    }

    /// The runner with a clean environment starts a command with those variables and no other.
    #[cfg(unix)]
    #[test]
    fn a_clean_runner_hides_every_variable_of_the_app_from_its_command() {
        let runner = Runner::default().with_clean_env(&administrator_env(
            Some("/Users/fictional".into()),
            Some("en_US.UTF-8".into()),
        ));
        let log = runner.run(Path::new("/usr/bin/env"), &[]).unwrap();
        let mut lines: Vec<&str> = log.stdout.lines().collect();
        lines.sort_unstable();
        assert_eq!(
            lines,
            [
                "HOME=/Users/fictional",
                "LANG=en_US.UTF-8",
                "PATH=/usr/bin:/bin:/usr/sbin:/sbin"
            ]
        );
    }
}
