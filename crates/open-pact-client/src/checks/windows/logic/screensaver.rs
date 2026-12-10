//! The screen saver record of one user: `ScreenSaveActive|ScreenSaverIsSecure|ScreenSaveTimeOut|valid`,
//! as `UserScreenSaver` of windows.ps1 built it.

/// What `Test-Path -PathType Leaf` found at a path.
pub(crate) enum Probe {
    File,
    NotFile,
    /// The test itself failed: the script's `catch` left the answer at `unknown`.
    Unreadable,
}

/// The value of a screen saver setting: the policy key wins over the user's own key.
pub(crate) fn effective(policy: String, local: impl FnOnce() -> String) -> String {
    if policy.is_empty() { local() } else { policy }
}

/// The record. `windir` is `%windir%`. A path that .NET refuses (`Path.GetExtension` throws on
/// `"`, `<`, `>`, `|` and control characters) is an error, as it was an exception in the script.
pub(crate) fn record(
    active: &str,
    secure: &str,
    timeout: &str,
    exe: &str,
    windir: &str,
    probe: impl Fn(&str) -> Probe,
) -> Result<String, &'static str> {
    let mut valid = "unknown";
    if exe.is_empty() {
        valid = "none";
    }
    if !exe.is_empty() && exe != "!" {
        let mut path = replace_windir(exe.trim_matches('"'), windir);
        if !path.contains('%') && extension(&path)?.eq_ignore_ascii_case(".scr") {
            if !is_rooted(&path)? {
                if windir.is_empty() {
                    return Err("no windows directory");
                }
                path = format!("{}\\System32\\{path}", windir.trim_end_matches('\\'));
            }
            valid = match probe(&path) {
                Probe::File => "valid",
                Probe::NotFile => "missing",
                Probe::Unreadable => "unknown",
            };
        }
    }
    Ok(format!("{active}|{secure}|{timeout}|{valid}"))
}

/// `-replace '(?i)%windir%|%systemroot%', $env:windir`.
fn replace_windir(text: &str, windir: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let mut result = String::new();
    let mut at = 0;
    while at < text.len() {
        let rest = &lower[at..];
        let length = ["%windir%", "%systemroot%"]
            .iter()
            .find(|name| rest.starts_with(**name))
            .map(|name| name.len());
        match length {
            Some(length) => {
                result.push_str(windir);
                at += length;
            }
            None => {
                let Some(next) = text[at..].chars().next() else {
                    break;
                };
                result.push(next);
                at += next.len_utf8();
            }
        }
    }
    result
}

fn check_path_chars(path: &str) -> Result<(), &'static str> {
    if path
        .chars()
        .any(|c| matches!(c, '"' | '<' | '>' | '|') || c < ' ')
    {
        Err("invalid path characters")
    } else {
        Ok(())
    }
}

/// `[IO.Path]::GetExtension` of .NET Framework: the last dot of the last segment, with the dot.
fn extension(path: &str) -> Result<&str, &'static str> {
    check_path_chars(path)?;
    for (index, c) in path.char_indices().rev() {
        match c {
            '.' => {
                return Ok(if index + 1 == path.len() {
                    ""
                } else {
                    &path[index..]
                });
            }
            '\\' | '/' | ':' => break,
            _ => {}
        }
    }
    Ok("")
}

/// `[IO.Path]::IsPathRooted` of .NET Framework.
pub(crate) fn is_rooted(path: &str) -> Result<bool, &'static str> {
    check_path_chars(path)?;
    let mut chars = path.chars();
    Ok(matches!(
        (chars.next(), chars.next()),
        (Some('\\' | '/'), _) | (Some(_), Some(':'))
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const WINDIR: &str = "C:\\Windows";

    fn run(exe: &str, probe: impl Fn(&str) -> Probe) -> Result<String, &'static str> {
        record("1", "1", "300", exe, WINDIR, probe)
    }

    #[test]
    fn the_executable_must_exist() {
        // windows_fix_tests.ps1, case 2.
        let missing = |_: &str| Probe::NotFile;
        let present = |_: &str| Probe::File;
        assert_eq!(
            run("C:\\x\\fictional.scr", missing).as_deref(),
            Ok("1|1|300|missing")
        );
        assert_eq!(
            run("C:\\x\\fictional.scr", present).as_deref(),
            Ok("1|1|300|valid")
        );
    }

    #[test]
    fn no_executable_is_none_and_an_unreadable_one_is_unknown() {
        let never = |_: &str| -> Probe { unreachable!("no path is probed") };
        assert_eq!(run("", never).as_deref(), Ok("1|1|300|none"));
        assert_eq!(run("!", never).as_deref(), Ok("1|1|300|unknown"));
        assert_eq!(run("C:\\x\\a.exe", never).as_deref(), Ok("1|1|300|unknown"));
        assert_eq!(run("%x%\\a.scr", never).as_deref(), Ok("1|1|300|unknown"));
        let broken = |_: &str| Probe::Unreadable;
        assert_eq!(
            run("C:\\x\\a.scr", broken).as_deref(),
            Ok("1|1|300|unknown")
        );
    }

    #[test]
    fn a_bare_name_is_looked_up_in_system32() {
        let asked = std::cell::RefCell::new(String::new());
        let result = run("\"Bubbles.SCR\"", |path| {
            asked.replace(path.to_owned());
            Probe::File
        });
        assert_eq!(result.as_deref(), Ok("1|1|300|valid"));
        assert_eq!(asked.into_inner(), "C:\\Windows\\System32\\Bubbles.SCR");
    }

    #[test]
    fn windir_variables_are_replaced_without_regard_to_case() {
        assert_eq!(
            replace_windir("%WinDir%\\a.scr", WINDIR),
            "C:\\Windows\\a.scr"
        );
        assert_eq!(
            replace_windir("%SYSTEMROOT%\\a%windir%", WINDIR),
            "C:\\Windows\\aC:\\Windows"
        );
        assert_eq!(replace_windir("a.scr", WINDIR), "a.scr");
        assert_eq!(replace_windir("ü%windir%", WINDIR), "üC:\\Windows");
    }

    #[test]
    fn a_path_that_net_refuses_is_an_error() {
        let never = |_: &str| -> Probe { unreachable!("no path is probed") };
        assert!(run("C:\\a|b.scr", never).is_err());
        assert!(run("a<b.scr", never).is_err());
    }

    #[test]
    fn extension_and_root_follow_net() {
        assert_eq!(extension("a.scr"), Ok(".scr"));
        assert_eq!(extension("a.b\\c"), Ok(""));
        assert_eq!(extension("a."), Ok(""));
        assert_eq!(extension("a.tar.scr"), Ok(".scr"));
        assert_eq!(is_rooted("C:\\a"), Ok(true));
        assert_eq!(is_rooted("\\\\server\\a"), Ok(true));
        assert_eq!(is_rooted("a.scr"), Ok(false));
        assert_eq!(is_rooted(""), Ok(false));
    }

    #[test]
    fn the_policy_wins_over_the_local_value() {
        // windows_fix_tests.ps1, case 3.
        assert_eq!(effective("0".into(), || unreachable!("policy is set")), "0");
        assert_eq!(effective(String::new(), || "1".into()), "1");
    }
}
