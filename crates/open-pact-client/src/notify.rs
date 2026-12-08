//! The notice that the job shows when the company requires a newer client.
//!
//! The gateway answers a claim of an older client with a reason that starts with `client_version = `
//! (a warning while access still lasts, a denial after the deadline). The job reads that reason from
//! the answer it just saved, and tells the user, even when the app window is closed. It tells once
//! in 24 hours, and again at once when a warning becomes a denial. A claim without the reason clears
//! the memory, so a new requirement is told again.
//!
//! Linux has no channel: the job says nothing there. Tests never reach a real channel: `deliver`
//! does nothing under `cfg(test)`, and the command lines are only built.

use std::path::PathBuf;

use open_pact_core::ClientVersion;
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

/// How long a told notice keeps the same notice quiet.
const QUIET: Duration = Duration::hours(24);

const TITLE: &str = "open-pact";
const REASON_START: &str = "client_version = ";

/// What the job remembers of the last notice it showed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Told {
    /// Unix seconds of the notice.
    at: i64,
    /// Whether the notice said that access has ended.
    deny: bool,
}

/// What the gateway said about the client version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Finding {
    pub deny: bool,
    pub min: ClientVersion,
    /// The day access ends, for a warning. The gateway gives the time left, so the day is the claim
    /// time plus that time, in UTC.
    pub by: Option<time::Date>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Language {
    En,
    Cs,
}

/// What a try to show the notice came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Delivery {
    Shown,
    /// There is nobody to tell (a SYSTEM job with no signed-in user) or no channel on this OS.
    Nobody,
    Failed,
}

/// The client-version finding in the answer of one claim. `sent_at` is the time of the claim.
pub(crate) fn find(
    warnings: &[String],
    reasons: &[String],
    sent_at: OffsetDateTime,
) -> Option<Finding> {
    // A denial is the stronger news, so a reason wins over a warning.
    reasons
        .iter()
        .map(|text| (true, text))
        .chain(warnings.iter().map(|text| (false, text)))
        .find_map(|(denied, text)| read(text, denied, sent_at))
}

fn read(text: &str, denied: bool, sent_at: OffsetDateTime) -> Option<Finding> {
    let rest = text.strip_prefix(REASON_START)?;
    let (_version, rest) = rest.split_once(", ")?;
    let (min, tail) = rest.split_once(" or newer required")?;
    let min: ClientVersion = min.parse().ok()?;
    let left = crate::status::access_span(text).map(|(_, left)| left);
    // "by <time> ended": the deadline passed, whichever list the text came in.
    let ended = tail.starts_with(", by ") && tail.ends_with(" ended");
    let by = left
        .filter(|_| !denied && !ended)
        .and_then(|left| sent_at.to_offset(time::UtcOffset::UTC).checked_add(left))
        .map(|at| at.date());
    Some(Finding {
        deny: denied || ended,
        min,
        by,
    })
}

/// The words of the notice.
pub(crate) fn text(finding: &Finding, language: Language) -> String {
    let min = &finding.min;
    match (language, finding.deny, finding.by) {
        (Language::En, false, Some(by)) => format!(
            "open-pact: the company requires version {min} or newer by {by}. Open open-pact to update."
        ),
        (Language::En, false, None) => format!(
            "open-pact: the company requires version {min} or newer. Open open-pact to update."
        ),
        (Language::En, true, _) => format!(
            "open-pact: the company requires version {min} or newer. Access to the company network has ended. Open open-pact to update."
        ),
        (Language::Cs, false, Some(by)) => format!(
            "open-pact: firma vyžaduje verzi {min} nebo novější do {by}. Pro aktualizaci otevřete open-pact."
        ),
        (Language::Cs, false, None) => format!(
            "open-pact: firma vyžaduje verzi {min} nebo novější. Pro aktualizaci otevřete open-pact."
        ),
        (Language::Cs, true, _) => format!(
            "open-pact: firma vyžaduje verzi {min} nebo novější. Přístup do firemní sítě skončil. Pro aktualizaci otevřete open-pact."
        ),
    }
}

/// Whether the notice is due: nothing was told yet, 24 hours passed, a warning became a denial, or
/// the clock went back behind the last notice.
fn due(told: Option<Told>, deny: bool, now: i64) -> bool {
    match told {
        None => true,
        Some(told) => {
            (deny && !told.deny) || told.at > now || now - told.at >= QUIET.whole_seconds()
        }
    }
}

/// Runs the notice for one claim that got a verdict. `finding` is what the answer said about the
/// client version, if anything. Returns the text that was shown, for the job log.
pub(crate) fn after_claim(
    told: &mut Option<Told>,
    finding: Option<&Finding>,
    now: i64,
    language: Language,
    show: impl FnOnce(&str) -> Delivery,
) -> Option<String> {
    let Some(finding) = finding else {
        *told = None;
        return None;
    };
    if !due(*told, finding.deny, now) {
        return None;
    }
    let text = text(finding, language);
    match show(&text) {
        Delivery::Shown => {
            *told = Some(Told {
                at: now,
                deny: finding.deny,
            });
            Some(text)
        }
        // Nothing was shown, so the clock does not start: the next claim tries again.
        Delivery::Nobody | Delivery::Failed => None,
    }
}

/// The language of the user, read from the environment and the OS settings; English by default.
pub(crate) fn language() -> Language {
    let from_env = ["LC_ALL", "LC_MESSAGES", "LANG"]
        .iter()
        .filter_map(|name| std::env::var(name).ok())
        .find(|value| !value.is_empty());
    let tag = from_env.or_else(os_language);
    if tag.as_deref().is_some_and(is_czech) {
        Language::Cs
    } else {
        Language::En
    }
}

fn is_czech(tag: &str) -> bool {
    let tag = tag.to_ascii_lowercase();
    tag.strip_prefix("cs")
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(['-', '_', '.', '@']))
}

#[cfg(target_os = "macos")]
fn os_language() -> Option<String> {
    // A LaunchAgent has no LANG. The first of the user's languages is in the global preferences.
    let home = std::env::var_os("HOME")?;
    let path = PathBuf::from(home).join("Library/Preferences/.GlobalPreferences.plist");
    let value = plist::Value::from_file(path).ok()?;
    value
        .as_dictionary()?
        .get("AppleLanguages")?
        .as_array()?
        .first()?
        .as_string()
        .map(str::to_owned)
}

#[cfg(windows)]
fn os_language() -> Option<String> {
    use windows_sys::Win32::Globalization::GetUserDefaultLocaleName;
    let mut name = [0u16; 85];
    // SAFETY: the buffer holds LOCALE_NAME_MAX_LENGTH (85) wide characters, and its length is passed.
    let length = unsafe { GetUserDefaultLocaleName(name.as_mut_ptr(), name.len() as i32) };
    let length = usize::try_from(length).ok()?.checked_sub(1)?;
    String::from_utf16(name.get(..length)?).ok()
}

#[cfg(not(any(target_os = "macos", windows)))]
fn os_language() -> Option<String> {
    None
}

/// A command line the job would start. Built by pure functions, so a test reads it and starts
/// nothing.
#[cfg(any(test, target_os = "macos", windows))]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Invocation {
    pub program: PathBuf,
    pub args: Vec<String>,
    /// Environment variables added to the child.
    pub env: Vec<(String, String)>,
}

/// macOS: `osascript -e 'display notification "<text>" with title "open-pact"'`. The job runs as a
/// LaunchAgent in the user's session, so the notice shows without a prompt of ours.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn macos_invocation(text: &str) -> Invocation {
    let quoted = |text: &str| format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""));
    Invocation {
        program: PathBuf::from("/usr/bin/osascript"),
        args: vec![
            "-e".to_owned(),
            format!(
                "display notification {} with title {}",
                quoted(text),
                quoted(TITLE)
            ),
        ],
        env: Vec::new(),
    }
}

/// The PowerShell AUMID. A toast needs an app identity that Windows knows. The installs differ (an
/// MSI may have a Start-menu shortcut, a Scoop install has none), but every Windows has this one,
/// so the toast shows the same way for both.
#[cfg(any(test, windows))]
const POWERSHELL_AUMID: &str =
    r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe";

/// Windows, in a user session: a toast through PowerShell. The text travels in the environment, not
/// in the script, so no quoting of the text can change the script.
#[cfg(any(test, windows))]
pub(crate) fn windows_toast_invocation(powershell: PathBuf, text: &str) -> Invocation {
    let script = format!(
        "$ErrorActionPreference = 'Stop'; \
         [void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]; \
         [void][Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]; \
         $text = [System.Security.SecurityElement]::Escape($env:OPEN_PACT_NOTICE_TEXT); \
         $title = [System.Security.SecurityElement]::Escape($env:OPEN_PACT_NOTICE_TITLE); \
         $xml = New-Object Windows.Data.Xml.Dom.XmlDocument; \
         $xml.LoadXml('<toast><visual><binding template=\"ToastGeneric\"><text>' + $title + '</text><text>' + $text + '</text></binding></visual></toast>'); \
         $toast = New-Object Windows.UI.Notifications.ToastNotification $xml; \
         [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{POWERSHELL_AUMID}').Show($toast)"
    );
    Invocation {
        program: powershell,
        args: vec![
            "-NoProfile".to_owned(),
            "-NonInteractive".to_owned(),
            "-ExecutionPolicy".to_owned(),
            "Bypass".to_owned(),
            "-Command".to_owned(),
            script,
        ],
        env: vec![
            ("OPEN_PACT_NOTICE_TEXT".to_owned(), text.to_owned()),
            ("OPEN_PACT_NOTICE_TITLE".to_owned(), TITLE.to_owned()),
        ],
    }
}

/// Shows the notice. Under `cfg(test)` it does nothing: a test never shows a notice.
#[cfg(test)]
pub(crate) fn deliver(_text: &str) -> Delivery {
    Delivery::Nobody
}

#[cfg(all(not(test), target_os = "macos"))]
pub(crate) fn deliver(text: &str) -> Delivery {
    let invocation = macos_invocation(text);
    if !invocation.program.exists() {
        return Delivery::Nobody;
    }
    run(&invocation)
}

#[cfg(all(not(test), windows))]
pub(crate) fn deliver(text: &str) -> Delivery {
    if in_service_session() {
        // The SYSTEM job: session 0 cannot show a toast. A message box in the console session can.
        return system_message(text);
    }
    run(&windows_toast_invocation(
        crate::machine::system_powershell(),
        text,
    ))
}

#[cfg(all(not(test), not(any(target_os = "macos", windows))))]
pub(crate) fn deliver(_text: &str) -> Delivery {
    Delivery::Nobody
}

#[cfg(all(not(test), any(target_os = "macos", windows)))]
fn run(invocation: &Invocation) -> Delivery {
    let mut command = std::process::Command::new(&invocation.program);
    command
        .args(&invocation.args)
        .envs(invocation.env.iter().map(|(k, v)| (k, v)))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    crate::child_window::hide(&mut command);
    match command.status() {
        Ok(status) if status.success() => Delivery::Shown,
        _ => Delivery::Failed,
    }
}

/// Whether this process runs in session 0, where the SYSTEM task runs and no window shows.
#[cfg(all(not(test), windows))]
fn in_service_session() -> bool {
    use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows_sys::Win32::System::Threading::GetCurrentProcessId;
    let mut session = u32::MAX;
    // SAFETY: the out pointer names a live u32.
    let ok = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) };
    ok != 0 && session == 0
}

/// A message box in the console session, with no wait: the call returns at once and the box stays
/// until the user closes it. With no signed-in user there is no console session, and nothing is shown.
#[cfg(all(not(test), windows))]
fn system_message(text: &str) -> Delivery {
    use windows_sys::Win32::System::RemoteDesktop::{
        WTS_CURRENT_SERVER_HANDLE, WTSGetActiveConsoleSessionId, WTSSendMessageW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONWARNING, MB_OK};
    // SAFETY: no arguments.
    let session = unsafe { WTSGetActiveConsoleSessionId() };
    if session == u32::MAX {
        return Delivery::Nobody;
    }
    let mut title: Vec<u16> = TITLE.encode_utf16().collect();
    let mut message: Vec<u16> = text.encode_utf16().collect();
    let mut response = 0i32;
    // SAFETY: both buffers live through the call, and their lengths are in bytes as the API wants.
    // bWait is FALSE, so the call does not wait for an answer, and the timeout is 0.
    let sent = unsafe {
        WTSSendMessageW(
            WTS_CURRENT_SERVER_HANDLE,
            session,
            title.as_mut_ptr(),
            (title.len() * 2) as u32,
            message.as_mut_ptr(),
            (message.len() * 2) as u32,
            MB_OK | MB_ICONWARNING,
            0,
            &mut response,
            0,
        )
    };
    if sent != 0 {
        Delivery::Shown
    } else {
        Delivery::Failed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str) -> OffsetDateTime {
        open_pact_core::timestamp::parse_rfc3339(text).unwrap()
    }

    const WARN: &str = "client_version = 0.10.2, 0.11.0 or newer required, access ends in 7d";
    const DENY: &str =
        "client_version = 0.10.2, 0.11.0 or newer required, by 2026-10-19T09:00:00Z ended";

    fn min() -> ClientVersion {
        "0.11.0".parse().unwrap()
    }

    fn warn_finding() -> Finding {
        Finding {
            deny: false,
            min: min(),
            by: Some(time::Date::from_calendar_date(2026, time::Month::October, 26).unwrap()),
        }
    }

    fn deny_finding() -> Finding {
        Finding {
            deny: true,
            min: min(),
            by: None,
        }
    }

    #[test]
    fn a_warning_gives_the_day_from_the_claim_time_and_the_time_left() {
        let found = find(&[WARN.to_owned()], &[], at("2026-10-19T09:00:00Z")).unwrap();
        assert_eq!(found, warn_finding());
    }

    #[test]
    fn a_denial_has_no_day_and_wins_over_a_warning() {
        let found = find(
            &[WARN.to_owned()],
            &[DENY.to_owned()],
            at("2026-10-20T09:00:00Z"),
        )
        .unwrap();
        assert_eq!(found, deny_finding());
        // The same text in the warning list still means the deadline passed.
        let found = find(&[DENY.to_owned()], &[], at("2026-10-20T09:00:00Z")).unwrap();
        assert_eq!(found, deny_finding());
    }

    #[test]
    fn other_texts_are_no_finding() {
        let other = [
            "screen_lock = off, on required".to_owned(),
            "client_version = 0.10.2, nonsense or newer required, access ends in 7d".to_owned(),
            "client_version = broken".to_owned(),
        ];
        assert_eq!(find(&other, &other, at("2026-10-19T09:00:00Z")), None);
    }

    #[test]
    fn the_english_texts() {
        assert_eq!(
            text(&warn_finding(), Language::En),
            "open-pact: the company requires version 0.11.0 or newer by 2026-10-26. Open open-pact to update."
        );
        assert_eq!(
            text(&deny_finding(), Language::En),
            "open-pact: the company requires version 0.11.0 or newer. Access to the company network has ended. Open open-pact to update."
        );
    }

    #[test]
    fn the_czech_texts() {
        assert_eq!(
            text(&warn_finding(), Language::Cs),
            "open-pact: firma vyžaduje verzi 0.11.0 nebo novější do 2026-10-26. Pro aktualizaci otevřete open-pact."
        );
        assert_eq!(
            text(&deny_finding(), Language::Cs),
            "open-pact: firma vyžaduje verzi 0.11.0 nebo novější. Přístup do firemní sítě skončil. Pro aktualizaci otevřete open-pact."
        );
    }

    #[test]
    fn czech_is_read_from_a_locale_tag() {
        for tag in ["cs", "cs-CZ", "cs_CZ.UTF-8", "CS"] {
            assert!(is_czech(tag), "{tag}");
        }
        for tag in ["en-US", "csb", "sk-SK", ""] {
            assert!(!is_czech(tag), "{tag}");
        }
    }

    /// Runs the notice with a fake clock and a fake channel; returns the number of shows.
    struct Day {
        told: Option<Told>,
        shown: Vec<String>,
    }

    impl Day {
        fn claim(&mut self, finding: Option<&Finding>, now: i64, delivery: Delivery) {
            let shown = &mut self.shown;
            after_claim(&mut self.told, finding, now, Language::En, |text| {
                if delivery == Delivery::Shown {
                    shown.push(text.to_owned());
                }
                delivery
            });
        }
    }

    const HOUR: i64 = 3600;

    #[test]
    fn the_notice_comes_once_in_24_hours() {
        let mut day = Day {
            told: None,
            shown: Vec::new(),
        };
        let finding = warn_finding();
        day.claim(Some(&finding), 1000, Delivery::Shown);
        day.claim(Some(&finding), 1000 + HOUR, Delivery::Shown);
        day.claim(Some(&finding), 1000 + 24 * HOUR - 1, Delivery::Shown);
        assert_eq!(day.shown.len(), 1);
        day.claim(Some(&finding), 1000 + 24 * HOUR, Delivery::Shown);
        assert_eq!(day.shown.len(), 2);
    }

    #[test]
    fn a_warning_that_becomes_a_denial_is_told_at_once() {
        let mut day = Day {
            told: None,
            shown: Vec::new(),
        };
        day.claim(Some(&warn_finding()), 1000, Delivery::Shown);
        day.claim(Some(&deny_finding()), 1000 + HOUR, Delivery::Shown);
        assert_eq!(day.shown.len(), 2);
        assert!(day.shown[1].contains("has ended"));
        // The denial is quiet for 24 hours as well.
        day.claim(Some(&deny_finding()), 1000 + 2 * HOUR, Delivery::Shown);
        assert_eq!(day.shown.len(), 2);
    }

    #[test]
    fn a_claim_without_the_finding_clears_the_memory() {
        let mut day = Day {
            told: None,
            shown: Vec::new(),
        };
        day.claim(Some(&warn_finding()), 1000, Delivery::Shown);
        day.claim(None, 1000 + HOUR, Delivery::Shown);
        assert_eq!(day.told, None);
        day.claim(Some(&warn_finding()), 1000 + 2 * HOUR, Delivery::Shown);
        assert_eq!(day.shown.len(), 2);
    }

    #[test]
    fn nothing_shown_keeps_the_clock_stopped() {
        let mut day = Day {
            told: None,
            shown: Vec::new(),
        };
        day.claim(Some(&warn_finding()), 1000, Delivery::Nobody);
        assert_eq!(day.told, None);
        day.claim(Some(&warn_finding()), 1000 + HOUR, Delivery::Failed);
        assert_eq!(day.told, None);
        day.claim(Some(&warn_finding()), 1000 + 2 * HOUR, Delivery::Shown);
        assert_eq!(day.shown.len(), 1);
    }

    #[test]
    fn a_clock_that_went_back_does_not_silence_the_notice() {
        let mut day = Day {
            told: None,
            shown: Vec::new(),
        };
        day.claim(Some(&warn_finding()), 1_000_000, Delivery::Shown);
        day.claim(Some(&warn_finding()), 1000, Delivery::Shown);
        assert_eq!(day.shown.len(), 2);
    }

    #[test]
    fn the_macos_command_line_has_only_argv_and_escapes_quotes() {
        let invocation = macos_invocation(r#"say "hi" \ now"#);
        assert_eq!(invocation.program, PathBuf::from("/usr/bin/osascript"));
        assert_eq!(
            invocation.args,
            [
                "-e",
                r#"display notification "say \"hi\" \\ now" with title "open-pact""#
            ]
        );
        assert!(invocation.env.is_empty());
    }

    #[test]
    fn the_windows_toast_keeps_the_text_out_of_the_script() {
        let text = "it's <b>\"x\"</b>";
        let invocation =
            windows_toast_invocation(PathBuf::from(r"C:\Windows\powershell.exe"), text);
        let script = invocation.args.last().unwrap();
        assert!(!script.contains(text));
        assert!(script.contains(POWERSHELL_AUMID));
        assert!(
            invocation
                .args
                .starts_with(&["-NoProfile".to_owned(), "-NonInteractive".to_owned()])
        );
        assert!(
            invocation
                .env
                .contains(&("OPEN_PACT_NOTICE_TEXT".to_owned(), text.to_owned()))
        );
    }

    #[test]
    fn the_test_channel_shows_nothing() {
        assert_eq!(deliver("x"), Delivery::Nobody);
    }
}
