//! The notice that the job shows when the company requires a newer client.
//!
//! The gateway answers a claim of an older client with a reason that starts with `client_version = `
//! (a warning while access still lasts, a denial after the deadline). The job reads that reason from
//! the answer it just received, and tells the user, even when the app window is closed. It tells once
//! in 24 hours, and again at once when a warning becomes a denial. A claim without the reason clears
//! the memory, so a new requirement is told again.
//!
//! Linux has no channel: the job says nothing there. Tests never reach a real channel: `deliver`
//! does nothing under `cfg(test)`, and the command lines are only built.

#[cfg(any(test, target_os = "macos", windows))]
use std::path::PathBuf;

use open_pact_core::ClientVersion;
use serde::{Deserialize, Serialize};
use time::Duration;

/// How long a told notice keeps the same notice quiet.
const QUIET: Duration = Duration::hours(24);

#[cfg(any(test, target_os = "macos", windows))]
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
    /// The time left for a warning, as the gateway wrote it ("7d", "2d 5h", "23h", "30m"). The notice
    /// says it as it is and computes no date from it.
    pub left: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Language {
    En,
    Cs,
}

/// What a try to show the notice came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(any(target_os = "macos", windows)), allow(dead_code))]
pub(crate) enum Delivery {
    Shown,
    /// There is nobody to tell (a SYSTEM job with no signed-in user) or no channel on this OS.
    Nobody,
    Failed,
}

/// The client-version finding in the answer of one claim.
pub(crate) fn find(warnings: &[String], reasons: &[String]) -> Option<Finding> {
    // A denial is the stronger news, so a reason wins over a warning.
    reasons
        .iter()
        .map(|text| (true, text))
        .chain(warnings.iter().map(|text| (false, text)))
        .find_map(|(denied, text)| read(text, denied))
}

fn read(text: &str, denied: bool) -> Option<Finding> {
    let rest = text.strip_prefix(REASON_START)?;
    let (_version, rest) = rest.split_once(", ")?;
    let (min, tail) = rest.split_once(" or newer required")?;
    let min: ClientVersion = min.parse().ok()?;
    // "by <time> ended": the deadline passed, whichever list the text came in.
    let ended = tail.starts_with(", by ") && tail.ends_with(" ended");
    let left = crate::status::access_span(text)
        .map(|(span, _)| span.to_owned())
        .filter(|_| !denied && !ended);
    Some(Finding {
        deny: denied || ended,
        min,
        left,
    })
}

/// The gateway's span ("2d 5h") in words: "2 days 5 hours", or in Czech "2 dny 5 hodin".
fn span_words(span: &str, language: Language) -> Option<String> {
    let mut words = Vec::new();
    for part in span.split(' ') {
        let (number, unit) = part.split_at(part.len().checked_sub(1)?);
        let count: u64 = number.parse().ok()?;
        let forms = match (language, unit) {
            (Language::En, "d") => ["day", "days", "days"],
            (Language::En, "h") => ["hour", "hours", "hours"],
            (Language::En, "m") => ["minute", "minutes", "minutes"],
            (Language::Cs, "d") => ["den", "dny", "dní"],
            (Language::Cs, "h") => ["hodina", "hodiny", "hodin"],
            (Language::Cs, "m") => ["minuta", "minuty", "minut"],
            _ => return None,
        };
        let form = match (language, count) {
            (_, 1) => forms[0],
            (Language::Cs, 2..=4) => forms[1],
            _ => forms[2],
        };
        words.push(format!("{count} {form}"));
    }
    (!words.is_empty()).then(|| words.join(" "))
}

/// The words of the notice.
pub(crate) fn text(finding: &Finding, language: Language) -> String {
    let min = &finding.min;
    let left = finding
        .left
        .as_deref()
        .filter(|_| !finding.deny)
        .and_then(|span| span_words(span, language));
    match (language, finding.deny, left) {
        (Language::En, false, Some(left)) => format!(
            "open-pact: the company requires version {min} or newer, or access to the company network ends in {left}. Open open-pact to update."
        ),
        (Language::En, false, None) => format!(
            "open-pact: the company requires version {min} or newer. Open open-pact to update."
        ),
        (Language::En, true, _) => format!(
            "open-pact: the company requires version {min} or newer. Access to the company network has ended. Open open-pact to update."
        ),
        (Language::Cs, false, Some(left)) => format!(
            "open-pact: firma vyžaduje verzi {min} nebo novější, jinak za {left} skončí přístup k firemní síti. Pro aktualizaci otevřete open-pact."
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

#[cfg(test)]
thread_local! {
    static SHOWN: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// The texts that `deliver` was asked to show in this thread since the last call. A test shows
/// nothing: it reads these texts instead.
#[cfg(test)]
pub(crate) fn take_shown() -> Vec<String> {
    SHOWN.with(|shown| std::mem::take(&mut *shown.borrow_mut()))
}

/// Under `cfg(test)` it shows nothing: it keeps the text for `take_shown` and returns `Nobody`.
#[cfg(test)]
pub(crate) fn deliver(text: &str) -> Delivery {
    SHOWN.with(|shown| shown.borrow_mut().push(text.to_owned()));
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
    // The notice waits for nobody: a dialog that the user has not closed must not hold the job, its
    // certificate step or its claim lock. A child that is dropped here runs on by itself.
    match command.spawn() {
        Ok(_child) => Delivery::Shown,
        Err(_) => Delivery::Failed,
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

/// A string as `WTSSendMessageW` takes it: UTF-16 with a closing NUL. The documentation names both
/// strings null-terminated, and its byte lengths are counted over the whole buffer, NUL included.
#[cfg(any(test, windows))]
fn wide_with_nul(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// The byte length that goes with a `wide_with_nul` buffer.
#[cfg(any(test, windows))]
fn byte_len(units: &[u16]) -> Option<u32> {
    u32::try_from(units.len().checked_mul(2)?).ok()
}

/// The console session, when a user is logged on in it. `user_of` names the user of a session.
/// Without a console session, or with one that has no user (the sign-in screen), nobody is told.
#[cfg(any(test, windows))]
fn console_session_with_user(
    console: u32,
    user_of: impl FnOnce(u32) -> Option<String>,
) -> Option<u32> {
    if console == u32::MAX {
        return None;
    }
    user_of(console)
        .filter(|name| !name.is_empty())
        .map(|_| console)
}

/// The user name of a session (`WTSUserName`); empty or `None` when nobody is logged on.
#[cfg(all(not(test), windows))]
fn session_user_name(session: u32) -> Option<String> {
    use windows_sys::Win32::System::RemoteDesktop::{
        WTS_CURRENT_SERVER_HANDLE, WTSFreeMemory, WTSQuerySessionInformationW, WTSUserName,
    };
    let mut buffer: *mut u16 = std::ptr::null_mut();
    let mut bytes = 0u32;
    // SAFETY: both out pointers name live locals. On success the call hands over a buffer of `bytes`
    // bytes that this function frees with WTSFreeMemory.
    let ok = unsafe {
        WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            session,
            WTSUserName,
            &mut buffer,
            &mut bytes,
        )
    };
    if ok == 0 || buffer.is_null() {
        return None;
    }
    let units = usize::try_from(bytes).ok()? / 2;
    // SAFETY: the buffer holds `bytes` bytes, so `units` u16 values, until it is freed below.
    let name = String::from_utf16_lossy(
        unsafe { std::slice::from_raw_parts(buffer, units) }
            .split(|unit| *unit == 0)
            .next()
            .unwrap_or_default(),
    );
    // SAFETY: the buffer came from WTSQuerySessionInformationW and is freed once.
    unsafe { WTSFreeMemory(buffer.cast()) };
    Some(name)
}

/// A message box in the console session, with no wait: the call returns at once and the box stays
/// until the user closes it. With no user logged on in the console session, nothing is sent.
#[cfg(all(not(test), windows))]
fn system_message(text: &str) -> Delivery {
    use windows_sys::Win32::System::RemoteDesktop::{
        WTS_CURRENT_SERVER_HANDLE, WTSGetActiveConsoleSessionId, WTSSendMessageW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONWARNING, MB_OK};
    // SAFETY: no arguments.
    let console = unsafe { WTSGetActiveConsoleSessionId() };
    let Some(session) = console_session_with_user(console, session_user_name) else {
        return Delivery::Nobody;
    };
    let mut title = wide_with_nul(TITLE);
    let mut message = wide_with_nul(text);
    let (Some(title_bytes), Some(message_bytes)) = (byte_len(&title), byte_len(&message)) else {
        return Delivery::Failed;
    };
    let mut response = 0i32;
    // SAFETY: both buffers are NUL-terminated and live through the call, and their lengths are in
    // bytes, NUL included. bWait is FALSE, so the call does not wait for an answer.
    let sent = unsafe {
        WTSSendMessageW(
            WTS_CURRENT_SERVER_HANDLE,
            session,
            title.as_mut_ptr(),
            title_bytes,
            message.as_mut_ptr(),
            message_bytes,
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
            left: Some("7d".to_owned()),
        }
    }

    fn deny_finding() -> Finding {
        Finding {
            deny: true,
            min: min(),
            left: None,
        }
    }

    #[test]
    fn a_warning_keeps_the_time_left_as_the_gateway_wrote_it() {
        let found = find(&[WARN.to_owned()], &[]).unwrap();
        assert_eq!(found, warn_finding());
        let found = find(
            &[
                "client_version = 0.10.2, 0.11.0 or newer required, access ends in 2d 5h"
                    .to_owned(),
            ],
            &[],
        )
        .unwrap();
        assert_eq!(found.left.as_deref(), Some("2d 5h"));
    }

    #[test]
    fn a_denial_has_no_day_and_wins_over_a_warning() {
        let found = find(&[WARN.to_owned()], &[DENY.to_owned()]).unwrap();
        assert_eq!(found, deny_finding());
        // The same text in the warning list still means the deadline passed.
        let found = find(&[DENY.to_owned()], &[]).unwrap();
        assert_eq!(found, deny_finding());
    }

    #[test]
    fn other_texts_are_no_finding() {
        let other = [
            "screen_lock = off, on required".to_owned(),
            "client_version = 0.10.2, nonsense or newer required, access ends in 7d".to_owned(),
            "client_version = broken".to_owned(),
        ];
        assert_eq!(find(&other, &other), None);
    }

    #[test]
    fn the_english_texts() {
        assert_eq!(
            text(&warn_finding(), Language::En),
            "open-pact: the company requires version 0.11.0 or newer, or access to the company network ends in 7 days. Open open-pact to update."
        );
        let mut hours = warn_finding();
        hours.left = Some("1d 5h".to_owned());
        assert_eq!(
            text(&hours, Language::En),
            "open-pact: the company requires version 0.11.0 or newer, or access to the company network ends in 1 day 5 hours. Open open-pact to update."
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
            "open-pact: firma vyžaduje verzi 0.11.0 nebo novější, jinak za 7 dní skončí přístup k firemní síti. Pro aktualizaci otevřete open-pact."
        );
        for (span, words) in [
            ("1d", "1 den"),
            ("2d 5h", "2 dny 5 hodin"),
            ("23h", "23 hodin"),
            ("1h", "1 hodina"),
            ("30m", "30 minut"),
            ("4m", "4 minuty"),
        ] {
            assert_eq!(span_words(span, Language::Cs).as_deref(), Some(words));
        }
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
    fn the_message_box_strings_end_with_a_nul_and_the_lengths_count_it() {
        let title = wide_with_nul(TITLE);
        assert_eq!(title.len(), TITLE.len() + 1);
        assert_eq!(title.last(), Some(&0));
        assert_eq!(title.iter().filter(|unit| **unit == 0).count(), 1);
        assert_eq!(byte_len(&title), Some(2 * (TITLE.len() as u32 + 1)));
        // A character outside the basic plane takes two units.
        let message = wide_with_nul("řeka 😀.");
        assert_eq!(message.len(), "řeka 😀.".encode_utf16().count() + 1);
        assert_eq!(message.last(), Some(&0));
        assert_eq!(byte_len(&message), Some(message.len() as u32 * 2));
    }

    #[test]
    fn a_console_session_needs_a_logged_on_user() {
        let user = |name: &'static str| move |_: u32| Some(name.to_owned());
        assert_eq!(console_session_with_user(1, user("anna")), Some(1));
        // The sign-in screen: a console session with an empty user name.
        assert_eq!(console_session_with_user(1, user("")), None);
        assert_eq!(console_session_with_user(1, |_| None), None);
        // No console session: the user query never runs.
        assert_eq!(
            console_session_with_user(u32::MAX, |_| panic!("no session to ask")),
            None
        );
    }

    #[test]
    fn the_test_channel_shows_nothing() {
        assert_eq!(deliver("x"), Delivery::Nobody);
    }
}
