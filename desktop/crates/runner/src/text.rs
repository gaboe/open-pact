//! Plain-words wording for CLI and gateway JSON. No UI code lives here.

use crate::admin::FailingControl;
use crate::update::Platform;
use crate::words::{Words, library_text, translate};
use crate::zone;
use open_pact_core::Os;
use open_pact_core::timestamp::parse_rfc3339;
use serde_json::Value;
use time::OffsetDateTime;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    Good,
    Warn,
    Bad,
    Info,
    Idle,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Headline {
    pub tone: Tone,
    pub heading: String,
    pub detail: String,
}

/// A path as the window shows it. On Windows a join of `.config/open-pact` leaves a forward slash
/// between backslashes, so every separator is shown as a backslash. Display only: the stored path,
/// and the task id that is made from it, stay as they are.
pub fn shown_path(path: &std::path::Path) -> String {
    separators_shown(&path.display().to_string(), Platform::current())
}

fn separators_shown(path: &str, platform: Platform) -> String {
    if platform == Platform::Windows {
        path.replace('/', "\\")
    } else {
        path.to_owned()
    }
}

pub fn short_hash(hash: &str) -> String {
    hash.strip_prefix("sha256:")
        .unwrap_or(hash)
        .chars()
        .take(12)
        .collect()
}

/// "19 Nov 2026, 13:00": `text` as an RFC 3339 time, moved into the zone `zone` gives. Other text
/// stays as it is.
pub fn readable_time(
    w: &Words,
    text: &str,
    zone: impl Fn(OffsetDateTime) -> OffsetDateTime,
) -> String {
    parse_rfc3339(text)
        .and_then(|time| (w.time.date_time)(zone(time)))
        .unwrap_or_else(|| text.to_owned())
}

pub fn readable_local(w: &Words, text: &str) -> String {
    readable_time(w, text, zone::to_local)
}

/// "19 Nov 2026, 13:00 UTC+1": `text` in the zone, with the offset that applies at that instant.
/// Two local times that read alike across a change of offset differ by it.
fn readable_with_offset(
    w: &Words,
    text: &str,
    zone: impl Fn(OffsetDateTime) -> OffsetDateTime + Copy,
) -> String {
    match parse_rfc3339(text) {
        Some(time) => format!(
            "{} {}",
            readable_time(w, text, zone),
            (w.time.offset)(zone(time).offset())
        ),
        None => text.to_owned(),
    }
}

/// One line per failing control, as the device detail names it: the control, its start in local
/// time with its UTC offset, how long it has failed and its deadline.
pub fn failing_lines(w: &Words, failing: &[FailingControl]) -> Vec<String> {
    failing_lines_at(w, failing, OffsetDateTime::now_utc())
}

pub fn failing_lines_at(w: &Words, failing: &[FailingControl], now: OffsetDateTime) -> Vec<String> {
    failing_lines_in(w, failing, now, zone::to_local)
}

fn failing_lines_in(
    w: &Words,
    failing: &[FailingControl],
    now: OffsetDateTime,
    zone: impl Fn(OffsetDateTime) -> OffsetDateTime + Copy,
) -> Vec<String> {
    failing
        .iter()
        .map(|control| {
            let first = control.first_failed_at.as_str();
            let since = readable_with_offset(w, first, zone);
            let elapsed = failing_for(w, first, now);
            let deadline = control.deadline.as_deref().map_or_else(
                || w.failing.no_deadline.to_owned(),
                |text| readable_with_offset(w, text, zone),
            );
            (w.failing.line)(&control.control, &since, elapsed.as_deref(), &deadline)
        })
        .collect()
}

/// The line of one failing control in its card: when it began, how long ago, and its deadline.
pub fn failing_detail_at(w: &Words, control: &FailingControl, now: OffsetDateTime) -> String {
    let first = control.first_failed_at.as_str();
    let since = readable_with_offset(w, first, zone::to_local);
    let elapsed = failing_for(w, first, now);
    let deadline = control.deadline.as_deref().map_or_else(
        || w.failing.no_deadline.to_owned(),
        |text| readable_with_offset(w, text, zone::to_local),
    );
    (w.failing.detail)(&since, elapsed.as_deref(), &deadline)
}

/// How long a control has failed, as the failing words write it (`2 d 3 h` in English). A start
/// in the future reads as no time at all.
fn failing_for(w: &Words, first_failed_at: &str, now: OffsetDateTime) -> Option<String> {
    let first = parse_rfc3339(first_failed_at)?;
    let elapsed = (now - first).max(time::Duration::ZERO);
    Some((w.failing.elapsed)(
        elapsed.whole_days(),
        elapsed.whole_hours() % 24,
    ))
}

/// The name of a control in the words of the language: the name of the built-in catalog in the
/// table of the words, else the id made readable.
/// The name of a control in the words of the language, as the system `os` names it. The
/// startup check of Windows has its own name there (see `name_on`). `None` is the catalog name.
pub fn control_label(w: &Words, id: &str, os: Option<Os>) -> String {
    crate::manifest::builtin(id)
        .map(|known| translate(w.check.names, crate::rejection::name_on(known, os)))
        .unwrap_or_else(|| humanize(id))
}

pub fn humanize(id: &str) -> String {
    if id.eq_ignore_ascii_case("id") {
        return "ID".into();
    }
    let spaced = id.replace('_', " ");
    let mut chars = spaced.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}

/// "55m" reads as "55 min", "2h" as "2 h", "7d" as "7 days". Other text stays as it is.
pub fn duration_text(w: &Words, text: &str) -> String {
    let split = text.len().saturating_sub(1);
    let (number, unit) = text.split_at_checked(split).unwrap_or((text, ""));
    if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return text.to_owned();
    }
    (w.time.duration)(number, unit).unwrap_or_else(|| text.to_owned())
}

pub fn plain_value(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::Bool(true) => "on".into(),
        Value::Bool(false) => "off".into(),
        Value::String(text) => text.clone(),
        Value::Array(items) => items
            .iter()
            .map(plain_value)
            .filter(|text| !text.is_empty())
            .collect::<Vec<_>>()
            .join(", "),
        other => other.to_string(),
    }
}

pub fn devices_summary(counts: &Value) -> String {
    if !counts.is_object() {
        return "Not reported".into();
    }
    [
        ("pending", "waiting"),
        ("approved", "approved"),
        ("revoked", "revoked"),
    ]
    .iter()
    .map(|(key, label)| format!("{} {label}", counts[*key].as_u64().unwrap_or(0)))
    .collect::<Vec<_>>()
    .join(" · ")
}

pub fn reasons_text(reasons: Option<&Value>) -> String {
    reasons.map(plain_value).unwrap_or_default()
}

pub fn result_text(result: Option<&Value>) -> String {
    let text = result.map(plain_value).unwrap_or_default();
    if text.is_empty() {
        "No result yet".into()
    } else {
        text
    }
}

pub fn result_tone(result: &str) -> Tone {
    let lower = result.to_lowercase();
    if lower.contains("denied") || lower.contains("refused") {
        Tone::Bad
    } else if lower.contains("warning") {
        Tone::Warn
    } else if lower.contains("accepted") {
        Tone::Good
    } else {
        Tone::Idle
    }
}

pub fn approval_text(w: &Words, state: Option<&str>, live: bool) -> String {
    let words = &w.issue;
    match (state, live) {
        (Some("approved"), true) => words.approved.into(),
        (Some("approved"), false) => words.approved_last_known.into(),
        (Some("pending"), _) => words.waiting_for_it.into(),
        (Some("revoked"), _) => words.removed_by_it.into(),
        (Some(other), _) => humanize(other),
        (None, _) => words.not_enrolled.into(),
    }
}

pub fn job_text(w: &Words, raw: &str) -> String {
    let words = &w.issue;
    let lower = raw.to_lowercase();
    if lower.contains("sending is off") {
        // The status says so only when the owner turned sending off and setup finished.
        words.job_turned_off.into()
    } else if lower.starts_with("no installation record") {
        words.job_not_set_up.into()
    } else if lower.contains("not checked") {
        if lower.starts_with("installation recorded") {
            words.job_installed_not_checked.into()
        } else {
            words.not_checked_yet.into()
        }
    } else if lower.starts_with("unknown") {
        words.job_unknown.into()
    } else {
        let state = lower.strip_suffix("; os checked now").unwrap_or(&lower);
        match state {
            "out of date" => words.job_needs_update.into(),
            "missing" => words.job_needs_installation.into(),
            "installed and current" => words.job_installed.into(),
            // No job runs and sending is off, but not by the owner's choice (an install that failed).
            "not installed" => words.job_not_set_up.into(),
            "leftover job or saved state" => words.job_leftover.into(),
            _ => match library_text(w, raw) {
                text if text != raw => text,
                _ => humanize(raw),
            },
        }
    }
}

/// True when the job needs the "Install job" button.
pub fn job_needs_install(raw: &str) -> bool {
    let lower = raw.to_lowercase();
    lower.starts_with("out of date") || lower.starts_with("missing")
}

pub fn agreement_text(w: &Words, raw: &str) -> Option<String> {
    let lower = raw.to_lowercase();
    if lower.starts_with("yes") {
        Some(w.issue.same_list.into())
    } else if lower.starts_with("no") {
        Some(w.issue.list_differs.into())
    } else {
        None
    }
}

pub fn step_detail(w: &Words, detail: Option<&Value>) -> String {
    match detail {
        Some(Value::Object(map)) => map
            .get("device_code")
            .map(|code| (w.screen.device_code)(&plain_value(code)))
            .unwrap_or_default(),
        Some(other) => plain_value(other),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_windows_path_is_shown_with_backslashes_only() {
        assert_eq!(
            super::separators_shown(
                r"C:\Users\x\.config/open-pact\device-tpm.key",
                Platform::Windows
            ),
            r"C:\Users\x\.config\open-pact\device-tpm.key"
        );
        assert_eq!(
            super::separators_shown("/home/x/.config/open-pact", Platform::Mac),
            "/home/x/.config/open-pact"
        );
    }

    use super::*;

    #[test]
    fn the_startup_check_takes_the_name_of_the_section_it_is_in() {
        let w = &crate::words::CS;
        assert_eq!(
            control_label(w, "preboot_auth", Some(Os::Windows)),
            "PIN BitLockeru při spuštění"
        );
        assert_eq!(
            control_label(w, "preboot_auth", Some(Os::Macos)),
            "Heslo při spuštění"
        );
        assert_eq!(
            control_label(w, "preboot_auth", Some(Os::Linux)),
            "Heslo při spuštění"
        );
    }
    #[test]
    fn four_controls_name_what_windows_measures() {
        let names = |id: &str, os: Os| {
            (
                control_label(&crate::words::EN, id, Some(os)),
                control_label(&crate::words::CS, id, Some(os)),
            )
        };
        // The update age is the age of the last cumulative update on Windows, and of the last system
        // update on the other systems. The old name, System updates, hid that.
        assert_eq!(
            names("os_patch_age_days", Os::Windows),
            (
                "Cumulative update age".into(),
                "Stáří kumulativní aktualizace".into()
            )
        );
        for os in [Os::Macos, Os::Linux] {
            assert_eq!(
                names("os_patch_age_days", os),
                (
                    "System update age".into(),
                    "Stáří aktualizace systému".into()
                )
            );
        }
        assert_eq!(
            names("log_oldest_record_days", Os::Windows),
            (
                "Event log history (Security and System)".into(),
                "Historie protokolů Security a System".into()
            )
        );
        assert_eq!(
            names("powershell_logging", Os::Windows),
            (
                "PowerShell script block logging".into(),
                "Protokolování bloků skriptů PowerShellu".into()
            )
        );
        assert_eq!(
            names("process_audit", Os::Windows),
            (
                "Process creation auditing".into(),
                "Audit vytváření procesů".into()
            )
        );
        // Another system keeps the catalog name of a control that only Windows measures.
        assert_eq!(
            names("log_oldest_record_days", Os::Macos),
            (
                "Event log history".into(),
                "Historie protokolu událostí".into()
            )
        );
        // The name of a finding on this computer follows the same table.
        assert_eq!(
            control_label(&crate::words::CS, "os_patch_age_days", None),
            "Aktualizace systému"
        );
    }

    use crate::words::{CS, EN};
    use serde_json::json;
    use time::UtcOffset;

    /// One fixed offset, so the tests do not depend on the zone of the computer.
    fn plus_one(time: OffsetDateTime) -> OffsetDateTime {
        time.to_offset(UtcOffset::from_hms(1, 0, 0).unwrap())
    }

    #[test]
    fn a_failing_control_names_its_start_elapsed_time_and_deadline() {
        let failing = vec![
            FailingControl {
                control: "os_patch_age_days".into(),
                first_failed_at: "2026-11-02T10:00:00Z".into(),
                deadline: Some("2026-11-09T10:00:00Z".into()),
            },
            FailingControl {
                control: "firewall".into(),
                first_failed_at: "2026-11-02T10:00:00Z".into(),
                deadline: None,
            },
            FailingControl {
                control: "screen_lock".into(),
                first_failed_at: "2026-11-04T12:00:00Z".into(),
                deadline: None,
            },
        ];
        let now = parse_rfc3339("2026-11-04T13:30:00Z").unwrap();
        let lines = failing_lines_in(&EN, &failing, now, plus_one);
        assert_eq!(
            lines[0],
            "os_patch_age_days: Failing since 2 Nov 2026, 11:00 UTC+1 (2\u{a0}d\u{a0}3\u{a0}h) · Deadline 9 Nov 2026, 11:00 UTC+1"
        );
        assert!(
            lines[1].ends_with("(2\u{a0}d\u{a0}3\u{a0}h) · Deadline –"),
            "{}",
            lines[1]
        );
        assert_eq!(
            lines[2],
            "screen_lock: Failing since 4 Nov 2026, 13:00 UTC+1 (0\u{a0}d\u{a0}1\u{a0}h) · Deadline –",
            "a miss shows the time of the claim that first missed it and no deadline"
        );
        assert!(failing_lines_in(&EN, &[], now, plus_one).is_empty());
    }

    /// The card of a failing control says what its line in the list says, without the name.
    #[test]
    fn the_card_line_of_a_failing_control_is_its_list_line_without_the_name() {
        let control = FailingControl {
            control: "os_patch_age_days".into(),
            first_failed_at: "2026-11-02T10:00:00Z".into(),
            deadline: Some("2026-11-09T10:00:00Z".into()),
        };
        let now = parse_rfc3339("2026-11-04T13:30:00Z").unwrap();
        for words in [&EN, &CS] {
            let line = failing_lines_at(words, std::slice::from_ref(&control), now).remove(0);
            let detail = failing_detail_at(words, &control, now);
            assert_eq!(line, format!("os_patch_age_days: {detail}"));
        }
    }

    #[test]
    fn a_failing_control_reads_in_czech() {
        let failing = vec![FailingControl {
            control: "os_patch_age_days".into(),
            first_failed_at: "2026-11-02T10:00:00Z".into(),
            deadline: Some("2026-11-09T10:00:00Z".into()),
        }];
        let now = parse_rfc3339("2026-11-04T13:30:00Z").unwrap();
        assert_eq!(
            failing_lines_in(&CS, &failing, now, plus_one)[0],
            "os_patch_age_days: Selhává od 2. 11. 2026 11:00 UTC+1 (2\u{a0}dny\u{a0}3\u{a0}h) · Termín 9. 11. 2026 11:00 UTC+1"
        );
    }

    /// Prague moves from UTC+2 to UTC+1 at 01:00 UTC on 25 October 2026, so 00:30 UTC and 01:30 UTC
    /// both read 02:30 on the clock. The offset tells them apart.
    #[test]
    fn the_offset_tells_apart_two_local_times_that_read_alike() {
        let prague = |time: OffsetDateTime| {
            let change = parse_rfc3339("2026-10-25T01:00:00Z").unwrap();
            let hours = if time < change { 2 } else { 1 };
            time.to_offset(UtcOffset::from_hms(hours, 0, 0).unwrap())
        };
        let failing = vec![FailingControl {
            control: "firewall".into(),
            first_failed_at: "2026-10-25T00:30:00Z".into(),
            deadline: Some("2026-10-25T01:30:00Z".into()),
        }];
        let now = parse_rfc3339("2026-10-25T12:00:00Z").unwrap();
        assert_eq!(
            failing_lines_in(&EN, &failing, now, prague)[0],
            "firewall: Failing since 25 Oct 2026, 02:30 UTC+2 (0\u{a0}d\u{a0}11\u{a0}h) · Deadline 25 Oct 2026, 02:30 UTC+1"
        );
    }

    #[test]
    fn hashes_show_twelve_hex_digits_and_keep_short_ones() {
        assert_eq!(
            short_hash(&format!("sha256:{}", "ab12".repeat(16))),
            "ab12ab12ab12"
        );
        assert_eq!(short_hash("sha256:97e1594a"), "97e1594a");
    }

    #[test]
    fn times_are_readable_in_the_given_zone_and_other_text_is_kept() {
        let prague = |time: OffsetDateTime| time.to_offset(UtcOffset::from_hms(1, 0, 0).unwrap());
        assert_eq!(
            readable_time(&EN, "2026-11-19T12:00:00Z", prague),
            "19 Nov 2026, 13:00"
        );
        assert_eq!(
            readable_time(&CS, "2026-11-19T12:00:00Z", prague),
            "19. 11. 2026 13:00"
        );
        assert_eq!(readable_time(&EN, "10:53", prague), "10:53");
    }

    #[test]
    fn durations_read_in_plain_units() {
        assert_eq!(duration_text(&EN, "55m"), "55 min");
        assert_eq!(duration_text(&EN, "2h"), "2 h");
        assert_eq!(duration_text(&EN, "7d"), "7 days");
        assert_eq!(duration_text(&EN, "1d"), "1 day");
        assert_eq!(
            duration_text(&EN, "10 characters or more"),
            "10 characters or more"
        );
        assert_eq!(duration_text(&EN, "m"), "m");
        assert_eq!(duration_text(&EN, ""), "");
    }

    #[test]
    fn czech_durations_take_the_plural_of_their_count() {
        assert_eq!(duration_text(&CS, "55m"), "55 min");
        assert_eq!(duration_text(&CS, "1d"), "1 den");
        assert_eq!(duration_text(&CS, "3d"), "3 dny");
        assert_eq!(duration_text(&CS, "5d"), "5 dní");
        assert_eq!(duration_text(&CS, "21d"), "21 dní");
        assert_eq!(duration_text(&CS, "m"), "m");
    }

    #[test]
    fn device_counts_read_as_words() {
        let counts = json!({"pending": 1, "approved": 2, "revoked": 0});
        assert_eq!(
            devices_summary(&counts),
            "1 waiting · 2 approved · 0 revoked"
        );
        assert_eq!(devices_summary(&json!(null)), "Not reported");
    }

    #[test]
    fn reasons_join_as_text_and_empty_means_nothing() {
        assert_eq!(reasons_text(Some(&json!([]))), "");
        assert_eq!(reasons_text(None), "");
        assert_eq!(
            reasons_text(Some(&json!([
                "password 4, at least 10 needed",
                "",
                "disk off"
            ]))),
            "password 4, at least 10 needed, disk off"
        );
        assert_eq!(result_text(None), "No result yet");
    }

    #[test]
    fn status_fields_map_to_human_wording() {
        assert_eq!(
            approval_text(&EN, Some("approved"), false),
            "Approved (last known, not checked now)"
        );
        assert_eq!(approval_text(&EN, Some("pending"), true), "Waiting for IT");
        assert_eq!(job_text(&EN, "OS job not checked"), "Not checked yet");
        assert_eq!(
            job_text(&EN, "installation recorded; OS job not checked"),
            "Installed (not checked yet)"
        );
        assert_eq!(
            job_text(&EN, "no installation record; OS job not checked"),
            "Not set up"
        );
        assert_eq!(
            job_text(
                &EN,
                "no installation record; sending is off; OS job not checked"
            ),
            "Turned off"
        );
        assert_eq!(job_text(&EN, "not installed; OS checked now"), "Not set up");
        assert_eq!(
            job_text(&EN, "not installed; sending is off; OS checked now"),
            "Turned off"
        );
        assert_eq!(
            job_text(&CS, "no installation record; OS job not checked"),
            "Nenastaveno"
        );
        assert_eq!(
            job_text(
                &CS,
                "no installation record; sending is off; OS job not checked"
            ),
            "Vypnuto"
        );
        assert_eq!(
            job_text(&CS, "not installed; OS checked now"),
            "Nenastaveno"
        );
        assert_eq!(
            job_text(&CS, "not installed; sending is off; OS checked now"),
            "Vypnuto"
        );
        assert_eq!(agreement_text(&EN, "unknown; gateway not checked"), None);
        assert_eq!(
            agreement_text(&EN, "yes; gateway checked now").unwrap(),
            "Same as your company's current rules"
        );
    }

    #[test]
    fn join_details_read_plainly() {
        assert_eq!(
            step_detail(&EN, Some(&json!({"device_code": "0a1b2c3d"}))),
            "Computer code 0a1b2c3d. Send it to IT."
        );
    }

    #[test]
    fn job_states_read_as_needs_update_or_installation() {
        assert_eq!(job_text(&EN, "out of date; OS checked now"), "Needs repair");
        assert_eq!(job_text(&EN, "missing; OS checked now"), "Not installed");
        assert_eq!(
            job_text(&EN, "installed and current; OS checked now"),
            "Working"
        );
        assert!(job_needs_install("out of date; OS checked now"));
        assert!(!job_needs_install("installed and current; OS checked now"));
    }
}
