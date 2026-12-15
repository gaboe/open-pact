//! The reasons the company gave for not accepting a check, as rows of plain words. The reasons are
//! the gateway's text, written by the `Reason` Display of the core. What a manifest requires is
//! never read out of that text: it comes from the manifest, through the core. No UI code lives here.

use crate::manifest::{Builtin, builtin, value_label};
use crate::status_text::access_deadline;
use crate::text::{Tone, control_label, humanize};
use crate::words::{Words, translate};
use open_pact_core::{Accepted, AcceptedValues, ControlValue, Manifest, Os, control_compliance};
use std::collections::BTreeMap;
use time::{Duration, OffsetDateTime};

/// Where a failing control stands against its grace period.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GraceState {
    Ended,
    /// The end instant, and its local time such as "17 Nov, 11:10" for the label.
    EndsAt {
        when: String,
        at: OffsetDateTime,
    },
}

impl GraceState {
    /// The grace text as of `now`: the time left, and the local end time in brackets.
    pub fn text(&self, w: &Words, now: OffsetDateTime) -> String {
        match self {
            Self::Ended => w.check.grace_ended.into(),
            Self::EndsAt { when, at } => match time_left(w, *at, now) {
                Some(left) => (w.check.grace_ends)(&left, when),
                None => w.check.grace_ended.into(),
            },
        }
    }

    /// The tone of the grace label as of `now`. It reads the same clock as `text`.
    pub fn tone(&self, now: OffsetDateTime) -> Tone {
        match self {
            Self::Ended => Tone::Bad,
            Self::EndsAt { at, .. } if now >= *at => Tone::Bad,
            Self::EndsAt { .. } => Tone::Warn,
        }
    }
}

/// The time left until `end` as of `now`, in words such as "in 19 h". `None` from the end instant on.
/// The warning rows of an accepted check use these same words.
pub fn time_left(w: &Words, end: OffsetDateTime, now: OffsetDateTime) -> Option<String> {
    let left = end - now;
    if left <= Duration::ZERO {
        return None;
    }
    let days = left.whole_days();
    let hours = left.whole_hours();
    Some(if days >= 2 {
        (w.check.in_days)(days)
    } else if hours >= 24 {
        match hours - 24 {
            0 => w.check.in_one_day.into(),
            rest => (w.check.in_day_and_hours)(rest),
        }
    } else if hours >= 1 {
        (w.check.in_hours)(hours)
    } else {
        (w.check.in_minutes)(left.whole_minutes().max(1))
    })
}

/// One reason. A reason this module cannot read keeps its text as `name` and has no `detail`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReasonRow {
    pub name: String,
    pub detail: Option<String>,
    pub grace: Option<GraceState>,
}

impl ReasonRow {
    fn raw(reason: &str) -> Self {
        Self {
            name: reason.to_owned(),
            detail: None,
            grace: None,
        }
    }
}

/// `sent` is the time of the check: "access ends in 19h" counts from it.
pub fn reason_row(
    w: &Words,
    reason: &str,
    sent: Option<OffsetDateTime>,
    zone: impl Fn(OffsetDateTime) -> OffsetDateTime,
) -> ReasonRow {
    let (body, grace) = match split_grace(w, reason, sent, zone) {
        Some(split) => split,
        None => return ReasonRow::raw(reason),
    };
    match body_row(w, body) {
        Some((name, detail)) => ReasonRow {
            name,
            detail: Some(detail),
            grace,
        },
        None => match grace {
            Some(grace) => ReasonRow {
                name: body.to_owned(),
                detail: None,
                grace: Some(grace),
            },
            None => ReasonRow::raw(reason),
        },
    }
}

/// The reason without its grace tail. `None` when the tail names a time this module cannot read.
fn split_grace<'a>(
    w: &Words,
    reason: &'a str,
    sent: Option<OffsetDateTime>,
    zone: impl Fn(OffsetDateTime) -> OffsetDateTime,
) -> Option<(&'a str, Option<GraceState>)> {
    if let Some((body, span)) = reason.rsplit_once(", access ends in ") {
        let deadline = access_deadline(sent?, span)?;
        let when = (w.time.short_date_time)(zone(deadline))?;
        return Some((body, Some(GraceState::EndsAt { when, at: deadline })));
    }
    if let Some(head) = reason.strip_suffix(" ended") {
        for marker in [", grace ", ", unknown_grace "] {
            if let Some((body, span)) = head.rsplit_once(marker)
                && !span.contains(' ')
            {
                return Some((body, Some(GraceState::Ended)));
            }
        }
    }
    Some((reason, None))
}

/// A control id is one word of lowercase letters, digits and underscores.
fn is_id(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

fn body_row(w: &Words, body: &str) -> Option<(String, String)> {
    // Older gateways end the text after <patch>; newer ones also name the prerelease forms.
    if body.starts_with("client must be \"open-pact-client ") {
        return Some((
            w.check.app_version.into(),
            w.check.app_version_detail.into(),
        ));
    }
    if let Some((id, rest)) = body.split_once(" = ")
        && is_id(id)
    {
        let (value, required) = rest.split_once(", ")?;
        let required = required.strip_suffix(" required")?;
        if id == "client_version" {
            let minimum = required.strip_suffix(" or newer")?;
            return Some((
                w.check.app_version.into(),
                (w.check.version_too_old)(value, minimum),
            ));
        }
        return Some((
            control_label(w, id, this_os()),
            measured(w, id, value, required)?,
        ));
    }
    if let Some((id, os)) = body.split_once(" missing, required on ")
        && is_id(id)
    {
        return Some((
            control_label(w, id, this_os()),
            (w.check.not_reported_on)(os),
        ));
    }
    if let Some((id, _)) =
        body.split_once(" is required by a new manifest that waits for your acceptance")
        && is_id(id)
    {
        return Some((
            control_label(w, id, this_os()),
            w.check.new_rule_waits.into(),
        ));
    }
    None
}

/// "6 days old, at most 3 allowed" or "Off, must be on".
fn measured(w: &Words, id: &str, value: &str, required: &str) -> Option<String> {
    if value == "unknown" {
        return Some(w.check.unreadable_value.into());
    }
    for (prefix, at_limit) in [("<= ", w.check.at_most), (">= ", w.check.at_least)] {
        if let Some(limit) = required.strip_prefix(prefix) {
            let limit: i64 = limit.parse().ok()?;
            let amount = match value.parse::<i64>() {
                Ok(number) => amount(w, id, number),
                Err(_) => value_text(w, id, value),
            };
            return Some(format!("{amount}, {}", at_limit(&limit.to_string())));
        }
    }
    let wanted = match required.strip_prefix("one of ") {
        Some(list) => one_of_text(w, id, list),
        None => value_text(w, id, required).to_lowercase(),
    };
    Some((w.check.must_be)(&value_text(w, id, value), &wanted))
}

fn amount(w: &Words, id: &str, number: i64) -> String {
    if id.ends_with("_age_days") {
        (w.check.age_days)(number)
    } else if id.ends_with("_days") {
        (w.check.days)(number)
    } else if id == "password_min_length" {
        (w.check.characters)(number)
    } else if id == "screen_lock" {
        (w.check.minutes)(number)
    } else {
        number.to_string()
    }
}

/// A value of a check result, such as "none" or "on", in the words of the language when the table
/// has a word for it. The English words keep the value as the library wrote it.
pub fn result_value(w: &Words, id: &str, value: &str) -> String {
    if !w.check.translated {
        return value.to_owned();
    }
    let label = value_label(id, value, false);
    let word = translate(w.check.values, &label);
    if word == label {
        value.to_owned()
    } else {
        word
    }
}

/// The manifest the app holds, read by the core. `None` for a text the core does not accept.
pub fn held_manifest(text: &str) -> Option<Manifest> {
    Manifest::parse(text.as_bytes()).ok()
}

/// The system that a picture of a sample plays. Only the proof of the screens sets it.
static SAMPLE_OS: std::sync::OnceLock<Os> = std::sync::OnceLock::new();

/// Makes `this_os` answer `os`, so a picture of a Windows sample on another system names the
/// controls as Windows does. The first call wins; the app never calls it.
pub fn play_os(os: Os) {
    let _ = SAMPLE_OS.set(os);
}

/// The operating system of this computer, as the manifest names it.
pub fn this_os() -> Option<Os> {
    if let Some(os) = SAMPLE_OS.get() {
        return Some(*os);
    }
    if cfg!(target_os = "macos") {
        Some(Os::Macos)
    } else if cfg!(target_os = "windows") {
        Some(Os::Windows)
    } else if cfg!(target_os = "linux") {
        Some(Os::Linux)
    } else {
        None
    }
}

/// The name of built-in `known` on `os`. On Windows the startup check asks for the BitLocker PIN,
/// which is neither the account password nor the Windows Hello PIN.
pub fn name_on(known: &Builtin, os: Option<Os>) -> &'static str {
    match (known.id, os) {
        ("preboot_auth", Some(Os::Windows)) => "BitLocker startup PIN",
        // The age of the last cumulative update, not of every update: Windows counts the one that
        // sets the build. The other systems count the last installed update of any kind.
        ("os_patch_age_days", Some(Os::Windows)) => "Cumulative update age",
        ("os_patch_age_days", Some(Os::Macos | Os::Linux)) => "System update age",
        ("log_oldest_record_days", Some(Os::Windows)) => "Event log history (Security and System)",
        ("powershell_logging", Some(Os::Windows)) => "PowerShell script block logging",
        ("process_audit", Some(Os::Windows)) => "Process creation auditing",
        _ => known.name,
    }
}

/// What the manifest requires of control `id` on `os`, and whether `value` meets it. Both come
/// from the core: the requirement is the one the manifest declares, and the verdict is the
/// evaluation of the core. `None` when the manifest has no requirement for the control on that OS.
pub fn judge(
    manifest: &Manifest,
    os: Os,
    id: &str,
    value: &ControlValue,
) -> Option<(Accepted, bool)> {
    let required = manifest.body().control(id)?.required.get(&os)?.clone();
    let results = BTreeMap::from([(id.to_owned(), value.clone())]);
    let met = control_compliance(manifest, os, &results)
        .get(id)
        .copied()?;
    Some((required, met))
}

/// The catalog's readable name of an enumerated value, such as "Locks within 15 min" for
/// `le_15min`, in the words of the language. `None` for a value the catalog has no name for, and
/// for `null` that no control names.
fn readable_value(w: &Words, id: &str, value: &str) -> Option<String> {
    let label = value_label(id, value, true);
    let words = translate(w.check.values, &label);
    // A label that the table has a row for is a name, also when it reads as the plain value.
    let named = label != humanize(value) || words != label;
    (named || !(value.contains('_') || value == "null")).then_some(words)
}

/// A value a device measured, as a short phrase such as "4 characters", "On" or "Never cleared". A
/// number gets its unit when the control has one. It never reads as a code or as "null".
pub fn measured_value(w: &Words, id: &str, value: &ControlValue) -> String {
    match value {
        ControlValue::Integer(number) => amount(w, id, i64::from(*number)),
        ControlValue::Null => readable_value(w, id, "null")
            .or_else(|| readable_value(w, id, "none"))
            .unwrap_or_default(),
        ControlValue::Text(text) => {
            readable_value(w, id, text).unwrap_or_else(|| text.replace('_', " "))
        }
    }
}

/// What the control asks for, as the sentence of the catalog. It stands for a requirement that has
/// no readable form of its own, and for an answer that does not name the requirement.
pub fn requirement_sentence(w: &Words, id: &str) -> String {
    builtin(id).map_or_else(
        || humanize(id),
        |known| translate(w.check.lines, known.line),
    )
}

/// What a manifest requires of a control as one short phrase for a row of its own, such as
/// "at least 10 characters" or "Locks within 15 min". The same phrase in both languages. A
/// requirement with no readable form reads as the sentence of the control.
pub fn requirement_text(w: &Words, id: &str, required: &Accepted) -> String {
    match required {
        Accepted::Max(limit) => limit_text(w, id, w.check.at_most, i64::from(limit.max)),
        Accepted::Min(limit) => {
            let at_least = limit_text(w, id, w.check.at_least, i64::from(limit.min));
            if limit.values.is_empty() {
                return at_least;
            }
            let names: Vec<String> = limit
                .values
                .iter()
                .map(|value| value_text(w, id, value).to_lowercase())
                .collect();
            (w.check.or_else)(&at_least, &names.join(", "))
        }
        Accepted::Values(values) => {
            if values.0.len() == 1 && values.0.contains("le_5min") {
                return w.issue.five_minutes_or_less.into();
            }
            let names: Option<Vec<String>> = values
                .0
                .iter()
                .map(|value| readable_value(w, id, value))
                .collect();
            match names.as_deref() {
                Some([one]) => one.clone(),
                // Both buckets up to 15 minutes read as one range.
                Some(_) if id == "screen_lock" && is_lock_within_15(values) => {
                    translate(w.check.values, "Locks within 15 min")
                }
                Some(many) => (w.check.one_of)(&many.join(", ").to_lowercase()),
                None => requirement_sentence(w, id),
            }
        }
    }
}

/// Whether the values are exactly the two buckets that end at 15 minutes.
fn is_lock_within_15(values: &AcceptedValues) -> bool {
    let has = |bucket: &str| values.0.contains(bucket);
    values.0.len() == 2 && has("le_5min") && has("le_15min")
}

fn limit_text(w: &Words, id: &str, at_limit: fn(&str) -> String, number: i64) -> String {
    // A limit on an age reads "3 days", not "3 days old".
    let limit = if id.ends_with("_age_days") {
        (w.check.days)(number)
    } else {
        amount(w, id, number)
    };
    at_limit(&limit)
}

/// What a manifest requires of a control, such as "on", "<= 3" or "one of le_5min, le_15min", in
/// the words of the language. The English words keep the text of the library.
pub fn requirement_label(w: &Words, id: &str, required: &str) -> String {
    if !w.check.translated {
        return required.to_owned();
    }
    for (prefix, at_limit) in [("<= ", w.check.at_most), (">= ", w.check.at_least)] {
        let Some(rest) = required.strip_prefix(prefix) else {
            continue;
        };
        // A minimum that also accepts listed values reads ">= 90 or since_install".
        let (number, others) = match rest.split_once(" or ") {
            Some((number, others)) if prefix == ">= " => (number, Some(others)),
            _ => (rest, None),
        };
        if let Ok(number) = number.parse::<i64>() {
            let limit = at_limit(&amount(w, id, number));
            return match others {
                None => limit,
                Some(others) => {
                    let names: Vec<String> = others
                        .split(", ")
                        .map(|one| value_text(w, id, one).to_lowercase())
                        .collect();
                    (w.check.or_else)(&limit, &names.join(", "))
                }
            };
        }
    }
    match required.strip_prefix("one of ") {
        Some(list) => one_of_text(w, id, list),
        None => match crate::words::translate_text(w.issue.library, required) {
            Some(text) => text,
            None => value_text(w, id, required),
        },
    }
}

/// The value label of the manifest, in the words of the language.
fn value_text(w: &Words, check: &str, value: &str) -> String {
    translate(w.check.values, &value_label(check, value, true))
}

/// The values that a check accepts. A single value stands alone: "one of" is for a choice.
fn one_of_text(w: &Words, id: &str, list: &str) -> String {
    let values = list
        .split(", ")
        .map(|one| value_text(w, id, one).to_lowercase())
        .collect::<Vec<_>>();
    match values.as_slice() {
        [one] => one.clone(),
        _ => (w.check.one_of)(&values.join(", ")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::words::EN;
    use open_pact_core::timestamp::parse_rfc3339;
    use time::UtcOffset;

    fn prague(time: OffsetDateTime) -> OffsetDateTime {
        time.to_offset(UtcOffset::from_hms(1, 0, 0).unwrap())
    }

    #[test]
    fn a_minimum_that_also_accepts_a_value_names_both() {
        use crate::words::CS;
        let required = Accepted::Min(open_pact_core::Minimum {
            min: 90,
            values: ["since_install".to_owned()].into(),
        });
        let id = "log_oldest_record_days";
        assert_eq!(
            requirement_text(&EN, id, &required),
            "at least 90 days needed, or complete since the system was installed"
        );
        assert_eq!(
            requirement_label(&CS, id, &required.to_string()),
            requirement_text(&CS, id, &required)
        );
        assert!(requirement_text(&CS, id, &required).contains("nebo úplné od instalace systému"));
    }

    fn row(reason: &str) -> ReasonRow {
        reason_row(&EN, reason, parse_rfc3339("2026-11-16T14:10:35Z"), prague)
    }

    fn ends_at() -> OffsetDateTime {
        parse_rfc3339("2026-11-17T10:10:35Z").unwrap()
    }

    /// The grace text when `left` is still to run (negative: already past the end).
    fn grace_left(left: Duration) -> String {
        let at = ends_at();
        GraceState::EndsAt {
            when: "17 Nov, 11:10".into(),
            at,
        }
        .text(&EN, at - left)
    }

    fn read(name: &str, detail: &str, grace: Option<GraceState>) -> ReasonRow {
        ReasonRow {
            name: name.into(),
            detail: Some(detail.into()),
            grace,
        }
    }

    #[test]
    fn the_newer_client_version_text_reads_as_the_same_row() {
        let old = row("client must be \"open-pact-client <major>.<minor>.<patch>\"");
        let new = row(
            "client must be \"open-pact-client <major>.<minor>.<patch>\", optionally with -alpha.<n>, -beta.<n> or -rc.<n>",
        );
        assert_eq!(old, new);
    }

    #[test]
    fn the_reasons_of_a_denied_check_read_as_one_row_each() {
        let reasons = [
            "client must be \"open-pact-client <major>.<minor>.<patch>\"",
            "antimalware_signature_age_days = 6, <= 3 required, grace 1d ended",
            "password_min_length = 4, >= 10 required, grace 1d ended",
        ];
        let rows: Vec<_> = reasons.iter().map(|reason| row(reason)).collect();
        assert_eq!(
            rows,
            [
                read(
                    "App version",
                    "Your company cannot read the app version. Update open-pact or tell IT.",
                    None
                ),
                read(
                    "Antivirus updates",
                    "6 days old, at most 3 allowed",
                    Some(GraceState::Ended)
                ),
                read(
                    "Minimum password length",
                    "4 characters, at least 10 needed",
                    Some(GraceState::Ended)
                ),
            ]
        );
    }

    #[test]
    fn a_single_reason_names_its_value_and_requirement() {
        assert_eq!(
            row("firewall = off, on required"),
            read("Firewall", "Off, must be on", None)
        );
        assert_eq!(
            row("disk_encryption = partial, one of full, none required"),
            read(
                "Disk encryption",
                "Partial, must be one of full, none",
                None
            )
        );
        assert_eq!(
            row("password_set = unknown, yes required, unknown_grace 7d ended"),
            read("Password", "Could not check", Some(GraceState::Ended))
        );
    }

    #[test]
    fn a_running_grace_ends_at_a_local_time() {
        assert_eq!(
            row("password_min_length = 4, >= 10 required, access ends in 19h"),
            read(
                "Minimum password length",
                "4 characters, at least 10 needed",
                Some(GraceState::EndsAt {
                    when: "17 Nov, 10:10".into(),
                    at: parse_rfc3339("2026-11-17T09:10:35Z").unwrap(),
                })
            )
        );
        assert_eq!(
            grace_left(Duration::hours(19)),
            "Fix in 19 h (17 Nov, 11:10)"
        );
    }

    #[test]
    fn the_grace_text_counts_down_in_days_hours_and_minutes() {
        assert_eq!(
            grace_left(Duration::days(3)),
            "Fix in 3 days (17 Nov, 11:10)"
        );
        assert_eq!(
            grace_left(Duration::days(2)),
            "Fix in 2 days (17 Nov, 11:10)"
        );
        assert_eq!(
            grace_left(Duration::seconds(2 * 86_400 - 1)),
            "Fix in 1 day 23 h (17 Nov, 11:10)"
        );
        assert_eq!(
            grace_left(Duration::days(1)),
            "Fix in 1 day (17 Nov, 11:10)"
        );
        assert_eq!(
            grace_left(Duration::hours(25)),
            "Fix in 1 day 1 h (17 Nov, 11:10)"
        );
        assert_eq!(
            grace_left(Duration::hours(23)),
            "Fix in 23 h (17 Nov, 11:10)"
        );
        assert_eq!(grace_left(Duration::hours(1)), "Fix in 1 h (17 Nov, 11:10)");
        assert_eq!(
            grace_left(Duration::seconds(3599)),
            "Fix in 59 min (17 Nov, 11:10)"
        );
        assert_eq!(
            grace_left(Duration::seconds(59)),
            "Fix in 1 min (17 Nov, 11:10)"
        );
    }

    #[test]
    fn the_grace_text_says_ended_from_the_end_instant_on() {
        assert_eq!(grace_left(Duration::ZERO), "Time to fix is over");
        assert_eq!(grace_left(Duration::seconds(-60)), "Time to fix is over");
        assert_eq!(
            GraceState::Ended.text(&EN, ends_at()),
            "Time to fix is over"
        );
    }

    #[test]
    fn the_band_text_rounds_down_and_never_up() {
        assert_eq!(
            grace_left(Duration::seconds(2 * 86_400 + 23 * 3600)),
            "Fix in 2 days (17 Nov, 11:10)"
        );
        assert_eq!(
            grace_left(Duration::seconds(3600 + 59 * 60)),
            "Fix in 1 h (17 Nov, 11:10)"
        );
    }

    #[test]
    fn a_rounded_zero_minutes_left_ends_at_the_earliest_instant() {
        let sent = parse_rfc3339("2026-11-17T10:00:00Z");
        let grace = reason_row(
            &EN,
            "firewall = off, on required, access ends in 0m",
            sent,
            prague,
        )
        .grace
        .unwrap();
        let five_seconds_later = parse_rfc3339("2026-11-17T10:00:05Z").unwrap();
        assert_eq!(grace.text(&EN, five_seconds_later), "Time to fix is over");
        assert_eq!(grace.tone(five_seconds_later), Tone::Bad);
    }

    #[test]
    fn the_tone_and_the_text_follow_the_same_clock() {
        let grace = GraceState::EndsAt {
            when: "17 Nov, 11:10".into(),
            at: ends_at(),
        };
        let hour_before = ends_at() - Duration::hours(1);
        assert_eq!(grace.text(&EN, hour_before), "Fix in 1 h (17 Nov, 11:10)");
        assert_eq!(grace.tone(hour_before), Tone::Warn);
        assert_eq!(grace.text(&EN, ends_at()), "Time to fix is over");
        assert_eq!(grace.tone(ends_at()), Tone::Bad);
    }

    #[test]
    fn an_outdated_client_reason_from_the_core_shows_its_version_and_countdown() {
        let reason = open_pact_core::Reason::ClientOutdated {
            version: "0.10.2".parse().unwrap(),
            min: "0.11.0".parse().unwrap(),
            by: parse_rfc3339("2026-11-17T14:10:35Z").unwrap(),
            left: Some(Duration::hours(24)),
        }
        .to_string();
        let row = row(&reason);
        assert_eq!(row.name, "App version");
        assert_eq!(
            row.detail.as_deref(),
            Some("App version 0.10.2; 0.11.0 or newer is required")
        );
        let hour_later = parse_rfc3339("2026-11-16T15:10:35Z").unwrap();
        assert_eq!(
            row.grace.unwrap().text(&EN, hour_later),
            "Fix in 23 h (17 Nov, 15:10)"
        );
        let ended = open_pact_core::Reason::ClientOutdated {
            version: "0.10.2".parse().unwrap(),
            min: "0.11.0".parse().unwrap(),
            by: parse_rfc3339("2026-11-17T14:10:35Z").unwrap(),
            left: None,
        }
        .to_string();
        assert_eq!(super::reason_row(&EN, &ended, None, prague).name, ended);
    }

    #[test]
    fn a_reason_with_an_unknown_body_still_gets_its_countdown() {
        let reason = "future_rule must hold, access ends in 24h";
        let row = row(reason);
        assert_eq!(row.name, "future_rule must hold");
        assert_eq!(row.detail, None);
        let grace = row.grace.unwrap();
        let hour_later = parse_rfc3339("2026-11-16T15:10:35Z").unwrap();
        assert_eq!(grace.text(&EN, hour_later), "Fix in 23 h (17 Nov, 15:10)");
    }

    #[test]
    fn a_reason_it_cannot_read_keeps_its_text() {
        for reason in [
            "claim time 2026-11-16T09:00:00Z is older than claim_max_age 2h",
            "some future reason",
            "firewall = off, on required, access ends in soon",
        ] {
            assert_eq!(row(reason), ReasonRow::raw(reason));
        }
        assert_eq!(
            reason_row(
                &EN,
                "firewall = off, on required, access ends in 2h",
                None,
                prague
            ),
            ReasonRow::raw("firewall = off, on required, access ends in 2h")
        );
    }

    #[test]
    fn the_startup_check_is_named_for_bitlocker_only_on_windows() {
        let known = builtin("preboot_auth").unwrap();
        assert_eq!(name_on(known, Some(Os::Windows)), "BitLocker startup PIN");
        assert_eq!(name_on(known, Some(Os::Macos)), "Pre-boot login");
        assert_eq!(name_on(known, Some(Os::Linux)), "Pre-boot login");
        assert_eq!(name_on(known, None), "Pre-boot login");
        assert_eq!(
            translate(
                crate::words::CS.check.names,
                name_on(known, Some(Os::Windows))
            ),
            "PIN BitLockeru při spuštění",
        );
    }

    #[test]
    fn other_checks_keep_their_name_on_windows() {
        let known = builtin("firewall").unwrap();
        assert_eq!(name_on(known, Some(Os::Windows)), known.name);
    }
}
