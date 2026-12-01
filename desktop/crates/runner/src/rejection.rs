//! The reasons the company gave for not accepting a check, as rows of plain words. The reasons are
//! the gateway's text, written by the `Reason` Display of the core. No UI code lives here.

use crate::manifest::{Form, Output, builtin, value_label};
use crate::status_text::access_deadline;
use crate::text::{Tone, humanize};
use crate::words::{Words, translate};
use open_pact_core::{Accepted, AcceptedValues, ControlValue, Maximum, Minimum};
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

fn control_name(w: &Words, id: &str) -> String {
    builtin(id).map_or_else(
        || humanize(id),
        |known| translate(w.check.names, known.name),
    )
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
        return Some((control_name(w, id), measured(w, id, value, required)?));
    }
    if let Some((id, os)) = body.split_once(" missing, required on ")
        && is_id(id)
    {
        return Some((control_name(w, id), (w.check.not_reported_on)(os)));
    }
    if let Some((id, _)) =
        body.split_once(" is required by a new manifest that waits for your acceptance")
        && is_id(id)
    {
        return Some((control_name(w, id), w.check.new_rule_waits.into()));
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
                Err(_) => value_text(w, id, value, true),
            };
            return Some(format!("{amount}, {}", at_limit(&limit.to_string())));
        }
    }
    let wanted = match required.strip_prefix("one of ") {
        Some(list) => (w.check.one_of)(
            &list
                .split(", ")
                .map(|one| value_text(w, id, one, true).to_lowercase())
                .collect::<Vec<_>>()
                .join(", "),
        ),
        None => value_text(w, id, required, true).to_lowercase(),
    };
    Some((w.check.must_be)(&value_text(w, id, value, true), &wanted))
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

/// The values that a manifest declares as the output of each control, by control id: the values of
/// an enumerated output, the extra values of a number or time output, and `null` when a time
/// output may be null. A requirement text names such values, so the text is read only against them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Declared(BTreeMap<String, Vec<String>>);

impl Declared {
    /// A manifest that declares nothing.
    pub const fn none() -> Self {
        Self(BTreeMap::new())
    }

    /// The declared values of the controls of a manifest text. A text that does not parse declares
    /// nothing.
    pub fn read(manifest: &str) -> Self {
        let Ok(form) = Form::parse(manifest) else {
            return Self::default();
        };
        Self(
            form.controls
                .into_iter()
                .filter_map(|control| {
                    let values = match control.output {
                        Output::Choices(values) | Output::Integer { values, .. } => values,
                        Output::Timestamp {
                            nullable,
                            mut values,
                        } => {
                            if nullable {
                                values.push("null".into());
                            }
                            values
                        }
                        Output::Unreadable => return None,
                    };
                    Some((control.id, values))
                })
                .collect(),
        )
    }

    fn values(&self, id: &str) -> Option<&[String]> {
        self.0.get(id).map(Vec::as_slice)
    }
}

/// The requirement text of a gateway answer for control `id`, such as ">= 10", "le_5min" or
/// "one of full, none", read back as the core type that the evaluation uses. The core prints one
/// value as itself and several as "one of a, b", so a value text is read only against the values
/// that the manifest declares for the control: a text that is one declared value is that single
/// value, even when it reads as a list; otherwise every part of the list must be a declared value.
/// Text that the core does not print for a requirement, and any value text of a control with no
/// declared values, reads as `None`.
pub fn parse_requirement(declared: &Declared, id: &str, text: &str) -> Option<Accepted> {
    let values = declared.values(id);
    let listed = |value: &str| values.is_some_and(|all| all.iter().any(|one| one == value));
    let accepted = if listed(text) {
        Accepted::Values(AcceptedValues([text.to_owned()].into()))
    } else if let Some(limit) = text.strip_prefix("<= ") {
        Accepted::Max(Maximum {
            max: limit.parse().ok()?,
        })
    } else if let Some(limit) = text.strip_prefix(">= ") {
        Accepted::Min(Minimum {
            min: limit.parse().ok()?,
        })
    } else {
        let parts: Vec<&str> = text.strip_prefix("one of ")?.split(", ").collect();
        if !parts.iter().all(|part| listed(part)) {
            return None;
        }
        Accepted::Values(AcceptedValues(
            parts.into_iter().map(str::to_owned).collect(),
        ))
    };
    (accepted.to_string() == text).then_some(accepted)
}

/// Whether a value meets a requirement text, by the evaluation of the core. `None` when the text
/// is not a requirement that `parse_requirement` reads.
pub fn meets_requirement(
    declared: &Declared,
    id: &str,
    required: &str,
    value: &ControlValue,
) -> Option<bool> {
    parse_requirement(declared, id, required).map(|accepted| accepted.contains(value))
}

/// The catalog's readable name of an enumerated value, such as "Locks within 15 min" for
/// `le_15min`, in the words of the language. `None` for a value the catalog has no name for, and
/// for `null` that no control names.
fn readable_value(w: &Words, id: &str, value: &str) -> Option<String> {
    let label = value_label(id, value, true);
    let named = label != humanize(value);
    (named || !(value.contains('_') || value == "null")).then(|| translate(w.check.values, &label))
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
pub fn requirement_text(w: &Words, id: &str, required: &str, declared: &Declared) -> String {
    if required == "le_5min" {
        return w.issue.five_minutes_or_less.into();
    }
    match parse_requirement(declared, id, required) {
        Some(Accepted::Max(limit)) => limit_text(w, id, w.check.at_most, i64::from(limit.max)),
        Some(Accepted::Min(limit)) => limit_text(w, id, w.check.at_least, i64::from(limit.min)),
        Some(Accepted::Values(values)) => {
            let names: Option<Vec<String>> = values
                .0
                .iter()
                .map(|value| readable_value(w, id, value))
                .collect();
            match names.as_deref() {
                Some([one]) => one.clone(),
                // Both buckets up to 15 minutes read as one range.
                Some(_) if id == "screen_lock" && is_lock_within_15(&values) => {
                    translate(w.check.values, "Locks within 15 min")
                }
                Some(many) => (w.check.one_of)(&many.join(", ").to_lowercase()),
                None => requirement_sentence(w, id),
            }
        }
        None => requirement_sentence(w, id),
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
        if let Some(number) = required
            .strip_prefix(prefix)
            .and_then(|limit| limit.parse::<i64>().ok())
        {
            return at_limit(&amount(w, id, number));
        }
    }
    match required.strip_prefix("one of ") {
        Some(list) => (w.check.one_of)(
            &list
                .split(", ")
                .map(|one| value_text(w, id, one, true).to_lowercase())
                .collect::<Vec<_>>()
                .join(", "),
        ),
        None => match crate::words::translate_text(w.issue.library, required) {
            Some(text) => text,
            None => value_text(w, id, required, true),
        },
    }
}

/// The value label of the manifest, in the words of the language.
fn value_text(w: &Words, check: &str, value: &str, long: bool) -> String {
    translate(w.check.values, &value_label(check, value, long))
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
                    "The company cannot read the version this app sent",
                    None
                ),
                read(
                    "Antimalware signatures",
                    "6 days old, at most 3 allowed",
                    Some(GraceState::Ended)
                ),
                read(
                    "Password policy",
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
            read("Password set", "Could not be read", Some(GraceState::Ended))
        );
    }

    #[test]
    fn a_running_grace_ends_at_a_local_time() {
        assert_eq!(
            row("password_min_length = 4, >= 10 required, access ends in 19h"),
            read(
                "Password policy",
                "4 characters, at least 10 needed",
                Some(GraceState::EndsAt {
                    when: "17 Nov, 10:10".into(),
                    at: parse_rfc3339("2026-11-17T09:10:35Z").unwrap(),
                })
            )
        );
        assert_eq!(
            grace_left(Duration::hours(19)),
            "Grace ends in 19 h (17 Nov, 11:10)"
        );
    }

    #[test]
    fn the_grace_text_counts_down_in_days_hours_and_minutes() {
        assert_eq!(
            grace_left(Duration::days(3)),
            "Grace ends in 3 days (17 Nov, 11:10)"
        );
        assert_eq!(
            grace_left(Duration::days(2)),
            "Grace ends in 2 days (17 Nov, 11:10)"
        );
        assert_eq!(
            grace_left(Duration::seconds(2 * 86_400 - 1)),
            "Grace ends in 1 day 23 h (17 Nov, 11:10)"
        );
        assert_eq!(
            grace_left(Duration::days(1)),
            "Grace ends in 1 day (17 Nov, 11:10)"
        );
        assert_eq!(
            grace_left(Duration::hours(25)),
            "Grace ends in 1 day 1 h (17 Nov, 11:10)"
        );
        assert_eq!(
            grace_left(Duration::hours(23)),
            "Grace ends in 23 h (17 Nov, 11:10)"
        );
        assert_eq!(
            grace_left(Duration::hours(1)),
            "Grace ends in 1 h (17 Nov, 11:10)"
        );
        assert_eq!(
            grace_left(Duration::seconds(3599)),
            "Grace ends in 59 min (17 Nov, 11:10)"
        );
        assert_eq!(
            grace_left(Duration::seconds(59)),
            "Grace ends in 1 min (17 Nov, 11:10)"
        );
    }

    #[test]
    fn the_grace_text_says_ended_from_the_end_instant_on() {
        assert_eq!(grace_left(Duration::ZERO), "Grace ended");
        assert_eq!(grace_left(Duration::seconds(-60)), "Grace ended");
        assert_eq!(GraceState::Ended.text(&EN, ends_at()), "Grace ended");
    }

    #[test]
    fn the_band_text_rounds_down_and_never_up() {
        assert_eq!(
            grace_left(Duration::seconds(2 * 86_400 + 23 * 3600)),
            "Grace ends in 2 days (17 Nov, 11:10)"
        );
        assert_eq!(
            grace_left(Duration::seconds(3600 + 59 * 60)),
            "Grace ends in 1 h (17 Nov, 11:10)"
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
        assert_eq!(grace.text(&EN, five_seconds_later), "Grace ended");
        assert_eq!(grace.tone(five_seconds_later), Tone::Bad);
    }

    #[test]
    fn the_tone_and_the_text_follow_the_same_clock() {
        let grace = GraceState::EndsAt {
            when: "17 Nov, 11:10".into(),
            at: ends_at(),
        };
        let hour_before = ends_at() - Duration::hours(1);
        assert_eq!(
            grace.text(&EN, hour_before),
            "Grace ends in 1 h (17 Nov, 11:10)"
        );
        assert_eq!(grace.tone(hour_before), Tone::Warn);
        assert_eq!(grace.text(&EN, ends_at()), "Grace ended");
        assert_eq!(grace.tone(ends_at()), Tone::Bad);
    }

    #[test]
    fn a_reason_with_an_unknown_body_still_gets_its_countdown() {
        let reason = "future_rule must hold, access ends in 24h";
        let row = row(reason);
        assert_eq!(row.name, "future_rule must hold");
        assert_eq!(row.detail, None);
        let grace = row.grace.unwrap();
        let hour_later = parse_rfc3339("2026-11-16T15:10:35Z").unwrap();
        assert_eq!(
            grace.text(&EN, hour_later),
            "Grace ends in 23 h (17 Nov, 15:10)"
        );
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
}
