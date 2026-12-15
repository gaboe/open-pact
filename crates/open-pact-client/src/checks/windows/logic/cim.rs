//! CIM date and time text, such as `20261210063022.123456+060`, and what windows.ps1 made of it:
//! `Age` and `EventEpoch`.

use time::{Date, Month, PrimitiveDateTime, Time};

/// A CIM date and time.
#[derive(Debug, PartialEq)]
pub(crate) struct CimTime {
    /// The year as the text names it, in its own time zone: a time before 2000 is no real date.
    pub(crate) year: i32,
    /// Unix seconds, the fraction cut off.
    pub(crate) unix: i64,
}

/// Parses `yyyymmddHHMMSS.ffffff+UUU`, where `UUU` is the offset from UTC in minutes. A text that
/// does not have this form, such as an interval or one with `*` for an unknown part, gives `None`.
pub(crate) fn parse(text: &str) -> Option<CimTime> {
    let bytes = text.as_bytes();
    if bytes.len() != 25 || bytes[14] != b'.' || !matches!(bytes[21], b'+' | b'-') {
        return None;
    }
    let number = |from: usize, to: usize| -> Option<i64> {
        let digits = bytes.get(from..to)?;
        if !digits.iter().all(u8::is_ascii_digit) {
            return None;
        }
        text.get(from..to)?.parse().ok()
    };
    let (year, month, day) = (number(0, 4)?, number(4, 6)?, number(6, 8)?);
    let (hour, minute, second) = (number(8, 10)?, number(10, 12)?, number(12, 14)?);
    let offset = number(22, 25)?;
    let local = unix_seconds(year, month, day, hour, minute, second)?;
    let offset = if bytes[21] == b'-' { -offset } else { offset };
    Some(CimTime {
        year: i32::try_from(year).ok()?,
        unix: local - offset * 60,
    })
}

/// The Unix seconds of a date and a time of day read as UTC, or `None` for one that does not exist,
/// such as 2026-02-30, a minute 60 or a year outside 1 to 9999.
pub(crate) fn unix_seconds(
    year: i64,
    month: i64,
    day: i64,
    hour: i64,
    minute: i64,
    second: i64,
) -> Option<i64> {
    if !(1..=9999).contains(&year) {
        return None;
    }
    let date = Date::from_calendar_date(
        i32::try_from(year).ok()?,
        Month::try_from(u8::try_from(month).ok()?).ok()?,
        u8::try_from(day).ok()?,
    )
    .ok()?;
    let time = Time::from_hms(
        u8::try_from(hour).ok()?,
        u8::try_from(minute).ok()?,
        u8::try_from(second).ok()?,
    )
    .ok()?;
    Some(
        PrimitiveDateTime::new(date, time)
            .assume_utc()
            .unix_timestamp(),
    )
}

/// `Age $date 'days'`: the whole days from the date to `now` (Unix seconds), or `unknown` when
/// there is no date, it lies before 2000, or it lies in the future.
pub(crate) fn age_days(text: Option<&str>, now: i64) -> String {
    let Some(time) = text.and_then(parse) else {
        return "unknown".to_owned();
    };
    if time.year < 2000 || time.unix > now {
        return "unknown".to_owned();
    }
    ((now - time.unix) / 86_400).to_string()
}

/// The day of a date as the text names it, in its own time zone: `2026-12-10`. It is `unknown` for the
/// dates that `age_days` refuses. A cause names this day, not `now` minus a count of whole days: an
/// event at 23:00 on the day before is 0 days old, and that count would name the day of the check.
pub(crate) fn day_text(text: Option<&str>, now: i64) -> String {
    let Some(time) = text.and_then(parse) else {
        return "unknown".to_owned();
    };
    if time.year < 2000 || time.unix > now {
        return "unknown".to_owned();
    }
    // `parse` has checked that the first 8 characters are the digits of a real date.
    let text = text.unwrap_or_default();
    format!("{}-{}-{}", &text[..4], &text[4..6], &text[6..8])
}

/// `EventEpoch`: the Unix seconds of a date, or `none` for no date.
pub(crate) fn epoch_text(unix: Option<i64>) -> String {
    unix.map_or_else(|| "none".to_owned(), |unix| unix.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_time_with_an_offset_becomes_unix_seconds() {
        // 2026-12-10 07:30:22 at +01:00 is 06:30:22 UTC.
        let time = parse("20261210073022.123456+060").expect("valid");
        assert_eq!(time.year, 2026);
        assert_eq!(time.unix, 1_796_884_222);
        assert_eq!(
            parse("20261210063022.000000+000").map(|t| t.unix),
            Some(1_796_884_222)
        );
        assert_eq!(
            parse("20261209233022.000000-420").map(|t| t.unix),
            Some(1_796_884_222)
        );
        assert_eq!(parse("19700101000000.000000+000").map(|t| t.unix), Some(0));
    }

    #[test]
    fn leap_days_count() {
        assert_eq!(
            parse("20240229000000.000000+000").map(|t| t.unix),
            Some(1_709_164_800)
        );
        assert_eq!(
            parse("20000301000000.000000+000").map(|t| t.unix),
            Some(951_868_800)
        );
    }

    #[test]
    fn text_that_is_no_time_gives_none() {
        for text in [
            "",
            "20261210063022",
            "2026121006302.0.123456+060",
            "20261310063022.123456+060",
            "20261210253022.123456+060",
            "2026121006****.123456+060",
            "00000000000000.000000:000",
            "20261210063022.123456*060",
        ] {
            assert_eq!(parse(text), None, "{text}");
        }
    }

    #[test]
    fn age_counts_whole_days() {
        let now = 1_796_884_222 + 3 * 86_400 + 5;
        assert_eq!(age_days(Some("20261210063022.000000+000"), now), "3");
        assert_eq!(
            age_days(Some("20261210063022.000000+000"), 1_796_884_222),
            "0"
        );
    }

    #[test]
    fn age_is_unknown_without_a_real_date() {
        let now = 1_796_884_222;
        assert_eq!(age_days(None, now), "unknown");
        assert_eq!(age_days(Some("garbage"), now), "unknown");
        // 1601: the date that Windows gives for "never".
        assert_eq!(age_days(Some("16010101000000.000000+000"), now), "unknown");
        // 1999-12-31 is before 2000.
        assert_eq!(age_days(Some("19991231000000.000000+000"), now), "unknown");
        // A date in the future.
        assert_eq!(age_days(Some("20261210063023.000000+000"), now), "unknown");
    }

    #[test]
    fn the_day_is_the_date_of_the_text_not_the_age_counted_back() {
        // 23:00 on the 9th, checked at 01:00 on the 10th: 0 whole days old, and still the 9th.
        let now = 1_796_884_222;
        assert_eq!(age_days(Some("20261209230000.000000+000"), now), "0",);
        assert_eq!(
            day_text(Some("20261209230000.000000+000"), now),
            "2026-12-09"
        );
        // The date in the zone of the text, not in UTC.
        assert_eq!(
            day_text(Some("20261210003000.000000+060"), now),
            "2026-12-10"
        );
        for refused in [None, Some("garbage"), Some("16010101000000.000000+000")] {
            assert_eq!(day_text(refused, now), "unknown");
        }
        assert_eq!(day_text(Some("20261210063023.000000+000"), now), "unknown");
    }

    #[test]
    fn epoch_text_names_no_date() {
        assert_eq!(epoch_text(None), "none");
        assert_eq!(epoch_text(Some(1_792_500_000)), "1792500000");
    }
}
