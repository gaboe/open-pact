//! The size of an event log that keeps the days that a control asks for. The check reads the file of
//! each log and the span of its records, and this module turns them into the size that the
//! card asks for. It is the one place where that number is computed.

use super::cause::LogFile;
use super::fix_command::{LOG_MIB_LARGEST, LOG_MIB_SMALLEST};

/// One megabyte in bytes.
pub(super) const MIB: u64 = 1 << 20;
/// One day in seconds.
const DAY: u128 = 86_400;
/// The margin over the measured need, as a fraction: 3 over 2. It covers a busier month and the
/// events of a control that the owner turns on at the same time.
const MARGIN: (u128, u128) = (3, 2);

/// What a log needs to keep the days that the control asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Room {
    /// The maximum in force, and the one that applies after a restart, are large enough: only time
    /// helps.
    Enough,
    /// The maximum is too small. `mib` is the size to set.
    Raise { mib: u32 },
    /// The maximum is too small, and a policy in force sets it. `mib` is the size to ask for.
    Policy { mib: u32 },
    /// A policy that Windows has not read yet sets another size than the maximum in force: it
    /// applies after the Event Log service or the computer restarts, and a command on this computer
    /// would not last. `holds_now` says whether the maximum in force holds the days, and
    /// `holds_after` whether the size of the policy does. `mib` is the size to ask for when the
    /// policy does not hold them.
    PolicyPending {
        mib: u32,
        holds_now: bool,
        holds_after: bool,
    },
    /// Even the largest size that the app sets does not hold the days.
    TooBusy,
    /// The records of the log span less than an hour, so the rate of the log is not known yet.
    Unknown,
}

/// The largest policy size that Windows accepts, in megabytes: 2147483647 kilobytes, rounded down.
const POLICY_LARGEST_MIB: u64 = 2_097_151;

/// The shortest span of records that gives a rate: a shorter one says nothing about a day.
const SPAN_LEAST_SECS: u64 = 3_600;

/// The room of `file` for `days` days of history. The daily amount comes from the whole file and
/// the span between its oldest and its newest record, so a pause in the writing or a clock that
/// moved is not counted as time of writing. A span under an hour gives no rate.
pub(super) fn room(file: &LogFile, days: u32) -> Room {
    if file.span_secs < SPAN_LEAST_SECS {
        return Room::Unknown;
    }
    let needed = u128::from(file.used) * u128::from(days) * DAY / u128::from(file.span_secs);
    // The size that a policy sets is in force only after a restart.
    let pending = file.policy.filter(|policy| *policy != file.max);
    let holds_now = needed <= u128::from(file.max);
    let holds_after = needed <= u128::from(pending.unwrap_or(file.max));
    if holds_now && holds_after {
        return Room::Enough;
    }
    let largest = u128::from(LOG_MIB_LARGEST) * u128::from(MIB);
    // Without a policy, a need above the largest size that the app sets is too busy. A pending policy
    // names the size that IT must raise instead, even above that largest size.
    if needed > largest && pending.is_none() {
        return Room::TooBusy;
    }
    let step = u128::from(LOG_MIB_SMALLEST);
    let steps = (needed * MARGIN.0 / MARGIN.1).div_ceil(u128::from(MIB) * step);
    // The size to ask for, in megabytes. The app sets a size only up to the largest one.
    let ask = u32::try_from(steps * step).unwrap_or(u32::MAX);
    // Windows keeps a policy size in kilobytes in a 32-bit number. A size above it has no policy to name.
    if pending.is_some() && u64::from(ask) > POLICY_LARGEST_MIB {
        return Room::TooBusy;
    }
    match file.policy {
        None => Room::Raise {
            mib: ask.clamp(LOG_MIB_SMALLEST, LOG_MIB_LARGEST),
        },
        Some(policy) if policy == file.max => Room::Policy {
            mib: ask.clamp(LOG_MIB_SMALLEST, LOG_MIB_LARGEST),
        },
        Some(_) => Room::PolicyPending {
            mib: ask,
            holds_now,
            holds_after,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A log with a file of `used_mib` that is `max_mib` large, whose oldest record is `days` old.
    fn log(used_mib: u64, max_mib: u64, days: u64) -> LogFile {
        LogFile {
            span_secs: days * 86_400,
            used: used_mib * MIB,
            max: max_mib * MIB,
            policy: None,
            retain: false,
        }
    }

    /// The same log with a policy that sets `policy_mib`.
    fn with_policy(file: LogFile, policy_mib: u64) -> LogFile {
        LogFile {
            policy: Some(policy_mib * MIB),
            ..file
        }
    }

    #[test]
    fn a_log_that_wraps_in_a_few_days_gets_a_size_for_ninety_days_with_a_margin() {
        for (days, mib) in [(1, 2816), (2, 1536), (3, 1024), (30, 256)] {
            assert_eq!(
                room(&log(20, 20, days), 90),
                Room::Raise { mib },
                "{days} d"
            );
        }
    }

    #[test]
    fn a_pending_policy_too_large_for_windows_is_too_busy_and_names_no_size() {
        // 1536 MB in one hour is about 3.3 million MB for 90 days; the ask is above the largest policy.
        let hour = LogFile {
            span_secs: 3_600,
            used: 1_536 * MIB,
            max: 3_072 * MIB,
            policy: Some(512 * MIB),
            retain: false,
        };
        assert_eq!(room(&hour, 90), Room::TooBusy);
    }

    #[test]
    fn a_log_that_is_large_enough_waits() {
        assert_eq!(room(&log(20, 2816, 2), 90), Room::Enough);
        // The need is 60 MB, which a maximum of 60 MB holds exactly.
        assert_eq!(room(&log(20, 60, 30), 90), Room::Enough);
        assert_eq!(room(&log(20, 59, 30), 90), Room::Raise { mib: 256 });
    }

    #[test]
    fn a_log_that_spans_only_hours_is_sized_by_its_real_span_and_not_by_one_day() {
        let hours = |used_mib: u64, hours: u64| LogFile {
            span_secs: hours * 3_600,
            ..log(used_mib, 20, 1)
        };
        // 20 MB in 2 hours is 21600 MB in 90 days: above the largest size, so no size helps.
        assert_eq!(room(&hours(20, 2), 90), Room::TooBusy);
        // 1 MB in 2 hours is 1080 MB in 90 days, 1.5 times that is 1620 MB, which rounds up to 1792.
        assert_eq!(room(&hours(1, 2), 90), Room::Raise { mib: 1792 });
        // The old floor of one day would have given 1800 MB for the 20 MB log and offered 2816 MB.
        assert_ne!(room(&hours(20, 2), 90), room(&log(20, 20, 1), 90));
    }

    #[test]
    fn a_log_whose_records_span_less_than_an_hour_has_no_rate() {
        for span_secs in [0, 1, 3_599] {
            let file = LogFile {
                span_secs,
                ..log(1, 20, 1)
            };
            assert_eq!(room(&file, 90), Room::Unknown, "{span_secs} s");
        }
        // One hour is enough for a rate: 2 MB in an hour is 4320 MB in 90 days, above the largest size.
        let hour = LogFile {
            span_secs: 3_600,
            ..log(2, 20, 1)
        };
        assert_eq!(room(&hour, 90), Room::TooBusy);
    }

    #[test]
    fn a_pause_in_the_writing_is_not_counted_as_time_of_writing() {
        // The records of a 20 MB log span 2 hours. The oldest record is 60 days old, which the old
        // formula (the age of the oldest record) took for the span and found 30 MB enough for 90 days.
        let file = LogFile {
            span_secs: 2 * 3_600,
            ..log(20, 32, 60)
        };
        assert_eq!(room(&file, 90), Room::TooBusy);
        let spread = LogFile {
            span_secs: 60 * 86_400,
            ..file
        };
        assert_eq!(room(&spread, 90), Room::Enough);
    }

    #[test]
    fn a_policy_in_force_gives_a_size_to_ask_for_and_no_size_to_set() {
        assert_eq!(
            room(&with_policy(log(20, 20, 2), 20), 90),
            Room::Policy { mib: 1536 }
        );
        assert_eq!(room(&with_policy(log(20, 2816, 2), 2816), 90), Room::Enough);
    }

    #[test]
    fn a_policy_that_windows_has_not_read_yet_is_judged_beside_the_maximum_in_force() {
        // The log is limited to 20 MB, and the policy of 3072 MB applies after a restart: it holds
        // the 1800 MB of 90 days, the maximum in force does not.
        assert_eq!(
            room(&with_policy(log(20, 20, 1), 3072), 90),
            Room::PolicyPending {
                mib: 2816,
                holds_now: false,
                holds_after: true
            }
        );
        // A policy of 1024 MB holds neither.
        assert_eq!(
            room(&with_policy(log(20, 20, 1), 1024), 90),
            Room::PolicyPending {
                mib: 2816,
                holds_now: false,
                holds_after: false
            }
        );
        // Both hold the days: the policy changes nothing.
        assert_eq!(room(&with_policy(log(20, 2816, 2), 3072), 90), Room::Enough);
        // The maximum in force holds the 1800 MB, and the policy of 1024 MB that applies after the
        // restart does not: enough until the restart, then too small.
        assert_eq!(
            room(&with_policy(log(20, 2816, 1), 1024), 90),
            Room::PolicyPending {
                mib: 2816,
                holds_now: true,
                holds_after: false
            }
        );
    }

    #[test]
    fn a_need_above_the_largest_size_that_a_pending_policy_holds_is_a_restart_and_not_too_busy() {
        // 20 MB in 6 hours is 7200 MB in 90 days: above the 3840 MB of the app. The policy of 8192
        // MB holds it after the restart.
        let six_hours = LogFile {
            span_secs: 6 * 3_600,
            ..log(20, 20, 1)
        };
        assert!(matches!(
            room(&with_policy(six_hours, 8192), 90),
            Room::PolicyPending {
                holds_now: false,
                holds_after: true,
                ..
            }
        ));
        // Without a policy the need is too busy. A pending policy that is too small is named instead.
        assert!(matches!(
            room(&with_policy(six_hours, 4096), 90),
            Room::PolicyPending {
                mib: 11008,
                holds_now: false,
                holds_after: false
            }
        ));
        assert_eq!(room(&six_hours, 90), Room::TooBusy);
    }

    #[test]
    fn a_pending_policy_below_a_need_above_the_largest_size_is_named_and_not_too_busy() {
        // 20 MB in 6 hours is 7200 MB in 90 days. The maximum of 8192 MB holds it now, and the policy of
        // 4096 MB that applies after the restart does not. The ask is 1.5 times the need, rounded to 256 MB.
        let six_hours = LogFile {
            span_secs: 6 * 3_600,
            ..log(20, 8192, 1)
        };
        assert_eq!(
            room(&with_policy(six_hours, 4096), 90),
            Room::PolicyPending {
                mib: 11008,
                holds_now: true,
                holds_after: false
            }
        );
    }

    #[test]
    fn a_log_that_needs_more_than_the_largest_size_is_too_busy() {
        assert_eq!(room(&log(60, 20, 1), 90), Room::TooBusy);
        assert_eq!(room(&with_policy(log(60, 20, 1), 20), 90), Room::TooBusy);
        // 3840 MB is the largest size, and the need of exactly that much still fits it.
        assert_eq!(
            room(&log(128, 20, 3), 90),
            Room::Raise {
                mib: LOG_MIB_LARGEST
            }
        );
    }

    #[test]
    fn a_size_is_never_below_the_smallest_or_above_the_largest_and_always_above_the_maximum() {
        for used in [1, 5, 20, 64, 200, 900, 3000] {
            for max in [1, 20, 64, 512, 2048, 3840] {
                for age in [0, 1, 2, 7, 30, 89, 400] {
                    for days in [1, 30, 90, 365] {
                        for policy in [None, Some(max), Some(max + 1000)] {
                            let file = LogFile {
                                policy: policy.map(|mib| mib * MIB),
                                ..log(used, max, age)
                            };
                            match room(&file, days) {
                                Room::Raise { mib } => {
                                    assert!(
                                        (LOG_MIB_SMALLEST..=LOG_MIB_LARGEST).contains(&mib),
                                        "{used} {max} {age} {days}: {mib}"
                                    );
                                    assert!(
                                        u64::from(mib) * MIB > file.max,
                                        "{used} {max} {age} {days}: {mib}"
                                    );
                                }
                                Room::PolicyPending { mib, .. } => {
                                    assert!(
                                        mib >= LOG_MIB_SMALLEST,
                                        "{used} {max} {age} {days}: {mib}"
                                    );
                                }
                                Room::Policy { mib } => {
                                    assert!(
                                        (LOG_MIB_SMALLEST..=LOG_MIB_LARGEST).contains(&mib),
                                        "{used} {max} {age} {days}: {mib}"
                                    );
                                }
                                Room::Enough | Room::TooBusy | Room::Unknown => {}
                            }
                        }
                    }
                }
            }
        }
    }
}
