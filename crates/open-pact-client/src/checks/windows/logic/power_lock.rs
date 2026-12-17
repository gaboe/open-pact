//! The lock that the power settings cause: the display turns off or the computer sleeps, and Windows
//! asks for a password at the next input. The native section `power_lock` reads the settings; this
//! module counts the time from the last input to the lock.
//!
//! The text of `power_lock` is `<model>|<source>|<source>`. The model is `s0` (Modern Standby),
//! `s3` or `none`. A source is `display,sleep,lock`: the seconds of "Turn off my screen" and of
//! "Put my device to sleep" (0 = never, `!` = could not be read), and `1` when Windows asks for a
//! password after the screen turned off or after sleep, `0` when it does not. The first source is
//! the one on mains power, the second (when the computer has a battery) the one on battery. A policy
//! value is already in the numbers. A time that the model does not use is not read: a computer with
//! no sleep has `!` in both.

use super::super::super::buckets::Lock;
use super::super::super::cause::{Cause, PowerSource};
use super::regtext::RegData;

/// How the computer sleeps. Modern Standby starts when the screen turns off; S3 is the classic sleep.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Sleep {
    ModernStandby,
    S3,
    Never,
}

/// The settings of one power source, in seconds. 0 = never, `None` = could not be read.
struct Source {
    display: Option<u64>,
    sleep: Option<u64>,
    lock_on_wake: bool,
}

impl Source {
    /// The time to "the screen is off": the shorter of the display time and the sleep time, because
    /// the sleep timer of Modern Standby turns the screen off too. 0 when neither is set, `None`
    /// when one could not be read.
    fn off(&self) -> Option<u64> {
        let (display, sleep) = (self.display?, self.sleep?);
        Some(match (display, sleep) {
            (0, time) | (time, 0) => time,
            (display, sleep) => display.min(sleep),
        })
    }
}

struct Power {
    sleep: Sleep,
    sources: Vec<Source>,
}

impl Power {
    fn parse(text: &str) -> Option<Self> {
        let mut parts = text.split('|');
        let sleep = match parts.next()? {
            "s0" => Sleep::ModernStandby,
            "s3" => Sleep::S3,
            "none" => Sleep::Never,
            _ => return None,
        };
        let sources = parts
            .map(|part| {
                let fields: Vec<_> = part.split(',').collect();
                let [display, sleep, lock] = fields.as_slice() else {
                    return None;
                };
                Some(Source {
                    display: seconds(display)?,
                    sleep: seconds(sleep)?,
                    lock_on_wake: match *lock {
                        "1" => true,
                        "0" => false,
                        _ => return None,
                    },
                })
            })
            .collect::<Option<Vec<_>>>()?;
        (!sources.is_empty()).then_some(Self { sleep, sources })
    }

    /// The lock on one power source. `delay` is "If you've been away, when should Windows require you
    /// to sign in again?" of the user, which only a Modern Standby computer has. `policy` is true
    /// when a machine inactivity limit is in effect: Windows then locks the moment the screen turns
    /// off on Modern Standby, with no delay and whatever the password setting says.
    fn source_lock(&self, source: &Source, delay: Lock, policy: bool) -> Lock {
        match self.sleep {
            Sleep::Never => Lock::None,
            Sleep::S3 if !source.lock_on_wake => Lock::None,
            Sleep::S3 => match source.sleep {
                Some(0) => Lock::None,
                Some(secs) => Lock::Seconds(secs),
                None => Lock::Unknown,
            },
            Sleep::ModernStandby => {
                let by_delay = !source.lock_on_wake || delay == Lock::None;
                match source.off() {
                    None if by_delay && !policy => Lock::None,
                    None => Lock::Unknown,
                    Some(0) => Lock::None,
                    Some(off) if policy => Lock::Seconds(off),
                    Some(_) if by_delay => Lock::None,
                    Some(off) => match delay {
                        Lock::Seconds(delay) => Lock::Seconds(off + delay),
                        _ => Lock::Unknown,
                    },
                }
            }
        }
    }
}

/// A time of a source: a number of seconds, or `!` for a time that could not be read.
fn seconds(text: &str) -> Option<Option<u64>> {
    match text {
        "!" => Some(None),
        number => number.parse().ok().map(Some),
    }
}

/// The time to the lock that the power settings in `text` cause for a user whose sign-in delay is
/// `delay`: the weakest of the power sources. `policy` is true when a machine inactivity limit is in
/// effect. `Unknown` when `text` is not a reading, or a time that the lock needs could not be read.
pub(crate) fn lock(text: &str, delay: Lock, policy: bool) -> Lock {
    let Some(power) = Power::parse(text) else {
        return Lock::Unknown;
    };
    power
        .sources
        .iter()
        .map(|source| power.source_lock(source, delay, policy))
        .fold(Lock::Seconds(0), Lock::weaker)
}

/// The cause of the lock of `secs` that the power settings in `text` cause for a user whose sign-in
/// delay is `delay`: the screen turns off (Modern Standby) or the computer sleeps (S3). No cause when
/// no source gives that lock. That cannot happen for a lock that `lock` returned with the same inputs,
/// so the card never shows a sentence that does not fit: a result without a cause gets the steps of
/// its value.
pub(crate) fn cause(text: &str, delay: Lock, secs: u64) -> Option<Cause> {
    let power = Power::parse(text)?;
    let locks: Vec<Lock> = power
        .sources
        .iter()
        .map(|source| power.source_lock(source, delay, false))
        .collect();
    let index = locks.iter().position(|lock| *lock == Lock::Seconds(secs))?;
    let source = &power.sources[index];
    let named = named_source(&locks, index);
    Some(match (power.sleep, source.off()) {
        (Sleep::ModernStandby, Some(off)) => Cause::ScreenOffLock {
            off,
            delay: secs.saturating_sub(off),
            source: named,
        },
        _ => Cause::SleepLock {
            secs,
            source: named,
        },
    })
}

/// The power source that the sentence names: the one at `index`, when the sources do not all lock the
/// same way. The first source is mains power, the second battery.
fn named_source(locks: &[Lock], index: usize) -> Option<PowerSource> {
    if locks.iter().all(|lock| *lock == locks[index]) {
        return None;
    }
    Some(if index == 0 {
        PowerSource::Mains
    } else {
        PowerSource::Battery
    })
}

/// The power source where the power settings never lock the user, when another source does lock,
/// for the cause `PowerNeverLocks`. `None` when every source is the same (or `text` is no reading).
pub(crate) fn never_locks_on(text: &str, delay: Lock, policy: bool) -> Option<PowerSource> {
    let power = Power::parse(text)?;
    let locks: Vec<Lock> = power
        .sources
        .iter()
        .map(|source| power.source_lock(source, delay, policy))
        .collect();
    let index = locks.iter().position(|lock| *lock == Lock::None)?;
    named_source(&locks, index)
}

/// A power setting that the section reads.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Setting {
    Display,
    Sleep,
    Lock,
}

/// The `power_lock` text of a computer with the sleep `model` (`s0`, `s3` or `none`), with the
/// sources of mains power and, when `batteries` is true, of battery power. `read` gives the value of
/// a setting on mains (true) or battery power, `None` when it cannot be read. Each time is shown or
/// `!` on its own, so one unreadable setting leaves the others. An unreadable password setting is the
/// Windows default: ask.
pub(crate) fn record(
    model: &str,
    batteries: bool,
    mut read: impl FnMut(Setting, bool) -> Option<u32>,
) -> String {
    let mut text = String::from(model);
    for mains in [true, false] {
        if !mains && !batteries {
            break;
        }
        let time =
            |value: Option<u32>| value.map_or_else(|| "!".to_owned(), |secs| secs.to_string());
        // Classic sleep does not use the display time, so it is not read.
        let display = if model == "s3" {
            "!".to_owned()
        } else {
            time(read(Setting::Display, mains))
        };
        let sleep = time(read(Setting::Sleep, mains));
        let lock = read(Setting::Lock, mains).is_none_or(|value| value != 0);
        text.push_str(&format!("|{display},{sleep},{}", u8::from(lock)));
    }
    text
}

/// What the power policy key of one setting says.
#[derive(PartialEq, Eq, Debug)]
pub(crate) enum Policy {
    /// No key or no value: the scheme decides.
    Absent,
    Set(u32),
    /// The key could not be read, or holds something that is not a DWORD: the effective value is not
    /// known.
    Unreadable,
}

/// What the policy value says, as the registry holds it: `None` for a key or value that is missing.
/// Only a `REG_DWORD` is a setting; a value of another type, such as an empty `REG_SZ`, is not known.
pub(crate) fn policy(data: Option<&RegData>) -> Policy {
    match data {
        None => Policy::Absent,
        Some(RegData::Dword(value)) => Policy::Set(*value),
        Some(_) => Policy::Unreadable,
    }
}

/// The sign-in delay of a user, from `DelayLockInterval` of the hive: a missing value is 0 ("Every
/// time"), and a DWORD of all ones, which a signed read shows as -1, is "Never".
pub(crate) fn delay(text: &str) -> Lock {
    match text {
        "" => Lock::Seconds(0),
        "-1" | "4294967295" => Lock::None,
        other => other.parse::<u64>().map_or(Lock::Unknown, Lock::Seconds),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EVERY_TIME: Lock = Lock::Seconds(0);

    /// The lock without a machine inactivity limit.
    fn lock(text: &str, delay: Lock) -> Lock {
        super::lock(text, delay, false)
    }

    #[test]
    fn a_modern_standby_notebook_locks_after_the_screen_is_off_and_the_delay() {
        // A test notebook: screen off after 240 s and sleep after 600 s plugged in, 300 s and 600 s
        // on battery, and "If you've been away" set to 4 minutes. The battery is the weaker.
        let text = "s0|240,600,1|300,600,1";
        assert_eq!(lock(text, Lock::Seconds(240)), Lock::Seconds(540));
        assert_eq!(lock(text, EVERY_TIME), Lock::Seconds(300));
    }

    #[test]
    fn the_weakest_power_source_decides() {
        assert_eq!(
            lock("s0|180,600,1|900,900,1", Lock::Seconds(300)),
            Lock::Seconds(1200)
        );
        // No battery: one source.
        assert_eq!(lock("s0|180,600,1", Lock::Seconds(300)), Lock::Seconds(480));
        // A screen that never turns off on battery does not lock there.
        assert_eq!(lock("s0|180,600,1|0,0,1", EVERY_TIME), Lock::None);
    }

    #[test]
    fn a_modern_standby_screen_that_stays_on_falls_back_to_the_sleep_time() {
        assert_eq!(lock("s0|0,240,1", Lock::Seconds(60)), Lock::Seconds(300));
        assert_eq!(lock("s0|0,0,1", EVERY_TIME), Lock::None);
    }

    #[test]
    fn a_modern_standby_sleep_timer_that_runs_out_first_turns_the_screen_off() {
        assert_eq!(lock("s0|600,120,1", Lock::Seconds(60)), Lock::Seconds(180));
        assert_eq!(lock("s0|120,600,1", Lock::Seconds(60)), Lock::Seconds(180));
        // A sleep time of 0 is never, not the shortest.
        assert_eq!(lock("s0|600,0,1", Lock::Seconds(60)), Lock::Seconds(660));
    }

    #[test]
    fn never_asking_again_means_no_lock_on_modern_standby() {
        assert_eq!(lock("s0|200,200,1", delay("-1")), Lock::None);
        assert_eq!(lock("s0|200,200,1", delay("4294967295")), Lock::None);
        assert_eq!(lock("s0|200,200,1", Lock::Unknown), Lock::Unknown);
        // Nothing to wait for: the screen never turns off.
        assert_eq!(lock("s0|0,0,1", Lock::Unknown), Lock::None);
    }

    #[test]
    fn a_password_on_wake_setting_of_zero_turns_the_lock_off() {
        assert_eq!(lock("s0|240,600,0", Lock::Seconds(240)), Lock::None);
        assert_eq!(lock("s3|180,600,0", EVERY_TIME), Lock::None);
    }

    #[test]
    fn a_classic_sleep_locks_at_sleep_when_windows_asks_for_a_password() {
        assert_eq!(lock("s3|180,600,1", EVERY_TIME), Lock::Seconds(600));
        // The delay of the sign-in screen belongs to Modern Standby alone.
        assert_eq!(lock("s3|180,600,1", Lock::Seconds(300)), Lock::Seconds(600));
        assert_eq!(lock("s3|180,0,1", EVERY_TIME), Lock::None);
    }

    #[test]
    fn a_computer_that_cannot_sleep_has_no_power_lock() {
        assert_eq!(lock("none|200,200,1", EVERY_TIME), Lock::None);
        // It reads no setting: the times are `!`.
        assert_eq!(lock("none|!,!,1", EVERY_TIME), Lock::None);
    }

    #[test]
    fn a_time_that_the_model_does_not_use_may_be_unreadable() {
        // Classic sleep needs the sleep time, not the display time.
        assert_eq!(lock("s3|!,600,1", EVERY_TIME), Lock::Seconds(600));
        assert_eq!(lock("s3|180,!,1", EVERY_TIME), Lock::Unknown);
        // Modern Standby needs both: the shorter one is the screen off time.
        assert_eq!(lock("s0|!,600,1", Lock::Seconds(60)), Lock::Unknown);
        assert_eq!(lock("s0|180,!,1", Lock::Seconds(60)), Lock::Unknown);
        // A lock that cannot happen needs no time.
        assert_eq!(lock("s0|!,!,0", Lock::Seconds(60)), Lock::None);
        assert_eq!(lock("s0|!,!,1", delay("-1")), Lock::None);
        assert_eq!(lock("s3|180,!,0", EVERY_TIME), Lock::None);
    }

    #[test]
    fn a_machine_limit_locks_a_modern_standby_computer_when_the_screen_turns_off() {
        let lock = |text, delay| super::lock(text, delay, true);
        // The limit locks at once, with no delay, also when no password is asked on wake.
        assert_eq!(lock("s0|120,900,1", Lock::Seconds(300)), Lock::Seconds(120));
        assert_eq!(lock("s0|120,900,0", Lock::Seconds(300)), Lock::Seconds(120));
        assert_eq!(lock("s0|120,900,1", delay("-1")), Lock::Seconds(120));
        assert_eq!(lock("s0|900,120,1", Lock::Unknown), Lock::Seconds(120));
        // The weakest source decides, and a screen that never turns off does not lock.
        assert_eq!(
            lock("s0|120,900,1|300,900,1", EVERY_TIME),
            Lock::Seconds(300)
        );
        assert_eq!(lock("s0|0,0,1", EVERY_TIME), Lock::None);
        // A time that cannot be read is unknown, as without the limit.
        assert_eq!(lock("s0|!,900,1", EVERY_TIME), Lock::Unknown);
        // Classic sleep is unchanged.
        assert_eq!(lock("s3|180,600,1", EVERY_TIME), Lock::Seconds(600));
    }

    #[test]
    fn text_that_is_not_a_reading_is_unknown() {
        for text in [
            "",
            "!",
            "s0",
            "s0|200,200",
            "s0|a,b,1",
            "s0|1,2,3",
            "s0|1,2,!",
            "x|1,2,1",
        ] {
            assert_eq!(lock(text, EVERY_TIME), Lock::Unknown, "{text}");
        }
    }

    #[test]
    fn the_record_shows_each_unreadable_time_on_its_own() {
        // A computer with no sleep reads nothing, so no failed read cancels the saver.
        assert_eq!(record("none", false, |_, _| None), "none|!,!,1");
        let read = |setting, mains: bool| match (setting, mains) {
            (Setting::Display, _) => None,
            (Setting::Sleep, true) => Some(600),
            (Setting::Sleep, false) => Some(300),
            (Setting::Lock, true) => Some(0),
            (Setting::Lock, false) => Some(1),
        };
        assert_eq!(record("s0", false, read), "s0|!,600,0");
        assert_eq!(record("s0", true, read), "s0|!,600,0|!,300,1");
        // An unreadable password setting is the default: ask.
        assert_eq!(record("s0", false, |_, _| None), "s0|!,!,1");
    }

    #[test]
    fn classic_sleep_does_not_read_the_display_time() {
        let mut display_reads = 0;
        let text = record("s3", true, |setting, _| {
            if setting == Setting::Display {
                display_reads += 1;
            }
            Some(200)
        });
        assert_eq!(display_reads, 0);
        assert_eq!(text, "s3|!,200,1|!,200,1");
        // Modern Standby needs it.
        assert_eq!(record("s0", false, |_, _| Some(200)), "s0|200,200,1");
    }

    #[test]
    fn a_policy_key_that_is_missing_is_no_override_and_any_other_failure_is_unreadable() {
        assert_eq!(policy(None), Policy::Absent);
        assert_eq!(policy(Some(&RegData::Dword(120))), Policy::Set(120));
        assert_eq!(policy(Some(&RegData::Dword(0))), Policy::Set(0));
        assert_eq!(
            policy(Some(&RegData::Dword(u32::MAX))),
            Policy::Set(u32::MAX)
        );
    }

    #[test]
    fn a_policy_value_of_another_type_than_dword_is_unreadable() {
        // A REG_SZ is not a setting, empty or not: it must not read as a missing value or as 120.
        for data in [
            RegData::Text(String::new()),
            RegData::Text("120".to_owned()),
            RegData::Qword(120),
            RegData::TextList(vec!["120".to_owned()]),
            RegData::Bytes(vec![120, 0, 0, 0]),
        ] {
            assert_eq!(policy(Some(&data)), Policy::Unreadable);
        }
    }

    #[test]
    fn the_cause_names_the_source_that_decides_and_its_screen_off_time() {
        let text = "s0|240,600,1|300,600,1";
        // The battery is the weaker: 300 s to the screen off, and 240 s of delay.
        assert_eq!(
            cause(text, Lock::Seconds(240), 540),
            Some(Cause::ScreenOffLock {
                off: 300,
                delay: 240,
                source: Some(PowerSource::Battery),
            })
        );
        // Every time: no delay.
        assert_eq!(
            cause(text, EVERY_TIME, 300),
            Some(Cause::ScreenOffLock {
                off: 300,
                delay: 0,
                source: Some(PowerSource::Battery),
            })
        );
        // The same times on both sources: no source is named.
        assert_eq!(
            cause("s0|300,600,1|300,600,1", EVERY_TIME, 300),
            Some(Cause::ScreenOffLock {
                off: 300,
                delay: 0,
                source: None,
            })
        );
        // Mains power is the weaker one.
        assert_eq!(
            cause("s0|600,900,1|300,900,1", EVERY_TIME, 600),
            Some(Cause::ScreenOffLock {
                off: 600,
                delay: 0,
                source: Some(PowerSource::Mains),
            })
        );
        // The sleep timer that runs out before the display one turns the screen off.
        assert_eq!(
            cause("s0|600,120,1", Lock::Seconds(60), 180),
            Some(Cause::ScreenOffLock {
                off: 120,
                delay: 60,
                source: None,
            })
        );
        // A screen that stays on falls back to the sleep time.
        assert_eq!(
            cause("s0|0,240,1", Lock::Seconds(60), 300),
            Some(Cause::ScreenOffLock {
                off: 240,
                delay: 60,
                source: None,
            })
        );
        // Classic sleep: the sleep time, and the delay does not count.
        assert_eq!(
            cause("s3|!,600,1", Lock::Seconds(60), 600),
            Some(Cause::SleepLock {
                secs: 600,
                source: None,
            })
        );
        // The classic sleep of the battery is the longer one: the sentence says so.
        assert_eq!(
            cause("s3|!,600,1|!,900,1", EVERY_TIME, 900),
            Some(Cause::SleepLock {
                secs: 900,
                source: Some(PowerSource::Battery),
            })
        );
    }

    #[test]
    fn the_source_where_nothing_locks_is_named_only_when_the_other_one_locks() {
        // The reviewer's computer: the mains source asks on wake, the battery does not.
        assert_eq!(
            never_locks_on("s3|!,120,1|!,120,0", EVERY_TIME, false),
            Some(PowerSource::Battery)
        );
        assert_eq!(
            never_locks_on("s3|!,120,0|!,120,1", EVERY_TIME, false),
            Some(PowerSource::Mains)
        );
        // Neither source locks, or there is one source: no name.
        assert_eq!(
            never_locks_on("s3|!,120,0|!,120,0", EVERY_TIME, false),
            None
        );
        assert_eq!(never_locks_on("s3|!,120,0", EVERY_TIME, false), None);
        assert_eq!(never_locks_on("soon", EVERY_TIME, false), None);
        // A machine limit that locks Modern Standby when the screen turns off lifts the source.
        assert_eq!(
            never_locks_on("s0|120,900,0|0,0,0", EVERY_TIME, true),
            Some(PowerSource::Battery)
        );
    }

    #[test]
    fn no_source_gives_no_cause_and_a_lock_that_the_count_returned_always_has_one() {
        // A lock that no source gives, text that is no reading, and a computer with no sleep.
        assert_eq!(cause("s0|240,600,1", Lock::Seconds(240), 999), None);
        assert_eq!(cause("soon", EVERY_TIME, 300), None);
        assert_eq!(cause("none|!,!,1", EVERY_TIME, 300), None);
        // The count and the cause read the same sources: a lock in seconds has a cause.
        for text in [
            "s0|240,600,1|300,600,1",
            "s0|180,600,1|900,900,1",
            "s0|0,240,1",
            "s0|600,120,1",
            "s3|!,600,1",
            "s3|!,600,1|!,900,1",
        ] {
            for delay in [EVERY_TIME, Lock::Seconds(60), Lock::Seconds(600)] {
                if let Lock::Seconds(secs) = lock(text, delay) {
                    assert!(cause(text, delay, secs).is_some(), "{text} {delay:?}");
                }
            }
        }
    }

    #[test]
    fn the_delay_reads_as_the_settings_page_writes_it() {
        assert_eq!(delay(""), Lock::Seconds(0));
        assert_eq!(delay("0"), Lock::Seconds(0));
        assert_eq!(delay("300"), Lock::Seconds(300));
        assert_eq!(delay("-1"), Lock::None);
        assert_eq!(delay("!"), Lock::Unknown);
        assert_eq!(delay("-5"), Lock::Unknown);
        assert_eq!(delay("soon"), Lock::Unknown);
    }
}
