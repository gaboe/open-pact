//! What the background job is doing, as one answer that every surface shares: the status screen of
//! the app and the icon in the menu bar or the notification area.
//!
//! The answer comes from files only, and the model keeps nothing between two calls. The reader
//! starts no process, asks no gateway and no OS about the job, so a tray can call it every 30
//! seconds. It rests on three facts: what the client stores about the setup, the modification time
//! of the job's empty `job-wake` file (written at every wake, before any lock), and the last answer
//! of the gateway (`claims.jsonl`, which the job and a manual `check` both write, and the device
//! status in `enrolment.json`).
//!
//! `decide` is the pure part. `background` reads the facts and calls it. `with_wake_grace` is the
//! one thing a long-lived reader adds: it keeps the last colour for `WAKE_GRACE` after the computer
//! woke from sleep.
#![cfg_attr(
    dylint_lib = "gmac_lints",
    allow(large_file, reason = "split pending; tracked by the 800-line cap")
)]

use std::path::Path;
use std::time::Duration;

use serde::Serialize;

use crate::device_config::{DeviceConfig, RunAs};
use crate::home::Home;
use crate::{locallog, schedule};

/// The job counts as working only when its last wake is younger than this: ten wakes of its minute.
pub const WAKE_STALE_SECS: i64 = 10 * 60;

/// How many signed claim periods may pass without a successful send before the job counts as not
/// doing its work. One or two missed sends are late, three in a row are not.
pub const CHECK_PERIODS: i64 = 3;

/// How far a time may lie in the future of the clock and still count as now: the slack of a clock
/// that was set back a little, or of a file system that rounds times. A time further ahead is
/// stale. Nothing is remembered about it.
pub const CLOCK_SKEW_SECS: i64 = 60;

/// How long after the computer woke from sleep a tray keeps the colour it showed before (see
/// `with_wake_grace`). A sleeping computer runs no wakes, so the first minute after it woke would
/// show amber for a job that is fine.
pub const WAKE_GRACE: Duration = Duration::from_secs(2 * 60);

/// How far back from the end of `claims.jsonl` the reader looks for the last successful send and the
/// last verdict: a limit in bytes, not in records, so a run of answers that are none of them (a
/// gateway that is down) does not hide the last one. A record is a few kilobytes.
const ANSWERS_BYTES: u64 = 4 * 1024 * 1024;

/// How often the job wakes: the OS runs it every minute (the next wake of a VPN-only schedule).
const WAKE_EVERY_SECS: i64 = 60;

/// What the background job is doing. The icon colour follows it: green `Ok`, grey `TurnedOff` and
/// `NotSetUp`, amber `NotResponding`, red `Blocked`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// The job is wanted and set up, and it woke less than `WAKE_STALE_SECS` ago. When the signed
    /// schedule has a part that sends on any network, it also sent successfully within
    /// `CHECK_PERIODS` claim periods of that part (a job that never sent counts from its install,
    /// for one period). A schedule for the VPN only asks for the wake alone: off the VPN the job
    /// sends nothing, and that is normal.
    Ok,
    /// The job is wanted and set up, and it does not do its work: no wake shows, or no send
    /// followed.
    NotResponding,
    /// The owner chose no automatic checks, and setup is finished.
    TurnedOff,
    /// The device is not joined, or the join or the install is unfinished (also one that failed), or
    /// the signed manifest is missing or unusable, or the job is wanted and nothing registered it.
    NotSetUp,
    /// The gateway refuses the device: its last answer denied the claim, or IT revoked the device.
    Blocked,
}

/// The answer of the model: the state, and what a menu shows in every state. Times are Unix
/// seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Background {
    pub state: State,
    /// The last wake that shows: the time of the `job-wake` file, if it is the client's.
    pub last_wake: Option<i64>,
    /// The last successful send to the gateway, from this device's own log: the job's or a manual
    /// check's.
    pub last_check: Option<i64>,
    /// When the next check falls due at the latest. With a part that sends on any network: a period
    /// after the last send (after the install, for a job that never sent). For the VPN only: the
    /// next wake, never a time in the past. A result that changes brings it sooner. None where the
    /// job is off or not set up, or has not woken.
    pub next_check: Option<i64>,
}

/// What the client stores about the setup.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Setup {
    /// No join, an unfinished or failed install, a manifest that is missing or is not the one the
    /// owner signed, or automatic checks wanted under a manifest with no schedule. A damaged
    /// `device.json` reads as this too.
    #[default]
    NotSetUp,
    /// The owner chose no automatic checks, and setup is finished.
    TurnedOff,
    /// Automatic checks are on and the job is registered. `any_network` is the claim interval in
    /// seconds of the signed part that sends on any network, or `None` when the schedule sends on
    /// the VPN only.
    On { any_network: Option<i64> },
}

/// What `decide` needs, read from the client home.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    pub setup: Setup,
    /// Modification time of the job's `job-wake` file, when it is the client's.
    pub wake: Option<i64>,
    /// When the gateway last accepted a claim of this enrolment and its log verified.
    pub last_send: Option<i64>,
    /// When the job was installed or last changed. A job that never sent counts from then.
    pub installed_at: Option<i64>,
    /// The gateway's last verdict on this enrolment denied the claim, or IT revoked the device.
    pub blocked: bool,
}

/// The state of the background job at `now`: `decide` over the facts of the home `home`. All times
/// are Unix seconds.
pub fn background(home: &Path, now: i64) -> Background {
    decide(&read_facts(&Home(home.to_path_buf())), now)
}

/// The answer for `facts` at `now`.
///
/// The order is the order of what the owner must do first: set up, then the owner's own off, then a
/// blocked device, then the job itself.
pub fn decide(facts: &Facts, now: i64) -> Background {
    let (state, next_check) = match facts.setup {
        Setup::NotSetUp => (State::NotSetUp, None),
        Setup::TurnedOff => (State::TurnedOff, None),
        Setup::On { any_network } => {
            let state = if facts.blocked {
                State::Blocked
            } else if works(facts, any_network, now) {
                State::Ok
            } else {
                State::NotResponding
            };
            let next_check = match any_network {
                Some(period) => facts
                    .last_send
                    .or(facts.installed_at)
                    .map(|since| since.saturating_add(period)),
                None => facts
                    .wake
                    .map(|wake| wake.saturating_add(WAKE_EVERY_SECS).max(now)),
            };
            (state, next_check)
        }
    };
    Background {
        state,
        last_wake: facts.wake,
        last_check: facts.last_send,
        next_check,
    }
}

/// The job woke less than `WAKE_STALE_SECS` ago and, when the schedule sends on any network every
/// `any_network` seconds, sent within `CHECK_PERIODS` of those periods; a job that never sent is
/// given one period from its install. A schedule for the VPN only sets no send window.
fn works(facts: &Facts, any_network: Option<i64>, now: i64) -> bool {
    let woke = facts
        .wake
        .and_then(|wake| age(now, wake))
        .is_some_and(|age| age < WAKE_STALE_SECS);
    let sent = match (any_network, facts.last_send) {
        (None, _) => true,
        (Some(period), Some(sent)) => {
            age(now, sent).is_some_and(|age| age <= CHECK_PERIODS.saturating_mul(period))
        }
        (Some(period), None) => facts
            .installed_at
            .and_then(|installed| age(now, installed))
            .is_some_and(|age| age <= period),
    };
    woke && sent
}

/// How long ago `time` was, or `None` for a time further ahead than `CLOCK_SKEW_SECS`.
fn age(now: i64, time: i64) -> Option<i64> {
    let age = now.saturating_sub(time);
    (age >= -CLOCK_SKEW_SECS).then_some(age.max(0))
}

/// What a tray shows: `current`, except that for `WAKE_GRACE` after the computer woke (`woke_at`,
/// Unix seconds, from the system's wake notification) an amber `NotResponding` shows as the
/// `previous` state it showed before, when that was not amber. A job that really stopped is amber
/// when the grace ends.
pub fn with_wake_grace(current: State, previous: State, woke_at: Option<i64>, now: i64) -> State {
    let in_grace = woke_at
        .and_then(|woke_at| u64::try_from(now.saturating_sub(woke_at)).ok())
        .is_some_and(|since| since <= WAKE_GRACE.as_secs());
    if in_grace && current == State::NotResponding && previous != State::NotResponding {
        previous
    } else {
        current
    }
}

/// The claim interval in seconds of the part of the signed schedule that sends on any network, or
/// `None` for a schedule that sends on the VPN only.
fn any_network_secs(schedule: &open_pact_core::Schedule) -> Option<i64> {
    schedule
        .always_interval()
        .map(|interval| interval.as_secs())
}

/// What the stored answers of the gateway say.
#[derive(Default)]
struct Answers {
    last_send: Option<i64>,
    denied: bool,
}

/// The last successful send and whether the gateway's last verdict denied the claim, from the end of
/// the log that the job and a manual `check` both append to. Only records of the current enrolment
/// (its pseudonym and its gateway) count. A verdict is an acceptance that verified or a signed
/// denial: an answer that is none (a refused nonce, a 5xx, an acceptance whose log did not verify)
/// neither blocks nor clears. An acceptance whose log did not verify is one that a later record of
/// the same bytes, marked `unverified`, takes back. Only the end of the log is read, as far back as `ANSWERS_BYTES`, so
/// the cost does not grow with the log. A log that does not read says nothing.
fn read_answers(home: &Home, enrolment: &crate::home::Enrolment) -> Answers {
    let path = home.file("claims.jsonl");
    let origin = crate::sent_data::origin_of(&enrolment.gateway);
    let own = |record: &locallog::Record| {
        origin.is_some()
            && record.destination == origin
            && record.device.as_deref() == Some(enrolment.device.as_str())
    };
    let newest = |wanted: fn(&locallog::Record) -> bool| {
        // The log is read from its end, so the record that takes an acceptance back comes first.
        let mut taken_back = std::collections::HashSet::new();
        locallog::newest_where(&path, ANSWERS_BYTES, |record| {
            if !own(record) {
                return false;
            }
            if record.unverified {
                taken_back.insert(record.sent_sha256.clone());
                return false;
            }
            !taken_back.contains(&record.sent_sha256) && wanted(record)
        })
        .ok()
        .flatten()
    };
    Answers {
        last_send: newest(crate::join::setup::is_acceptance)
            .and_then(|record| open_pact_core::timestamp::parse_rfc3339(&record.time))
            .map(|time| time.unix_timestamp()),
        denied: newest(|record| {
            crate::join::setup::is_acceptance(record) || crate::join::setup::is_denial(record)
        })
        .is_some_and(|record| crate::join::setup::is_denial(&record)),
    }
}

/// Reads the facts. A file that cannot be read counts as missing: the indicator never fails, and
/// a damaged `device.json` reads as not set up, which is where the owner fixes it.
fn read_facts(home: &Home) -> Facts {
    let config = DeviceConfig::load(home);
    let enrolment = home.enrolment().ok();
    let manifest = enrolment
        .as_ref()
        .and_then(|enrolment| home.manifest_signed_in(enrolment).ok());
    let setup = match (&config, &manifest) {
        (Ok(config), Some(manifest))
            if !config.join_is_unfinished() && !config.system_job_pending =>
        {
            match (config.auto_send, &manifest.body().schedule) {
                (true, Some(schedule)) if home.file(schedule::APPLIED).exists() => Setup::On {
                    any_network: any_network_secs(schedule),
                },
                (false, _) if config.owner_chose_off => Setup::TurnedOff,
                _ => Setup::NotSetUp,
            }
        }
        _ => Setup::NotSetUp,
    };
    let answers = enrolment
        .as_ref()
        .map(|enrolment| read_answers(home, enrolment))
        .unwrap_or_default();
    let revoked = enrolment.as_ref().is_some_and(|enrolment| {
        enrolment.last_status == Some(open_pact_core::DeviceStatus::Revoked)
    });
    Facts {
        setup,
        wake: schedule::read_wake(
            home,
            config.as_ref().map_or(RunAs::User, |config| config.run_as),
        ),
        last_send: answers.last_send,
        installed_at: schedule::installed_at(home),
        blocked: revoked || answers.denied,
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::time::{Duration as StdDuration, UNIX_EPOCH};

    use super::*;

    const NOW: i64 = 1_800_000_000;
    /// A claim every hour: three periods are three hours.
    const PERIOD: i64 = 3600;

    fn running() -> Facts {
        Facts {
            setup: Setup::On {
                any_network: Some(PERIOD),
            },
            wake: Some(NOW - 60),
            last_send: Some(NOW - 600),
            installed_at: Some(NOW - 86_400),
            blocked: false,
        }
    }

    fn state_of(facts: &Facts) -> State {
        decide(facts, NOW).state
    }

    #[test]
    fn a_job_that_woke_and_sent_in_time_is_ok_and_gives_the_menu_its_times() {
        assert_eq!(
            decide(&running(), NOW),
            Background {
                state: State::Ok,
                last_wake: Some(NOW - 60),
                last_check: Some(NOW - 600),
                next_check: Some(NOW - 600 + PERIOD),
            }
        );
    }

    #[test]
    fn every_state_has_its_case() {
        let cases = [
            (running(), State::Ok),
            (
                Facts {
                    wake: None,
                    ..running()
                },
                State::NotResponding,
            ),
            (
                Facts {
                    setup: Setup::TurnedOff,
                    ..running()
                },
                State::TurnedOff,
            ),
            (Facts::default(), State::NotSetUp),
            (
                Facts {
                    blocked: true,
                    ..running()
                },
                State::Blocked,
            ),
        ];
        for (facts, state) in cases {
            assert_eq!(state_of(&facts), state, "{facts:?}");
        }
    }

    #[test]
    fn the_order_is_not_set_up_then_turned_off_then_blocked_then_not_responding() {
        let stopped = Facts {
            wake: None,
            blocked: true,
            ..running()
        };
        assert_eq!(
            state_of(&stopped),
            State::Blocked,
            "blocked outranks a silent job"
        );
        let off = Facts {
            setup: Setup::TurnedOff,
            ..stopped
        };
        assert_eq!(
            state_of(&off),
            State::TurnedOff,
            "the owner's off outranks a block"
        );
        let unset = Facts {
            setup: Setup::NotSetUp,
            ..off
        };
        assert_eq!(state_of(&unset), State::NotSetUp);
    }

    #[test]
    fn the_menu_has_no_next_check_where_the_job_is_off_or_not_set_up() {
        for setup in [Setup::TurnedOff, Setup::NotSetUp] {
            let answer = decide(&Facts { setup, ..running() }, NOW);
            assert_eq!(answer.next_check, None, "{setup:?}");
            assert_eq!(answer.last_check, Some(NOW - 600));
            assert_eq!(answer.last_wake, Some(NOW - 60));
        }
    }

    #[test]
    fn the_wake_is_fresh_until_ten_minutes() {
        let wake = |age: i64| Facts {
            wake: Some(NOW - age),
            ..running()
        };
        assert_eq!(state_of(&wake(0)), State::Ok);
        assert_eq!(state_of(&wake(WAKE_STALE_SECS - 1)), State::Ok);
        assert_eq!(state_of(&wake(WAKE_STALE_SECS)), State::NotResponding);
        assert_eq!(state_of(&wake(7 * 86_400)), State::NotResponding);
    }

    #[test]
    fn the_send_is_fresh_for_three_signed_periods() {
        let sent = |age: i64| Facts {
            last_send: Some(NOW - age),
            ..running()
        };
        assert_eq!(state_of(&sent(CHECK_PERIODS * PERIOD)), State::Ok);
        assert_eq!(
            state_of(&sent(CHECK_PERIODS * PERIOD + 1)),
            State::NotResponding
        );
        // The period is the signed one.
        let short = |age: i64| Facts {
            setup: Setup::On {
                any_network: Some(300),
            },
            last_send: Some(NOW - age),
            ..running()
        };
        assert_eq!(state_of(&short(900)), State::Ok);
        assert_eq!(state_of(&short(901)), State::NotResponding);
    }

    #[test]
    fn a_time_in_the_future_counts_as_now_for_a_minute_and_as_stale_beyond() {
        let wake = |ahead: i64| Facts {
            wake: Some(NOW + ahead),
            ..running()
        };
        assert_eq!(state_of(&wake(CLOCK_SKEW_SECS)), State::Ok);
        assert_eq!(state_of(&wake(CLOCK_SKEW_SECS + 1)), State::NotResponding);
        assert_eq!(state_of(&wake(3600)), State::NotResponding);
        let sent = |ahead: i64| Facts {
            last_send: Some(NOW + ahead),
            ..running()
        };
        assert_eq!(state_of(&sent(CLOCK_SKEW_SECS)), State::Ok);
        assert_eq!(state_of(&sent(CLOCK_SKEW_SECS + 1)), State::NotResponding);
        // The model keeps nothing: the same facts give the same answer, and a wake that the
        // clock caught up with is judged by its age alone.
        assert_eq!(state_of(&wake(3600)), State::NotResponding);
        assert_eq!(decide(&wake(3600), NOW + 3600).state, State::Ok);
    }

    #[test]
    fn a_job_that_never_sent_is_given_one_period_from_its_install() {
        let new = |installed: i64| Facts {
            last_send: None,
            installed_at: Some(NOW - installed),
            ..running()
        };
        assert_eq!(state_of(&new(60)), State::Ok);
        assert_eq!(state_of(&new(PERIOD)), State::Ok);
        assert_eq!(state_of(&new(PERIOD + 1)), State::NotResponding);
        // Not three periods: the install counts for the first one only.
        assert_eq!(state_of(&new(2 * PERIOD)), State::NotResponding);
        let unknown = Facts {
            last_send: None,
            installed_at: None,
            ..running()
        };
        assert_eq!(state_of(&unknown), State::NotResponding);
        assert_eq!(decide(&new(60), NOW).next_check, Some(NOW - 60 + PERIOD));
    }

    /// A schedule for the VPN only: the job sends nothing elsewhere, so no send window applies.
    fn vpn_only() -> Facts {
        Facts {
            setup: Setup::On { any_network: None },
            last_send: None,
            ..running()
        }
    }

    #[test]
    fn a_schedule_for_the_vpn_only_asks_for_the_wake_alone() {
        // Off the VPN for days, nothing sent, the job wakes: that is normal, and it is green.
        for installed in [60, 86_400, 30 * 86_400] {
            let facts = Facts {
                installed_at: Some(NOW - installed),
                ..vpn_only()
            };
            assert_eq!(state_of(&facts), State::Ok, "installed {installed} s ago");
        }
        let old_send = Facts {
            last_send: Some(NOW - 30 * 86_400),
            ..vpn_only()
        };
        assert_eq!(state_of(&old_send), State::Ok);
        // The wake still decides.
        let wake = |age: i64| Facts {
            wake: Some(NOW - age),
            ..vpn_only()
        };
        assert_eq!(state_of(&wake(WAKE_STALE_SECS - 1)), State::Ok);
        assert_eq!(state_of(&wake(WAKE_STALE_SECS)), State::NotResponding);
        let silent = Facts {
            wake: None,
            ..vpn_only()
        };
        assert_eq!(state_of(&silent), State::NotResponding);
        // A block outranks a good wake, as for any schedule.
        let blocked = Facts {
            blocked: true,
            ..vpn_only()
        };
        assert_eq!(state_of(&blocked), State::Blocked);
    }

    #[test]
    fn the_next_check_of_a_schedule_for_the_vpn_only_is_the_next_wake_and_never_in_the_past() {
        let next = |facts: &Facts| decide(facts, NOW).next_check;
        // The job woke a few seconds ago: the next wake is a minute after it.
        let fresh = Facts {
            wake: Some(NOW - 10),
            ..vpn_only()
        };
        assert_eq!(next(&fresh), Some(NOW - 10 + WAKE_EVERY_SECS));
        // A wake that is overdue gives now, not a time in the past.
        let overdue = Facts {
            wake: Some(NOW - 3600),
            ..vpn_only()
        };
        assert_eq!(next(&overdue), Some(NOW));
        // No wake seen: nothing to base a time on.
        let none = Facts {
            wake: None,
            ..vpn_only()
        };
        assert_eq!(next(&none), None);
        // The last send does not move it, and the part that sends on any network still follows it.
        assert_eq!(
            next(&Facts {
                last_send: Some(NOW - 600),
                ..fresh
            }),
            Some(NOW - 10 + WAKE_EVERY_SECS)
        );
        assert_eq!(next(&running()), Some(NOW - 600 + PERIOD));
    }

    #[test]
    fn the_extremes_do_not_overflow() {
        for (time, now) in [(i64::MIN, i64::MAX), (i64::MAX, i64::MIN), (0, i64::MAX)] {
            for any_network in [Some(i64::MAX), None] {
                let facts = Facts {
                    setup: Setup::On { any_network },
                    wake: Some(time),
                    last_send: Some(time),
                    installed_at: Some(time),
                    blocked: false,
                };
                decide(&facts, now);
            }
        }
    }

    #[test]
    fn the_wake_grace_keeps_the_color_from_before_the_sleep_for_two_minutes() {
        let woke = NOW - 100;
        let shown =
            |current, previous, woke_at, now| with_wake_grace(current, previous, woke_at, now);
        // Inside the grace an amber answer shows what was shown before.
        assert_eq!(
            shown(State::NotResponding, State::Ok, Some(woke), NOW),
            State::Ok
        );
        assert_eq!(
            shown(State::NotResponding, State::Ok, Some(NOW), NOW),
            State::Ok
        );
        assert_eq!(
            shown(State::NotResponding, State::Ok, Some(NOW - 120), NOW),
            State::Ok,
            "the grace lasts two minutes"
        );
        assert_eq!(
            shown(State::NotResponding, State::Ok, Some(NOW - 121), NOW),
            State::NotResponding
        );
        assert_eq!(WAKE_GRACE.as_secs(), 120);
        // The previous colour must not be amber, and only amber is held back.
        assert_eq!(
            shown(State::NotResponding, State::NotResponding, Some(woke), NOW),
            State::NotResponding
        );
        assert_eq!(
            shown(State::NotResponding, State::TurnedOff, Some(woke), NOW),
            State::TurnedOff
        );
        for current in [State::Ok, State::Blocked, State::TurnedOff, State::NotSetUp] {
            assert_eq!(shown(current, State::Ok, Some(woke), NOW), current);
        }
        // No wake seen, or a wake time ahead of the clock: no grace.
        assert_eq!(
            shown(State::NotResponding, State::Ok, None, NOW),
            State::NotResponding
        );
        assert_eq!(
            shown(State::NotResponding, State::Ok, Some(NOW + 1), NOW),
            State::NotResponding
        );
    }

    /// A schedule that sends on the VPN only, a claim every 55 minutes.
    const VPN_ONLY: &str =
        "[schedule]\nmode = \"vpn\"\nvpn_probe = \"127.0.0.1:9\"\ninterval = \"55m\"";

    /// A home that joined and agreed to automatic checks, with the job registered. Its schedule
    /// sends on any network, a claim every 55 minutes, unless `schedule` says otherwise.
    fn working_home(dir: &Path, schedule: Option<&str>) -> Home {
        let home = Home(dir.to_path_buf());
        let key = crate::DeviceKey::load_or_create(dir, true).unwrap();
        let demo = include_str!("../../../examples/manifest.toml");
        let manifest = format!(
            "{}\n{}\n",
            &demo[..demo.find("\n[schedule]").unwrap()],
            schedule.unwrap_or("[schedule]\nmode = \"always\"\ninterval = \"55m\"")
        )
        .lines()
        .map(|line| {
            if line.starts_with("required =") {
                "required = {}"
            } else {
                line
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
        let parsed = open_pact_core::Manifest::parse(manifest.as_bytes()).unwrap();
        home.write("manifest.toml", manifest.as_bytes()).unwrap();
        write_enrolment(&home, &key, parsed.hash().clone(), None);
        std::fs::write(
            home.file("device.json"),
            br#"{"auto_send":true,"setup_answered":true}"#,
        )
        .unwrap();
        std::fs::write(home.file(schedule::APPLIED), b"{}").unwrap();
        set_time(&home.file(schedule::APPLIED), NOW - 60);
        home
    }

    fn write_enrolment(
        home: &Home,
        key: &crate::DeviceKey,
        manifest: open_pact_core::ManifestHash,
        last_status: Option<open_pact_core::DeviceStatus>,
    ) {
        home.write(
            "enrolment.json",
            &serde_json::to_vec(&crate::home::Enrolment {
                gateway: "https://gateway.example.org".into(),
                manifest,
                device: open_pact_core::Pseudonym::of(&key.public_key()),
                salt: "fictional-review-fixture".into(),
                log_entries: None,
                last_status,
            })
            .unwrap(),
        )
        .unwrap();
    }

    fn set_time(path: &Path, secs: i64) {
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .unwrap()
            .set_modified(UNIX_EPOCH + StdDuration::from_secs(secs.unsigned_abs()))
            .unwrap();
    }

    fn wake_at(home: &Home, secs: i64) {
        set_time(&home.file(schedule::JOB_WAKE), secs);
    }

    /// The gateway answered a claim of this enrolment with `status` and `response` at `secs`.
    fn answer(home: &Home, secs: i64, status: u16, response: &str) {
        let enrolment = home.enrolment().unwrap();
        answer_of(
            home,
            secs,
            status,
            response,
            crate::sent_data::origin_of(&enrolment.gateway),
            Some(enrolment.device.to_string()),
        );
    }

    /// The same for the record of `device` and `destination`, which may be another enrolment's.
    fn answer_of(
        home: &Home,
        secs: i64,
        status: u16,
        response: &str,
        destination: Option<String>,
        device: Option<String>,
    ) {
        let mut record = locallog::make_record(
            b"{}",
            response.as_bytes(),
            Some(status),
            destination,
            device,
        );
        record.time = open_pact_core::timestamp::rfc3339_secs(
            time::OffsetDateTime::from_unix_timestamp(secs).unwrap(),
        );
        let mut line = serde_json::to_vec(&record).unwrap();
        line.push(b'\n');
        std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(home.file("claims.jsonl"))
            .unwrap()
            .write_all(&line)
            .unwrap();
    }

    const ACCEPTED: &str = r#"{"status":"accepted","warnings":[],"ca_pem":"fictional"}"#;
    const DENIED: &str = r#"{"status":"denied","reasons":["firewall must be on"]}"#;
    const REFUSED: &str = r#"{"status":"denied","reasons":["expired nonce"]}"#;

    fn read(dir: &Path) -> Background {
        background(dir, NOW)
    }

    fn state_in(dir: &Path) -> State {
        read(dir).state
    }

    #[test]
    fn an_empty_home_is_not_set_up() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(state_in(dir.path()), State::NotSetUp);
        assert_eq!(state_in(&dir.path().join("missing")), State::NotSetUp);
    }

    #[test]
    fn the_reader_follows_the_files_of_a_working_job() {
        let dir = tempfile::tempdir().unwrap();
        let home = working_home(dir.path(), None);
        assert_eq!(
            state_in(dir.path()),
            State::NotResponding,
            "no wake file yet"
        );
        wake_at(&home, NOW - 90);
        // Never sent, installed a minute ago: the first period.
        let answer_now = read(dir.path());
        assert_eq!(answer_now.state, State::Ok);
        assert_eq!(answer_now.last_wake, Some(NOW - 90));
        assert_eq!(answer_now.last_check, None);
        assert_eq!(answer_now.next_check, Some(NOW - 60 + 55 * 60));
        // The first period is over and nothing was sent.
        set_time(&home.file(schedule::APPLIED), NOW - 55 * 60 - 1);
        assert_eq!(state_in(dir.path()), State::NotResponding);
        // A send in time.
        answer(&home, NOW - 600, 200, ACCEPTED);
        let sent = read(dir.path());
        assert_eq!(sent.state, State::Ok);
        assert_eq!(sent.last_check, Some(NOW - 600));
        assert_eq!(sent.next_check, Some(NOW - 600 + 55 * 60));
        wake_at(&home, NOW - 20 * 60);
        assert_eq!(state_in(dir.path()), State::NotResponding);
    }

    #[test]
    fn the_last_successful_send_is_found_behind_answers_that_were_not_one() {
        let dir = tempfile::tempdir().unwrap();
        let home = working_home(dir.path(), None);
        wake_at(&home, NOW - 30);
        answer(&home, NOW - 7200, 200, ACCEPTED);
        answer(&home, NOW - 600, 200, ACCEPTED);
        answer(&home, NOW - 300, 502, "upstream unavailable");
        let seen = read(dir.path());
        assert_eq!(seen.last_check, Some(NOW - 600));
        assert_eq!(seen.state, State::Ok);
    }

    #[test]
    fn the_last_successful_send_is_found_behind_more_than_eight_failures() {
        let dir = tempfile::tempdir().unwrap();
        let home = working_home(dir.path(), None);
        wake_at(&home, NOW - 30);
        answer(&home, NOW - 3000, 200, ACCEPTED);
        for minute in 0..40 {
            answer(&home, NOW - 2400 + minute * 30, 502, "upstream unavailable");
            answer(&home, NOW - 2395 + minute * 30, 403, REFUSED);
        }
        let seen = read(dir.path());
        assert_eq!(seen.last_check, Some(NOW - 3000));
        assert_eq!(seen.state, State::Ok);
        // The search is bounded by bytes: a success further back than that is not found.
        let padding = "x".repeat(8192);
        for number in 0..=ANSWERS_BYTES / 8192 {
            answer(&home, NOW - 2000 + number as i64 % 1000, 502, &padding);
        }
        assert_eq!(read(dir.path()).last_check, None);
    }

    #[test]
    fn only_the_records_of_the_current_enrolment_count() {
        let dir = tempfile::tempdir().unwrap();
        let home = working_home(dir.path(), None);
        wake_at(&home, NOW - 30);
        let enrolment = home.enrolment().unwrap();
        let gateway = crate::sent_data::origin_of(&enrolment.gateway);
        let device = Some(enrolment.device.to_string());
        let other_gateway = Some("https://other-gateway.example.org".to_owned());
        let other_device = Some("fictional-earlier-pseudonym".to_owned());
        let old_log = |secs: i64, status: u16, response: &str| {
            for (destination, device) in [
                (other_gateway.clone(), device.clone()),
                (gateway.clone(), other_device.clone()),
                (None, None),
            ] {
                answer_of(&home, secs, status, response, destination, device);
            }
        };
        // Records of an earlier join do not block this one.
        old_log(NOW - 900, 403, DENIED);
        assert_eq!(state_in(dir.path()), State::Ok);
        assert_eq!(read(dir.path()).last_check, None, "no send of its own yet");
        // They do not count as its sends either: its first period ran out.
        set_time(&home.file(schedule::APPLIED), NOW - 55 * 60 - 1);
        old_log(NOW - 600, 200, ACCEPTED);
        let seen = read(dir.path());
        assert_eq!(seen.last_check, None);
        assert_eq!(seen.state, State::NotResponding);
        // Its own records do.
        answer(&home, NOW - 300, 200, ACCEPTED);
        let seen = read(dir.path());
        assert_eq!(seen.last_check, Some(NOW - 300));
        assert_eq!(seen.state, State::Ok);
        answer(&home, NOW - 200, 403, DENIED);
        assert_eq!(state_in(dir.path()), State::Blocked);
    }

    #[test]
    fn an_acceptance_whose_log_did_not_verify_is_no_send_and_clears_no_denial() {
        let dir = tempfile::tempdir().unwrap();
        let home = working_home(dir.path(), None);
        wake_at(&home, NOW - 30);
        set_time(&home.file(schedule::APPLIED), NOW - 55 * 60 - 1);
        let enrolment = home.enrolment().unwrap();
        // The record of the send, then the same bytes marked unverified, as `check` writes them.
        let unverified = |secs: i64| {
            let mut record = locallog::make_record(
                &secs.to_le_bytes(),
                ACCEPTED.as_bytes(),
                Some(200),
                crate::sent_data::origin_of(&enrolment.gateway),
                Some(enrolment.device.to_string()),
            );
            record.time = open_pact_core::timestamp::rfc3339_secs(
                time::OffsetDateTime::from_unix_timestamp(secs).unwrap(),
            );
            locallog::append_record(&home.file("claims.jsonl"), &record).unwrap();
            record.unverified = true;
            locallog::append_record(&home.file("claims.jsonl"), &record).unwrap();
        };
        unverified(NOW - 300);
        let seen = read(dir.path());
        assert_eq!(seen.last_check, None);
        assert_eq!(seen.state, State::NotResponding);
        answer(&home, NOW - 200, 403, DENIED);
        unverified(NOW - 100);
        assert_eq!(state_in(dir.path()), State::Blocked);
    }

    #[test]
    fn a_schedule_for_the_vpn_only_is_green_off_the_vpn_without_any_send() {
        let dir = tempfile::tempdir().unwrap();
        let home = working_home(dir.path(), Some(VPN_ONLY));
        // Installed three days ago, never sent: the device was never on the VPN.
        set_time(&home.file(schedule::APPLIED), NOW - 3 * 86_400);
        wake_at(&home, NOW - 30);
        let seen = read(dir.path());
        assert_eq!(seen.state, State::Ok);
        assert_eq!(seen.last_check, None);
        assert_eq!(seen.next_check, Some(NOW - 30 + WAKE_EVERY_SECS));
        wake_at(&home, NOW - 20 * 60);
        assert_eq!(state_in(dir.path()), State::NotResponding);
    }

    #[test]
    fn a_denial_that_the_gateway_answered_blocks_and_the_next_acceptance_clears_it() {
        let dir = tempfile::tempdir().unwrap();
        let home = working_home(dir.path(), None);
        wake_at(&home, NOW - 30);
        answer(&home, NOW - 900, 200, ACCEPTED);
        assert_eq!(state_in(dir.path()), State::Ok);
        // The last answer, the job's or a manual check's, denied the claim.
        answer(&home, NOW - 600, 403, DENIED);
        assert_eq!(state_in(dir.path()), State::Blocked);
        // An answer that is no verdict (a refused nonce, a 5xx) does not clear it.
        answer(&home, NOW - 300, 403, REFUSED);
        assert_eq!(state_in(dir.path()), State::Blocked);
        answer(&home, NOW - 200, 502, "upstream unavailable");
        assert_eq!(state_in(dir.path()), State::Blocked);
        answer(&home, NOW - 100, 200, ACCEPTED);
        assert_eq!(state_in(dir.path()), State::Ok);
        // Without a verdict before them, they block nothing.
        answer(&home, NOW - 50, 403, REFUSED);
        assert_eq!(state_in(dir.path()), State::Ok);
    }

    #[test]
    fn a_revoked_device_is_blocked_and_the_owner_s_off_and_an_unfinished_setup_come_first() {
        let dir = tempfile::tempdir().unwrap();
        let home = working_home(dir.path(), None);
        let key = crate::DeviceKey::load_or_create(dir.path(), true).unwrap();
        let hash = home.signed_manifest().unwrap().hash().clone();
        wake_at(&home, NOW - 30);
        answer(&home, NOW - 600, 200, ACCEPTED);
        let revoked = Some(open_pact_core::DeviceStatus::Revoked);
        write_enrolment(&home, &key, hash.clone(), revoked);
        assert_eq!(state_in(dir.path()), State::Blocked);
        let approved = Some(open_pact_core::DeviceStatus::Approved);
        write_enrolment(&home, &key, hash.clone(), approved);
        assert_eq!(state_in(dir.path()), State::Ok);
        // The owner turned checks off: that shows, not an old denial or a revoke.
        write_enrolment(&home, &key, hash, revoked);
        answer(&home, NOW - 300, 403, DENIED);
        std::fs::write(
            home.file("device.json"),
            br#"{"auto_send":false,"owner_chose_off":true,"setup_answered":true}"#,
        )
        .unwrap();
        assert_eq!(state_in(dir.path()), State::TurnedOff);
        std::fs::write(
            home.file("device.json"),
            r#"{"auto_send":true,"join_unfinished":true}"#,
        )
        .unwrap();
        assert_eq!(state_in(dir.path()), State::NotSetUp);
    }

    #[test]
    fn the_reader_tells_off_from_not_set_up() {
        let dir = tempfile::tempdir().unwrap();
        let home = working_home(dir.path(), None);
        wake_at(&home, NOW - 30);
        let device = |json: &str| std::fs::write(home.file("device.json"), json).unwrap();
        // The owner has to finish a SYSTEM install first.
        device(r#"{"auto_send":false,"system_job_pending":true,"setup_answered":true}"#);
        assert_eq!(state_in(dir.path()), State::NotSetUp);
        // The join did not finish step 5.
        device(r#"{"auto_send":true,"join_unfinished":true}"#);
        assert_eq!(state_in(dir.path()), State::NotSetUp);
        // The install failed: sending is off, the owner never said no.
        device(r#"{"auto_send":false,"setup_answered":true}"#);
        assert_eq!(state_in(dir.path()), State::NotSetUp);
        // The owner said no.
        device(r#"{"auto_send":false,"owner_chose_off":true,"setup_answered":true}"#);
        assert_eq!(state_in(dir.path()), State::TurnedOff);
        // Checks wanted and nothing registered the job.
        device(r#"{"auto_send":true,"setup_answered":true}"#);
        std::fs::remove_file(home.file(schedule::APPLIED)).unwrap();
        assert_eq!(state_in(dir.path()), State::NotSetUp);
        // No signed manifest.
        std::fs::write(home.file(schedule::APPLIED), b"{}").unwrap();
        std::fs::remove_file(home.file("manifest.toml")).unwrap();
        assert_eq!(state_in(dir.path()), State::NotSetUp);
        // A damaged device.json says nothing the reader may trust.
        device("not json");
        assert_eq!(state_in(dir.path()), State::NotSetUp);
    }

    #[test]
    fn a_manifest_that_is_damaged_or_not_the_signed_one_or_has_no_schedule_is_not_set_up() {
        let dir = tempfile::tempdir().unwrap();
        let home = working_home(dir.path(), None);
        wake_at(&home, NOW - 30);
        assert_eq!(state_in(dir.path()), State::Ok);
        let good = std::fs::read(home.file("manifest.toml")).unwrap();
        // A damaged copy.
        std::fs::write(home.file("manifest.toml"), b"not a manifest").unwrap();
        assert_eq!(state_in(dir.path()), State::NotSetUp);
        // A manifest that is not the one enrolment.json signed (an accept stopped part way).
        let other = String::from_utf8(good.clone())
            .unwrap()
            .replace("unknown_grace = \"7d\"", "unknown_grace = \"6d\"");
        std::fs::write(home.file("manifest.toml"), other).unwrap();
        assert_eq!(state_in(dir.path()), State::NotSetUp);
        std::fs::write(home.file("manifest.toml"), &good).unwrap();
        assert_eq!(state_in(dir.path()), State::Ok);
        // New signed rules without a schedule: the job does nothing under them.
        let dir = tempfile::tempdir().unwrap();
        let home = working_home(dir.path(), Some(""));
        wake_at(&home, NOW - 30);
        assert_eq!(state_in(dir.path()), State::NotSetUp);
        // The owner turned the checks off under rules with no schedule: that is their choice.
        std::fs::write(
            home.file("device.json"),
            br#"{"auto_send":false,"owner_chose_off":true,"setup_answered":true}"#,
        )
        .unwrap();
        assert_eq!(state_in(dir.path()), State::TurnedOff);
        // A manifest that does not read is no ground for that.
        std::fs::remove_file(home.file("manifest.toml")).unwrap();
        assert_eq!(state_in(dir.path()), State::NotSetUp);
    }

    #[test]
    fn a_wake_file_that_is_not_the_clients_is_no_wake() {
        let dir = tempfile::tempdir().unwrap();
        let home = working_home(dir.path(), None);
        // A file of the owner with this name holds data.
        std::fs::write(home.file(schedule::JOB_WAKE), b"my notes\n").unwrap();
        wake_at(&home, NOW - 10);
        assert_eq!(read(dir.path()).last_wake, None);
        assert_eq!(state_in(dir.path()), State::NotResponding);
        // The same for a link.
        #[cfg(unix)]
        {
            std::fs::remove_file(home.file(schedule::JOB_WAKE)).unwrap();
            let target = dir.path().join("target");
            std::fs::write(&target, b"").unwrap();
            std::os::unix::fs::symlink(&target, home.file(schedule::JOB_WAKE)).unwrap();
            assert_eq!(read(dir.path()).last_wake, None);
        }
    }

    #[test]
    fn reading_changes_no_file() {
        let dir = tempfile::tempdir().unwrap();
        let home = working_home(dir.path(), None);
        wake_at(&home, NOW - 30);
        answer(&home, NOW - 600, 200, ACCEPTED);
        let snapshot = || {
            let mut files: Vec<_> = std::fs::read_dir(dir.path())
                .unwrap()
                .map(|entry| {
                    let entry = entry.unwrap();
                    let metadata = entry.metadata().unwrap();
                    (
                        entry.file_name(),
                        metadata.len(),
                        metadata.modified().unwrap(),
                        std::fs::read(entry.path()).unwrap_or_default(),
                    )
                })
                .collect();
            files.sort();
            files
        };
        let before = snapshot();
        read(dir.path());
        assert_eq!(snapshot(), before, "names, sizes, times and contents");
    }
}
