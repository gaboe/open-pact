//! What the background job is doing, as one answer that every surface shares: the status screen of
//! the app and the icon in the menu bar or the notification area.
//!
//! The answer comes from files only. The reader starts no process, asks no gateway and no OS about
//! the job, so a tray can call it every 30 seconds. The job leaves two traces: the modification time
//! of its empty `job-wake` file (the last wake, written at every wake, before any lock) and its
//! saved state (the last check). The gateway's last verdict and IT's revoke are in `enrolment.json`,
//! where every send writes them.
//!
//! `decide` is the pure part. `background` reads the facts and calls it.

use std::path::Path;

use crate::device_config::DeviceConfig;
use crate::{Home, schedule};

/// How long a wake may be missing before the job counts as not responding: five wakes of the
/// job's minute.
pub const STALE_SECS: i64 = 5 * 60;

/// A job that does check where the device is must have checked within this many check periods of
/// the signed schedule. The plan sets no limit of its own, so it is three periods: a wake that
/// does not check once or twice is late, one that does not check three times in a row is not
/// doing its work.
pub const CHECK_PERIODS: i64 = 3;

/// How far a time may lie in the future of the clock before it counts for nothing: the slack of a
/// clock that was set back a little, or of a file system that rounds times. A wake that is further
/// ahead says the clock ran back, and the reader refuses it for good (see `Memory`).
pub const CLOCK_SKEW_SECS: i64 = 60;

/// Two reads further apart than this mean the computer slept in between: a reader polls every 30
/// seconds.
pub const SLEEP_GAP_SECS: i64 = 90;

/// What the background job is doing. The icon colour follows it: green `Ok`, grey `TurnedOff` and
/// `NotSetUp`, amber `NotResponding`, red `Blocked`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// The job is wanted and woke within `STALE_SECS`, and it checked within `CHECK_PERIODS` periods
    /// where it checks. A computer that slept meanwhile gets `STALE_SECS` of grace after it woke, but
    /// only when the job was working when it went to sleep.
    Ok,
    /// The job is wanted and set up, but it does not do its work: no wake shows, the wake shows
    /// and no check follows, or the signed manifest it works from is damaged, not the one the owner
    /// signed, or has no schedule.
    NotResponding,
    /// The owner chose no automatic checks, and setup is finished.
    TurnedOff,
    /// The device is not joined yet, the join or the install is unfinished (also one that failed),
    /// the signed manifest is missing, or the job is wanted and nothing registered it.
    NotSetUp,
    /// The gateway refuses the device: IT revoked it, or the gateway denied the last claim it
    /// judged (a rule failed past its grace, or the company rules waited for the owner's consent
    /// past their deadline).
    Blocked,
}

/// When the next check falls due.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NextCheck {
    /// At this Unix second. A time that is not after now means the next wake.
    At(i64),
    /// None until the device is on the company network: the schedule checks only there.
    OnCompanyNetwork,
    /// None is due: checks are off, or none falls within three days.
    #[default]
    Never,
}

/// The answer of the model: the state, and what a menu shows in every state. Times are Unix
/// seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Background {
    pub state: State,
    /// The last wake that shows: the time of the `job-wake` file, if it is the client's.
    pub last_wake: Option<i64>,
    /// Start of the last wake that checked.
    pub last_check: Option<i64>,
    /// `Never` where the owner turned checks off or the job is not set up.
    pub next_check: NextCheck,
}

/// What `decide` needs, read from the client home.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    /// Joined, the join finished, a manifest on disk, and no SYSTEM choice that waits for its
    /// install.
    pub set_up: bool,
    /// The owner wants automatic checks (`device.json`: `auto_send`).
    pub wanted: bool,
    /// The owner said no (`device.json`: `owner_chose_off`). Checks that are not wanted without
    /// it are a setup to finish: a failed install leaves them off.
    pub owner_off: bool,
    /// An installation record of the job exists.
    pub registered: bool,
    /// The stored manifest is the one the owner signed, it reads, and it has a schedule: the same
    /// test the job makes at every wake.
    pub manifest_usable: bool,
    /// The saved device status is revoked.
    pub revoked: bool,
    /// The gateway denied the last claim it judged (`enrolment.json`: `claim_denied`).
    pub refused: bool,
    /// Modification time of the job's `job-wake` file, when it is the client's.
    pub wake: Option<i64>,
    /// Start of the job's last wake that checked.
    pub last_check: Option<i64>,
    /// Seconds between two checks where the job last found the device; `None` where it does not
    /// check.
    pub check_every: Option<i64>,
    /// When the job was last installed or changed. A job that has not checked yet counts from then.
    pub installed_at: Option<i64>,
    pub next_check: NextCheck,
}

/// A stretch in which the reader saw its computer sleep: its reads were `began` and `ended` apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Sleep {
    began: i64,
    ended: i64,
}

/// What a long-lived reader remembers between two reads. A reader that reads once passes
/// `Memory::default()`, and then a stale job reads as not responding.
///
/// - A sleeping computer runs no wakes, so after the computer woke, a job that was working when it
///   went to sleep keeps its state for `STALE_SECS`. One that had stopped before does not.
/// - A wake time that lay further ahead of the clock than `CLOCK_SKEW_SECS` is refused for good:
///   when the clock catches up with it, that old wake must not count again. A job that works
///   writes a new time within a minute.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Memory {
    last_read: Option<i64>,
    slept: Option<Sleep>,
    refused_wake: Option<i64>,
}

impl Memory {
    fn observe(&mut self, now: i64, wake: Option<i64>) {
        if let Some(previous) = self.last_read
            && now.saturating_sub(previous) > SLEEP_GAP_SECS
        {
            self.slept = Some(Sleep {
                began: previous,
                ended: now,
            });
        }
        self.last_read = Some(now);
        if let Some(wake) = wake
            && wake > now.saturating_add(CLOCK_SKEW_SECS)
        {
            self.refused_wake = Some(wake);
        }
    }

    /// The sleep that ended within `STALE_SECS` before `now`, if there is one.
    fn recent_sleep(&self, now: i64) -> Option<Sleep> {
        self.slept
            .filter(|sleep| sleep.ended <= now && now.saturating_sub(sleep.ended) <= STALE_SECS)
    }
}

/// The state of the background job at `now`: `decide` over the facts of the home `home`. The reader
/// notes in `memory` what it saw. All times are Unix seconds.
pub fn background(home: &Path, now: i64, memory: &mut Memory) -> Background {
    let facts = read_facts(&Home(home.to_path_buf()), now);
    memory.observe(now, facts.wake);
    decide(&facts, now, memory)
}

/// The answer for `facts` at `now`.
///
/// The order is the order of what the owner must do first: set up, then a blocked device, then the
/// owner's own off, then the job itself.
pub fn decide(facts: &Facts, now: i64, memory: &Memory) -> Background {
    let state = state(facts, now, memory);
    Background {
        state,
        last_wake: facts.wake,
        last_check: facts.last_check,
        next_check: match state {
            State::TurnedOff | State::NotSetUp => NextCheck::Never,
            _ => facts.next_check,
        },
    }
}

fn state(facts: &Facts, now: i64, memory: &Memory) -> State {
    if !facts.set_up {
        return State::NotSetUp;
    }
    if facts.revoked || (facts.wanted && facts.refused) {
        return State::Blocked;
    }
    if !facts.wanted {
        return if facts.owner_off {
            State::TurnedOff
        } else {
            State::NotSetUp
        };
    }
    if !facts.registered {
        return State::NotSetUp;
    }
    let Some(wake) = facts.wake.filter(|wake| memory.refused_wake != Some(*wake)) else {
        return State::NotResponding;
    };
    if !facts.manifest_usable {
        return State::NotResponding;
    }
    let slept = memory.recent_sleep(now);
    // A sleep that began after the job had stopped explains nothing: only a wake that was current
    // at the sleep (or came after it) is excused, and only a check that was in time then.
    let woke = (-CLOCK_SKEW_SECS..=STALE_SECS).contains(&now.saturating_sub(wake))
        || slept.is_some_and(|sleep| {
            wake >= sleep.began.saturating_sub(STALE_SECS)
                && wake <= now.saturating_add(CLOCK_SKEW_SECS)
        });
    let checked =
        checked_in_time(facts, now) || slept.is_some_and(|s| checked_in_time(facts, s.began));
    if woke && checked {
        State::Ok
    } else {
        State::NotResponding
    }
}

/// The job checked within `CHECK_PERIODS` periods before `at`, or does not check where it is.
fn checked_in_time(facts: &Facts, at: i64) -> bool {
    let Some(every) = facts.check_every else {
        return true;
    };
    let Some(since) = facts.last_check.or(facts.installed_at) else {
        return false;
    };
    let age = at.saturating_sub(since);
    (-CLOCK_SKEW_SECS..=every.saturating_mul(CHECK_PERIODS)).contains(&age)
}

/// Reads the facts. A file that cannot be read counts as missing: the indicator never fails, and
/// a damaged `device.json` reads as not set up, which is where the owner fixes it.
fn read_facts(home: &Home, now: i64) -> Facts {
    let Ok(config) = DeviceConfig::load(home) else {
        return Facts::default();
    };
    let Ok(enrolment) = home.enrolment() else {
        return Facts::default();
    };
    let schedule = home
        .signed_manifest()
        .ok()
        .and_then(|manifest| manifest.body().schedule.clone());
    let seen = schedule::read_job_seen(home, config.run_as, schedule.as_ref(), now);
    Facts {
        set_up: home.file("manifest.toml").exists()
            && !config.join_is_unfinished()
            && !config.system_job_pending,
        wanted: config.auto_send,
        owner_off: config.owner_chose_off,
        registered: home.file(schedule::APPLIED).exists(),
        manifest_usable: schedule.is_some(),
        revoked: enrolment.last_status == Some(open_pact_core::DeviceStatus::Revoked),
        refused: enrolment.claim_denied,
        wake: seen.wake,
        last_check: seen.last_check,
        check_every: seen.check_every,
        installed_at: seen.installed_at,
        next_check: seen.next_check,
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;

    const NOW: i64 = 1_800_000_000;
    const FRESH: Memory = Memory {
        last_read: None,
        slept: None,
        refused_wake: None,
    };
    /// A check every five minutes: three periods are fifteen.
    const EVERY: i64 = 300;

    fn running() -> Facts {
        Facts {
            set_up: true,
            wanted: true,
            registered: true,
            manifest_usable: true,
            wake: Some(NOW - 60),
            last_check: Some(NOW - 600),
            check_every: Some(EVERY),
            installed_at: Some(NOW - 86_400),
            next_check: NextCheck::At(NOW + 120),
            ..Facts::default()
        }
    }

    fn state_of(facts: &Facts) -> State {
        decide(facts, NOW, &FRESH).state
    }

    fn slept(began: i64, ended: i64) -> Memory {
        Memory {
            slept: Some(Sleep { began, ended }),
            ..FRESH
        }
    }

    #[test]
    fn a_job_that_woke_within_five_minutes_works() {
        assert_eq!(
            decide(&running(), NOW, &FRESH),
            Background {
                state: State::Ok,
                last_wake: Some(NOW - 60),
                last_check: Some(NOW - 600),
                next_check: NextCheck::At(NOW + 120),
            }
        );
        let wake = |age: i64| Facts {
            wake: Some(NOW - age),
            ..running()
        };
        assert_eq!(state_of(&wake(0)), State::Ok);
        assert_eq!(state_of(&wake(STALE_SECS)), State::Ok);
        assert_eq!(state_of(&wake(STALE_SECS + 1)), State::NotResponding);
    }

    #[test]
    fn a_wanted_job_without_a_wake_is_not_responding_and_a_sleep_does_not_excuse_it() {
        let facts = Facts {
            wake: None,
            ..running()
        };
        assert_eq!(state_of(&facts), State::NotResponding);
        assert_eq!(
            decide(&facts, NOW, &slept(NOW - 600, NOW - 30)).state,
            State::NotResponding
        );
    }

    #[test]
    fn a_job_that_wakes_but_cannot_check_does_not_show_green() {
        let checked = |age: i64| Facts {
            last_check: Some(NOW - age),
            ..running()
        };
        assert_eq!(state_of(&checked(CHECK_PERIODS * EVERY)), State::Ok);
        assert_eq!(
            state_of(&checked(CHECK_PERIODS * EVERY + 1)),
            State::NotResponding
        );
        // It never checked: it counts from its install.
        let new = |installed: i64| Facts {
            last_check: None,
            installed_at: Some(NOW - installed),
            ..running()
        };
        assert_eq!(state_of(&new(60)), State::Ok);
        assert_eq!(
            state_of(&new(CHECK_PERIODS * EVERY + 1)),
            State::NotResponding
        );
        let unknown = Facts {
            last_check: None,
            installed_at: None,
            ..running()
        };
        assert_eq!(state_of(&unknown), State::NotResponding);
        // Where the job does not check (off the VPN of a VPN-only schedule), no check is owed.
        let elsewhere = Facts {
            check_every: None,
            last_check: Some(NOW - 7 * 86_400),
            ..running()
        };
        assert_eq!(state_of(&elsewhere), State::Ok);
        // A check time ahead of the clock by more than the slack is no check.
        let ahead = Facts {
            last_check: Some(NOW + CLOCK_SKEW_SECS + 1),
            ..running()
        };
        assert_eq!(state_of(&ahead), State::NotResponding);
    }

    #[test]
    fn a_manifest_the_job_cannot_use_is_not_responding() {
        let facts = Facts {
            manifest_usable: false,
            ..running()
        };
        assert_eq!(state_of(&facts), State::NotResponding);
    }

    #[test]
    fn the_owners_off_reads_as_turned_off_whatever_the_job_left() {
        let off = Facts {
            wanted: false,
            owner_off: true,
            ..running()
        };
        assert_eq!(state_of(&off), State::TurnedOff);
        let leftover = Facts {
            registered: false,
            wake: None,
            ..off
        };
        assert_eq!(state_of(&leftover), State::TurnedOff);
        // A denial that was saved before the owner turned it off is old news.
        let refused = Facts {
            refused: true,
            ..off
        };
        assert_eq!(state_of(&refused), State::TurnedOff);
    }

    #[test]
    fn checks_that_are_off_without_the_owners_no_are_a_setup_to_finish() {
        // A failed install leaves sending off and the signed manifest stored.
        let failed = Facts {
            wanted: false,
            owner_off: false,
            registered: false,
            wake: None,
            ..running()
        };
        assert_eq!(state_of(&failed), State::NotSetUp);
        // Even a job that still wakes and is not wanted: the owner never said no.
        let waking = Facts {
            registered: true,
            wake: Some(NOW - 10),
            ..failed
        };
        assert_eq!(state_of(&waking), State::NotSetUp);
    }

    #[test]
    fn a_device_that_is_not_set_up_reads_as_not_set_up() {
        for facts in [
            Facts::default(),
            Facts {
                set_up: false,
                ..running()
            },
            // Wanted, and nothing registered the job.
            Facts {
                registered: false,
                wake: None,
                ..running()
            },
            // The owner is off, and the join is unfinished.
            Facts {
                set_up: false,
                wanted: false,
                owner_off: true,
                ..running()
            },
        ] {
            assert_eq!(state_of(&facts), State::NotSetUp, "{facts:?}");
        }
        // Not set up outranks even a revoked mark: no join, nothing to block.
        let facts = Facts {
            set_up: false,
            revoked: true,
            ..running()
        };
        assert_eq!(state_of(&facts), State::NotSetUp);
    }

    #[test]
    fn a_refused_device_is_blocked_even_when_the_job_is_late() {
        let refused = Facts {
            refused: true,
            ..running()
        };
        assert_eq!(state_of(&refused), State::Blocked);
        let late = Facts {
            wake: Some(NOW - 3600),
            ..refused
        };
        assert_eq!(state_of(&late), State::Blocked);
        let revoked = Facts {
            revoked: true,
            ..running()
        };
        assert_eq!(state_of(&revoked), State::Blocked);
        // IT's revoke holds also when the owner turned the checks off.
        let off = Facts {
            wanted: false,
            owner_off: true,
            revoked: true,
            ..running()
        };
        assert_eq!(state_of(&off), State::Blocked);
    }

    #[test]
    fn the_menu_gets_the_last_and_the_next_check_in_every_state() {
        let all = [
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
                    refused: true,
                    ..running()
                },
                State::Blocked,
            ),
            (
                Facts {
                    wanted: false,
                    owner_off: true,
                    ..running()
                },
                State::TurnedOff,
            ),
            (
                Facts {
                    set_up: false,
                    ..running()
                },
                State::NotSetUp,
            ),
        ];
        for (facts, state) in all {
            let answer = decide(&facts, NOW, &FRESH);
            assert_eq!(answer.state, state);
            // The last check is the job's own, whatever the state says of the job.
            assert_eq!(answer.last_check, Some(NOW - 600), "{state:?}");
            let off = matches!(state, State::TurnedOff | State::NotSetUp);
            assert_eq!(
                answer.next_check,
                if off {
                    NextCheck::Never
                } else {
                    NextCheck::At(NOW + 120)
                },
                "{state:?}"
            );
        }
        let elsewhere = Facts {
            next_check: NextCheck::OnCompanyNetwork,
            ..running()
        };
        assert_eq!(
            decide(&elsewhere, NOW, &FRESH).next_check,
            NextCheck::OnCompanyNetwork
        );
    }

    #[test]
    fn a_sleep_excuses_a_job_that_was_working_when_it_began() {
        // The job woke a minute before the computer slept; it wakes again a minute after the
        // resume, which has not happened yet.
        let wake = NOW - 3 * 3600;
        let facts = Facts {
            wake: Some(wake),
            last_check: Some(wake - 60),
            ..running()
        };
        let began = wake + 60;
        assert_eq!(state_of(&facts), State::NotResponding, "no sleep seen");
        assert_eq!(
            decide(&facts, NOW, &slept(began, NOW - 60)).state,
            State::Ok
        );
        assert_eq!(
            decide(&facts, NOW, &slept(began, NOW - STALE_SECS)).state,
            State::Ok
        );
        // The grace is over, and the job still did not wake.
        assert_eq!(
            decide(&facts, NOW, &slept(began, NOW - STALE_SECS - 1)).state,
            State::NotResponding
        );
        // A resume in the future of the clock is no resume.
        assert_eq!(
            decide(&facts, NOW, &slept(began, NOW + 10)).state,
            State::NotResponding
        );
    }

    #[test]
    fn a_sleep_does_not_excuse_a_job_that_had_stopped_before_it() {
        // Last wake at 08:00, asleep from 09:00, awake again at 12:00; read at 12:01.
        let facts = Facts {
            wake: Some(NOW - 4 * 3600),
            last_check: Some(NOW - 4 * 3600),
            ..running()
        };
        let memory = slept(NOW - 3 * 3600, NOW - 60);
        assert_eq!(decide(&facts, NOW, &memory).state, State::NotResponding);
        // Just inside the five minutes before the sleep it was still working.
        let late = Facts {
            wake: Some(NOW - 3 * 3600 - STALE_SECS),
            last_check: Some(NOW - 3 * 3600 - 60),
            ..facts
        };
        assert_eq!(decide(&late, NOW, &memory).state, State::Ok);
        let later = Facts {
            wake: Some(NOW - 3 * 3600 - STALE_SECS - 1),
            ..late
        };
        assert_eq!(decide(&later, NOW, &memory).state, State::NotResponding);
    }

    #[test]
    fn a_sleep_does_not_excuse_a_job_that_woke_but_no_longer_checked() {
        let wake = NOW - 3 * 3600;
        let facts = Facts {
            wake: Some(wake),
            // The last check came an hour before the sleep.
            last_check: Some(wake - 3600),
            ..running()
        };
        assert_eq!(
            decide(&facts, NOW, &slept(wake + 60, NOW - 60)).state,
            State::NotResponding
        );
    }

    #[test]
    fn a_wake_after_the_resume_counts_and_the_job_that_stopped_after_it_does_not() {
        let memory = slept(NOW - 3 * 3600, NOW - 200);
        let woke = Facts {
            wake: Some(NOW - 100),
            ..running()
        };
        assert_eq!(decide(&woke, NOW, &memory).state, State::Ok);
        // Woke at the resume, then silent for longer than the grace: it is the job.
        let silent = Facts {
            wake: Some(NOW - 200),
            ..running()
        };
        let later = NOW + 4 * 60;
        assert_eq!(decide(&silent, later, &memory).state, State::NotResponding);
    }

    #[test]
    fn a_clock_that_ran_back_is_tolerated_a_little_and_an_old_wake_never_turns_green() {
        let ahead = |secs: i64| Facts {
            wake: Some(NOW + secs),
            ..running()
        };
        assert_eq!(state_of(&ahead(30)), State::Ok);
        assert_eq!(state_of(&ahead(CLOCK_SKEW_SECS)), State::Ok);
        // The clock ran back an hour: the wake is an hour ahead.
        let wake = NOW + 3600;
        let facts = ahead(3600);
        let mut memory = Memory::default();
        memory.observe(NOW, facts.wake);
        assert_eq!(decide(&facts, NOW, &memory).state, State::NotResponding);
        // The clock catches up: the same old wake is still refused, whatever its age now.
        for later in [wake - 30, wake, wake + 120, wake + STALE_SECS] {
            memory.observe(later, facts.wake);
            assert_eq!(
                decide(&facts, later, &memory).state,
                State::NotResponding,
                "{}",
                later - wake
            );
        }
        // A job that works writes a new time.
        let written = Facts {
            wake: Some(wake + 120),
            last_check: Some(wake + 90),
            ..running()
        };
        assert_eq!(decide(&written, wake + 130, &memory).state, State::Ok);
        // The extremes do not overflow.
        for (wake, now) in [(i64::MIN, i64::MAX), (i64::MAX, i64::MIN), (0, i64::MAX)] {
            let facts = Facts {
                wake: Some(wake),
                last_check: Some(wake),
                installed_at: Some(wake),
                ..running()
            };
            assert_eq!(decide(&facts, now, &FRESH).state, State::NotResponding);
        }
    }

    #[test]
    fn the_reader_notes_a_sleep_by_the_gap_between_its_reads() {
        let mut memory = Memory::default();
        memory.observe(NOW, None);
        memory.observe(NOW + 30, None);
        memory.observe(NOW + 30 + SLEEP_GAP_SECS, None);
        assert_eq!(memory.slept, None, "a late timer is no sleep");
        memory.observe(NOW + 30 + SLEEP_GAP_SECS + SLEEP_GAP_SECS + 1, None);
        assert_eq!(
            memory.slept,
            Some(Sleep {
                began: NOW + 30 + SLEEP_GAP_SECS,
                ended: NOW + 30 + 2 * SLEEP_GAP_SECS + 1,
            })
        );
        // A clock that ran back is no sleep.
        let mut memory = Memory::default();
        memory.observe(NOW, None);
        memory.observe(NOW - 3600, None);
        assert_eq!(memory.slept, None);
    }

    /// A home that joined and agreed to automatic checks, with the job registered.
    fn working_home(dir: &Path, schedule: Option<&str>) -> Home {
        let home = Home(dir.to_path_buf());
        let key = crate::DeviceKey::load_or_create(dir, true).unwrap();
        let demo = include_str!("../../../examples/manifest.toml");
        let manifest = format!(
            "{}\n{}\n",
            &demo[..demo.find("\n[schedule]").unwrap()],
            schedule.unwrap_or(
                "[schedule]\nmode = \"vpn\"\nvpn_probe = \"127.0.0.1:9\"\ninterval = \"55m\""
            )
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
        write_enrolment(&home, &key, parsed.hash().clone(), None, false);
        std::fs::write(
            home.file("device.json"),
            br#"{"auto_send":true,"setup_answered":true}"#,
        )
        .unwrap();
        std::fs::write(home.file(schedule::APPLIED), b"{}").unwrap();
        home
    }

    fn write_enrolment(
        home: &Home,
        key: &crate::DeviceKey,
        manifest: open_pact_core::ManifestHash,
        last_status: Option<open_pact_core::DeviceStatus>,
        claim_denied: bool,
    ) {
        home.write(
            "enrolment.json",
            &serde_json::to_vec(&crate::Enrolment {
                gateway: "https://gateway.example.org".into(),
                manifest,
                device: open_pact_core::Pseudonym::of(&key.public_key()),
                salt: "fictional-review-fixture".into(),
                log_entries: None,
                last_status,
                claim_denied,
            })
            .unwrap(),
        )
        .unwrap();
    }

    fn signed(home: &Home) -> open_pact_core::ManifestHash {
        home.signed_manifest().unwrap().hash().clone()
    }

    fn wake_at(home: &Home, secs: i64) {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(home.file(schedule::JOB_WAKE))
            .unwrap();
        file.set_modified(UNIX_EPOCH + Duration::from_secs(secs.unsigned_abs()))
            .unwrap();
    }

    fn read(dir: &Path) -> Background {
        background(dir, NOW, &mut Memory::default())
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
        // On the VPN, and no check since the install, which is long before the test clock.
        std::fs::write(home.file("report-state.json"), br#"{"vpn_up":true}"#).unwrap();
        assert_eq!(state_in(dir.path()), State::NotResponding);
        std::fs::write(
            home.file("report-state.json"),
            br#"{"vpn_up":true,"last_check":1799999400}"#,
        )
        .unwrap();
        let answer = read(dir.path());
        assert_eq!(answer.state, State::Ok);
        assert_eq!(answer.last_wake, Some(NOW - 90));
        assert_eq!(answer.last_check, Some(1_799_999_400));
        assert!(
            matches!(answer.next_check, NextCheck::At(at) if at > 1_799_999_400),
            "{answer:?}"
        );
        wake_at(&home, NOW - 20 * 60);
        assert_eq!(state_in(dir.path()), State::NotResponding);
    }

    #[test]
    fn off_the_vpn_the_job_owes_no_check_and_the_menu_says_where_the_next_one_waits() {
        let dir = tempfile::tempdir().unwrap();
        let home = working_home(dir.path(), None);
        wake_at(&home, NOW - 30);
        std::fs::write(
            home.file("report-state.json"),
            br#"{"vpn_up":false,"last_check":1790000000}"#,
        )
        .unwrap();
        let answer = read(dir.path());
        assert_eq!(answer.state, State::Ok);
        assert_eq!(answer.next_check, NextCheck::OnCompanyNetwork);
        assert_eq!(answer.last_check, Some(1_790_000_000));
    }

    #[test]
    fn the_reader_reads_the_verdict_of_the_gateway_and_the_revoke_of_it() {
        let dir = tempfile::tempdir().unwrap();
        let home = working_home(dir.path(), None);
        let key = crate::DeviceKey::load_or_create(dir.path(), true).unwrap();
        let hash = signed(&home);
        wake_at(&home, NOW - 30);
        write_enrolment(&home, &key, hash.clone(), None, true);
        assert_eq!(state_in(dir.path()), State::Blocked);
        // The next accepted claim clears it.
        write_enrolment(&home, &key, hash.clone(), None, false);
        assert_ne!(state_in(dir.path()), State::Blocked);
        // The job is off: its old refusal does not show.
        write_enrolment(&home, &key, hash.clone(), None, true);
        std::fs::write(
            home.file("device.json"),
            br#"{"auto_send":false,"owner_chose_off":true,"setup_answered":true}"#,
        )
        .unwrap();
        assert_eq!(state_in(dir.path()), State::TurnedOff);
        // IT revoked the device: that shows also with the job off.
        let revoked = Some(open_pact_core::DeviceStatus::Revoked);
        write_enrolment(&home, &key, hash.clone(), revoked, false);
        assert_eq!(state_in(dir.path()), State::Blocked);
        let approved = Some(open_pact_core::DeviceStatus::Approved);
        write_enrolment(&home, &key, hash, approved, false);
        assert_eq!(state_in(dir.path()), State::TurnedOff);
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
    fn a_manifest_that_is_damaged_or_not_the_signed_one_never_shows_green() {
        let dir = tempfile::tempdir().unwrap();
        let home = working_home(dir.path(), None);
        wake_at(&home, NOW - 30);
        std::fs::write(
            home.file("report-state.json"),
            br#"{"vpn_up":true,"last_check":1799999400}"#,
        )
        .unwrap();
        assert_eq!(state_in(dir.path()), State::Ok);
        let good = std::fs::read(home.file("manifest.toml")).unwrap();
        // A damaged copy.
        std::fs::write(home.file("manifest.toml"), b"not a manifest").unwrap();
        assert_eq!(state_in(dir.path()), State::NotResponding);
        // A manifest that is not the one enrolment.json signed (an accept stopped part way).
        let other = String::from_utf8(good.clone())
            .unwrap()
            .replace("unknown_grace = \"7d\"", "unknown_grace = \"6d\"");
        std::fs::write(home.file("manifest.toml"), other).unwrap();
        assert_eq!(state_in(dir.path()), State::NotResponding);
        std::fs::write(home.file("manifest.toml"), &good).unwrap();
        assert_eq!(state_in(dir.path()), State::Ok);
        // New signed rules without a schedule: the job does nothing under them.
        let dir = tempfile::tempdir().unwrap();
        let home = working_home(dir.path(), Some(""));
        wake_at(&home, NOW - 30);
        assert_eq!(state_in(dir.path()), State::NotResponding);
    }

    #[test]
    fn a_wake_file_that_is_not_the_clients_is_no_wake() {
        let dir = tempfile::tempdir().unwrap();
        let home = working_home(dir.path(), None);
        std::fs::write(
            home.file("report-state.json"),
            br#"{"vpn_up":true,"last_check":1799999400}"#,
        )
        .unwrap();
        // A file of the owner with this name holds data.
        std::fs::write(home.file(schedule::JOB_WAKE), b"my notes\n").unwrap();
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(home.file(schedule::JOB_WAKE))
            .unwrap();
        file.set_modified(UNIX_EPOCH + Duration::from_secs(NOW as u64 - 10))
            .unwrap();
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
        std::fs::write(
            home.file("report-state.json"),
            br#"{"vpn_up":true,"last_check":1799999400}"#,
        )
        .unwrap();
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
