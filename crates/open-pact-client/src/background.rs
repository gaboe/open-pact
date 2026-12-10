//! What the background job is doing, as one answer that every surface shares: the status screen of
//! the app and the icon in the menu bar or the notification area.
//!
//! The answer comes from files only. The reader starts no process, asks no gateway and no OS about
//! the job, so a tray can call it every 30 seconds. The job leaves two traces: the modification time
//! of its empty `job-wake` file (the last wake, written at every wake) and its saved state (the
//! last check, and whether the gateway refused the device at its last verdict).
//!
//! `decide` is the pure part. `background` reads the facts and calls it.

use std::path::Path;

use crate::device_config::DeviceConfig;
use crate::{Home, schedule};

/// How long a wake may be missing before the job counts as not responding: five wakes of the
/// job's minute.
pub const STALE_SECS: i64 = 5 * 60;

/// How far a wake may lie in the future of the clock before it counts for nothing. A wake time
/// that far ahead means the clock ran back (or the file is not the job's), and the next wake of a
/// working job writes the new time within a minute.
pub const CLOCK_SKEW_SECS: i64 = 5 * 60;

/// The state of the background job. The icon colour follows it: green `Ok`, grey `TurnedOff` and
/// `NotSetUp`, amber `NotResponding`, red `Blocked`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Background {
    /// The job is wanted and woke within `STALE_SECS`, or the computer slept meanwhile. Times are
    /// Unix seconds.
    Ok {
        last_wake: i64,
        last_check: Option<i64>,
    },
    /// The job is wanted and set up, but no wake shows: the job does not run, or the file is not
    /// written.
    NotResponding { last_wake: Option<i64> },
    /// The owner chose no automatic checks.
    TurnedOff,
    /// The device is not joined yet, the join is unfinished, the signed manifest is missing, or the
    /// job is wanted and nothing registered it.
    NotSetUp,
    /// The gateway refuses the device: IT revoked it, or the gateway denied the last claim that
    /// carried a verdict (a rule failed past its grace, or the company rules waited for the
    /// owner's consent past their deadline).
    Blocked,
}

/// What `decide` needs, read from the client home.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    /// Joined, the join finished, a signed manifest on disk, and no SYSTEM choice that waits for
    /// its install.
    pub set_up: bool,
    /// The owner wants automatic checks (`device.json`: `auto_send`).
    pub wanted: bool,
    /// An installation record of the job exists.
    pub registered: bool,
    /// The saved device status is revoked.
    pub revoked: bool,
    /// The job's saved state says the gateway refused the device at its last verdict.
    pub refused: bool,
    /// Modification time of the job's `job-wake` file.
    pub wake: Option<i64>,
    /// Start of the job's last wake that checked.
    pub last_check: Option<i64>,
}

/// The state of the background job at `now`. `awake_since` is when the reader last saw its own
/// clock jump (the computer slept and woke): a sleeping computer runs no wakes, so for
/// `STALE_SECS` after it woke, a wake that is older than that but older than the sleep too still
/// counts as current. All times are Unix seconds.
///
/// The order is the order of what the owner must do first: set up, then a blocked device, then the
/// owner's own off, then the job itself.
pub fn decide(facts: &Facts, now: i64, awake_since: i64) -> Background {
    if !facts.set_up {
        return Background::NotSetUp;
    }
    if facts.revoked || (facts.wanted && facts.refused) {
        return Background::Blocked;
    }
    if !facts.wanted {
        return Background::TurnedOff;
    }
    if !facts.registered {
        return Background::NotSetUp;
    }
    let Some(wake) = facts.wake else {
        return Background::NotResponding { last_wake: None };
    };
    let age = now.saturating_sub(wake);
    let current = if age < -CLOCK_SKEW_SECS {
        false
    } else if age <= STALE_SECS {
        true
    } else {
        // The wake is stale. A sleep explains it only when the sleep began after the wake, and only
        // for the first `STALE_SECS` after the computer woke.
        awake_since > wake && awake_since <= now && now.saturating_sub(awake_since) <= STALE_SECS
    };
    if current {
        Background::Ok {
            last_wake: wake,
            last_check: facts.last_check,
        }
    } else {
        Background::NotResponding {
            last_wake: Some(wake),
        }
    }
}

/// The state of the background job of the client home `home`. See `decide`.
pub fn background(home: &Path, now: i64, awake_since: i64) -> Background {
    decide(&read_facts(&Home(home.to_path_buf())), now, awake_since)
}

/// Reads the facts. A file that cannot be read counts as missing: the indicator never fails, and
/// a damaged `device.json` reads as not set up, which is where the owner fixes it.
fn read_facts(home: &Home) -> Facts {
    let Ok(config) = DeviceConfig::load(home) else {
        return Facts::default();
    };
    let Ok(enrolment) = home.enrolment() else {
        return Facts::default();
    };
    let set_up = home.file("manifest.toml").exists()
        && !config.join_is_unfinished()
        && !config.system_job_pending;
    let seen = schedule::read_job_seen(home, config.run_as);
    Facts {
        set_up,
        wanted: config.auto_send,
        registered: home.file(schedule::APPLIED).exists(),
        revoked: enrolment.last_status == Some(open_pact_core::DeviceStatus::Revoked),
        refused: seen.blocked,
        wake: seen.wake,
        last_check: seen.last_check,
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;

    const NOW: i64 = 1_800_000_000;
    /// No sleep seen: the reader's own clock never jumped.
    const NEVER: i64 = 0;

    fn running() -> Facts {
        Facts {
            set_up: true,
            wanted: true,
            registered: true,
            wake: Some(NOW - 60),
            last_check: Some(NOW - 600),
            ..Facts::default()
        }
    }

    #[test]
    fn a_job_that_woke_within_five_minutes_works() {
        assert_eq!(
            decide(&running(), NOW, NEVER),
            Background::Ok {
                last_wake: NOW - 60,
                last_check: Some(NOW - 600)
            }
        );
        let wake = |age: i64| Facts {
            wake: Some(NOW - age),
            ..running()
        };
        assert!(matches!(
            decide(&wake(0), NOW, NEVER),
            Background::Ok { .. }
        ));
        assert!(matches!(
            decide(&wake(STALE_SECS), NOW, NEVER),
            Background::Ok { .. }
        ));
        assert_eq!(
            decide(&wake(STALE_SECS + 1), NOW, NEVER),
            Background::NotResponding {
                last_wake: Some(NOW - STALE_SECS - 1)
            }
        );
    }

    #[test]
    fn a_job_with_no_check_yet_still_works() {
        let facts = Facts {
            last_check: None,
            ..running()
        };
        assert_eq!(
            decide(&facts, NOW, NEVER),
            Background::Ok {
                last_wake: NOW - 60,
                last_check: None
            }
        );
    }

    #[test]
    fn a_wanted_job_without_a_wake_file_is_not_responding() {
        let facts = Facts {
            wake: None,
            ..running()
        };
        assert_eq!(
            decide(&facts, NOW, NEVER),
            Background::NotResponding { last_wake: None }
        );
        // A sleep explains no wake that never was.
        assert_eq!(
            decide(&facts, NOW, NOW - 30),
            Background::NotResponding { last_wake: None }
        );
    }

    #[test]
    fn the_owners_off_reads_as_turned_off_whatever_the_job_left() {
        let facts = Facts {
            wanted: false,
            ..running()
        };
        assert_eq!(decide(&facts, NOW, NEVER), Background::TurnedOff);
        let leftover = Facts {
            registered: false,
            wake: None,
            ..facts
        };
        assert_eq!(decide(&leftover, NOW, NEVER), Background::TurnedOff);
        // A refusal that the job saved before the owner turned it off is old news.
        let refused = Facts {
            refused: true,
            ..facts
        };
        assert_eq!(decide(&refused, NOW, NEVER), Background::TurnedOff);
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
        ] {
            assert_eq!(
                decide(&facts, NOW, NEVER),
                Background::NotSetUp,
                "{facts:?}"
            );
        }
        // Not set up outranks even a revoked mark: no join, nothing to block.
        let facts = Facts {
            set_up: false,
            revoked: true,
            ..running()
        };
        assert_eq!(decide(&facts, NOW, NEVER), Background::NotSetUp);
    }

    #[test]
    fn a_refused_device_is_blocked_even_when_the_job_is_late() {
        let refused = Facts {
            refused: true,
            ..running()
        };
        assert_eq!(decide(&refused, NOW, NEVER), Background::Blocked);
        let late = Facts {
            wake: Some(NOW - 3600),
            ..refused
        };
        assert_eq!(decide(&late, NOW, NEVER), Background::Blocked);
        let revoked = Facts {
            revoked: true,
            ..running()
        };
        assert_eq!(decide(&revoked, NOW, NEVER), Background::Blocked);
        // IT's revoke holds also when the owner turned the checks off.
        let off = Facts {
            wanted: false,
            revoked: true,
            ..running()
        };
        assert_eq!(decide(&off, NOW, NEVER), Background::Blocked);
    }

    #[test]
    fn the_first_five_minutes_after_a_sleep_do_not_blame_the_job() {
        let slept = Facts {
            wake: Some(NOW - 3 * 3600),
            ..running()
        };
        // Awake again for one minute: the job has not had its wake yet.
        assert_eq!(
            decide(&slept, NOW, NOW - 60),
            Background::Ok {
                last_wake: NOW - 3 * 3600,
                last_check: Some(NOW - 600)
            }
        );
        assert!(matches!(
            decide(&slept, NOW, NOW - STALE_SECS),
            Background::Ok { .. }
        ));
        // The grace is over, and the job still did not wake.
        assert_eq!(
            decide(&slept, NOW, NOW - STALE_SECS - 1),
            Background::NotResponding {
                last_wake: Some(NOW - 3 * 3600)
            }
        );
    }

    #[test]
    fn a_stale_wake_after_the_resume_is_not_a_sleep() {
        // The job woke at NOW - 20 min, the sleep began after it ended: the wake that followed the
        // resume is missing for more than five minutes.
        let facts = Facts {
            wake: Some(NOW - 1200),
            ..running()
        };
        assert!(matches!(
            decide(&facts, NOW, NOW - 1500),
            Background::NotResponding { .. }
        ));
        // A resume time in the future of the clock is no resume.
        assert!(matches!(
            decide(&facts, NOW, NOW + 10),
            Background::NotResponding { .. }
        ));
    }

    #[test]
    fn a_clock_that_ran_back_is_tolerated_a_little_and_not_for_long() {
        let ahead = |secs: i64| Facts {
            wake: Some(NOW + secs),
            ..running()
        };
        assert!(matches!(
            decide(&ahead(30), NOW, NEVER),
            Background::Ok { .. }
        ));
        assert!(matches!(
            decide(&ahead(CLOCK_SKEW_SECS), NOW, NEVER),
            Background::Ok { .. }
        ));
        // The next wake of a working job writes the new time. A time this far ahead says the job
        // did not write it, so a dead job does not hide until the clock catches up.
        assert_eq!(
            decide(&ahead(CLOCK_SKEW_SECS + 1), NOW, NEVER),
            Background::NotResponding {
                last_wake: Some(NOW + CLOCK_SKEW_SECS + 1)
            }
        );
        // The extremes do not overflow.
        let extreme = Facts {
            wake: Some(i64::MIN),
            ..running()
        };
        assert!(matches!(
            decide(&extreme, i64::MAX, NEVER),
            Background::NotResponding { .. }
        ));
        let extreme = Facts {
            wake: Some(i64::MAX),
            ..running()
        };
        assert!(matches!(
            decide(&extreme, i64::MIN, NEVER),
            Background::NotResponding { .. }
        ));
    }

    /// A home that joined and agreed to automatic checks, with the job registered.
    fn working_home(dir: &Path) -> Home {
        let home = Home(dir.to_path_buf());
        let key = crate::DeviceKey::load_or_create(dir, true).unwrap();
        home.write("manifest.toml", b"fictional manifest").unwrap();
        write_enrolment(&home, &key, None);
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
        last_status: Option<open_pact_core::DeviceStatus>,
    ) {
        home.write(
            "enrolment.json",
            &serde_json::to_vec(&crate::Enrolment {
                gateway: "https://gateway.example.org".into(),
                manifest: open_pact_core::ManifestHash::of(b"fictional manifest"),
                device: open_pact_core::Pseudonym::of(&key.public_key()),
                salt: "fictional-review-fixture".into(),
                log_entries: None,
                last_status,
            })
            .unwrap(),
        )
        .unwrap();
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

    #[test]
    fn an_empty_home_is_not_set_up() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(background(dir.path(), NOW, NEVER), Background::NotSetUp);
        assert_eq!(
            background(&dir.path().join("missing"), NOW, NEVER),
            Background::NotSetUp
        );
    }

    #[test]
    fn the_reader_follows_the_files_of_a_working_job() {
        let dir = tempfile::tempdir().unwrap();
        let home = working_home(dir.path());
        assert_eq!(
            background(dir.path(), NOW, NEVER),
            Background::NotResponding { last_wake: None },
            "no wake file yet"
        );
        wake_at(&home, NOW - 90);
        std::fs::write(
            home.file("report-state.json"),
            br#"{"last_check":1799999000}"#,
        )
        .unwrap();
        assert_eq!(
            background(dir.path(), NOW, NEVER),
            Background::Ok {
                last_wake: NOW - 90,
                last_check: Some(1_799_999_000)
            }
        );
        wake_at(&home, NOW - 20 * 60);
        assert_eq!(
            background(dir.path(), NOW, NEVER),
            Background::NotResponding {
                last_wake: Some(NOW - 20 * 60)
            }
        );
    }

    #[test]
    fn the_reader_reads_the_refusal_of_the_job_and_the_revoke_of_it() {
        let dir = tempfile::tempdir().unwrap();
        let home = working_home(dir.path());
        wake_at(&home, NOW - 30);
        std::fs::write(home.file("report-state.json"), br#"{"blocked":true}"#).unwrap();
        assert_eq!(background(dir.path(), NOW, NEVER), Background::Blocked);
        // The job is off: its old refusal does not show.
        std::fs::write(
            home.file("device.json"),
            br#"{"auto_send":false,"setup_answered":true}"#,
        )
        .unwrap();
        assert_eq!(background(dir.path(), NOW, NEVER), Background::TurnedOff);
        // IT revoked the device: that shows also with the job off.
        let key = crate::DeviceKey::load_or_create(dir.path(), true).unwrap();
        write_enrolment(&home, &key, Some(open_pact_core::DeviceStatus::Revoked));
        assert_eq!(background(dir.path(), NOW, NEVER), Background::Blocked);
        write_enrolment(&home, &key, Some(open_pact_core::DeviceStatus::Approved));
        assert_eq!(background(dir.path(), NOW, NEVER), Background::TurnedOff);
    }

    #[test]
    fn the_reader_tells_off_from_not_set_up() {
        let dir = tempfile::tempdir().unwrap();
        let home = working_home(dir.path());
        wake_at(&home, NOW - 30);
        // The owner has to finish a SYSTEM install first.
        std::fs::write(
            home.file("device.json"),
            br#"{"auto_send":false,"system_job_pending":true,"setup_answered":true}"#,
        )
        .unwrap();
        assert_eq!(background(dir.path(), NOW, NEVER), Background::NotSetUp);
        // The join did not finish step 5.
        std::fs::write(
            home.file("device.json"),
            br#"{"auto_send":true,"join_unfinished":true}"#,
        )
        .unwrap();
        assert_eq!(background(dir.path(), NOW, NEVER), Background::NotSetUp);
        // Checks wanted and nothing registered the job.
        std::fs::write(
            home.file("device.json"),
            br#"{"auto_send":true,"setup_answered":true}"#,
        )
        .unwrap();
        std::fs::remove_file(home.file(schedule::APPLIED)).unwrap();
        assert_eq!(background(dir.path(), NOW, NEVER), Background::NotSetUp);
        // No signed manifest.
        std::fs::write(home.file(schedule::APPLIED), b"{}").unwrap();
        std::fs::remove_file(home.file("manifest.toml")).unwrap();
        assert_eq!(background(dir.path(), NOW, NEVER), Background::NotSetUp);
        // A damaged device.json says nothing the reader may trust.
        std::fs::write(home.file("manifest.toml"), b"fictional manifest").unwrap();
        std::fs::write(home.file("device.json"), b"not json").unwrap();
        assert_eq!(background(dir.path(), NOW, NEVER), Background::NotSetUp);
    }

    #[test]
    fn reading_changes_no_file() {
        let dir = tempfile::tempdir().unwrap();
        let home = working_home(dir.path());
        wake_at(&home, NOW - 30);
        let names = || {
            let mut names: Vec<_> = std::fs::read_dir(dir.path())
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            names.sort();
            names
        };
        let before = names();
        background(dir.path(), NOW, NEVER);
        assert_eq!(names(), before);
    }
}
