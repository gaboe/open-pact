//! Check now on a device whose SYSTEM job is the one thing that measures and sends.
//!
//! The app does not check and does not send there. It asks the job to run, and waits a bounded time
//! for the job to write a newer last check into its state folder. A second measuring source (a check
//! of a standard user that cannot read the admin-only values) would send `unknown` and flip
//! `work_account`, so this call has none.

use std::time::{Duration, Instant};

use anyhow::Result;

use crate::home::Home;

/// How the request ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemCheck {
    /// The job wrote a newer last check before the wait ended.
    pub finished: bool,
    /// The last check of the job, as an RFC 3339 time, when its state could be read.
    pub last_check: Option<String>,
}

/// How often the state of the job is read while the call waits.
const POLL: Duration = Duration::from_secs(2);

pub(crate) async fn run(home: &Home, wait: Duration) -> Result<SystemCheck> {
    run_with(
        || crate::schedule::request_system_run(home),
        || crate::schedule::read_system_job_last_check(home),
        wait,
        POLL,
    )
    .await
}

/// The call with the request and the reading of the state given, so a test starts no task.
async fn run_with(
    request: impl FnOnce() -> Result<()>,
    mut read: impl FnMut() -> Option<i64>,
    wait: Duration,
    poll: Duration,
) -> Result<SystemCheck> {
    let before = read();
    request()?;
    let deadline = Instant::now() + wait;
    loop {
        tokio::time::sleep(poll).await;
        let now = read();
        // Only a later time shows a check that the request caused: a clock set back is no news.
        if now.is_some() && now > before {
            return Ok(done(true, now));
        }
        if Instant::now() >= deadline {
            return Ok(done(false, now.or(before)));
        }
    }
}

fn done(finished: bool, last_check: Option<i64>) -> SystemCheck {
    SystemCheck {
        finished,
        last_check: last_check
            .and_then(|time| time::OffsetDateTime::from_unix_timestamp(time).ok())
            .map(open_pact_core::timestamp::rfc3339_secs),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[tokio::test]
    async fn the_call_requests_one_run_and_ends_when_the_last_check_changes() {
        let requested = Cell::new(0);
        let reads = Cell::new(0);
        let result = run_with(
            || {
                requested.set(requested.get() + 1);
                Ok(())
            },
            || {
                reads.set(reads.get() + 1);
                // The first read is the time before the request, the third shows a newer check.
                Some(if reads.get() < 3 {
                    1_800_000_000
                } else {
                    1_800_000_090
                })
            },
            Duration::from_secs(5),
            Duration::from_millis(1),
        )
        .await
        .unwrap();
        assert_eq!(requested.get(), 1);
        assert!(result.finished);
        assert_eq!(result.last_check.as_deref(), Some("2027-01-15T08:01:30Z"));
    }

    #[tokio::test]
    async fn a_job_that_does_not_answer_ends_the_wait_with_its_old_check() {
        let result = run_with(
            || Ok(()),
            || Some(1_800_000_000),
            Duration::from_millis(30),
            Duration::from_millis(1),
        )
        .await
        .unwrap();
        assert!(!result.finished);
        assert_eq!(result.last_check.as_deref(), Some("2027-01-15T08:00:00Z"));
        // A state that cannot be read shows no time at all.
        let unread = run_with(
            || Ok(()),
            || None,
            Duration::from_millis(30),
            Duration::from_millis(1),
        )
        .await
        .unwrap();
        assert_eq!(
            unread,
            SystemCheck {
                finished: false,
                last_check: None
            }
        );
    }

    #[tokio::test]
    async fn an_older_time_than_before_the_request_is_no_finished_check() {
        let reads = Cell::new(0);
        let result = run_with(
            || Ok(()),
            || {
                reads.set(reads.get() + 1);
                // The clock was set back: the second reading is older than the first.
                Some(if reads.get() == 1 {
                    1_800_000_000
                } else {
                    1_799_999_999
                })
            },
            Duration::from_millis(30),
            Duration::from_millis(1),
        )
        .await
        .unwrap();
        assert!(!result.finished);
    }

    #[tokio::test]
    async fn a_request_that_fails_is_an_error_and_waits_for_nothing() {
        let error = run_with(
            || anyhow::bail!("access is denied"),
            || None,
            Duration::from_secs(60),
            Duration::from_secs(60),
        )
        .await
        .unwrap_err();
        assert!(format!("{error:#}").contains("access is denied"));
    }
}
