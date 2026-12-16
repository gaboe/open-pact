//! Check now on a device whose SYSTEM job is the one thing that measures and sends.
//!
//! The app does not check and does not send there. It asks the job to run, and waits a bounded time
//! for a run that started after the request to write its last check into its state folder. A second measuring source (a check
//! of a standard user that cannot read the admin-only values) would send `unknown` and flip
//! `work_account`, so this call has none.

use std::time::{Duration, Instant};

use anyhow::Result;

use crate::home::Home;

/// How the request ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemCheck {
    /// A run of the job that started after the request wrote its last check before the wait ended.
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
///
/// `request` returns the Unix second of the request. The job stores the second at which it woke, so
/// only a stored time later than that second shows a run that started after the request. A result
/// that is older, or from the same second, may be a run that began before the fix: it does not end
/// the wait. The task of the job ignores a start while a run is active, so the first stored result
/// that is not newer than the request (the older run is done) makes the call ask once more.
async fn run_with(
    mut request: impl FnMut() -> Result<i64>,
    mut read: impl FnMut() -> Option<i64>,
    wait: Duration,
    poll: Duration,
) -> Result<SystemCheck> {
    let before = read();
    let requested_at = request()?;
    let mut asked_again = false;
    let deadline = Instant::now() + wait;
    loop {
        tokio::time::sleep(poll).await;
        let now = read();
        if now.is_some_and(|time| time > requested_at) {
            return Ok(done(true, now));
        }
        if now.is_some() && now != before && !asked_again {
            request()?;
            asked_again = true;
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

    const SHORT: Duration = Duration::from_millis(1);

    /// A request at 1_800_000_120 and the reads given, one per poll, the last one repeated.
    async fn wait_for(
        reads: &[Option<i64>],
        wait: Duration,
        requests: &Cell<u32>,
    ) -> Result<SystemCheck> {
        let at = Cell::new(0);
        run_with(
            || {
                requests.set(requests.get() + 1);
                Ok(1_800_000_120)
            },
            || {
                let index = at.get();
                at.set(index + 1);
                reads.get(index).or(reads.last()).copied().flatten()
            },
            wait,
            SHORT,
        )
        .await
    }

    #[tokio::test]
    async fn a_run_that_started_after_the_request_ends_the_wait() {
        let requests = Cell::new(0);
        let result = wait_for(
            &[
                Some(1_800_000_100),
                Some(1_800_000_100),
                Some(1_800_000_121),
            ],
            Duration::from_secs(5),
            &requests,
        )
        .await
        .unwrap();
        assert_eq!(requests.get(), 1);
        assert!(result.finished);
        assert_eq!(result.last_check.as_deref(), Some("2027-01-15T08:02:01Z"));
    }

    #[tokio::test]
    async fn a_result_of_a_run_that_began_before_the_request_does_not_end_the_wait() {
        // Last check 100, request at 120, an older run stores 110: newer than before, older than the
        // request. The wait goes on, asks once more, and ends with 121 from a run that began after.
        let requests = Cell::new(0);
        let result = wait_for(
            &[
                Some(1_800_000_100),
                Some(1_800_000_110),
                Some(1_800_000_110),
                Some(1_800_000_121),
            ],
            Duration::from_secs(5),
            &requests,
        )
        .await
        .unwrap();
        assert_eq!(requests.get(), 2, "the dropped request is made again once");
        assert!(result.finished);
        assert_eq!(result.last_check.as_deref(), Some("2027-01-15T08:02:01Z"));
    }

    #[tokio::test]
    async fn an_older_result_alone_is_a_late_job_and_asks_only_once_more() {
        let requests = Cell::new(0);
        let result = wait_for(
            &[Some(1_800_000_100), Some(1_800_000_110)],
            Duration::from_millis(30),
            &requests,
        )
        .await
        .unwrap();
        assert!(!result.finished);
        assert_eq!(requests.get(), 2);
        assert_eq!(result.last_check.as_deref(), Some("2027-01-15T08:01:50Z"));
    }

    #[tokio::test]
    async fn a_result_of_the_second_of_the_request_is_not_proof() {
        let requests = Cell::new(0);
        let result = wait_for(
            &[Some(1_800_000_100), Some(1_800_000_120)],
            Duration::from_millis(30),
            &requests,
        )
        .await
        .unwrap();
        assert!(!result.finished);
    }

    #[tokio::test]
    async fn a_job_that_does_not_answer_ends_the_wait_with_its_old_check() {
        let requests = Cell::new(0);
        let result = wait_for(&[Some(1_800_000_000)], Duration::from_millis(30), &requests)
            .await
            .unwrap();
        assert!(!result.finished);
        assert_eq!(requests.get(), 1, "no result is no reason to ask again");
        assert_eq!(result.last_check.as_deref(), Some("2027-01-15T08:00:00Z"));
        // A state that cannot be read shows no time at all.
        let unread = wait_for(&[None], Duration::from_millis(30), &Cell::new(0))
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
        // The clock was set back: the second reading is older than the first.
        let requests = Cell::new(0);
        let result = wait_for(
            &[Some(1_800_000_000), Some(1_799_999_999)],
            Duration::from_millis(30),
            &requests,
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
