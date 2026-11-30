//! The standing of a device, as `claims list` and `claims show` print it. The command derives it
//! when it runs, from the device's last claim decision and the clock. No job writes it, and the
//! gateway revokes no certificate.

use open_pact_core::{Manifest, Place};
use serde::Serialize;
use sqlx::PgPool;
use time::{Duration, OffsetDateTime};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Standing {
    /// The last claim was accepted, and its certificate has not ended.
    Current,
    /// The certificate ended, and no newer claim renewed it.
    Lapsed,
    /// The last claim was accepted before the gateway kept the end of its certificate, so the
    /// gateway cannot tell whether it still runs. The next claim ends the doubt.
    Unknown,
    /// The last claim was denied.
    Denied,
    /// No claim within the silent threshold, or no claim at all.
    Silent,
}

/// The last claim decision of a device: the newest one over its enrolments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastDecision {
    pub at: OffsetDateTime,
    pub denied: bool,
    /// The end of the certificate that claim got. None for a denial and for a claim without one.
    pub access_until: Option<OffsetDateTime>,
    /// The manifest the claim was made under.
    pub manifest: String,
    /// When the enrolment that holds this decision was made.
    pub enrolled_at: OffsetDateTime,
}

impl LastDecision {
    /// The order that picks the newest decision over the enrolments of one device: the later
    /// claim, then the later enrolment, then the smaller manifest hash. The SQL of
    /// `last_decision` sorts the same way, so `claims` and `devices` pick the same enrolment.
    pub fn is_newer_than(&self, other: &LastDecision) -> bool {
        (self.at, self.enrolled_at, std::cmp::Reverse(&self.manifest))
            > (
                other.at,
                other.enrolled_at,
                std::cmp::Reverse(&other.manifest),
            )
    }
}

/// The silent threshold of a device: no claim for longer than this is silent. `configured`, the
/// `INACTIVE_AFTER` value, wins when set. Otherwise it is twice the any-network interval of the
/// manifest, or else twice the VPN interval. None without a schedule, so no silence is judged.
pub fn silent_after(manifest: Option<&Manifest>, configured: Option<Duration>) -> Option<Duration> {
    if configured.is_some() {
        return configured;
    }
    let schedule = manifest?.body().schedule.as_ref()?;
    let interval = schedule
        .always_interval()
        .or_else(|| schedule.period(Place::Vpn))?;
    Some(Duration::seconds(2 * interval.as_secs()))
}

/// Reads `INACTIVE_AFTER`: whole minutes or hours, such as "25h" or "90m". Unset means no
/// override. Empty or any other text is an error.
pub fn parse_inactive_after(text: Option<&str>) -> anyhow::Result<Option<Duration>> {
    match text {
        None => Ok(None),
        Some(text) => match open_pact_core::whole_minutes(text) {
            Some(minutes) => Ok(Some(Duration::minutes(i64::from(minutes)))),
            None => anyhow::bail!(
                "INACTIVE_AFTER must be whole minutes or hours, such as \"25h\", got {text:?}"
            ),
        },
    }
}

/// The standing at `now`. A denial stands until a newer claim. A certificate that has not ended
/// keeps the device current, and an accepted claim with no recorded end leaves it unknown.
/// Otherwise the device is silent when its last claim is older than `silent_after`, and lapsed
/// when it is not. Without a threshold, no silence is judged.
pub fn standing(
    last: Option<&LastDecision>,
    silent_after: Option<Duration>,
    now: OffsetDateTime,
) -> Standing {
    let Some(last) = last else {
        return Standing::Silent;
    };
    if last.denied {
        return Standing::Denied;
    }
    let Some(until) = last.access_until else {
        return Standing::Unknown;
    };
    if now < until {
        return Standing::Current;
    }
    match silent_after {
        Some(after) if now - last.at > after => Standing::Silent,
        _ => Standing::Lapsed,
    }
}

/// The newest decision of the device over its enrolments, or None when it never claimed.
pub async fn last_decision(db: &PgPool, device: &str) -> anyhow::Result<Option<LastDecision>> {
    type Row = (
        OffsetDateTime,
        String,
        Option<OffsetDateTime>,
        String,
        OffsetDateTime,
    );
    let row: Option<Row> = sqlx::query_as(
        "SELECT last_claim_at, last_result, last_access_until, manifest_hash, enrolled_at FROM devices \
         WHERE pseudonym = $1 AND last_claim_at IS NOT NULL \
         ORDER BY last_claim_at DESC, enrolled_at DESC, manifest_hash LIMIT 1",
    )
    .bind(device)
    .fetch_optional(db)
    .await?;
    Ok(row.map(
        |(at, result, access_until, manifest, enrolled_at)| LastDecision {
            at,
            denied: result == "denied",
            access_until,
            manifest,
            enrolled_at,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str) -> OffsetDateTime {
        open_pact_core::timestamp::parse_rfc3339(text).unwrap()
    }

    fn decision(denied: bool, access_until: Option<&str>) -> LastDecision {
        LastDecision {
            at: at("2026-11-17T09:00:00Z"),
            denied,
            access_until: access_until.map(at),
            manifest: "m".into(),
            enrolled_at: at("2026-11-01T00:00:00Z"),
        }
    }

    /// Run with TEST_DATABASE_URL set, as the other database tests.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn equal_claim_times_read_the_later_enrolment_from_the_database() {
        let db = crate::testdb::fresh().await;
        let device = format!("pseudonym:{}", hex::encode([9u8; 32]));
        let (older, newer) = ("sha256:aa", "sha256:bb");
        crate::testdb::enrolled_device(&db, &device, older).await;
        crate::testdb::enrolled_device(&db, &device, newer).await;
        for (hash, result, enrolled) in [
            (older, "denied", "2026-11-01T00:00:00Z"),
            (newer, "accepted", "2026-11-02T00:00:00Z"),
        ] {
            sqlx::query(
                "UPDATE devices SET enrolled_at = $3::timestamptz, \
                 last_claim_at = '2026-11-17T09:00:00Z', last_result = $4 \
                 WHERE pseudonym = $1 AND manifest_hash = $2",
            )
            .bind(&device)
            .bind(hash)
            .bind(enrolled)
            .bind(result)
            .execute(&db)
            .await
            .unwrap();
        }
        let last = last_decision(&db, &device).await.unwrap().unwrap();
        assert_eq!(last.manifest, newer);
        assert!(!last.denied);
    }

    #[test]
    fn equal_claim_times_pick_the_later_enrolment_then_the_smaller_hash() {
        let mut older = decision(true, None);
        older.enrolled_at = at("2026-11-01T00:00:00Z");
        older.manifest = "sha256:bb".into();
        let mut newer = decision(false, None);
        newer.enrolled_at = at("2026-11-02T00:00:00Z");
        newer.manifest = "sha256:cc".into();
        assert!(newer.is_newer_than(&older));
        assert!(!older.is_newer_than(&newer));
        let mut same_time = newer.clone();
        same_time.manifest = "sha256:aa".into();
        assert!(same_time.is_newer_than(&newer));
        assert!(!newer.is_newer_than(&same_time));
        newer.at = at("2026-11-17T09:00:01Z");
        assert!(newer.is_newer_than(&same_time));
    }

    #[test]
    fn a_device_without_a_decision_is_silent() {
        let now = at("2026-11-17T09:05:00Z");
        assert_eq!(standing(None, None, now), Standing::Silent);
    }

    #[test]
    fn a_denial_stands_even_while_an_older_certificate_would_run() {
        let now = at("2026-11-17T09:05:00Z");
        let last = decision(true, Some("2026-11-17T11:00:00Z"));
        assert_eq!(standing(Some(&last), None, now), Standing::Denied);
    }

    #[test]
    fn a_certificate_that_has_not_ended_is_current() {
        let last = decision(false, Some("2026-11-17T10:00:00Z"));
        let before = at("2026-11-17T09:59:59Z");
        assert_eq!(
            standing(Some(&last), Some(Duration::minutes(110)), before),
            Standing::Current
        );
    }

    #[test]
    fn an_ended_certificate_with_a_recent_claim_is_lapsed() {
        let last = decision(false, Some("2026-11-17T09:30:00Z"));
        let now = at("2026-11-17T10:00:00Z");
        assert_eq!(
            standing(Some(&last), Some(Duration::minutes(110)), now),
            Standing::Lapsed
        );
    }

    #[test]
    fn no_claim_past_the_silent_threshold_is_silent() {
        let last = decision(false, Some("2026-11-17T09:30:00Z"));
        let at_the_limit = at("2026-11-17T10:50:00Z");
        assert_eq!(
            standing(Some(&last), Some(Duration::minutes(110)), at_the_limit),
            Standing::Lapsed,
            "exactly twice the interval is still in time"
        );
        let past = at("2026-11-17T10:50:01Z");
        assert_eq!(
            standing(Some(&last), Some(Duration::minutes(110)), past),
            Standing::Silent
        );
    }

    #[test]
    fn without_a_schedule_no_silence_is_judged() {
        let last = decision(false, Some("2026-11-17T09:00:00Z"));
        let long_after = at("2027-01-01T00:00:00Z");
        assert_eq!(standing(Some(&last), None, long_after), Standing::Lapsed);
    }

    /// A row from before the gateway kept the certificate end holds no end. Its certificate may
    /// still run, so the standing is unknown at any time, never lapsed or silent.
    #[test]
    fn an_accepted_claim_with_no_recorded_end_is_unknown() {
        let last = decision(false, None);
        for now in ["2026-11-17T09:05:00Z", "2026-11-18T09:05:00Z"] {
            for interval in [None, Some(Duration::minutes(110))] {
                assert_eq!(
                    standing(Some(&last), interval, at(now)),
                    Standing::Unknown,
                    "{now} {interval:?}"
                );
            }
        }
        let denied = decision(true, None);
        assert_eq!(
            standing(Some(&denied), None, at("2026-11-17T09:05:00Z")),
            Standing::Denied
        );
    }

    fn demo() -> Manifest {
        Manifest::parse(include_bytes!("../../../examples/manifest.toml")).unwrap()
    }

    /// The example manifest with its own `[schedule]` block replaced.
    fn with_schedule(schedule: &str) -> Manifest {
        let text = include_str!("../../../examples/manifest.toml");
        let start = text.find("[schedule]\n").unwrap();
        let end = text[start + 1..]
            .find("\n[")
            .map_or(text.len(), |at| start + 1 + at + 1);
        let toml = format!("{}{schedule}{}", &text[..start], &text[end..]);
        Manifest::parse(toml.as_bytes()).unwrap()
    }

    fn both_intervals() -> Manifest {
        with_schedule(
            "[schedule.vpn]\nprobe = \"10.0.0.1:443\"\ninterval = \"5m\"\n\
             [schedule.always]\ninterval = \"24h\"\n",
        )
    }

    #[test]
    fn the_threshold_doubles_the_any_network_interval_when_there_is_one() {
        let both = both_intervals();
        assert_eq!(silent_after(Some(&both), None), Some(Duration::hours(48)));
        let last = decision(false, Some("2026-11-17T08:00:00Z"));
        let threshold = silent_after(Some(&both), None);
        let lapsed = at("2026-11-19T08:01:00Z");
        assert_eq!(standing(Some(&last), threshold, lapsed), Standing::Lapsed);
        let exactly_48h = at("2026-11-19T09:00:00Z");
        assert_eq!(
            standing(Some(&last), threshold, exactly_48h),
            Standing::Lapsed
        );
        let silent = at("2026-11-19T09:00:01Z");
        assert_eq!(standing(Some(&last), threshold, silent), Standing::Silent);
    }

    #[test]
    fn a_vpn_only_schedule_keeps_twice_the_vpn_interval() {
        assert_eq!(
            silent_after(Some(&demo()), None),
            Some(Duration::minutes(110))
        );
        assert_eq!(silent_after(None, None), None);
    }

    #[test]
    fn inactive_after_overrides_both_intervals() {
        let override_ = Some(Duration::hours(25));
        assert_eq!(
            silent_after(Some(&both_intervals()), override_),
            Some(Duration::hours(25))
        );
        assert_eq!(
            silent_after(Some(&demo()), override_),
            Some(Duration::hours(25))
        );
    }

    #[test]
    fn inactive_after_judges_silence_without_a_schedule() {
        let last = decision(false, Some("2026-11-17T09:30:00Z"));
        let threshold = silent_after(None, Some(Duration::hours(25)));
        let exactly_25h = at("2026-11-18T10:00:00Z");
        assert_eq!(
            standing(Some(&last), threshold, exactly_25h),
            Standing::Lapsed
        );
        let past = at("2026-11-18T10:00:01Z");
        assert_eq!(standing(Some(&last), threshold, past), Standing::Silent);
    }

    #[test]
    fn inactive_after_reads_whole_minutes_or_hours() {
        assert_eq!(parse_inactive_after(None).unwrap(), None);
        let empty = parse_inactive_after(Some("")).unwrap_err().to_string();
        assert!(empty.contains("INACTIVE_AFTER"), "{empty}");
        assert_eq!(
            parse_inactive_after(Some("25h")).unwrap(),
            Some(Duration::hours(25))
        );
        assert_eq!(
            parse_inactive_after(Some("30m")).unwrap(),
            Some(Duration::minutes(30))
        );
        let error = parse_inactive_after(Some("7d")).unwrap_err().to_string();
        assert!(error.contains("INACTIVE_AFTER"), "{error}");
    }
}
