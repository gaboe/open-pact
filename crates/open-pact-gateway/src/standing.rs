//! The standing of a device, as `claims list`, `claims show` and `devices list --json` print it. The command derives it
//! when it runs, from the device's last claim decision and the clock. No job writes it, and the
//! gateway revokes no certificate.

use open_pact_core::{Manifest, Place};
use serde::Serialize;
use sqlx::PgPool;
use time::{Duration, OffsetDateTime};

/// The standing of a device. Its requirement words, in the order of the variants: compliant
/// (vyhovujúce), in grace (beží lehota), non-compliant (nevyhovujúce), inactive (neaktívne).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Standing {
    /// The last claim was accepted with no failing control.
    Compliant,
    /// The last claim was accepted, and at least one control fails inside its grace.
    InGrace,
    /// The last claim was denied.
    NonCompliant,
    /// No claim within the inactive threshold, or no claim at all. The last verdict is stale, so
    /// it does not count: the detail still shows the last result.
    Inactive,
}

/// The last claim decision of a device: the newest one over its enrolments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastDecision {
    pub at: OffsetDateTime,
    pub denied: bool,
    /// The claim was accepted with warnings: a failing control inside its grace.
    pub warned: bool,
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

/// The inactive threshold of a device: no claim for longer than this is inactive. `configured`, the
/// `INACTIVE_AFTER` value, wins when set. Otherwise it is twice the any-network interval of the
/// manifest, or else twice the VPN interval. None without a schedule, so no inactivity is judged.
pub fn inactive_after(
    manifest: Option<&Manifest>,
    configured: Option<Duration>,
) -> Option<Duration> {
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

/// The standing at `now`. No claim is inactive. A last claim older than `inactive_after` is
/// inactive, whatever its verdict. Otherwise a denial is non-compliant, an accepted claim with
/// warnings is in grace, and an accepted clean claim is compliant. Without a threshold, no
/// inactivity is judged. The certificate end does not take part.
pub fn standing(
    last: Option<&LastDecision>,
    inactive_after: Option<Duration>,
    now: OffsetDateTime,
) -> Standing {
    let Some(last) = last else {
        return Standing::Inactive;
    };
    if inactive_after.is_some_and(|after| now - last.at > after) {
        return Standing::Inactive;
    }
    if last.denied {
        return Standing::NonCompliant;
    }
    if last.warned {
        return Standing::InGrace;
    }
    Standing::Compliant
}

/// The newest decision of the device over its enrolments, or None when it never claimed.
pub async fn last_decision(db: &PgPool, device: &str) -> anyhow::Result<Option<LastDecision>> {
    type Row = (OffsetDateTime, String, String, OffsetDateTime);
    let row: Option<Row> = sqlx::query_as(
        "SELECT last_claim_at, last_result, manifest_hash, enrolled_at FROM devices \
         WHERE pseudonym = $1 AND last_claim_at IS NOT NULL \
         ORDER BY last_claim_at DESC, enrolled_at DESC, manifest_hash LIMIT 1",
    )
    .bind(device)
    .fetch_optional(db)
    .await?;
    Ok(row.map(|(at, result, manifest, enrolled_at)| LastDecision {
        at,
        denied: result == "denied",
        warned: result == "accepted_with_warnings",
        manifest,
        enrolled_at,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str) -> OffsetDateTime {
        open_pact_core::timestamp::parse_rfc3339(text).unwrap()
    }

    /// The last decision of a device, with the stored result that it has.
    fn decision(result: &str) -> LastDecision {
        LastDecision {
            at: at("2026-11-17T09:00:00Z"),
            denied: result == "denied",
            warned: result == "accepted_with_warnings",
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
        let mut older = decision("denied");
        older.enrolled_at = at("2026-11-01T00:00:00Z");
        older.manifest = "sha256:bb".into();
        let mut newer = decision("accepted");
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
    fn a_device_without_a_decision_is_inactive() {
        let now = at("2026-11-17T09:05:00Z");
        assert_eq!(standing(None, None, now), Standing::Inactive);
        assert_eq!(
            standing(None, Some(Duration::hours(25)), now),
            Standing::Inactive
        );
    }

    #[test]
    fn a_denial_is_non_compliant() {
        let now = at("2026-11-17T09:05:00Z");
        assert_eq!(
            standing(Some(&decision("denied")), None, now),
            Standing::NonCompliant
        );
    }

    #[test]
    fn an_accepted_claim_with_warnings_is_in_grace() {
        let now = at("2026-11-17T09:05:00Z");
        assert_eq!(
            standing(Some(&decision("accepted_with_warnings")), None, now),
            Standing::InGrace
        );
    }

    #[test]
    fn an_accepted_clean_claim_is_compliant_whatever_its_age_without_a_threshold() {
        let last = decision("accepted");
        assert_eq!(
            standing(Some(&last), None, at("2026-11-17T09:05:00Z")),
            Standing::Compliant
        );
        assert_eq!(
            standing(Some(&last), None, at("2027-01-01T00:00:00Z")),
            Standing::Compliant,
            "no threshold, so no inactivity"
        );
    }

    #[test]
    fn inactive_wins_over_every_verdict() {
        let threshold = Some(Duration::minutes(110));
        let stale = at("2026-11-17T10:50:01Z");
        for result in ["denied", "accepted_with_warnings", "accepted"] {
            assert_eq!(
                standing(Some(&decision(result)), threshold, stale),
                Standing::Inactive,
                "{result}"
            );
        }
    }

    #[test]
    fn exactly_the_threshold_is_still_in_time() {
        let threshold = Some(Duration::minutes(110));
        let at_the_limit = at("2026-11-17T10:50:00Z");
        assert_eq!(
            standing(Some(&decision("accepted")), threshold, at_the_limit),
            Standing::Compliant
        );
        assert_eq!(
            standing(Some(&decision("denied")), threshold, at_the_limit),
            Standing::NonCompliant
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
        let threshold = inactive_after(Some(&both_intervals()), None);
        assert_eq!(threshold, Some(Duration::hours(48)));
        let last = decision("accepted");
        let inside = at("2026-11-19T08:01:00Z");
        assert_eq!(
            standing(Some(&last), threshold, inside),
            Standing::Compliant
        );
        let exactly_48h = at("2026-11-19T09:00:00Z");
        assert_eq!(
            standing(Some(&last), threshold, exactly_48h),
            Standing::Compliant
        );
        let inactive = at("2026-11-19T09:00:01Z");
        assert_eq!(
            standing(Some(&last), threshold, inactive),
            Standing::Inactive
        );
    }

    #[test]
    fn a_vpn_only_schedule_keeps_twice_the_vpn_interval() {
        assert_eq!(
            inactive_after(Some(&demo()), None),
            Some(Duration::minutes(110))
        );
        assert_eq!(inactive_after(None, None), None);
    }

    #[test]
    fn inactive_after_overrides_both_intervals() {
        let override_ = Some(Duration::hours(25));
        assert_eq!(
            inactive_after(Some(&both_intervals()), override_),
            Some(Duration::hours(25))
        );
        assert_eq!(
            inactive_after(Some(&demo()), override_),
            Some(Duration::hours(25))
        );
    }

    #[test]
    fn inactive_after_judges_inactivity_without_a_schedule() {
        let last = decision("accepted");
        let threshold = inactive_after(None, Some(Duration::hours(25)));
        let exactly_25h = at("2026-11-18T10:00:00Z");
        assert_eq!(
            standing(Some(&last), threshold, exactly_25h),
            Standing::Compliant
        );
        let past = at("2026-11-18T10:00:01Z");
        assert_eq!(standing(Some(&last), threshold, past), Standing::Inactive);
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

    #[test]
    fn the_four_values_are_the_only_standing_strings() {
        let values: Vec<String> = [
            Standing::Compliant,
            Standing::InGrace,
            Standing::NonCompliant,
            Standing::Inactive,
        ]
        .into_iter()
        .map(|standing| serde_json::to_value(standing).unwrap().to_string())
        .collect();
        assert_eq!(
            values,
            [
                "\"compliant\"",
                "\"in_grace\"",
                "\"non_compliant\"",
                "\"inactive\""
            ]
        );
    }
}
