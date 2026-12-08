use std::collections::BTreeSet;

use open_pact_core::{FirstFailures, GraceEnds, Manifest, NotCollected, Pseudonym, ValueSeen};
use sqlx::PgConnection;
use time::OffsetDateTime;

#[cfg(test)]
pub async fn load(
    conn: &mut PgConnection,
    device: &Pseudonym,
    manifest: &str,
) -> sqlx::Result<FirstFailures> {
    Ok(load_with_causes(conn, device, manifest).await?.0)
}

/// The stored starts, and which of them began because the signed manifest does not collect the
/// control. A row with no cause (written before the column, or by an older pod) is a failure by
/// value.
#[cfg(test)]
pub async fn load_with_causes(
    conn: &mut PgConnection,
    device: &Pseudonym,
    manifest: &str,
) -> sqlx::Result<(FirstFailures, NotCollected)> {
    let (failures, waiting, ..) = load_state(conn, device, manifest).await?;
    Ok((failures, waiting))
}

/// The stored starts, the causes of them, which failures showed a known failing value, and the
/// device's value starts. A value start of a control is the earliest of its known failure and every
/// row with the cause `value` under any registration. The start of a control is the one value the
/// decision uses and `save` writes back: the known failure's start when there is one, else the
/// earliest start the device holds under any registration (a wait for acceptance keeps its own start
/// while the active manifest does not collect the control; once it collects it again, the evaluation
/// takes the value start, so a wait never hides it). The known failure of a device and control (`known_failures`) has one owner, the device: it belongs to
/// no registration, so it is read the same under every one, and a registration that goes takes
/// nothing with it. Per control: a known failure decides, with its stored start as it is, also when
/// this registration waits for the owner's acceptance of the control; a row that never saw a known
/// value keeps its own start and cause.
pub async fn load_state(
    conn: &mut PgConnection,
    device: &Pseudonym,
    manifest: &str,
) -> sqlx::Result<(FirstFailures, NotCollected, ValueSeen, FirstFailures)> {
    let own: Vec<(String, OffsetDateTime, Option<String>)> = sqlx::query_as(
        "SELECT control, first_failed_at, cause FROM control_failures \
         WHERE pseudonym = $1 AND manifest_hash = $2",
    )
    .bind(device.as_str())
    .bind(manifest)
    .fetch_all(&mut *conn)
    .await?;
    let known: Vec<(String, OffsetDateTime)> =
        sqlx::query_as("SELECT control, first_failed_at FROM known_failures WHERE pseudonym = $1")
            .bind(device.as_str())
            .fetch_all(&mut *conn)
            .await?;
    let known: FirstFailures = known.into_iter().collect();
    let earliest: Vec<(String, OffsetDateTime)> = sqlx::query_as(
        "SELECT control, min(first_failed_at) FROM control_failures \
         WHERE pseudonym = $1 AND COALESCE(cause, 'value') = 'value' GROUP BY control",
    )
    .bind(device.as_str())
    .fetch_all(conn)
    .await?;
    let (mut failures, mut waiting, mut seen) =
        (FirstFailures::new(), NotCollected::new(), ValueSeen::new());
    for (control, start, cause) in own {
        if known.contains_key(&control) {
            continue;
        }
        if cause.as_deref() == Some(NOT_COLLECTED) {
            waiting.insert(control.clone());
            failures.insert(control, start);
        }
    }
    let mut value_starts: FirstFailures = earliest.into_iter().collect();
    for (control, start) in known {
        seen.insert(control.clone());
        let earliest = value_starts.entry(control).or_insert(start);
        *earliest = (*earliest).min(start);
    }
    for (control, start) in &value_starts {
        failures.entry(control.clone()).or_insert(*start);
    }
    for control in &seen {
        failures.insert(control.clone(), value_starts[control]);
    }
    Ok((failures, waiting, seen, value_starts))
}

const VALUE: &str = "value";
const NOT_COLLECTED: &str = "not_collected";

/// When access ends if the owner does not consent to `enforced`: the end the next claim of the device
/// would count for the earliest control the signed manifest `consented` does not collect, from the
/// failure starts the device holds under that registration. The same code as the evaluation of a
/// claim decides it, so a change of the enforced grace or a known failing value is counted. None
/// when no such control has a grace that ends.
pub async fn consent_deadline(
    conn: &mut PgConnection,
    device: &Pseudonym,
    consented: &Manifest,
    enforced: &Manifest,
    now: OffsetDateTime,
) -> anyhow::Result<Option<OffsetDateTime>> {
    let (failures, waiting, seen, _) = load_state(conn, device, consented.hash().as_str()).await?;
    let os = crate::devices::last_os(conn, device, consented.hash().as_str()).await?;
    Ok(open_pact_core::consent_deadline(
        consented, enforced, os, now, &failures, &waiting, &seen,
    ))
}

/// Stores the failing controls of a claim with the end of each grace that the claim decided.
/// Two claims of one device racing converge: an insert keeps the earlier start. The end of a grace
/// follows the newest decision only while the start of the failure stays the same. A failure with a
/// different cause than the stored one takes the start and the end of this claim: the stored start
/// belongs to the old cause. A stored row with no cause has the cause `value`.
///
/// A control with a known failing value also gets one `known_failures` row for the device. Its start
/// is the start `failures` carries (`load_state` chose the earliest of the device), and a later
/// write only moves it earlier. The registration's own row takes that start, so its end follows it. A control in `cleared` (judged passing by a claim that nothing
/// rejected) loses that row and its rows under every registration: only a pass clears a known
/// failure. A claim that nothing accepted
/// passes an empty `cleared`: it may add a failure and never removes a known one.
#[allow(clippy::too_many_arguments)]
pub async fn save(
    conn: &mut PgConnection,
    device: &Pseudonym,
    manifest: &str,
    failures: &FirstFailures,
    not_collected: &NotCollected,
    value_seen: &ValueSeen,
    ends: &GraceEnds,
    cleared: &BTreeSet<String>,
) -> sqlx::Result<()> {
    let controls: Vec<String> = failures.keys().cloned().collect();
    sqlx::query(
        "DELETE FROM control_failures WHERE pseudonym = $1 AND manifest_hash = $2 AND NOT (control = ANY($3))",
    )
    .bind(device.as_str())
    .bind(manifest)
    .bind(&controls)
    .execute(&mut *conn)
    .await?;
    let cleared: Vec<String> = cleared.iter().cloned().collect();
    for table in ["known_failures", "control_failures"] {
        sqlx::query(&format!(
            "DELETE FROM {table} WHERE pseudonym = $1 AND control = ANY($2)"
        ))
        .bind(device.as_str())
        .bind(&cleared)
        .execute(&mut *conn)
        .await?;
    }
    let (mut decided, mut starts, mut deadlines, mut causes) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let (mut known, mut known_starts) = (Vec::new(), Vec::new());
    for (control, end) in ends {
        if let Some(start) = failures.get(control) {
            decided.push(control.clone());
            starts.push(*start);
            deadlines.push(*end);
            causes.push(if not_collected.contains(control) {
                NOT_COLLECTED
            } else {
                VALUE
            });
            if value_seen.contains(control) {
                known.push(control.clone());
                known_starts.push(*start);
            }
        }
    }
    sqlx::query(
        "INSERT INTO known_failures (pseudonym, control, first_failed_at) \
         SELECT $1, k.control, k.start \
         FROM unnest($2::text[], $3::timestamptz[]) AS k(control, start) \
         ON CONFLICT (pseudonym, control) DO UPDATE SET \
             first_failed_at = LEAST(known_failures.first_failed_at, EXCLUDED.first_failed_at)",
    )
    .bind(device.as_str())
    .bind(&known)
    .bind(&known_starts)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "INSERT INTO control_failures (pseudonym, manifest_hash, control, first_failed_at, grace_ends_at, cause) \
         SELECT $1, $2, d.control, COALESCE(k.first_failed_at, d.start), d.deadline, d.cause \
         FROM unnest($3::text[], $4::timestamptz[], $5::timestamptz[], $6::text[]) AS d(control, start, deadline, cause) \
         LEFT JOIN known_failures k ON k.pseudonym = $1 AND k.control = d.control AND d.control = ANY($7) \
         ON CONFLICT (pseudonym, manifest_hash, control) DO UPDATE SET \
             first_failed_at = EXCLUDED.first_failed_at, grace_ends_at = EXCLUDED.grace_ends_at, cause = EXCLUDED.cause \
         WHERE COALESCE(control_failures.cause, 'value') <> EXCLUDED.cause \
             OR control_failures.first_failed_at >= EXCLUDED.first_failed_at \
             OR control_failures.control = ANY($7)",
    )
    .bind(device.as_str())
    .bind(manifest)
    .bind(&decided)
    .bind(&starts)
    .bind(&deadlines)
    .bind(&causes)
    .bind(&known)
    .execute(conn)
    .await?;
    Ok(())
}

/// Stores the required controls a claim did not report, at the decision time `now` of that claim.
/// Each keeps the time of its first miss while the next claims miss it too, and a control that
/// reports again leaves the table. A miss has no grace, so its start is kept apart from the grace
/// start in `control_failures`. Call it before `devices::record_claim` of the same claim: a row
/// keeps its start only when its `seen_at` equals the `last_claim_at` the enrolment still holds, so
/// no claim that this table did not see lies in between (a pod of an earlier version, which knows no
/// omissions, handled it). Otherwise the miss starts again at `now`.
pub async fn save_omissions(
    conn: &mut PgConnection,
    device: &Pseudonym,
    manifest: &str,
    omitted: &BTreeSet<String>,
    now: OffsetDateTime,
) -> sqlx::Result<()> {
    let controls: Vec<String> = omitted.iter().cloned().collect();
    sqlx::query(
        "DELETE FROM control_omissions WHERE pseudonym = $1 AND manifest_hash = $2 AND NOT (control = ANY($3))",
    )
    .bind(device.as_str())
    .bind(manifest)
    .bind(&controls)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "INSERT INTO control_omissions (pseudonym, manifest_hash, control, missing_since, seen_at) \
         SELECT $1::text, $2::text, unnest($3::text[]), $4::timestamptz, $4::timestamptz \
         ON CONFLICT (pseudonym, manifest_hash, control) DO UPDATE SET \
             missing_since = CASE WHEN control_omissions.seen_at = \
                 (SELECT last_claim_at FROM devices WHERE pseudonym = $1 AND manifest_hash = $2) \
                 THEN control_omissions.missing_since ELSE EXCLUDED.missing_since END, \
             seen_at = EXCLUDED.seen_at",
    )
    .bind(device.as_str())
    .bind(manifest)
    .bind(&controls)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use open_pact_core::{PublicKey, dev_key};
    use time::Duration;

    use super::*;
    use crate::testdb;

    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn stores_clears_and_keeps_the_earliest_start() {
        let db = testdb::fresh().await;
        let device = Pseudonym::of(&PublicKey::from(&dev_key::generate()));
        testdb::enrolled_device(&db, device.as_str(), "m").await;
        let mut conn = db.acquire().await.unwrap();
        let t0: OffsetDateTime =
            open_pact_core::timestamp::parse_rfc3339("2026-10-12T09:00:00Z").unwrap();

        let both = FirstFailures::from([("firewall".into(), t0), ("screen_lock".into(), t0)]);
        save(
            &mut conn,
            &device,
            "m",
            &both,
            &NotCollected::new(),
            &ValueSeen::new(),
            &ends_for(&both),
            &BTreeSet::new(),
        )
        .await
        .unwrap();
        assert_eq!(load(&mut conn, &device, "m").await.unwrap(), both);
        assert_eq!(
            load(&mut conn, &device, "other").await.unwrap(),
            both,
            "the start of a control is the device's earliest, whatever the registration"
        );

        let later = FirstFailures::from([("firewall".into(), t0 + Duration::hours(1))]);
        save(
            &mut conn,
            &device,
            "m",
            &later,
            &NotCollected::new(),
            &ValueSeen::new(),
            &ends_for(&later),
            &BTreeSet::from(["screen_lock".to_string()]),
        )
        .await
        .unwrap();
        assert_eq!(
            load(&mut conn, &device, "m").await.unwrap(),
            FirstFailures::from([("firewall".into(), t0)]),
            "a racing claim cannot move the start later, and the passing control is cleared"
        );

        save(
            &mut conn,
            &device,
            "m",
            &FirstFailures::new(),
            &NotCollected::new(),
            &ValueSeen::new(),
            &GraceEnds::new(),
            &BTreeSet::from(["firewall".to_string()]),
        )
        .await
        .unwrap();
        assert!(load(&mut conn, &device, "m").await.unwrap().is_empty());
    }

    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn the_known_failure_mark_ratchets_and_a_new_cause_or_a_pass_clears_it() {
        let db = testdb::fresh().await;
        let device = Pseudonym::of(&PublicKey::from(&dev_key::generate()));
        testdb::enrolled_device(&db, device.as_str(), "m").await;
        let mut conn = db.acquire().await.unwrap();
        let t0: OffsetDateTime =
            open_pact_core::timestamp::parse_rfc3339("2026-10-12T09:00:00Z").unwrap();
        let start = FirstFailures::from([("firewall".into(), t0)]);
        let seen = ValueSeen::from(["firewall".to_string()]);

        // A row an older pod wrote has no mark: not seen.
        sqlx::query(
            "INSERT INTO control_failures (pseudonym, manifest_hash, control, first_failed_at) VALUES ($1, 'm', 'firewall', $2)",
        )
        .bind(device.as_str())
        .bind(t0)
        .execute(&mut *conn)
        .await
        .unwrap();
        assert_eq!(state(&mut conn, &device).await.2, ValueSeen::new());

        // A known failing value of the same failure sets the mark and keeps the start.
        let later = FirstFailures::from([("firewall".into(), t0)]);
        save(
            &mut conn,
            &device,
            "m",
            &later,
            &NotCollected::new(),
            &seen,
            &ends_for(&later),
            &BTreeSet::new(),
        )
        .await
        .unwrap();
        assert_eq!(
            state(&mut conn, &device).await,
            (start.clone(), NotCollected::new(), seen.clone())
        );

        // A racing claim that does not know the mark cannot clear it.
        save(
            &mut conn,
            &device,
            "m",
            &start,
            &NotCollected::new(),
            &ValueSeen::new(),
            &ends_for(&start),
            &BTreeSet::new(),
        )
        .await
        .unwrap();
        assert_eq!(
            state(&mut conn, &device).await.2,
            seen,
            "the mark survives an unknown"
        );

        // A known failure beats a wait for the same control: the stored start and mark stay.
        let t2 = t0 + Duration::days(2);
        let waiting = NotCollected::from(["firewall".to_string()]);
        let by_acceptance = FirstFailures::from([("firewall".into(), t2)]);
        save(
            &mut conn,
            &device,
            "m",
            &by_acceptance,
            &waiting,
            &ValueSeen::new(),
            &ends_for(&by_acceptance),
            &BTreeSet::new(),
        )
        .await
        .unwrap();
        assert_eq!(
            state(&mut conn, &device).await,
            (start.clone(), NotCollected::new(), seen.clone())
        );

        // A pass deletes the row, so a later failure starts with no mark.
        save(
            &mut conn,
            &device,
            "m",
            &FirstFailures::new(),
            &NotCollected::new(),
            &ValueSeen::new(),
            &GraceEnds::new(),
            &BTreeSet::from(["firewall".to_string()]),
        )
        .await
        .unwrap();
        assert_eq!(state(&mut conn, &device).await.2, ValueSeen::new());
    }

    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_new_registration_reads_the_known_failures_of_the_older_one_and_a_pass_clears_all() {
        let db = testdb::fresh().await;
        let device = Pseudonym::of(&PublicKey::from(&dev_key::generate()));
        let mut conn = db.acquire().await.unwrap();
        let t0: OffsetDateTime =
            open_pact_core::timestamp::parse_rfc3339("2026-10-12T09:00:00Z").unwrap();
        let known = FirstFailures::from([("firewall".into(), t0), ("screen_lock".into(), t0)]);
        let seen = ValueSeen::from(["firewall".to_string()]);
        for manifest in ["m", "m2", "m3"] {
            testdb::enrolled_device(&db, device.as_str(), manifest).await;
        }
        save(
            &mut conn,
            &device,
            "m",
            &known,
            &NotCollected::new(),
            &seen,
            &ends_for(&known),
            &BTreeSet::new(),
        )
        .await
        .unwrap();

        let (read, waiting, read_seen, _) = load_state(&mut conn, &device, "m2").await.unwrap();
        assert_eq!(
            read, known,
            "a known failure and the earliest start of the device are read across registrations"
        );
        assert!(waiting.is_empty());
        assert_eq!(read_seen, seen);
        assert_eq!(load(&mut conn, &device, "m").await.unwrap(), known);

        // The new registration passes the control: no registration brings the failure back.
        save(
            &mut conn,
            &device,
            "m2",
            &FirstFailures::new(),
            &NotCollected::new(),
            &ValueSeen::new(),
            &GraceEnds::new(),
            &BTreeSet::from(["firewall".to_string(), "screen_lock".to_string()]),
        )
        .await
        .unwrap();
        for manifest in ["m", "m2", "m3"] {
            assert!(
                load(&mut conn, &device, manifest).await.unwrap().is_empty(),
                "{manifest}"
            );
        }
    }

    async fn state(
        conn: &mut PgConnection,
        device: &Pseudonym,
    ) -> (FirstFailures, NotCollected, ValueSeen) {
        let (failures, waiting, seen, _) = load_state(conn, device, "m").await.unwrap();
        (failures, waiting, seen)
    }

    fn ends_for(failures: &FirstFailures) -> GraceEnds {
        failures
            .iter()
            .map(|(c, t)| (c.clone(), Some(*t)))
            .collect()
    }

    /// The end of a grace follows the newest decision while the start of the same failure stays.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn the_grace_end_follows_the_newest_decision_while_the_start_stays() {
        let db = testdb::fresh().await;
        let device = Pseudonym::of(&PublicKey::from(&dev_key::generate()));
        testdb::enrolled_device(&db, device.as_str(), "m").await;
        let mut conn = db.acquire().await.unwrap();
        let t0: OffsetDateTime =
            open_pact_core::timestamp::parse_rfc3339("2026-10-12T09:00:00Z").unwrap();
        let end_1 = t0 + Duration::days(1);
        let end_7 = t0 + Duration::days(7);
        let start = FirstFailures::from([("firewall".into(), t0)]);

        save(
            &mut conn,
            &device,
            "m",
            &start,
            &NotCollected::new(),
            &ValueSeen::new(),
            &GraceEnds::from([("firewall".into(), Some(end_1))]),
            &BTreeSet::new(),
        )
        .await
        .unwrap();
        save(
            &mut conn,
            &device,
            "m",
            &start,
            &NotCollected::new(),
            &ValueSeen::new(),
            &GraceEnds::from([("firewall".into(), Some(end_7))]),
            &BTreeSet::new(),
        )
        .await
        .unwrap();
        assert_eq!(
            stored_ends(&mut conn, &device, "m").await,
            vec![("firewall".to_string(), Some(end_7))]
        );

        let later = FirstFailures::from([("firewall".into(), t0 + Duration::hours(1))]);
        let moved = GraceEnds::from([("firewall".into(), Some(end_1 + Duration::hours(1)))]);
        save(
            &mut conn,
            &device,
            "m",
            &later,
            &NotCollected::new(),
            &ValueSeen::new(),
            &moved,
            &BTreeSet::new(),
        )
        .await
        .unwrap();
        assert_eq!(load(&mut conn, &device, "m").await.unwrap(), start);
        assert_eq!(
            stored_ends(&mut conn, &device, "m").await,
            vec![("firewall".to_string(), Some(end_7))],
            "a later start keeps the stored start and the end that goes with it"
        );
    }

    /// A control that fails for the other cause starts again at the claim that finds it; the same
    /// cause keeps the earlier start.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_failure_with_another_cause_restarts_its_start() {
        let db = testdb::fresh().await;
        let device = Pseudonym::of(&PublicKey::from(&dev_key::generate()));
        testdb::enrolled_device(&db, device.as_str(), "m").await;
        let mut conn = db.acquire().await.unwrap();
        let t0: OffsetDateTime =
            open_pact_core::timestamp::parse_rfc3339("2026-10-12T09:00:00Z").unwrap();
        let waiting = NotCollected::from(["firewall".to_string()]);

        let by_value = FirstFailures::from([("firewall".into(), t0)]);
        save(
            &mut conn,
            &device,
            "m",
            &by_value,
            &NotCollected::new(),
            &ValueSeen::new(),
            &ends_for(&by_value),
            &BTreeSet::new(),
        )
        .await
        .unwrap();
        assert_eq!(
            load_with_causes(&mut conn, &device, "m").await.unwrap(),
            (by_value, NotCollected::new())
        );

        let t2 = t0 + Duration::days(2);
        let by_acceptance = FirstFailures::from([("firewall".into(), t2)]);
        let end = t2 + Duration::days(1);
        let ends = GraceEnds::from([("firewall".into(), Some(end))]);
        save(
            &mut conn,
            &device,
            "m",
            &by_acceptance,
            &waiting,
            &ValueSeen::new(),
            &ends,
            &BTreeSet::new(),
        )
        .await
        .unwrap();
        assert_eq!(
            load_with_causes(&mut conn, &device, "m").await.unwrap(),
            (by_acceptance.clone(), waiting.clone()),
            "the new cause takes the start of the claim that found it"
        );
        assert_eq!(
            stored_ends(&mut conn, &device, "m").await,
            vec![("firewall".to_string(), Some(end))]
        );

        let racing = FirstFailures::from([("firewall".into(), t2 + Duration::hours(1))]);
        save(
            &mut conn,
            &device,
            "m",
            &racing,
            &waiting,
            &ValueSeen::new(),
            &ends_for(&racing),
            &BTreeSet::new(),
        )
        .await
        .unwrap();
        assert_eq!(
            load_with_causes(&mut conn, &device, "m").await.unwrap(),
            (by_acceptance, waiting),
            "the same cause keeps the earlier start"
        );
    }

    /// A row from before the cause column, or one that an older pod writes during a rolling update,
    /// has no cause. It counts as a failure by value: a claim that finds the control waiting for
    /// acceptance starts the grace again, and a claim that finds a failing value keeps the start.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_row_with_no_cause_counts_as_a_failure_by_value() {
        let db = testdb::fresh().await;
        let device = Pseudonym::of(&PublicKey::from(&dev_key::generate()));
        testdb::enrolled_device(&db, device.as_str(), "m").await;
        let mut conn = db.acquire().await.unwrap();
        let t0: OffsetDateTime =
            open_pact_core::timestamp::parse_rfc3339("2026-10-12T09:00:00Z").unwrap();
        sqlx::query(
            "INSERT INTO control_failures (pseudonym, manifest_hash, control, first_failed_at) VALUES ($1, 'm', 'firewall', $2)",
        )
        .bind(device.as_str())
        .bind(t0)
        .execute(&mut *conn)
        .await
        .unwrap();
        assert_eq!(
            stored_causes(&mut conn, &device, "m").await,
            vec![("firewall".to_string(), None)],
            "a row written without a cause has none"
        );
        let start = FirstFailures::from([("firewall".into(), t0)]);
        assert_eq!(
            load_with_causes(&mut conn, &device, "m").await.unwrap(),
            (start.clone(), NotCollected::new()),
            "no cause is a failure by value"
        );

        let later = FirstFailures::from([("firewall".into(), t0 + Duration::hours(1))]);
        save(
            &mut conn,
            &device,
            "m",
            &later,
            &NotCollected::new(),
            &ValueSeen::new(),
            &ends_for(&later),
            &BTreeSet::new(),
        )
        .await
        .unwrap();
        assert_eq!(
            load(&mut conn, &device, "m").await.unwrap(),
            start,
            "a failing value keeps the start of a row with no cause"
        );

        let t2 = t0 + Duration::days(2);
        let waiting = NotCollected::from(["firewall".to_string()]);
        let by_acceptance = FirstFailures::from([("firewall".into(), t2)]);
        save(
            &mut conn,
            &device,
            "m",
            &by_acceptance,
            &waiting,
            &ValueSeen::new(),
            &ends_for(&by_acceptance),
            &BTreeSet::new(),
        )
        .await
        .unwrap();
        assert_eq!(
            load_with_causes(&mut conn, &device, "m").await.unwrap(),
            (by_acceptance, waiting),
            "a wait for acceptance starts again at its own claim"
        );
        assert_eq!(
            stored_causes(&mut conn, &device, "m").await,
            vec![("firewall".to_string(), Some("not_collected".to_string()))]
        );
    }

    async fn stored_causes(
        conn: &mut PgConnection,
        device: &Pseudonym,
        manifest: &str,
    ) -> Vec<(String, Option<String>)> {
        sqlx::query_as(
            "SELECT control, cause FROM control_failures WHERE pseudonym = $1 AND manifest_hash = $2 ORDER BY control",
        )
        .bind(device.as_str())
        .bind(manifest)
        .fetch_all(conn)
        .await
        .unwrap()
    }

    async fn stored_ends(
        conn: &mut PgConnection,
        device: &Pseudonym,
        manifest: &str,
    ) -> Vec<(String, Option<OffsetDateTime>)> {
        sqlx::query_as(
            "SELECT control, grace_ends_at FROM control_failures WHERE pseudonym = $1 AND manifest_hash = $2 ORDER BY control",
        )
        .bind(device.as_str())
        .bind(manifest)
        .fetch_all(conn)
        .await
        .unwrap()
    }

    /// A miss keeps the time of its first miss until the control reports again.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_missing_control_keeps_the_time_of_its_first_miss() {
        let db = testdb::fresh().await;
        let device = Pseudonym::of(&PublicKey::from(&dev_key::generate()));
        testdb::enrolled_device(&db, device.as_str(), "m").await;
        let mut conn = db.acquire().await.unwrap();
        let t0: OffsetDateTime =
            open_pact_core::timestamp::parse_rfc3339("2026-10-12T09:00:00Z").unwrap();
        let missed = BTreeSet::from(["firewall".to_string()]);

        save_omissions(&mut conn, &device, "m", &missed, t0)
            .await
            .unwrap();
        record_denied(&mut conn, &device, t0).await;
        save_omissions(&mut conn, &device, "m", &missed, t0 + Duration::hours(1))
            .await
            .unwrap();
        record_denied(&mut conn, &device, t0 + Duration::hours(1)).await;
        assert_eq!(
            stored_omissions(&mut conn, &device, "m").await,
            vec![("firewall".to_string(), Some(t0))],
            "the second miss keeps the first time"
        );

        save_omissions(
            &mut conn,
            &device,
            "m",
            &BTreeSet::new(),
            t0 + Duration::hours(2),
        )
        .await
        .unwrap();
        assert!(
            stored_omissions(&mut conn, &device, "m").await.is_empty(),
            "a control that reports again leaves the table"
        );
    }

    /// What the gateway does for a claim after `save_omissions`: it records the decision.
    async fn record_denied(conn: &mut PgConnection, device: &Pseudonym, at: OffsetDateTime) {
        crate::devices::record_claim(
            conn,
            device,
            "m",
            at,
            crate::devices::ClaimResult::Denied,
            None,
            &[],
        )
        .await
        .unwrap();
    }

    /// An old pod handles a claim between two new-pod claims: it moves `last_claim_at` and knows no
    /// omission, so the next miss starts again at its own time.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_miss_that_spans_an_old_pod_claim_starts_again() {
        let db = testdb::fresh().await;
        let device = Pseudonym::of(&PublicKey::from(&dev_key::generate()));
        testdb::enrolled_device(&db, device.as_str(), "m").await;
        let mut conn = db.acquire().await.unwrap();
        let t0: OffsetDateTime =
            open_pact_core::timestamp::parse_rfc3339("2026-10-12T09:00:00Z").unwrap();
        let missed = BTreeSet::from(["firewall".to_string()]);

        save_omissions(&mut conn, &device, "m", &missed, t0)
            .await
            .unwrap();
        record_denied(&mut conn, &device, t0).await;
        // The old pod: a failure insert that does nothing for omissions, and the claim time.
        sqlx::query("UPDATE devices SET last_claim_at = $2 WHERE pseudonym = $1")
            .bind(device.as_str())
            .bind(t0 + Duration::hours(1))
            .execute(&mut *conn)
            .await
            .unwrap();
        save_omissions(&mut conn, &device, "m", &missed, t0 + Duration::hours(2))
            .await
            .unwrap();
        record_denied(&mut conn, &device, t0 + Duration::hours(2)).await;
        assert_eq!(
            stored_omissions(&mut conn, &device, "m").await,
            vec![("firewall".to_string(), Some(t0 + Duration::hours(2)))],
            "the third claim's time"
        );
        save_omissions(&mut conn, &device, "m", &missed, t0 + Duration::hours(3))
            .await
            .unwrap();
        assert_eq!(
            stored_omissions(&mut conn, &device, "m").await,
            vec![("firewall".to_string(), Some(t0 + Duration::hours(2)))],
            "the next new-pod claim keeps it"
        );
    }

    /// A claim that leaves the omissions alone (a denied envelope) still counts as seen.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_claim_that_leaves_omissions_alone_keeps_the_start() {
        let db = testdb::fresh().await;
        let device = Pseudonym::of(&PublicKey::from(&dev_key::generate()));
        testdb::enrolled_device(&db, device.as_str(), "m").await;
        let mut conn = db.acquire().await.unwrap();
        let t0: OffsetDateTime =
            open_pact_core::timestamp::parse_rfc3339("2026-10-12T09:00:00Z").unwrap();
        let missed = BTreeSet::from(["firewall".to_string()]);

        save_omissions(&mut conn, &device, "m", &missed, t0)
            .await
            .unwrap();
        record_denied(&mut conn, &device, t0).await;
        record_denied(&mut conn, &device, t0 + Duration::hours(1)).await;
        save_omissions(&mut conn, &device, "m", &missed, t0 + Duration::hours(2))
            .await
            .unwrap();
        assert_eq!(
            stored_omissions(&mut conn, &device, "m").await,
            vec![("firewall".to_string(), Some(t0))]
        );
    }

    async fn stored_omissions(
        conn: &mut PgConnection,
        device: &Pseudonym,
        manifest: &str,
    ) -> Vec<(String, Option<OffsetDateTime>)> {
        sqlx::query_as(
            "SELECT control, missing_since FROM control_omissions WHERE pseudonym = $1 AND manifest_hash = $2 ORDER BY control",
        )
        .bind(device.as_str())
        .bind(manifest)
        .fetch_all(conn)
        .await
        .unwrap()
    }

    /// R2-M4: claim A reads the empty state and saves it unchanged (an invalid envelope). Claim
    /// B of the same device starts a failure meanwhile. A's stale save must not erase B's clock.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_stale_concurrent_claim_cannot_erase_a_committed_failure() {
        let db = testdb::fresh().await;
        let device = Pseudonym::of(&PublicKey::from(&dev_key::generate()));
        testdb::enrolled_device(&db, device.as_str(), "m").await;
        let t0: OffsetDateTime =
            open_pact_core::timestamp::parse_rfc3339("2026-10-12T09:00:00Z").unwrap();

        let mut a = db.begin().await.unwrap();
        crate::devices::lock_all(&mut a, device.as_str())
            .await
            .unwrap();
        let stale = load(&mut a, &device, "m").await.unwrap();
        assert!(stale.is_empty());

        let mut b_conn = db.acquire().await.unwrap();
        let b_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *b_conn)
            .await
            .unwrap();
        let b_device = device.clone();
        let b = tokio::spawn(async move {
            let mut b = sqlx::Connection::begin(&mut *b_conn).await.unwrap();
            crate::devices::lock_all(&mut b, b_device.as_str())
                .await
                .unwrap();
            let mut failures = load(&mut b, &b_device, "m").await.unwrap();
            failures.entry("firewall".into()).or_insert(t0);
            save(
                &mut b,
                &b_device,
                "m",
                &failures,
                &NotCollected::new(),
                &ValueSeen::new(),
                &ends_for(&failures),
                &BTreeSet::new(),
            )
            .await
            .unwrap();
            b.commit().await.unwrap();
        });
        let waits_or_done = async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid = $1 AND wait_event_type = 'Lock')",
                )
                .bind(b_pid)
                .fetch_one(&db)
                .await
                .unwrap();
                if waiting || b.is_finished() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(10), waits_or_done)
            .await
            .expect("claim B neither waits nor finishes");

        save(
            &mut a,
            &device,
            "m",
            &stale,
            &NotCollected::new(),
            &ValueSeen::new(),
            &GraceEnds::new(),
            &BTreeSet::new(),
        )
        .await
        .unwrap();
        a.commit().await.unwrap();
        b.await.unwrap();
        let mut conn = db.acquire().await.unwrap();
        assert_eq!(
            load(&mut conn, &device, "m").await.unwrap(),
            FirstFailures::from([("firewall".into(), t0)]),
            "the failure clock B started survives A's stale save"
        );
    }
}
