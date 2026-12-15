#![cfg_attr(
    dylint_lib = "gmac_lints",
    allow(large_file, reason = "split pending; tracked by the 800-line cap")
)]
use std::collections::HashMap;

use anyhow::{Context, bail};
use open_pact_core::{EntryKind, Manifest, Pseudonym, timestamp::rfc3339_secs};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool};
use time::{Duration, OffsetDateTime};

use crate::hooks::Hooks;
use crate::results::{Manifests, inactive_threshold};
use crate::standing::{self, LastDecision, Standing};
use crate::translog;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Pending,
    Approved,
    Revoked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Approve,
    Revoke,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Pending => "pending",
            State::Approved => "approved",
            State::Revoked => "revoked",
        }
    }

    pub fn parse(s: &str) -> anyhow::Result<State> {
        match s {
            "pending" => Ok(State::Pending),
            "approved" => Ok(State::Approved),
            "revoked" => Ok(State::Revoked),
            other => bail!("unknown device state {other:?}"),
        }
    }

    /// Why `/v1/claim` refuses a device in this state.
    pub fn denial(self) -> Option<&'static str> {
        match self {
            State::Pending => Some("device awaiting IT approval"),
            State::Approved => None,
            State::Revoked => Some("device revoked"),
        }
    }

    /// The new state, `None` when the action changes nothing. Revoked is final: a revoked device
    /// enrols again only with a new device key.
    pub fn after(self, action: Action) -> Result<Option<State>, &'static str> {
        match (self, action) {
            (State::Pending, Action::Approve) => Ok(Some(State::Approved)),
            (State::Approved, Action::Approve) | (State::Revoked, Action::Revoke) => Ok(None),
            (State::Revoked, Action::Approve) => {
                Err("a revoked device stays revoked; the owner joins again with a new device key")
            }
            (State::Pending | State::Approved, Action::Revoke) => Ok(Some(State::Revoked)),
        }
    }
}

impl Action {
    fn entry_kind(self) -> EntryKind {
        match self {
            Action::Approve => EntryKind::DeviceApproved,
            Action::Revoke => EntryKind::DeviceRevoked,
        }
    }
}

/// `sha256(salt || pseudonym)`, the only form of a device the public log holds.
pub fn commitment(salt_hex: &str, device: &str) -> anyhow::Result<String> {
    let mut h = Sha256::new();
    h.update(hex::decode(salt_hex).context("device salt")?);
    h.update(device);
    Ok(format!("sha256:{}", hex::encode(h.finalize())))
}

/// An enrolment of one device: the manifest its owner signed, its state, its salt and its owner, and
/// the invitation it was made with.
#[derive(Clone)]
pub struct Enrolment {
    pub manifest: String,
    pub state: State,
    pub salt: String,
    pub owner_key: Value,
    pub invitation: Option<String>,
}

/// The enrolment `device` uses: the one under `current` if it has one, else its newest. A device
/// enrolled under an earlier manifest keeps that enrolment until its owner accepts `current`.
const BOUND: &str = "SELECT manifest_hash, state, salt, owner_key, invitation FROM devices \
     WHERE pseudonym = $1 ORDER BY manifest_hash = $2 DESC, enrolled_at DESC LIMIT 1";

type EnrolmentRow = (String, String, String, Value, Option<String>);

fn enrolment(row: EnrolmentRow) -> anyhow::Result<Enrolment> {
    let (manifest, state, salt, owner_key, invitation) = row;
    Ok(Enrolment {
        manifest,
        state: State::parse(&state)?,
        salt,
        owner_key,
        invitation,
    })
}

pub async fn bound(
    conn: &mut PgConnection,
    device: &Pseudonym,
    current: &str,
) -> anyhow::Result<Option<Enrolment>> {
    let row = sqlx::query_as(BOUND)
        .bind(device.as_str())
        .bind(current)
        .fetch_optional(conn)
        .await?;
    row.map(enrolment).transpose()
}

/// `bound`, from the enrolments that `lock_all` returned: the one under `current` if there is one,
/// else the newest. It reads no table, so it takes no lock and finds no enrolment that was added
/// after `lock_all`.
pub fn bound_in<'a>(locked: &'a [Enrolment], current: &str) -> Option<&'a Enrolment> {
    // `lock_all` returns the enrolments oldest first.
    under(locked, current).or(locked.last())
}

/// The enrolment of the locked ones that is under `manifest`.
pub fn under<'a>(locked: &'a [Enrolment], manifest: &str) -> Option<&'a Enrolment> {
    locked
        .iter()
        .find(|enrolment| enrolment.manifest == manifest)
}

pub async fn revoked_anywhere(conn: &mut PgConnection, device: &Pseudonym) -> anyhow::Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM devices WHERE pseudonym = $1 AND state = 'revoked')",
    )
    .bind(device.as_str())
    .fetch_one(conn)
    .await?)
}

/// The first log entry that an action wrote. `at` is the time the transaction was about to commit:
/// no table keeps the time of a state change, so the gateway takes it right before the commit.
#[derive(Debug, Clone)]
pub struct Change {
    pub manifest: String,
    pub state: State,
    pub log_index: u64,
    pub at: OffsetDateTime,
}

/// What `apply` left: the state of each enrolment, and the first change when at least one
/// enrolment changed. `None` means the action changed nothing.
#[derive(Debug)]
pub struct Applied {
    pub states: Vec<(String, State)>,
    pub change: Option<Change>,
}

/// Applies `action` to every enrolment of `device` and logs each change. It does not write
/// `device_activity`: the sweep reads the registrations themselves.
pub async fn apply(db: &PgPool, device: &str, action: Action) -> anyhow::Result<Applied> {
    let mut tx = db.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *tx)
        .await?;
    translog::lock(&mut tx).await?;
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT manifest_hash, state, salt FROM devices WHERE pseudonym = $1 \
         ORDER BY enrolled_at, manifest_hash FOR UPDATE",
    )
    .bind(device)
    .fetch_all(&mut *tx)
    .await?;
    if rows.is_empty() {
        bail!("no device {device}");
    }
    let mut result = vec![];
    let mut first = None;
    for (manifest, state, salt) in rows {
        let state = State::parse(&state)?;
        let Some(next) = state.after(action).map_err(anyhow::Error::msg)? else {
            result.push((manifest, state));
            continue;
        };
        sqlx::query("UPDATE devices SET state = $1 WHERE pseudonym = $2 AND manifest_hash = $3")
            .bind(next.as_str())
            .bind(device)
            .bind(&manifest)
            .execute(&mut *tx)
            .await?;
        let entry = translog::append(
            &mut tx,
            action.entry_kind(),
            json!({ "commitment": commitment(&salt, device)? }),
        )
        .await?;
        eprintln!("log entry {}: {}", entry.index, entry.kind.as_str());
        first.get_or_insert_with(|| (manifest.clone(), next, entry.index));
        result.push((manifest, next));
    }
    let at = OffsetDateTime::now_utc();
    tx.commit().await?;
    Ok(Applied {
        states: result,
        change: first.map(|(manifest, state, log_index)| Change {
            manifest,
            state,
            log_index,
            at,
        }),
    })
}

/// The start of a pseudonym the owner or IT reads out: at least 8 lowercase hex digits, with or
/// without `pseudonym:`. Returns it with the prefix.
pub fn pseudonym_prefix(prefix: &str) -> anyhow::Result<String> {
    const MIN: usize = 8;
    let hex = prefix.strip_prefix("pseudonym:").unwrap_or(prefix);
    if hex.len() < MIN || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        bail!("give at least {MIN} lowercase hex digits of the pseudonym, got {prefix:?}");
    }
    Ok(format!("pseudonym:{hex}"))
}

/// The one pending pseudonym that starts with `prefix`. The owner reads the prefix out to IT.
pub async fn pending_by_prefix(db: &PgPool, prefix: &str) -> anyhow::Result<String> {
    let prefix = pseudonym_prefix(prefix)?;
    let found: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT pseudonym FROM devices WHERE state = 'pending' AND starts_with(pseudonym, $1) ORDER BY pseudonym",
    )
    .bind(&prefix)
    .fetch_all(db)
    .await?;
    match found.as_slice() {
        [one] => Ok(one.clone()),
        [] => bail!("no pending device starts with {prefix}"),
        many => bail!(
            "{} pending devices start with {prefix}; give more digits:\n{}",
            many.len(),
            many.join("\n")
        ),
    }
}

pub fn full_pseudonym(text: &str) -> anyhow::Result<String> {
    let full = if text.starts_with("pseudonym:") {
        text.to_string()
    } else {
        format!("pseudonym:{text}")
    };
    Pseudonym::try_from(full.clone()).map_err(anyhow::Error::msg)?;
    Ok(full)
}

/// How the gateway decided the last claim of an enrolment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimResult {
    Accepted,
    AcceptedWithWarnings,
    Denied,
}

impl ClaimResult {
    pub fn as_str(self) -> &'static str {
        match self {
            ClaimResult::Accepted => "accepted",
            ClaimResult::AcceptedWithWarnings => "accepted_with_warnings",
            ClaimResult::Denied => "denied",
        }
    }
}

/// Whether a claim disclosed more than the manifest allows.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Disclosure {
    Within,
    Oversharing,
}

/// What a claim decision leaves on the device row: the result, and the warnings or reasons that
/// went with it. A claim that carried data the manifest does not allow is not stored, and its
/// reasons can quote that data, so they are not stored here either: one fixed line takes their place.
pub fn claim_outcome(
    warnings: &[String],
    reasons: &[String],
    disclosure: Disclosure,
) -> (ClaimResult, Vec<String>) {
    if disclosure == Disclosure::Oversharing {
        (
            ClaimResult::Denied,
            vec!["the claim disclosed more than the manifest allows".to_owned()],
        )
    } else if !reasons.is_empty() {
        (ClaimResult::Denied, reasons.to_vec())
    } else if !warnings.is_empty() {
        (ClaimResult::AcceptedWithWarnings, warnings.to_vec())
    } else {
        (ClaimResult::Accepted, vec![])
    }
}

/// Records the last claim decision of the enrolment `device` holds under `manifest`, in the
/// transaction that decides the claim. `access_until` is the end of the certificate the claim got.
/// An accepted claim that got none ended its access at `at`, so it stores `at`. The column stays
/// null after a denial and for a row the gateway wrote before it kept the end. The standing does
/// not read this column: it follows the result. A denied decision leaves no grace to count, so it
/// also clears the stored grace end of every failing control of this enrolment, whichever step of
/// the claim denied it. It leaves the other enrolments of the device alone: their ends stay stored,
/// because the denial can go away with its enrolment. The list hides them while the newest
/// decision of the device is denied.
pub async fn record_claim(
    conn: &mut PgConnection,
    device: &Pseudonym,
    manifest: &str,
    at: OffsetDateTime,
    result: ClaimResult,
    access_until: Option<OffsetDateTime>,
    reasons: &[String],
) -> anyhow::Result<()> {
    if result == ClaimResult::Denied {
        sqlx::query(
            "UPDATE control_failures SET grace_ends_at = NULL \
             WHERE pseudonym = $1 AND manifest_hash = $2 AND grace_ends_at IS NOT NULL",
        )
        .bind(device.as_str())
        .bind(manifest)
        .execute(&mut *conn)
        .await?;
    }
    write_decision(conn, device, manifest, at, result, access_until, reasons).await
}

/// Records a claim the gateway refuses before it judges the controls, such as a claim whose
/// manifest text is missing. The refusal says nothing about the controls, so the stored grace
/// ends stay as they are.
pub async fn record_refusal(
    conn: &mut PgConnection,
    device: &Pseudonym,
    manifest: &str,
    at: OffsetDateTime,
    reasons: &[String],
) -> anyhow::Result<()> {
    write_decision(
        conn,
        device,
        manifest,
        at,
        ClaimResult::Denied,
        None,
        reasons,
    )
    .await
}

async fn write_decision(
    conn: &mut PgConnection,
    device: &Pseudonym,
    manifest: &str,
    at: OffsetDateTime,
    result: ClaimResult,
    access_until: Option<OffsetDateTime>,
    reasons: &[String],
) -> anyhow::Result<()> {
    // A claim that leaves the omissions as they are still counts as seen, so the next miss keeps its start.
    sqlx::query(
        "UPDATE control_omissions o SET seen_at = $3 FROM devices d \
         WHERE d.pseudonym = $1 AND d.manifest_hash = $2 \
           AND o.pseudonym = d.pseudonym AND o.manifest_hash = d.manifest_hash \
           AND o.seen_at = d.last_claim_at",
    )
    .bind(device.as_str())
    .bind(manifest)
    .bind(at)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE devices SET last_claim_at = $3, last_result = $4, last_reasons = $5, \
         last_access_until = $6 WHERE pseudonym = $1 AND manifest_hash = $2",
    )
    .bind(device.as_str())
    .bind(manifest)
    .bind(at)
    .bind(result.as_str())
    .bind(reasons)
    .bind(match result {
        ClaimResult::Denied => None,
        _ => Some(access_until.unwrap_or(at)),
    })
    .execute(conn)
    .await?;
    Ok(())
}

/// The longest inactive threshold the gateway stores, 3650 days. A larger one makes the sweep
/// subtract more than the range of a timestamp. The gateway refuses it at start, and clamps one
/// that a manifest of an older claim brings in.
pub const MAX_THRESHOLD: Duration = Duration::days(3650);

/// Refuses an inactive threshold above `MAX_THRESHOLD`, with the name of its source.
pub fn check_threshold(threshold: Option<Duration>, source: &str) -> anyhow::Result<()> {
    match threshold {
        Some(threshold) if threshold > MAX_THRESHOLD => bail!(
            "the inactive threshold of {source} is {} days, more than the {} days the gateway keeps",
            threshold.whole_days(),
            MAX_THRESHOLD.whole_days()
        ),
        _ => Ok(()),
    }
}

/// Where the inactive threshold of a claim comes from: `INACTIVE_AFTER` when it is set, else
/// the schedule of the manifest the claim is evaluated under.
#[derive(Clone, Copy, Default)]
pub struct Rule {
    pub inactive_after: Option<Duration>,
}

impl Rule {
    /// The threshold in seconds that a claim evaluated under `manifest` gives its device, or None
    /// when that manifest has no inactivity rule.
    pub fn seconds(&self, manifest: Option<&Manifest>) -> Option<i64> {
        standing::inactive_after(manifest, self.inactive_after)
            .map(|threshold| threshold.min(MAX_THRESHOLD).whole_seconds())
    }
}

/// The first statement of a transaction that reads or changes the enrolments of a device: it locks
/// all of them, oldest first, and returns them as they stand after the locks. A claim, an
/// acceptance, `devices approve` and `devices revoke` all lock them in this order, so two of them
/// never wait on each other's rows in a cycle. The caller picks the enrolment it needs from the
/// returned rows (`bound_in`, `under`) and reads no other row of `devices` with a lock. An enrolment
/// that another transaction commits after this statement is therefore never locked, out of order,
/// by a later statement: the claim is ordered before that enrolment. The row of the device in
/// `device_activity` comes after, and the sweep takes it first but never waits for a row
/// (`SKIP LOCKED`), so it takes part in no cycle either.
pub async fn lock_all(conn: &mut PgConnection, device: &str) -> anyhow::Result<Vec<Enrolment>> {
    let rows: Vec<EnrolmentRow> = sqlx::query_as(
        "SELECT manifest_hash, state, salt, owner_key, invitation FROM devices \
         WHERE pseudonym = $1 ORDER BY enrolled_at, manifest_hash FOR UPDATE",
    )
    .bind(device)
    .fetch_all(conn)
    .await?;
    rows.into_iter().map(enrolment).collect()
}

/// What a device that comes back after a silence needs for its `active` event.
#[derive(Debug, PartialEq, Eq)]
pub struct Returned {
    /// The transition counter of the device after this change.
    pub state_seq: i64,
    /// The stored time of the claim, by the clock of the database. It is the time of the event too.
    pub last_claim_at: OffsetDateTime,
    /// The invitation the note of the event comes from.
    pub invitation: Option<String>,
}

/// What a stored claim decision tells the row of its device.
pub struct Hearing<'a> {
    pub device: &'a Pseudonym,
    /// The manifest of the enrolment that the claim was made under.
    pub manifest: &'a str,
    /// The threshold in seconds of the manifest the claim was evaluated under; None when that
    /// manifest has no inactivity rule.
    pub threshold: Option<i64>,
}

/// Records a stored claim decision of a device, accepted or denied, whatever the state of its
/// enrolment: it sets the claim time to the clock of the database, the threshold of the manifest
/// the claim was evaluated under (or that it has none), and the invitation of the enrolment. A row
/// that does not exist yet is created. The row holds no copy of the approval of the device, so no
/// writer of the approval touches it. When the device was marked inactive, the claim clears the mark
/// and increments `state_seq`, whatever the state of the enrolment: the device was heard.
///
/// The caller's transaction holds `lock_all` of the device. The first statement locks the row of
/// the device and reads its mark, so a sweep skips it and what it read stays true until the commit.
/// A device without a row inserts one with `ON CONFLICT DO NOTHING`: when another transaction
/// inserted the row in the meantime, the insert waits for it, does nothing, and the loop locks that
/// row and reads its mark. When the device was marked, the result is what the `active` event carries,
/// all of it as stored. The caller sends the event after it commits.
pub async fn heard(
    conn: &mut PgConnection,
    hearing: &Hearing<'_>,
) -> anyhow::Result<Option<Returned>> {
    let Hearing {
        device,
        manifest,
        threshold,
    } = *hearing;
    loop {
        let was_marked: Option<bool> = sqlx::query_scalar(
            "SELECT inactive_reported_at IS NOT NULL FROM device_activity \
             WHERE pseudonym = $1 FOR UPDATE",
        )
        .bind(device.as_str())
        .fetch_optional(&mut *conn)
        .await?;
        if let Some(was_marked) = was_marked {
            let (state_seq, last_claim_at, invitation): (i64, OffsetDateTime, Option<String>) =
                sqlx::query_as(
                    "UPDATE device_activity SET last_claim_at = clock_timestamp(), \
                         threshold = $3::bigint * interval '1 second', \
                         no_rule = $3::bigint IS NULL, \
                         invitation = (SELECT invitation FROM devices \
                                       WHERE pseudonym = $1 AND manifest_hash = $2), \
                         first_claim_seen = true, threshold_manifest = NULL, \
                         state_seq = state_seq + CASE WHEN inactive_reported_at IS NOT NULL \
                                                      THEN 1 ELSE 0 END, \
                         inactive_reported_at = NULL \
                     WHERE pseudonym = $1 RETURNING state_seq, last_claim_at, invitation",
                )
                .bind(device.as_str())
                .bind(manifest)
                .bind(threshold)
                .fetch_one(&mut *conn)
                .await?;
            return Ok(was_marked.then_some(Returned {
                state_seq,
                last_claim_at,
                invitation,
            }));
        }
        let inserted = sqlx::query(
            "INSERT INTO device_activity (pseudonym, last_claim_at, threshold, no_rule, invitation) \
             VALUES ($1, clock_timestamp(), $3::bigint * interval '1 second', $3::bigint IS NULL, \
                     (SELECT invitation FROM devices WHERE pseudonym = $1 AND manifest_hash = $2)) \
             ON CONFLICT (pseudonym) DO NOTHING",
        )
        .bind(device.as_str())
        .bind(manifest)
        .bind(threshold)
        .execute(&mut *conn)
        .await?
        .rows_affected();
        if inserted == 1 {
            // A new row was never marked.
            return Ok(None);
        }
    }
}

/// Stores what the claim evaluation said about the owner's consent to the manifest `enforced`:
/// `until` is the earliest end of the grace of a control the signed manifest does not collect. None
/// clears the pair, as does a claim with no such control.
pub async fn record_consent(
    conn: &mut PgConnection,
    device: &Pseudonym,
    manifest: &str,
    enforced: Option<(&str, Option<OffsetDateTime>)>,
) -> anyhow::Result<()> {
    let (hash, until) = enforced.map_or((None, None), |(hash, until)| (Some(hash), until));
    sqlx::query(
        "UPDATE devices SET consent_manifest = $3, consent_until = $4 \
         WHERE pseudonym = $1 AND manifest_hash = $2",
    )
    .bind(device.as_str())
    .bind(manifest)
    .bind(hash)
    .bind(until)
    .execute(conn)
    .await?;
    Ok(())
}

/// The consent deadline the newest claim under the enrolment of `device` under `manifest` stored
/// for the manifest `enforced`: None when that claim judged another manifest, or none yet, or no
/// grace of a missing consent ends.
pub async fn consent_deadline(
    conn: &mut PgConnection,
    device: &Pseudonym,
    manifest: &str,
    enforced: &str,
) -> anyhow::Result<Option<OffsetDateTime>> {
    Ok(sqlx::query_scalar(
        "SELECT consent_until FROM devices \
         WHERE pseudonym = $1 AND manifest_hash = $2 AND consent_manifest = $3",
    )
    .bind(device.as_str())
    .bind(manifest)
    .bind(enforced)
    .fetch_optional(conn)
    .await?
    .flatten())
}

/// A device that the sweep just reported inactive, as stored.
#[derive(Debug, PartialEq, Eq)]
pub struct WentInactive {
    pub device: Pseudonym,
    /// The time of the mark, by the clock of the database. It is the time of the event.
    pub inactive_at: OffsetDateTime,
    /// The time of the newest claim of the device, by the clock of the database.
    pub last_claim_at: OffsetDateTime,
    /// The transition counter of the device after this change.
    pub state_seq: i64,
    /// The invitation the note of the event comes from.
    pub invitation: Option<String>,
}

/// How many devices one sweep statement selects, locks and marks at most. A claim, a revocation or
/// an acceptance that wants a device the statement holds waits for these devices at most.
pub const SWEEP_BATCH: i64 = 50;

/// Where the next sweep statement of a run goes on: after the last candidate of this one, whether
/// the statement marked it or skipped it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cursor {
    last_claim_at: OffsetDateTime,
    pseudonym: String,
}

/// What one sweep statement did: the devices it marked, for the events, and where the run goes on.
/// `next` is None when the statement saw fewer candidates than a batch, so the run ends. A marked
/// row whose pseudonym is not in the format of a pseudonym has no event.
pub struct Swept {
    pub gone: Vec<WentInactive>,
    pub next: Option<Cursor>,
}

/// The manifest hash the sweep decides under, with the number of the parameter that holds the hash
/// of the file manifest this gateway runs: the active database manifest version when there is one,
/// else that file manifest. Every gateway reads it for itself, so no table keeps a copy of it.
fn enforced_hash(file_hash: &str) -> String {
    format!("COALESCE((SELECT m.hash FROM manifest_versions m WHERE m.active), {file_hash})")
}

/// What the row of `device_activity a` says about a silent device: it is not marked yet, the gateway
/// has heard the device (`first_claim_seen`), its manifest has an inactivity rule and a stored
/// threshold, and its last claim, by the clock of the database, is older than that threshold. A row
/// without a stored threshold (one that the migration wrote, before a start of a gateway with a
/// threshold) is not silent, and neither is a row of a device that was never heard. The selection,
/// the lock step and the mark use this one text, so the lock step sees a row that a claim changed
/// after the selection.
const SILENT_ROW: &str = "a.inactive_reported_at IS NULL AND NOT a.no_rule \
    AND a.threshold IS NOT NULL AND a.first_claim_seen \
    AND a.last_claim_at < clock_timestamp() - a.threshold";

/// What the registrations say about a silent device: not revoked under any manifest.
const NOT_REVOKED: &str =
    "NOT EXISTS (SELECT 1 FROM devices r WHERE r.pseudonym = a.pseudonym AND r.state = 'revoked')";

/// Marks up to `SWEEP_BATCH` silent devices inactive. The registrations of the device decide, and no
/// writer keeps a copy of them: the statements read `device_activity`, `devices` and the active
/// row of `manifest_versions`, never a manifest document. `file_hash` is the hash of the file
/// manifest this gateway runs, for a database with no active manifest version.
///
/// 1. It selects at most `SWEEP_BATCH` candidates after `after`, oldest claim first, without a lock:
///    approved, not revoked, registered under the enforced manifest, silent.
/// 2. It runs one SQL statement in a transaction of its own, which locks the rows of those candidates
///    in `device_activity` with `FOR UPDATE SKIP LOCKED`, and for each of them the one registration
///    under the enforced manifest with `FOR SHARE SKIP LOCKED` (one row per device, so at most
///    `SWEEP_BATCH` of each), tests the condition again on the rows it locked, and marks the devices
///    that still pass, with the next `state_seq`. It never waits for a row: a device that another
///    transaction holds is left for the next run.
/// 3. It commits at once. A claim, a revocation, an approval change or an acceptance that wants one
///    of the locked rows waits for this one statement. A change that committed before the lock is
///    seen by the test again.
///
/// A marked row whose pseudonym is not in the format of a pseudonym has no event: one bounded
/// warning per statement counts them. The result lists the devices in the order of their claim.
pub async fn mark_silent(
    db: &PgPool,
    hooks: &Hooks,
    file_hash: &str,
    after: Option<&Cursor>,
) -> anyhow::Result<Swept> {
    type Row = (String, OffsetDateTime, OffsetDateTime, i64, Option<String>);
    let enforced = enforced_hash("$4");
    let candidates: Vec<(String, OffsetDateTime)> = sqlx::query_as(&format!(
        "SELECT a.pseudonym, a.last_claim_at FROM device_activity a \
         WHERE ($1::timestamptz IS NULL OR (a.last_claim_at, a.pseudonym) > ($1, $2::text)) \
           AND {SILENT_ROW} \
           AND EXISTS (SELECT 1 FROM devices d WHERE d.pseudonym = a.pseudonym \
                       AND d.manifest_hash = {enforced} AND d.state = 'approved') \
           AND {NOT_REVOKED} \
         ORDER BY a.last_claim_at, a.pseudonym LIMIT $3"
    ))
    .bind(after.map(|cursor| cursor.last_claim_at))
    .bind(after.map(|cursor| cursor.pseudonym.as_str()))
    .bind(SWEEP_BATCH)
    .bind(file_hash)
    .fetch_all(db)
    .await?;
    let next = candidates
        .last()
        .filter(|_| i64::try_from(candidates.len()).is_ok_and(|seen| seen >= SWEEP_BATCH))
        .map(|(pseudonym, last_claim_at)| Cursor {
            last_claim_at: *last_claim_at,
            pseudonym: pseudonym.clone(),
        });
    hooks.hit("sweep_selected").await;
    if candidates.is_empty() {
        return Ok(Swept { gone: vec![], next });
    }
    let pseudonyms: Vec<String> = candidates
        .into_iter()
        .map(|(pseudonym, _)| pseudonym)
        .collect();
    let enforced = enforced_hash("$2");
    let mut tx = db.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *tx)
        .await?;
    // One statement. In READ COMMITTED a row lock follows a row that a transaction changed after the
    // snapshot of the statement to its newest version and tests the WHERE of the lock again, so a
    // claim or a revocation that committed after the selection leaves the device out of `locked` or
    // `held`. The mark then updates only the devices of both.
    let rows: Vec<Row> = sqlx::query_as(&format!(
        "WITH locked AS MATERIALIZED ( \
             SELECT a.pseudonym FROM device_activity a \
             WHERE a.pseudonym = ANY($1) AND {SILENT_ROW} \
             ORDER BY a.pseudonym FOR UPDATE OF a SKIP LOCKED \
         ), held AS MATERIALIZED ( \
             SELECT d.pseudonym FROM devices d \
             WHERE d.pseudonym = ANY(ARRAY(SELECT pseudonym FROM locked)) \
               AND d.manifest_hash = {enforced} AND d.state = 'approved' \
             ORDER BY d.pseudonym FOR SHARE OF d SKIP LOCKED \
         ) \
         UPDATE device_activity a \
         SET inactive_reported_at = clock_timestamp(), state_seq = a.state_seq + 1 \
         FROM held h \
         WHERE a.pseudonym = h.pseudonym AND {SILENT_ROW} AND {NOT_REVOKED} \
         RETURNING a.pseudonym, a.inactive_reported_at, a.last_claim_at, a.state_seq, a.invitation"
    ))
    .bind(&pseudonyms)
    .bind(file_hash)
    .fetch_all(&mut *tx)
    .await?;
    hooks.hit("sweep_locked").await;
    tx.commit().await?;
    let mut unparsable = vec![];
    let mut gone: Vec<WentInactive> = rows
        .into_iter()
        .filter_map(
            |(pseudonym, inactive_at, last_claim_at, state_seq, invitation)| {
                match Pseudonym::try_from(pseudonym.clone()) {
                    Ok(device) => Some(WentInactive {
                        device,
                        inactive_at,
                        last_claim_at,
                        state_seq,
                        invitation,
                    }),
                    Err(_) => {
                        unparsable.push(pseudonym);
                        None
                    }
                }
            },
        )
        .collect();
    if let Some(first) = unparsable.first() {
        // One short line for the statement, whatever the size of the batch.
        let shown: String = first.chars().take(80).collect();
        eprintln!(
            "WARNING: {} devices were marked inactive with a pseudonym that is not in the format of a pseudonym, so they have no event; the first is {shown:?}",
            unparsable.len()
        );
    }
    gone.sort_by_key(|device| device.last_claim_at);
    Ok(Swept { gone, next })
}

/// How many rows one threshold statement changes at most.
const FILL_BATCH: i64 = 500;

/// How many times the whole start looks again, one second apart, at the rows that another
/// transaction held. All manifest hashes and the `INACTIVE_AFTER` fill share this budget, so the
/// start waits about `FILL_RETRIES` seconds at most before the port opens. The look before the
/// waits is not counted.
const FILL_RETRIES: u32 = 10;
const FILL_RETRY_WAIT: std::time::Duration = std::time::Duration::from_secs(1);

/// Gives rows without a threshold `seconds`, until none is left or the shared `waits` run out.
/// With `manifest`, only the rows that migration 0015 built from that hash. A row that another
/// transaction holds is skipped by the pass that meets it, so the rows still missing after a pass
/// are the held ones: the start passes again at once, then waits one second per look while `waits`
/// lasts. Only rows that still have no threshold change, so a claim that stores one meanwhile is
/// never overwritten, and no statement waits for a row. When rows are still missing after the last
/// look, the start logs a warning and goes on.
async fn fill_thresholds(
    db: &PgPool,
    hooks: &Hooks,
    waits: &mut u32,
    seconds: i64,
    manifest: Option<&str>,
) -> anyhow::Result<u64> {
    let mut changed = fill_pass(db, seconds, manifest).await?;
    if missing_threshold(db, manifest).await? {
        changed += fill_pass(db, seconds, manifest).await?;
    }
    while *waits > 0 && missing_threshold(db, manifest).await? {
        *waits -= 1;
        hooks.hit("fill_retry_wait").await;
        tokio::time::sleep(FILL_RETRY_WAIT).await;
        changed += fill_pass(db, seconds, manifest).await?;
    }
    if missing_threshold(db, manifest).await? {
        eprintln!(
            "WARNING: some devices still have no inactive threshold, because other transactions held their rows during the start; a later start sets it when that replica gets the row lock and knows the threshold, and the next claim of each device sets it"
        );
    }
    Ok(changed)
}

/// What one fill statement reports: the rows it locked, the last of them in the order of the
/// statement (so a cursor never differs from the sort), and the rows it changed.
type Filled = (i64, Option<String>, i64);

/// One walk over the rows that lack a threshold, from the first pseudonym. Each statement locks at
/// most `FILL_BATCH` rows with `SKIP LOCKED` at READ COMMITTED, and the next statement starts after
/// the last pseudonym of the batch the database returned, so the walk never reads a row it has
/// passed. Returns the rows it changed.
async fn fill_pass(db: &PgPool, seconds: i64, manifest: Option<&str>) -> anyhow::Result<u64> {
    let first = fill_statement("");
    let later = fill_statement("AND b.pseudonym > $4");
    let mut changed = 0;
    let mut after: Option<String> = None;
    loop {
        let mut tx = db.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        let statement = if after.is_some() { &later } else { &first };
        let mut query = sqlx::query_as(statement)
            .bind(seconds)
            .bind(manifest)
            .bind(FILL_BATCH);
        if let Some(cursor) = after.as_deref() {
            query = query.bind(cursor);
        }
        let (locked, last, filled): Filled = query.fetch_one(&mut *tx).await?;
        tx.commit().await?;
        changed += u64::try_from(filled).unwrap_or(0);
        match last {
            Some(last) if locked >= FILL_BATCH => after = Some(last),
            _ => return Ok(changed),
        }
    }
}

/// The statement of one fill batch; `cursor` is empty for the first batch, else the condition that
/// starts after the pseudonym bound as `$4`. Binds `$1` the seconds, `$2` the manifest hash or
/// null, `$3` the batch size.
fn fill_statement(cursor: &str) -> String {
    format!(
        "WITH batch AS MATERIALIZED ( \
             SELECT b.pseudonym FROM device_activity b \
             WHERE b.threshold IS NULL AND NOT b.no_rule \
               AND ($2::text IS NULL OR b.threshold_manifest = $2) {cursor} \
             ORDER BY b.pseudonym LIMIT $3 FOR UPDATE SKIP LOCKED), \
         filled AS ( \
             UPDATE device_activity a SET threshold = $1::bigint * interval '1 second' \
             FROM batch WHERE a.pseudonym = batch.pseudonym \
               AND a.threshold IS NULL AND NOT a.no_rule \
             RETURNING a.pseudonym) \
         SELECT (SELECT count(*) FROM batch), (SELECT max(pseudonym) FROM batch), \
                (SELECT count(*) FROM filled)"
    )
}

/// Whether a row that the fill can give a threshold has none yet.
async fn missing_threshold(db: &PgPool, manifest: Option<&str>) -> anyhow::Result<bool> {
    let missing: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM device_activity b \
           WHERE b.threshold IS NULL AND NOT b.no_rule \
             AND ($1::text IS NULL OR b.threshold_manifest = $1))",
    )
    .bind(manifest)
    .fetch_one(db)
    .await?;
    Ok(missing)
}

/// At start: gives the rows that migration 0015 wrote without a threshold (no claim since) the
/// inactive threshold the gateway can name for them. `INACTIVE_AFTER` wins when it is set, for every
/// such row. Without it, a row takes the inactivity rule of the manifest version that the database
/// stores under the hash that the migration stored in `threshold_manifest` (the hash of the
/// registration it built the row from, not the current hash of any registration, which an acceptance
/// changes), so a device that claimed under a manifest with 48 hours keeps 48 hours after it
/// accepted another manifest. Only stored versions count, never the manifest file of this gateway:
/// the hash of the file can equal a registration while no version is stored. A row whose manifest is
/// not stored, or has no inactivity rule, stays without a threshold, and the sweep never marks it.
/// A row that a claim stored a threshold for, or that has no rule, stays. Each statement changes at
/// most `FILL_BATCH` rows, so no statement holds the table for long. The whole start waits for held
/// rows at most `FILL_RETRIES` seconds, whatever the number of manifest hashes. Returns the rows it
/// changed.
pub async fn set_missing_thresholds(db: &PgPool, hooks: &Hooks, rule: Rule) -> anyhow::Result<u64> {
    let mut waits = FILL_RETRIES;
    if let Some(seconds) = rule.seconds(None) {
        return fill_thresholds(db, hooks, &mut waits, seconds, None).await;
    }
    let hashes: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT threshold_manifest FROM device_activity \
         WHERE threshold IS NULL AND NOT no_rule AND threshold_manifest IS NOT NULL",
    )
    .fetch_all(db)
    .await?;
    let mut manifests = Manifests::new(db, None);
    let mut changed = 0;
    for hash in hashes {
        let Some(manifest) = manifests.get(&hash).await? else {
            continue;
        };
        let Some(seconds) = Rule::default().seconds(Some(manifest)) else {
            continue;
        };
        changed += fill_thresholds(db, hooks, &mut waits, seconds, Some(&hash)).await?;
    }
    Ok(changed)
}

/// How long an event waits for its optional note.
const NOTE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// The notes of the invitations `hashes`, all in one query with one time limit, for the events of one
/// sweep batch. The note is optional: when the read fails or times out, the events go without it
/// and the marks stand.
pub async fn invitation_notes(db: &PgPool, hashes: &[String]) -> HashMap<String, String> {
    if hashes.is_empty() {
        return HashMap::new();
    }
    let read = sqlx::query_as::<_, (String, String)>(
        "SELECT hash, note FROM invitations WHERE hash = ANY($1)",
    )
    .bind(hashes)
    .fetch_all(db);
    let tried = match tokio::time::timeout(NOTE_TIMEOUT, read).await {
        Ok(Ok(notes)) => return notes.into_iter().collect(),
        Ok(Err(error)) => format!("{error:#}"),
        Err(_) => "timed out".to_owned(),
    };
    eprintln!(
        "WARNING: the notes of {} invitations were not read, so their events go without them: {tried}",
        hashes.len()
    );
    HashMap::new()
}

/// The note of the invitation `invitation` (its hash), as the claim transaction captured it, read
/// after the commit with the time limit of `invitation_notes`; empty when there is none or the read
/// fails. The invitation id comes from the enrolment the claim was made under, so an acceptance that
/// deletes that enrolment after the commit cannot change the note.
pub async fn note_of_invitation(db: &PgPool, invitation: Option<&str>) -> String {
    let Some(invitation) = invitation else {
        return String::new();
    };
    invitation_notes(db, &[invitation.to_owned()])
        .await
        .remove(invitation)
        .unwrap_or_default()
}

/// The note of the invitation this device enrolled with under `manifest_hash`, else of its newest
/// enrolment, which is the one a manifest acceptance kept; empty when it has none.
pub async fn note(
    conn: &mut PgConnection,
    device: &Pseudonym,
    manifest_hash: &str,
) -> anyhow::Result<String> {
    let note: Option<Option<String>> = sqlx::query_scalar(
        "SELECT i.note FROM devices d LEFT JOIN invitations i ON i.hash = d.invitation \
         WHERE d.pseudonym = $1 ORDER BY d.manifest_hash = $2 DESC, d.enrolled_at DESC LIMIT 1",
    )
    .bind(device.as_str())
    .bind(manifest_hash)
    .fetch_optional(conn)
    .await?;
    Ok(note.flatten().unwrap_or_default())
}

/// One enrolment as `devices list --json` prints it. The last claim fields are the gateway's last
/// claim decision for this enrolment: null and empty until the device sends a claim.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct DeviceRow {
    pub pseudonym: String,
    /// The first 12 hex digits of the pseudonym: what the owner reads out to IT.
    pub code: String,
    pub state: String,
    /// The note of the invitation the device enrolled with; empty when it has none.
    pub note: String,
    pub enrolled_at: String,
    pub manifest_hash: String,
    /// When the gateway decided the last claim of this enrolment, as `enrolled_at` is written.
    pub last_claim_at: Option<String>,
    /// `accepted`, `accepted_with_warnings` or `denied`.
    pub last_result: Option<String>,
    /// The warnings of an accepted claim, or the reasons of a denied one.
    pub last_reasons: Vec<String>,
    /// When the certificate of this enrolment's last accepted claim ends, as `enrolled_at` is
    /// written. Null after a denial and before the first claim.
    pub access_until: Option<String>,
    /// The standing of the device, with the same values as `claims list`. `json_rows` sets it.
    pub standing: Standing,
    /// The controls that fail on the manifest of this enrolment, oldest start first. Empty when none
    /// fails. A control that the enforced manifest no longer has is left out.
    pub failing: Vec<FailingControl>,
}

/// A control that fails on the manifest of an enrolment, as `devices list --json` prints it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FailingControl {
    pub control: String,
    /// When the control began to fail, as `enrolled_at` is written. For a control whose result the
    /// last claim did not report, when that claim first missed it.
    pub first_failed_at: String,
    /// When the grace of the control ends, as `enrolled_at` is written: the end the last decision
    /// that updated this grace left, which is now plus the grace that remained. Null when the grace
    /// never ends, for a row that a gateway pod of an earlier version wrote during a rolling update
    /// (the next claim stores the end), and for every control of a device whose last claim was
    /// denied: access is already denied, so no grace is left.
    pub deadline: Option<String>,
}

/// The columns of an enrolment as `rows` selects them.
type RawRow = (
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<Vec<String>>,
    Option<String>,
    Option<OffsetDateTime>,
    OffsetDateTime,
    Option<String>,
    Option<OffsetDateTime>,
    Option<OffsetDateTime>,
    Option<bool>,
);

/// A control that fails, as the database holds it: the start of the failure, or of the miss when the
/// claim did not report the control, and the end of its grace.
struct StoredFailure {
    control: String,
    since: OffsetDateTime,
    ends: Option<OffsetDateTime>,
    omitted: bool,
}

/// The failing controls of one enrolment, oldest start first, then by control. A control the claim
/// did not report shows its own start, not the grace start it also stored. A control that the
/// enforced manifest no longer has is left out. The order is set before the times are cut to whole
/// seconds.
fn failing_controls(
    mut stored: Vec<StoredFailure>,
    enforced: Option<&Manifest>,
) -> Vec<FailingControl> {
    stored.retain(|failure| {
        enforced.is_none_or(|m| m.body().controls.iter().any(|c| c.id == failure.control))
    });
    let missed: Vec<String> = stored
        .iter()
        .filter(|failure| failure.omitted)
        .map(|failure| failure.control.clone())
        .collect();
    stored.retain(|failure| failure.omitted || !missed.contains(&failure.control));
    stored.sort_by(|a, b| {
        a.since
            .cmp(&b.since)
            .then_with(|| a.control.cmp(&b.control))
    });
    stored
        .into_iter()
        .map(|failure| FailingControl {
            control: failure.control,
            first_failed_at: rfc3339_secs(failure.since),
            deadline: failure.ends.map(rfc3339_secs),
        })
        .collect()
}

impl DeviceRow {
    fn new(
        state: String,
        pseudonym: String,
        manifest_hash: String,
        enrolled_at: String,
        note: Option<String>,
    ) -> Self {
        DeviceRow {
            code: pseudonym
                .strip_prefix("pseudonym:")
                .unwrap_or(&pseudonym)
                .chars()
                .take(12)
                .collect(),
            pseudonym,
            state,
            note: note.unwrap_or_default(),
            enrolled_at,
            manifest_hash,
            last_claim_at: None,
            last_result: None,
            last_reasons: vec![],
            access_until: None,
            standing: Standing::Inactive,
            failing: vec![],
        }
    }

    fn with_access_until(mut self, until: Option<String>) -> Self {
        self.access_until = until;
        self
    }

    fn with_last_claim(
        mut self,
        at: Option<String>,
        result: Option<String>,
        reasons: Option<Vec<String>>,
    ) -> Self {
        self.last_claim_at = at;
        self.last_result = result;
        self.last_reasons = reasons.unwrap_or_default();
        self
    }
}

/// One enrolment row with its last claim decision. The decision is None until the device
/// sends a claim.
struct DecidedRow {
    row: DeviceRow,
    decision: Option<LastDecision>,
    failures: Vec<FailingControl>,
}

/// Every enrolment, oldest first, with its last claim decision and its failing controls. One
/// statement reads the enrolments, the stored grace of each failing control and the controls the
/// last claim did not report (an omission whose `seen_at` is not the `last_claim_at` of its enrolment
/// is left out: a claim that this table did not see came after it), so the rows, the standings made from them and the failing controls
/// come from one snapshot. When a manifest is enforced, a control it no longer has is left out.
async fn enrolments(db: &PgPool, enforced: Option<&Manifest>) -> anyhow::Result<Vec<DecidedRow>> {
    let rows: Vec<RawRow> = sqlx::query_as(
        "SELECT d.state, d.pseudonym, d.manifest_hash, \
                to_char(d.enrolled_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), i.note, \
                to_char(d.last_claim_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), \
                d.last_result, d.last_reasons, \
                to_char(d.last_access_until AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), \
                d.last_claim_at, d.enrolled_at, \
                f.control, f.since, f.ends, f.omitted \
         FROM devices d \
         LEFT JOIN invitations i ON i.hash = d.invitation \
         LEFT JOIN ( \
             SELECT pseudonym, manifest_hash, control, first_failed_at AS since, grace_ends_at AS ends, false AS omitted \
             FROM control_failures \
             UNION ALL \
             SELECT o.pseudonym, o.manifest_hash, o.control, o.missing_since, NULL::timestamptz, true \
             FROM control_omissions o \
             JOIN devices od ON od.pseudonym = o.pseudonym AND od.manifest_hash = o.manifest_hash \
             WHERE o.seen_at = od.last_claim_at \
         ) f ON f.pseudonym = d.pseudonym AND f.manifest_hash = d.manifest_hash \
         ORDER BY d.enrolled_at, d.pseudonym, d.manifest_hash, f.control, f.omitted",
    )
    .fetch_all(db)
    .await?;
    let mut decided: Vec<DecidedRow> = Vec::new();
    let mut stored: Vec<Vec<StoredFailure>> = Vec::new();
    for (
        state,
        pseudonym,
        manifest,
        enrolled,
        note,
        last_at,
        last_result,
        last_reasons,
        until,
        claimed_at,
        enrolled_at,
        control,
        since,
        ends,
        omitted,
    ) in rows
    {
        let same = decided
            .last()
            .is_some_and(|d| d.row.pseudonym == pseudonym && d.row.manifest_hash == manifest);
        if !same {
            let decision = claimed_at.map(|at| LastDecision {
                at,
                denied: last_result.as_deref() == Some("denied"),
                warned: last_result.as_deref() == Some("accepted_with_warnings"),
                manifest: manifest.clone(),
                enrolled_at,
            });
            let row = DeviceRow::new(state, pseudonym, manifest, enrolled, note)
                .with_last_claim(last_at, last_result, last_reasons)
                .with_access_until(until);
            decided.push(DecidedRow {
                row,
                decision,
                failures: Vec::new(),
            });
            stored.push(Vec::new());
        }
        if let (Some(control), Some(since), Some(group)) = (control, since, stored.last_mut()) {
            group.push(StoredFailure {
                control,
                since,
                ends,
                omitted: omitted.unwrap_or(false),
            });
        }
    }
    for (row, group) in decided.iter_mut().zip(stored) {
        row.failures = failing_controls(group, enforced);
    }
    Ok(decided)
}

/// The newest claim decision of each device over its enrolments, keyed by pseudonym. A device
/// without a decision has no entry.
fn newest_decisions(enrolments: &[DecidedRow]) -> HashMap<String, LastDecision> {
    let mut newest: HashMap<String, LastDecision> = HashMap::new();
    for enrolment in enrolments {
        let Some(decision) = &enrolment.decision else {
            continue;
        };
        let pseudonym = &enrolment.row.pseudonym;
        match newest.get(pseudonym) {
            Some(current) if !decision.is_newer_than(current) => {}
            _ => {
                newest.insert(pseudonym.clone(), decision.clone());
            }
        }
    }
    newest
}

/// The lines of `devices list`. A device in grace or non-compliant gets one line per failing
/// control, with the time the control began to fail and the end of its grace when the row holds one.
pub fn render(rows: &[DeviceRow]) -> String {
    let mut out = String::new();
    for row in rows {
        let manifest = row.manifest_hash.get(..19).unwrap_or(&row.manifest_hash);
        out.push_str(&format!(
            "{:<9} {}  {manifest}  {}  {}\n",
            row.state, row.pseudonym, row.enrolled_at, row.note
        ));
        if matches!(row.standing, Standing::InGrace | Standing::NonCompliant) {
            for failing in &row.failing {
                let since = minute_utc(&failing.first_failed_at);
                let ends = failing.deadline.as_deref().map_or_else(String::new, |end| {
                    format!(", grace ends {}", minute_utc(end))
                });
                out.push_str(&format!("    {} since {since}{ends}\n", failing.control));
            }
        }
    }
    out
}

/// `2026-10-12T09:00:00Z` as `2026-10-12 09:00 UTC`, the time `devices list` prints.
fn minute_utc(stamp: &str) -> String {
    match (stamp.get(..10), stamp.get(11..16)) {
        (Some(day), Some(time)) => format!("{day} {time} UTC"),
        _ => stamp.to_owned(),
    }
}

/// `devices list`: the rows of `devices list --json`, printed as lines.
pub async fn list(
    db: &PgPool,
    startup: Option<&Manifest>,
    inactive_after: Option<Duration>,
) -> anyhow::Result<String> {
    Ok(render(&json_rows(db, startup, inactive_after).await?))
}

/// The rows of `devices list --json`, each with the standing of its device. The standing comes from
/// the newest decision over the enrolments that the same statement read. A device with several
/// enrolments is judged once. When that decision is denied, no row of the device shows a grace end.
pub async fn json_rows(
    db: &PgPool,
    startup: Option<&Manifest>,
    inactive_after: Option<Duration>,
) -> anyhow::Result<Vec<DeviceRow>> {
    let enrolments = enrolments(db, startup).await?;
    let newest = newest_decisions(&enrolments);
    let mut manifests = Manifests::new(db, startup);
    let mut standings: HashMap<String, Standing> = HashMap::new();
    let now = OffsetDateTime::now_utc();
    let mut rows = Vec::with_capacity(enrolments.len());
    for enrolment in enrolments {
        let DecidedRow {
            mut row, failures, ..
        } = enrolment;
        row.failing = failures;
        // A denied newest decision leaves no grace to count on any enrolment of the device.
        if newest.get(&row.pseudonym).is_some_and(|last| last.denied) {
            for failing in &mut row.failing {
                failing.deadline = None;
            }
        }
        if !standings.contains_key(&row.pseudonym) {
            let standing = match newest.get(&row.pseudonym) {
                Some(last) => {
                    let threshold =
                        inactive_threshold(&mut manifests, &last.manifest, inactive_after).await?;
                    standing::standing(Some(last), threshold, now)
                }
                None => standing::standing(None, None, now),
            };
            standings.insert(row.pseudonym.clone(), standing);
        }
        row.standing = standings[&row.pseudonym];
        rows.push(row);
    }
    Ok(rows)
}

/// `devices list --json`: an array with one object per enrolment.
pub async fn list_json(
    db: &PgPool,
    startup: Option<&Manifest>,
    inactive_after: Option<Duration>,
) -> anyhow::Result<String> {
    Ok(serde_json::to_string_pretty(&json_rows(db, startup, inactive_after).await?)? + "\n")
}

/// How many devices are in each state. A device with several enrolments counts once per state.
#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct StateCounts {
    pub pending: u64,
    pub approved: u64,
    pub revoked: u64,
}

pub async fn counts(db: &PgPool) -> anyhow::Result<StateCounts> {
    let rows: Vec<(String, i64)> =
        sqlx::query_as("SELECT state, count(DISTINCT pseudonym) FROM devices GROUP BY state")
            .fetch_all(db)
            .await?;
    let mut counts = StateCounts::default();
    for (state, number) in rows {
        let number = u64::try_from(number)?;
        match State::parse(&state)? {
            State::Pending => counts.pending = number,
            State::Approved => counts.approved = number,
            State::Revoked => counts.revoked = number,
        }
    }
    Ok(counts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list_names_each_failing_control_of_a_device_in_grace_and_no_other() {
        let device = |standing| {
            let mut row = DeviceRow::new(
                "approved".into(),
                "pseudonym:0123456789abcdef".into(),
                "m".into(),
                "2026-10-01T08:00:00Z".into(),
                None,
            );
            row.standing = standing;
            row.failing = vec![
                FailingControl {
                    control: "firewall".into(),
                    first_failed_at: "2026-10-12T08:00:00Z".into(),
                    deadline: None,
                },
                FailingControl {
                    control: "os_patch_age_days".into(),
                    first_failed_at: "2026-10-12T09:00:00Z".into(),
                    deadline: Some("2026-10-19T09:00:00Z".into()),
                },
            ];
            row
        };
        let text = render(&[device(Standing::InGrace), device(Standing::Compliant)]);
        assert!(
            text.contains(
                "\n    os_patch_age_days since 2026-10-12 09:00 UTC, grace ends 2026-10-19 09:00 UTC\n"
            ),
            "a control with a stored deadline prints it next to the start: {text}"
        );
        assert!(
            text.contains("\n    firewall since 2026-10-12 08:00 UTC\n"),
            "a miss has its start and no end: {text}"
        );
        assert_eq!(text.matches(" since ").count(), 2, "{text}");
    }

    #[test]
    fn failing_controls_sort_by_the_stored_time_before_it_is_cut_to_seconds() {
        let at = |text: &str| open_pact_core::timestamp::parse_rfc3339(text).unwrap();
        let failure = |control: &str, since: &str, omitted: bool| StoredFailure {
            control: control.into(),
            since: at(since),
            ends: None,
            omitted,
        };
        let listed = failing_controls(
            vec![
                failure("a_control", "2026-10-12T09:00:00.900Z", false),
                failure("z_control", "2026-10-12T09:00:00.100Z", false),
                failure("m_control", "2026-10-02T00:00:00Z", true),
                failure("k_control", "2026-10-20T00:00:00Z", false),
                failure("k_control", "2026-10-01T00:00:00Z", true),
            ],
            None,
        );
        let names: Vec<_> = listed.iter().map(|f| f.control.as_str()).collect();
        assert_eq!(
            names,
            ["k_control", "m_control", "z_control", "a_control"],
            "the older stored time first. z_control began 0.8 s before a_control in the same second, \
             so it comes first although its name sorts later. k_control is the miss that replaces its \
             grace start"
        );
        assert_eq!(listed[0].first_failed_at, "2026-10-01T00:00:00Z");
        assert_eq!(listed[2].first_failed_at, listed[3].first_failed_at);
    }

    /// Migrations 0016 and 0017 change the schema only, one statement each, so each commits and
    /// releases its locks before the next. The gateway writes each omission at the next claim, as
    /// `grace::save` writes `first_failed_at`, so the upgrade needs no stop-first procedure.
    #[test]
    fn migrations_0016_and_0017_are_one_schema_statement_each_and_write_no_row() {
        let statements = |sql: &str| -> Vec<String> {
            let code: String = sql
                .lines()
                .filter(|line| !line.trim_start().starts_with("--"))
                .collect::<Vec<_>>()
                .join("\n")
                .to_uppercase();
            code.split(';')
                .map(str::trim)
                .filter(|statement| !statement.is_empty())
                .map(str::to_owned)
                .collect()
        };
        let alter = statements(include_str!("../migrations/0016_failing_since.sql"));
        assert_eq!(alter.len(), 1, "{alter:?}");
        assert!(
            alter[0].starts_with("ALTER TABLE CONTROL_FAILURES ADD COLUMN GRACE_ENDS_AT"),
            "{alter:?}"
        );
        let create = statements(include_str!("../migrations/0017_control_omissions.sql"));
        assert_eq!(create.len(), 1, "{create:?}");
        assert!(
            create[0].starts_with("CREATE TABLE CONTROL_OMISSIONS"),
            "{create:?}"
        );
        assert!(create[0].contains("MISSING_SINCE TIMESTAMPTZ NOT NULL"));
    }

    #[test]
    fn a_row_carries_the_code_the_owner_reads_out() {
        let hex = "0123456789abcdef".repeat(4);
        let row = DeviceRow::new(
            "pending".into(),
            format!("pseudonym:{hex}"),
            format!("sha256:{}", "ab".repeat(32)),
            "2026-11-02T10:00:00Z".into(),
            None,
        );
        assert_eq!(row.code, "0123456789ab");
        assert_eq!(row.note, "");
        let json = serde_json::to_value(&row).unwrap();
        assert_eq!(
            json,
            json!({
                "pseudonym": format!("pseudonym:{hex}"),
                "code": "0123456789ab",
                "state": "pending",
                "note": "",
                "enrolled_at": "2026-11-02T10:00:00Z",
                "failing": [],
                "manifest_hash": format!("sha256:{}", "ab".repeat(32)),
                "last_claim_at": null,
                "last_result": null,
                "last_reasons": [],
                "access_until": null,
                "standing": "inactive",
            })
        );
    }

    #[test]
    fn a_decision_becomes_a_result_with_its_warnings_or_reasons() {
        let words = |text: &[&str]| text.iter().map(|t| t.to_string()).collect::<Vec<_>>();
        assert_eq!(
            claim_outcome(&[], &[], Disclosure::Within),
            (ClaimResult::Accepted, vec![])
        );
        let warnings = words(&["firewall = unknown, access ends in 23h"]);
        assert_eq!(
            claim_outcome(&warnings, &[], Disclosure::Within),
            (ClaimResult::AcceptedWithWarnings, warnings.clone())
        );
        let reasons = words(&["device revoked"]);
        assert_eq!(
            claim_outcome(&[], &reasons, Disclosure::Within),
            (ClaimResult::Denied, reasons.clone())
        );
        let leaking =
            words(&["fictional_control = secret value is not an output the manifest allows"]);
        let (result, stored) = claim_outcome(&[], &leaking, Disclosure::Oversharing);
        assert_eq!(result, ClaimResult::Denied);
        assert_eq!(stored.len(), 1);
        assert!(!stored[0].contains("secret"), "{stored:?}");
    }

    #[test]
    fn the_text_list_keeps_its_columns() {
        let row = DeviceRow::new(
            "approved".into(),
            "pseudonym:aa".into(),
            format!("sha256:{}", "cd".repeat(32)),
            "2026-11-02T10:00:00Z".into(),
            Some("MacBook of K. Example".into()),
        );
        assert_eq!(
            render(&[row]),
            "approved  pseudonym:aa  sha256:cdcdcdcdcdcd  2026-11-02T10:00:00Z  MacBook of K. Example\n"
        );
    }

    #[test]
    fn approval_moves_only_pending_devices() {
        assert_eq!(
            State::Pending.after(Action::Approve),
            Ok(Some(State::Approved))
        );
        assert_eq!(State::Approved.after(Action::Approve), Ok(None));
        assert!(State::Revoked.after(Action::Approve).is_err());
    }

    #[test]
    fn revocation_is_final_and_repeats_change_nothing() {
        assert_eq!(
            State::Pending.after(Action::Revoke),
            Ok(Some(State::Revoked))
        );
        assert_eq!(
            State::Approved.after(Action::Revoke),
            Ok(Some(State::Revoked))
        );
        assert_eq!(State::Revoked.after(Action::Revoke), Ok(None));
    }

    #[test]
    fn only_approved_devices_may_claim() {
        assert_eq!(State::Pending.denial(), Some("device awaiting IT approval"));
        assert_eq!(State::Revoked.denial(), Some("device revoked"));
        assert_eq!(State::Approved.denial(), None);
        for s in [State::Pending, State::Approved, State::Revoked] {
            assert_eq!(State::parse(s.as_str()).unwrap(), s);
        }
    }

    #[test]
    fn full_pseudonym_accepts_bare_hex_and_rejects_prefixes() {
        let hex = "ab".repeat(32);
        assert_eq!(full_pseudonym(&hex).unwrap(), format!("pseudonym:{hex}"));
        assert!(full_pseudonym("abcd1234").is_err());
    }

    /// Run with TEST_DATABASE_URL set, as the other database tests.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn the_json_list_and_the_counts_follow_the_database() {
        let db = crate::testdb::fresh().await;
        let manifest = format!("sha256:{}", "ab".repeat(32));
        for (n, state) in [
            (1u8, "pending"),
            (2, "approved"),
            (3, "approved"),
            (4, "revoked"),
        ] {
            let pseudonym = format!("pseudonym:{}", hex::encode([n; 32]));
            crate::testdb::enrolled_device(&db, &pseudonym, &manifest).await;
            sqlx::query("UPDATE devices SET state = $1 WHERE pseudonym = $2")
                .bind(state)
                .bind(&pseudonym)
                .execute(&db)
                .await
                .unwrap();
        }
        let listed: Value =
            serde_json::from_str(&list_json(&db, None, None).await.unwrap()).unwrap();
        let listed = listed.as_array().unwrap();
        assert_eq!(listed.len(), 4);
        assert_eq!(listed[0]["code"], "010101010101");
        assert_eq!(listed[0]["state"], "pending");
        assert_eq!(listed[0]["manifest_hash"], manifest);
        assert!(listed[0]["enrolled_at"].as_str().unwrap().ends_with('Z'));
        assert_eq!(listed[0]["note"], "");
        assert_eq!(list(&db, None, None).await.unwrap().lines().count(), 4);
        assert_eq!(
            counts(&db).await.unwrap(),
            StateCounts {
                pending: 1,
                approved: 2,
                revoked: 1
            }
        );
    }

    /// Run with TEST_DATABASE_URL set, as the other database tests.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_proof_reads_approval_and_entries_from_one_snapshot() {
        let db = crate::testdb::fresh().await;
        let manifest = format!("sha256:{}", "ab".repeat(32));
        let device = format!("pseudonym:{}", hex::encode([7u8; 32]));
        crate::testdb::enrolled_device(&db, &device, &manifest).await;
        let commitment = commitment("00", &device).unwrap();
        {
            let mut conn = db.acquire().await.unwrap();
            translog::append(
                &mut conn,
                EntryKind::DeviceEnrolled,
                json!({ "commitment": commitment }),
            )
            .await
            .unwrap();
        }
        let pseudonym = Pseudonym::try_from(device.clone()).unwrap();
        let mut tx = translog::begin_proof(&db).await.unwrap();
        let read = bound(&mut tx, &pseudonym, &manifest)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read.state, State::Approved);
        // Another connection revokes the device and commits while the proof transaction is open.
        apply(&db, &device, Action::Revoke).await.unwrap();
        let again = bound(&mut tx, &pseudonym, &manifest)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            again.state,
            State::Approved,
            "the proof transaction saw a revocation that came after its snapshot"
        );
        let entries = translog::mine(&mut tx, 1, &manifest, &commitment)
            .await
            .unwrap();
        assert_eq!(
            entries.len(),
            1,
            "the entries were read from a later snapshot"
        );
        tx.commit().await.unwrap();
        // A proof that starts after the revocation reads it: the handler answers 403 here.
        let mut tx = translog::begin_proof(&db).await.unwrap();
        let later = bound(&mut tx, &pseudonym, &manifest)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(later.state, State::Revoked);
        tx.commit().await.unwrap();
    }

    #[test]
    fn a_threshold_above_3650_days_is_refused_and_a_stored_one_is_clamped() {
        assert!(check_threshold(None, "INACTIVE_AFTER").is_ok());
        assert!(check_threshold(Some(Duration::days(3650)), "INACTIVE_AFTER").is_ok());
        let error = check_threshold(Some(Duration::days(3651)), "INACTIVE_AFTER")
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("INACTIVE_AFTER") && error.contains("3651") && error.contains("3650"),
            "{error}"
        );
        // INACTIVE_AFTER=4294967295m is a valid value of the parser, and 8000 years.
        let huge = crate::standing::parse_inactive_after(Some("4294967295m"))
            .unwrap()
            .unwrap();
        assert!(check_threshold(Some(huge), "INACTIVE_AFTER").is_err());
        let rule = Rule {
            inactive_after: Some(huge),
        };
        assert_eq!(rule.seconds(None), Some(3650 * 86_400));
    }

    /// Run with TEST_DATABASE_URL set, as the other database tests.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn the_note_comes_from_the_invitation_the_device_used() {
        let db = crate::testdb::fresh().await;
        let manifest = format!("sha256:{}", "ab".repeat(32));
        let named = format!("pseudonym:{}", "01".repeat(32));
        let plain = format!("pseudonym:{}", "02".repeat(32));
        crate::testdb::enrolled_device(&db, &named, &manifest).await;
        crate::testdb::enrolled_device(&db, &plain, &manifest).await;
        let hash = format!("sha256:{}", "cd".repeat(32));
        sqlx::query("INSERT INTO invitations (hash, note, expires_at) VALUES ($1, 'Laptop, Example Person', now() + interval '1 day')")
            .bind(&hash)
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("UPDATE devices SET invitation = $1 WHERE pseudonym = $2")
            .bind(&hash)
            .bind(&named)
            .execute(&db)
            .await
            .unwrap();
        let mut conn = db.acquire().await.unwrap();
        let named = Pseudonym::try_from(named).unwrap();
        let plain = Pseudonym::try_from(plain).unwrap();
        assert_eq!(
            note(&mut conn, &named, &manifest).await.unwrap(),
            "Laptop, Example Person"
        );
        assert_eq!(note(&mut conn, &plain, &manifest).await.unwrap(), "");
        // A manifest acceptance renames the enrolment, so a manifest the device has no enrolment
        // under gives the note of its newest enrolment.
        let other = format!("sha256:{}", "ef".repeat(32));
        assert_eq!(
            note(&mut conn, &named, &other).await.unwrap(),
            "Laptop, Example Person"
        );
        let nobody = Pseudonym::try_from(format!("pseudonym:{}", "03".repeat(32))).unwrap();
        assert_eq!(note(&mut conn, &nobody, &manifest).await.unwrap(), "");
    }

    /// Run with TEST_DATABASE_URL set, as the other database tests.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn the_json_list_gives_each_device_its_standing() {
        let db = crate::testdb::fresh().await;
        let demo = Manifest::parse(include_bytes!("../../../examples/manifest.toml")).unwrap();
        let manifest = demo.hash().to_string();
        let old = format!("pseudonym:{}", hex::encode([5u8; 32]));
        let fresh = format!("pseudonym:{}", hex::encode([6u8; 32]));
        let warned = format!("pseudonym:{}", hex::encode([8u8; 32]));
        crate::testdb::enrolled_device(&db, &old, &manifest).await;
        crate::testdb::enrolled_device(&db, &fresh, &manifest).await;
        crate::testdb::enrolled_device(&db, &warned, &manifest).await;
        for (device, sql) in [
            (
                &old,
                "UPDATE devices SET last_claim_at = now() - interval '10 hours', last_result = 'accepted', \
             last_access_until = now() - interval '9 hours' WHERE pseudonym = $1",
            ),
            (
                &fresh,
                "UPDATE devices SET last_claim_at = now() - interval '1 minute', last_result = 'accepted', \
             last_access_until = now() + interval '1 hour' WHERE pseudonym = $1",
            ),
            (
                &warned,
                "UPDATE devices SET last_claim_at = now() - interval '1 minute', \
             last_result = 'accepted_with_warnings', last_access_until = now() + interval '1 hour' \
             WHERE pseudonym = $1",
            ),
        ] {
            sqlx::query(sql).bind(device).execute(&db).await.unwrap();
        }
        let listed: Value =
            serde_json::from_str(&list_json(&db, Some(&demo), None).await.unwrap()).unwrap();
        let listed = listed.as_array().unwrap();
        let row = |code: &str| {
            listed
                .iter()
                .find(|row| row["code"] == code)
                .unwrap()
                .clone()
        };
        let stale = row("050505050505");
        assert_eq!(stale["standing"], "inactive");
        assert!(stale["access_until"].as_str().unwrap().ends_with('Z'));
        let current = row("060606060606");
        assert_eq!(current["standing"], "compliant");
        assert_eq!(current["last_result"], "accepted");
        let in_grace = row("080808080808");
        assert_eq!(in_grace["standing"], "in_grace");
        assert_eq!(in_grace["last_result"], "accepted_with_warnings");
    }

    /// Run with TEST_DATABASE_URL set, as the other database tests.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn the_list_shows_the_grace_end_each_claim_stored_and_orders_by_start() {
        let db = crate::testdb::fresh().await;
        let demo = Manifest::parse(include_bytes!("../../../examples/manifest.toml")).unwrap();
        let manifest = demo.hash().to_string();
        let device = format!("pseudonym:{}", hex::encode([9u8; 32]));
        crate::testdb::enrolled_device(&db, &device, &manifest).await;
        sqlx::query(
            "INSERT INTO control_failures (pseudonym, manifest_hash, control, first_failed_at, grace_ends_at) \
             VALUES ($1, $2, 'firewall', '2026-10-12T09:00:00Z', '2026-10-13T07:13:00Z'), \
                    ($1, $2, 'screen_lock', '2026-10-11T09:00:00Z', NULL)",
        )
        .bind(&device)
        .bind(&manifest)
        .execute(&db)
        .await
        .unwrap();
        let listed: Value =
            serde_json::from_str(&list_json(&db, Some(&demo), None).await.unwrap()).unwrap();
        assert_eq!(
            listed[0]["failing"],
            json!([
                {"control": "screen_lock", "first_failed_at": "2026-10-11T09:00:00Z", "deadline": null},
                {"control": "firewall", "first_failed_at": "2026-10-12T09:00:00Z", "deadline": "2026-10-13T07:13:00Z"},
            ]),
            "each deadline is the end the claim stored, null when none is stored, and the oldest start comes first"
        );
    }

    /// Run with TEST_DATABASE_URL set, as the other database tests.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn the_list_leaves_out_a_control_the_enforced_manifest_no_longer_has() {
        let db = crate::testdb::fresh().await;
        let demo = Manifest::parse(include_bytes!("../../../examples/manifest.toml")).unwrap();
        let manifest = demo.hash().to_string();
        let device = format!("pseudonym:{}", hex::encode([10u8; 32]));
        crate::testdb::enrolled_device(&db, &device, &manifest).await;
        sqlx::query(
            "INSERT INTO control_failures (pseudonym, manifest_hash, control, first_failed_at) \
             VALUES ($1, $2, 'retired_control', '2026-10-12T09:00:00Z')",
        )
        .bind(&device)
        .bind(&manifest)
        .execute(&db)
        .await
        .unwrap();
        let listed: Value =
            serde_json::from_str(&list_json(&db, Some(&demo), None).await.unwrap()).unwrap();
        assert_eq!(listed[0]["failing"], json!([]), "{listed}");
        let text = list(&db, Some(&demo), None).await.unwrap();
        assert!(!text.contains("retired_control"), "{text}");
    }

    /// Run with TEST_DATABASE_URL set, as the other database tests.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn the_list_shows_a_missing_control_at_its_own_start_without_a_deadline() {
        let db = crate::testdb::fresh().await;
        let demo = Manifest::parse(include_bytes!("../../../examples/manifest.toml")).unwrap();
        let manifest = demo.hash().to_string();
        let grace_device = format!("pseudonym:{}", hex::encode([11u8; 32]));
        let first_miss = format!("pseudonym:{}", hex::encode([12u8; 32]));
        crate::testdb::enrolled_device(&db, &grace_device, &manifest).await;
        crate::testdb::enrolled_device(&db, &first_miss, &manifest).await;
        sqlx::query(
            "INSERT INTO control_failures (pseudonym, manifest_hash, control, first_failed_at, grace_ends_at) \
             VALUES ($1, $2, 'firewall', '2026-10-01T09:00:00Z', '2026-10-02T09:00:00Z'), \
                    ($1, $2, 'screen_lock', '2026-10-11T09:00:00Z', '2026-10-13T07:13:00Z')",
        )
        .bind(&grace_device)
        .bind(&manifest)
        .execute(&db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO control_omissions (pseudonym, manifest_hash, control, missing_since, seen_at) \
             VALUES ($1, $2, 'firewall', '2026-10-12T09:00:00Z', '2026-10-12T09:00:00Z'), \
                    ($1, $2, 'retired_control', '2026-10-12T08:00:00Z', '2026-10-12T09:00:00Z')",
        )
        .bind(&grace_device)
        .bind(&manifest)
        .execute(&db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO control_omissions (pseudonym, manifest_hash, control, missing_since, seen_at) \
             VALUES ($1, $2, 'firewall', '2026-10-12T09:00:00Z', '2026-10-12T09:00:00Z')",
        )
        .bind(&first_miss)
        .bind(&manifest)
        .execute(&db)
        .await
        .unwrap();
        // The newest claim of each device is the one that stored its omissions.
        sqlx::query(
            "UPDATE devices SET last_claim_at = '2026-10-12T09:00:00Z', last_result = 'accepted_with_warnings' \
             WHERE pseudonym = ANY($1)",
        )
        .bind(vec![grace_device.clone(), first_miss.clone()])
        .execute(&db)
        .await
        .unwrap();
        let listed: Value =
            serde_json::from_str(&list_json(&db, Some(&demo), None).await.unwrap()).unwrap();
        let row = |code: &str| {
            listed
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["code"] == code)
                .unwrap()
                .clone()
        };
        assert_eq!(
            row("0b0b0b0b0b0b")["failing"],
            json!([
                {"control": "screen_lock", "first_failed_at": "2026-10-11T09:00:00Z", "deadline": "2026-10-13T07:13:00Z"},
                {"control": "firewall", "first_failed_at": "2026-10-12T09:00:00Z", "deadline": null},
            ]),
            "a missing control shows its own start and no deadline, in place of its grace start"
        );
        assert_eq!(
            row("0c0c0c0c0c0c")["failing"],
            json!([
                {"control": "firewall", "first_failed_at": "2026-10-12T09:00:00Z", "deadline": null},
            ]),
            "a control missed on its first claim is listed at the time of that claim"
        );
    }

    /// Run with TEST_DATABASE_URL set, as the other database tests.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_denied_decision_clears_the_stored_grace_ends_of_the_enrolment() {
        let db = crate::testdb::fresh().await;
        let demo = Manifest::parse(include_bytes!("../../../examples/manifest.toml")).unwrap();
        let manifest = demo.hash().to_string();
        let device = Pseudonym::of(&open_pact_core::PublicKey::from(
            &open_pact_core::dev_key::generate(),
        ));
        crate::testdb::enrolled_device(&db, device.as_str(), &manifest).await;
        sqlx::query(
            "INSERT INTO control_failures (pseudonym, manifest_hash, control, first_failed_at, grace_ends_at) \
             VALUES ($1, $2, 'firewall', now() - interval '1 day', now() + interval '3 days')",
        )
        .bind(device.as_str())
        .bind(&manifest)
        .execute(&db)
        .await
        .unwrap();
        let mut conn = db.acquire().await.unwrap();
        let ends = |db: &PgPool| {
            let db = db.clone();
            async move {
                sqlx::query_scalar::<_, Option<OffsetDateTime>>(
                    "SELECT grace_ends_at FROM control_failures",
                )
                .fetch_one(&db)
                .await
                .unwrap()
            }
        };
        record_claim(
            &mut conn,
            &device,
            &manifest,
            OffsetDateTime::now_utc(),
            ClaimResult::AcceptedWithWarnings,
            None,
            &[],
        )
        .await
        .unwrap();
        assert!(
            ends(&db).await.is_some(),
            "an accepted decision keeps the end"
        );
        record_claim(
            &mut conn,
            &device,
            &manifest,
            OffsetDateTime::now_utc(),
            ClaimResult::Denied,
            None,
            &["manifest_toml is not a valid manifest".to_owned()],
        )
        .await
        .unwrap();
        assert_eq!(
            ends(&db).await,
            None,
            "a denied decision leaves no grace end"
        );
        let listed: Value =
            serde_json::from_str(&list_json(&db, Some(&demo), None).await.unwrap()).unwrap();
        assert_eq!(listed[0]["failing"][0]["deadline"], Value::Null, "{listed}");
    }

    /// Run with TEST_DATABASE_URL set, as the other database tests.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_newer_denied_decision_leaves_no_grace_end_on_an_older_registration() {
        let db = crate::testdb::fresh().await;
        let demo = Manifest::parse(include_bytes!("../../../examples/manifest.toml")).unwrap();
        let newer = demo.hash().to_string();
        let older = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
        let device = Pseudonym::of(&open_pact_core::PublicKey::from(
            &open_pact_core::dev_key::generate(),
        ));
        crate::testdb::enrolled_device(&db, device.as_str(), older).await;
        crate::testdb::enrolled_device(&db, device.as_str(), &newer).await;
        sqlx::query(
            "INSERT INTO control_failures (pseudonym, manifest_hash, control, first_failed_at, grace_ends_at) \
             VALUES ($1, $2, 'firewall', now() - interval '1 day', now() + interval '3 days')",
        )
        .bind(device.as_str())
        .bind(older)
        .execute(&db)
        .await
        .unwrap();
        let mut conn = db.acquire().await.unwrap();
        record_claim(
            &mut conn,
            &device,
            &newer,
            OffsetDateTime::now_utc(),
            ClaimResult::Denied,
            None,
            &["manifest_toml is not a valid manifest".to_owned()],
        )
        .await
        .unwrap();
        let listed: Value =
            serde_json::from_str(&list_json(&db, Some(&demo), None).await.unwrap()).unwrap();
        let rows = listed.as_array().unwrap();
        assert_eq!(rows.len(), 2, "{listed}");
        for row in rows {
            assert_eq!(row["standing"], "non_compliant", "{listed}");
            for failing in row["failing"].as_array().unwrap() {
                assert_eq!(failing["deadline"], Value::Null, "{listed}");
            }
        }
        assert!(
            rows.iter()
                .any(|row| row["failing"][0]["control"] == "firewall"),
            "the older registration still lists its control: {listed}"
        );
    }

    /// Run with TEST_DATABASE_URL set, as the other database tests.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_removed_denied_registration_gives_the_grace_end_of_another_back() {
        let db = crate::testdb::fresh().await;
        let demo = Manifest::parse(include_bytes!("../../../examples/manifest.toml")).unwrap();
        let allowed = demo.hash().to_string();
        let denied = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
        let device = Pseudonym::of(&open_pact_core::PublicKey::from(
            &open_pact_core::dev_key::generate(),
        ));
        crate::testdb::enrolled_device(&db, device.as_str(), denied).await;
        crate::testdb::enrolled_device(&db, device.as_str(), &allowed).await;
        sqlx::query(
            "INSERT INTO control_failures (pseudonym, manifest_hash, control, first_failed_at, grace_ends_at) \
             VALUES ($1, $2, 'firewall', now() - interval '1 day', now() + interval '3 days')",
        )
        .bind(device.as_str())
        .bind(&allowed)
        .execute(&db)
        .await
        .unwrap();
        let now = OffsetDateTime::now_utc();
        let mut conn = db.acquire().await.unwrap();
        record_claim(
            &mut conn,
            &device,
            &allowed,
            now - time::Duration::minutes(2),
            ClaimResult::AcceptedWithWarnings,
            None,
            &[],
        )
        .await
        .unwrap();
        record_claim(
            &mut conn,
            &device,
            denied,
            now - time::Duration::minutes(1),
            ClaimResult::Denied,
            None,
            &["manifest_toml is not a valid manifest".to_owned()],
        )
        .await
        .unwrap();
        let deadline = |listed: &Value| -> Value {
            let rows = listed.as_array().unwrap();
            let row = rows
                .iter()
                .find(|row| row["manifest_hash"] == allowed.as_str())
                .unwrap_or_else(|| panic!("the allowed registration is listed: {listed}"));
            row["failing"][0]["deadline"].clone()
        };
        let listed: Value =
            serde_json::from_str(&list_json(&db, Some(&demo), None).await.unwrap()).unwrap();
        assert_eq!(deadline(&listed), Value::Null, "{listed}");
        sqlx::query("DELETE FROM devices WHERE pseudonym = $1 AND manifest_hash = $2")
            .bind(device.as_str())
            .bind(denied)
            .execute(&db)
            .await
            .unwrap();
        let listed: Value =
            serde_json::from_str(&list_json(&db, Some(&demo), None).await.unwrap()).unwrap();
        assert_ne!(
            deadline(&listed),
            Value::Null,
            "the end of the allowed registration is back: {listed}"
        );
    }

    #[test]
    fn a_device_takes_its_standing_from_its_newest_decision_over_its_enrolments() {
        let at = |text: &str| open_pact_core::timestamp::parse_rfc3339(text).unwrap();
        let decision = |denied: bool, when: &str| LastDecision {
            at: at(when),
            denied,
            warned: false,
            manifest: "sha256:aa".into(),
            enrolled_at: at("2026-11-01T00:00:00Z"),
        };
        let row = |pseudonym: &str| {
            DeviceRow::new(
                "approved".into(),
                pseudonym.into(),
                "sha256:aa".into(),
                "2026-11-01T00:00:00Z".into(),
                None,
            )
        };
        let enrolments = vec![
            DecidedRow {
                row: row("pseudonym:a"),
                decision: Some(decision(true, "2026-11-17T09:00:00Z")),
                failures: Vec::new(),
            },
            DecidedRow {
                row: row("pseudonym:a"),
                decision: Some(decision(false, "2026-11-17T10:00:00Z")),
                failures: Vec::new(),
            },
            DecidedRow {
                row: row("pseudonym:b"),
                decision: None,
                failures: Vec::new(),
            },
        ];
        let newest = newest_decisions(&enrolments);
        assert_eq!(newest.len(), 1);
        assert!(!newest["pseudonym:a"].denied);
        assert_eq!(newest["pseudonym:a"].at, at("2026-11-17T10:00:00Z"));
        let now = at("2026-11-17T11:00:00Z");
        assert_eq!(
            standing::standing(newest.get("pseudonym:a"), None, now),
            Standing::Compliant
        );
    }

    #[test]
    fn equal_claim_times_pick_the_later_enrolment_in_any_row_order() {
        let at = |text: &str| open_pact_core::timestamp::parse_rfc3339(text).unwrap();
        let enrolment = |denied: bool, enrolled: &str, manifest: &str| DecidedRow {
            row: DeviceRow::new(
                "approved".into(),
                "pseudonym:a".into(),
                manifest.into(),
                enrolled.into(),
                None,
            ),
            failures: Vec::new(),
            decision: Some(LastDecision {
                at: at("2026-11-17T09:00:00Z"),
                denied,
                warned: false,
                manifest: manifest.into(),
                enrolled_at: at(enrolled),
            }),
        };
        let older = || enrolment(true, "2026-11-01T00:00:00Z", "sha256:aa");
        let newer = || enrolment(false, "2026-11-02T00:00:00Z", "sha256:bb");
        for rows in [vec![older(), newer()], vec![newer(), older()]] {
            let newest = newest_decisions(&rows);
            assert!(!newest["pseudonym:a"].denied);
            assert_eq!(newest["pseudonym:a"].manifest, "sha256:bb");
        }
    }
}
