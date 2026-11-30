use std::collections::HashMap;

use anyhow::{Context, bail};
use open_pact_core::{EntryKind, Manifest, Pseudonym, timestamp::rfc3339_secs};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool};
use time::{Duration, OffsetDateTime};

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

/// The state of `device` under `manifest`, with its row locked until the transaction ends. Claims
/// of one device then load, evaluate and save their grace state one after another (R2-M4).
pub async fn lock(
    conn: &mut PgConnection,
    device: &Pseudonym,
    manifest: &str,
) -> anyhow::Result<Option<State>> {
    let state: Option<String> = sqlx::query_scalar(
        "SELECT state FROM devices WHERE pseudonym = $1 AND manifest_hash = $2 FOR UPDATE",
    )
    .bind(device.as_str())
    .bind(manifest)
    .fetch_optional(conn)
    .await?;
    state.as_deref().map(State::parse).transpose()
}

/// An enrolment of one device: the manifest its owner signed, its state, its salt and its owner.
pub struct Enrolment {
    pub manifest: String,
    pub state: State,
    pub salt: String,
    pub owner_key: Value,
}

/// The enrolment `device` uses: the one under `current` if it has one, else its newest. A device
/// enrolled under an earlier manifest keeps that enrolment until its owner accepts `current`.
const BOUND: &str = "SELECT manifest_hash, state, salt, owner_key FROM devices WHERE pseudonym = $1 \
     ORDER BY manifest_hash = $2 DESC, enrolled_at DESC LIMIT 1";

fn enrolment(row: (String, String, String, Value)) -> anyhow::Result<Enrolment> {
    let (manifest, state, salt, owner_key) = row;
    Ok(Enrolment {
        manifest,
        state: State::parse(&state)?,
        salt,
        owner_key,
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

/// `bound`, with its row locked until the transaction ends. A claim or an acceptance decides on
/// the enrolment it locked, so two requests for one device cannot both pass.
pub async fn lock_bound(
    conn: &mut PgConnection,
    device: &Pseudonym,
    current: &str,
) -> anyhow::Result<Option<Enrolment>> {
    let row = sqlx::query_as(&format!("{BOUND} FOR UPDATE"))
        .bind(device.as_str())
        .bind(current)
        .fetch_optional(conn)
        .await?;
    row.map(enrolment).transpose()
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

/// Applies `action` to every enrolment of `device` and logs each change.
pub async fn apply(db: &PgPool, device: &str, action: Action) -> anyhow::Result<Applied> {
    let mut tx = db.begin().await?;
    translog::lock(&mut tx).await?;
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT manifest_hash, state, salt FROM devices WHERE pseudonym = $1 ORDER BY enrolled_at FOR UPDATE",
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

/// What a claim decision leaves on the device row: the result, and the warnings or reasons that
/// went with it. A claim that carried data the manifest does not allow is not stored, and its
/// reasons can quote that data, so they are not stored here either: one fixed line takes their place.
pub fn claim_outcome(
    warnings: &[String],
    reasons: &[String],
    oversharing: bool,
) -> (ClaimResult, Vec<String>) {
    if oversharing {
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

/// The note of the invitation this device enrolled with under `manifest_hash`; empty when it has
/// none.
pub async fn note(
    conn: &mut PgConnection,
    device: &Pseudonym,
    manifest_hash: &str,
) -> anyhow::Result<String> {
    let note: Option<Option<String>> = sqlx::query_scalar(
        "SELECT i.note FROM devices d LEFT JOIN invitations i ON i.hash = d.invitation \
         WHERE d.pseudonym = $1 AND d.manifest_hash = $2 ORDER BY d.enrolled_at DESC LIMIT 1",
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
                        inactive_threshold(&mut manifests, last, inactive_after).await?;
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
            claim_outcome(&[], &[], false),
            (ClaimResult::Accepted, vec![])
        );
        let warnings = words(&["firewall = unknown, access ends in 23h"]);
        assert_eq!(
            claim_outcome(&warnings, &[], false),
            (ClaimResult::AcceptedWithWarnings, warnings.clone())
        );
        let reasons = words(&["device revoked"]);
        assert_eq!(
            claim_outcome(&[], &reasons, false),
            (ClaimResult::Denied, reasons.clone())
        );
        let leaking =
            words(&["fictional_control = secret value is not an output the manifest allows"]);
        let (result, stored) = claim_outcome(&[], &leaking, true);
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
        let other = format!("sha256:{}", "ef".repeat(32));
        assert_eq!(note(&mut conn, &named, &other).await.unwrap(), "");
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
