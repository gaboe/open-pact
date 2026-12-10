// These lints stay at zero in this crate while the workspace table still allows some of them.
#![deny(clippy::allow_attributes_without_reason)]
#![deny(clippy::cast_lossless)]
#![deny(clippy::cast_possible_truncation)]
#![deny(clippy::cast_sign_loss)]
#![deny(clippy::expect_used)]
#![deny(clippy::fn_params_excessive_bools)]
#![deny(clippy::undocumented_unsafe_blocks)]
#![deny(clippy::unwrap_used)]
#![deny(missing_debug_implementations)]
#![deny(unsafe_code)]
// Tests may drop a result with `let _ =`.
#![cfg_attr(not(test), deny(clippy::let_underscore_must_use))]
#![allow(
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "the gateway is a CLI: stdout holds the command output and stderr the log lines operators read"
)]

mod claims;
mod diag;
mod entra;
use open_pact_core::{
    AcceptRequest, DeviceAuthPurpose, EntryWithProof, MyEntries, MyEntriesRequest, evaluate_under,
};
use time::OffsetDateTime;
mod devices;
#[cfg(test)]
mod entra_tests;
mod grace;
mod hooks;
mod invitations;
mod keys;
mod locks;
mod manifests;
mod metrics;
mod nonces;
mod ratelimit;
mod results;
#[cfg(test)]
mod s1_tests;
mod seal;
mod served;
mod siem;
mod standing;
#[cfg(test)]
mod testdb;
#[cfg(test)]
mod testentra;
#[cfg(test)]
mod testwitness;
mod tls;
mod translog;
mod witness;

use std::collections::{BTreeSet, VecDeque};
use std::fmt::Display;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use axum::{
    Extension, Json, Router,
    extract::{ConnectInfo, Query, RawQuery, State, rejection::JsonRejection},
    http::{StatusCode, header},
    response::{Html, IntoResponse},
    routing::{get, post},
};
use clap::{Parser, Subcommand};
use open_pact_core::{
    Checkpoint, Claim, ControlStanding, CsrHash, Decision, Endorsement, EnrolRequest, Entry,
    EntryKind, Evaluation, FirstFailures, Frontier, Invitation, LogCheckpoint, LogHash, LogKey,
    LogPolicy, Manifest, ManifestHistory, MerkleCache, NotCollected, Note, NoteSignature,
    Pseudonym, PublicKey, Reason, SigningKey, ValueSeen, WitnessKey, root, verified_trust_level,
    verify_claim,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};

use devices::{Action, State as DeviceState, commitment};
use keys::Keys;
use ratelimit::Limiter;
use seal::SealingKey;
use translog::RowBatch;
use witness::{Outcome, Owners, Witnesses, db_step};

#[derive(Parser)]
#[command(
    name = "open-pact-gateway",
    about = "open-pact gateway; without a command it serves HTTP"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Serve the HTTP API (the default)
    Serve,
    /// Create a one-time invitation; prints the opi1: string on stdout, a readable form on stderr
    Invite {
        /// Print one JSON document on stdout instead: the invitation, its expiry, the company key
        /// fingerprint and the note. Nothing goes to stderr
        #[arg(long)]
        json: bool,
        /// How long the invitation stays valid: 30m, 72h, 7d (at most 30d)
        #[arg(long, default_value = "72h", value_parser = invitations::parse_ttl)]
        ttl: time::Duration,
        /// Who the invitation is for. Stays in the gateway database and is sent in SIEM events
        /// when a SIEM sink is configured. It is never in the transparency log
        #[arg(long, default_value = "")]
        note: String,
        /// The gateway URL the owner's client connects to
        #[arg(long, env = "PUBLIC_URL")]
        url: String,
    },
    /// Read the log from the gateway database
    Log {
        #[command(subcommand)]
        command: LogCommand,
    },
    /// List, approve or revoke devices
    Devices {
        #[command(subcommand)]
        command: DevicesCommand,
    },
    /// Store, read or restore manifest versions
    Manifest {
        #[command(subcommand)]
        command: manifests::Command,
    },
    /// Read stored check results: list claims, show one with every check
    Claims {
        #[command(subcommand)]
        command: results::Command,
    },
    /// Show the gateway version, the manifest it enforces and how many devices are in each state
    Status {
        /// Print one JSON document. On a database error it prints {"error": ...} and exits non-zero
        #[arg(long)]
        json: bool,
    },
}

impl Cli {
    /// The command prints JSON, so its failure is JSON too.
    fn prints_json(&self) -> bool {
        matches!(
            self.command,
            Some(
                Command::Invite { json: true, .. }
                    | Command::Status { json: true }
                    | Command::Manifest {
                        command: manifests::Command::Set { json: true, .. }
                            | manifests::Command::History { json: true }
                            | manifests::Command::Activate { json: true, .. }
                    }
                    | Command::Devices {
                        command: DevicesCommand::List { json: true }
                    }
            )
        ) || matches!(&self.command, Some(Command::Claims { command }) if command.prints_json())
    }
}

#[derive(Subcommand)]
enum LogCommand {
    /// Print log entries as JSON lines
    Entries {
        #[arg(long, default_value_t = 0)]
        from: u64,
        #[arg(long, default_value_t = 256)]
        limit: u64,
    },
}

#[derive(Subcommand)]
enum DevicesCommand {
    /// Every enrolment with its state and invitation note
    List {
        /// Print a JSON array instead: pseudonym, code, state, note, enrolled_at, manifest_hash
        #[arg(long)]
        json: bool,
    },
    /// Approve the pending device whose pseudonym starts with these hex digits (at least 8)
    Approve { prefix: String },
    /// Revoke a device by its full pseudonym. Final: the device cannot be approved again
    Revoke { pseudonym: String },
}

type Reply = (StatusCode, Json<Value>);

#[derive(Clone)]
struct App {
    db: PgPool,
    /// The pool of the read routes and of every tree step. Writes never use it.
    read_db: PgPool,
    enforced: Arc<Enforced>,
    current: Arc<RwLock<Arc<Enforced>>>,
    keys: Arc<Keys>,
    auto_approve: entra::AutoApprove,
    limiter: Arc<Limiter>,
    nonce_limiter: Arc<Limiter>,
    max_nonces: i64,
    kek: Arc<SealingKey>,
    /// None unless metrics or the slow-request log are on.
    observe: Option<Arc<metrics::Observation>>,
    /// One owner task per witness; a manifest reload keeps it.
    owners: Arc<Owners>,
    /// How long a read route waits for a witnessed note before it answers 503.
    wait: Duration,
    /// None unless the Entra sign-in at `/join` is configured.
    entra: Option<Arc<entra::Entra>>,
    /// `INACTIVE_AFTER`, read once at start.
    inactive_after: Option<time::Duration>,
}

struct Enforced {
    siem: Option<siem::Exporter>,
    manifest: Arc<Manifest>,
    toml: Arc<str>,
    company: Endorsement,
    log: Arc<Log>,
    version: Option<i64>,
    /// Counts the snapshots this process has enforced; published with the snapshot in one write.
    revision: u64,
}

impl App {
    /// Where the inactive threshold of a device comes from, under the manifest this request enforces.
    fn rule(&self) -> devices::Rule {
        devices::Rule {
            inactive_after: self.inactive_after,
        }
    }
}

impl std::ops::Deref for App {
    type Target = Enforced;
    fn deref(&self) -> &Enforced {
        &self.enforced
    }
}

struct Log {
    signer: SigningKey,
    key: LogKey,
    witnesses: Witnesses,
    /// Only the fresh decision of `App::signed`.
    cache: Mutex<LogCache>,
    /// The perfect-subtree hashes of the published size. Only a tree step takes it, never a reader.
    grow: tokio::sync::Mutex<Frontier>,
    /// The published view. The lock covers one `Arc` clone or one swap.
    view: Mutex<Arc<LogView>>,
    /// Tree steps that started a fetch, and the highest fetch number whose view is published. Both
    /// change only under `grow`.
    fetches: AtomicU64,
    covered: AtomicU64,
}

impl Log {
    fn new(signer: SigningKey, key: LogKey, witnesses: Witnesses) -> Log {
        Log {
            signer,
            key,
            witnesses,
            cache: Mutex::default(),
            grow: tokio::sync::Mutex::default(),
            view: Mutex::default(),
            fetches: AtomicU64::new(0),
            covered: AtomicU64::new(0),
        }
    }
}

/// The checkpoint is signed once per tree size.
#[derive(Default)]
struct LogCache {
    signed: Option<(Checkpoint, Note)>,
}

/// How many of the latest sizes keep their root, so a candidate size costs O(1) to check.
const ROOT_WINDOW: usize = 4096;

/// The Merkle cache (the leaves and their subtree hashes), the root and the root of each of the last
/// `ROOT_WINDOW` sizes, published together and never changed after.
struct LogView {
    cache: MerkleCache,
    root: LogHash,
    /// Contiguous sizes up to `cache.len()`, oldest first.
    roots: VecDeque<(u64, LogHash)>,
}

impl Default for LogView {
    fn default() -> LogView {
        LogView {
            cache: MerkleCache::default(),
            root: root(&[]),
            roots: VecDeque::new(),
        }
    }
}

/// The committed log as one tree step saw it, with the revision of the snapshot that read it.
#[derive(Clone)]
struct Tree {
    view: Arc<LogView>,
    revision: u64,
}

impl Tree {
    fn size(&self) -> u64 {
        self.view.cache.len()
    }

    fn root(&self) -> LogHash {
        self.view.root
    }

    /// The root of the first `size` leaves, in O(log n) hashes.
    #[allow(
        clippy::expect_used,
        reason = "every caller checked `size` against the tree"
    )]
    fn root_at(&self, size: u64) -> LogHash {
        self.view
            .cache
            .root(size)
            .expect("size was checked against the tree")
    }

    fn cache(&self) -> &MerkleCache {
        &self.view.cache
    }
}

/// How the SQL of a tree step runs: with the 2 s step limit of the owners and readers, or on a
/// plain pool connection with the base limits.
#[derive(Clone, Copy)]
enum TreeSql {
    Step,
    Base,
}

/// Catches the cache up to the committed log. One step at a time per log cache: a step takes
/// `grow` before its SQL, and returns the view of a fetch that started after it began, so at most
/// one raw batch exists. The CPU of the catch-up runs on the blocking pool.
fn tree_step(
    db: sqlx::PgPool,
    snap: Arc<Enforced>,
    sql: TreeSql,
    hooks: Arc<hooks::Hooks>,
) -> tokio::task::JoinHandle<anyhow::Result<Tree>> {
    tokio::spawn(async move {
        let log = &snap.log;
        let start = log.fetches.load(Ordering::SeqCst);
        hooks.hit("tree_start_captured").await;
        let mut frontier = log.grow.lock().await;
        let view = locks::lock(&log.view, "log view").clone();
        if log.covered.load(Ordering::SeqCst) > start {
            return Ok(Tree {
                view,
                revision: snap.revision,
            });
        }
        if frontier.len() != view.cache.len() {
            // A failed catch-up lost the frontier; rebuild it from the published leaves.
            let mut rebuilt = Frontier::default();
            view.cache
                .leaves()
                .iter()
                .for_each(|leaf| rebuilt.push(*leaf));
            *frontier = rebuilt;
        }
        let number = log.fetches.fetch_add(1, Ordering::SeqCst);
        let from = view.cache.len();
        let (freed, freed_rx) = tokio::sync::oneshot::channel();
        let batch = RowBatch::new(Some(freed), hooks.clone());
        let fetched = match sql {
            TreeSql::Step => db_step(db, move |conn| {
                Box::pin(translog::since_raw(conn, from, batch))
            })
            .await
            .map_err(anyhow::Error::from)
            .and_then(|result| result),
            TreeSql::Base => {
                let fetch = async {
                    let mut conn = db.acquire().await?;
                    translog::since_raw(&mut conn, from, batch).await
                };
                fetch.await
            }
        };
        let batch = match fetched {
            Ok(batch) => batch,
            Err(error) => {
                // Release `grow` only after a failed batch is freed, so no second fetch starts
                // while it is still live.
                // The sender is gone when the batch is freed; either way `grow` is free to release.
                freed_rx.await.ok();
                return Err(error);
            }
        };
        if batch.is_empty() {
            log.covered.fetch_max(number + 1, Ordering::SeqCst);
            return Ok(Tree {
                view,
                revision: snap.revision,
            });
        }
        let taken = std::mem::take(&mut *frontier);
        let published = snap.clone();
        let blocking_hooks = hooks.clone();
        let built = tokio::task::spawn_blocking(move || {
            catch_up(&published.log, &view, taken, from, batch, &blocking_hooks)
        })
        .await?;
        let (grown, view) = built;
        *frontier = grown;
        let view = view?;
        log.covered.fetch_max(number + 1, Ordering::SeqCst);
        Ok(Tree {
            view,
            revision: snap.revision,
        })
    })
}

/// The CPU phase of a catch-up: decode, hash, window and publish. Returns the frontier whatever
/// happens, so a failed decode loses nothing.
fn catch_up(
    log: &Log,
    view: &LogView,
    mut frontier: Frontier,
    from: u64,
    batch: RowBatch,
    hooks: &hooks::Hooks,
) -> (Frontier, anyhow::Result<Arc<LogView>>) {
    let (rows, freed) = batch.into_parts();
    let entries = translog::decode(&rows, from);
    drop(rows);
    drop(freed);
    hooks.block("cache_catch_up");
    let entries = match entries {
        Ok(entries) => entries,
        Err(error) => return (frontier, Err(error)),
    };
    let mut cache = view.cache.clone();
    let mut roots = view.roots.clone();
    let m = entries.len();
    for (j, entry) in entries.iter().enumerate() {
        let leaf = entry.leaf_hash();
        cache.push(leaf);
        frontier.push(leaf);
        if j + ROOT_WINDOW >= m {
            roots.push_back((cache.len(), frontier.root()));
        }
    }
    while roots.len() > ROOT_WINDOW {
        roots.pop_front();
    }
    let next = Arc::new(LogView {
        root: frontier.root(),
        cache,
        roots,
    });
    *locks::lock(&log.view, "log view") = next.clone();
    (frontier, Ok(next))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimRequest {
    jws: String,
    /// Travels outside the JWS so the stored claim holds only its hash, `csr_sha256`.
    #[serde(default)]
    csr_pem: Option<String>,
    /// The manifest the device signed, sent while the gateway enforces another one. The gateway
    /// keeps no earlier manifest text, so it learns the consented terms from the device.
    #[serde(default)]
    manifest_toml: Option<String>,
}

#[derive(Deserialize)]
struct RangeQuery {
    from: Option<u64>,
    to: Option<u64>,
}

fn internal(e: impl Display) -> Reply {
    diag::line(format!("internal error: {e}"));
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({"status": "error"})),
    )
}

fn bad_request(reason: impl Display) -> Reply {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({"status": "error", "reason": reason.to_string()})),
    )
}

fn denied(reasons: Vec<String>) -> Reply {
    (
        StatusCode::FORBIDDEN,
        Json(json!({"status": "denied", "reasons": reasons})),
    )
}

/// A denial of a claim, with the failures that have a grace left: the client shows every open item.
fn denied_with(reasons: Vec<String>, warnings: &[String]) -> Reply {
    (
        StatusCode::FORBIDDEN,
        Json(json!({"status": "denied", "reasons": reasons, "warnings": warnings})),
    )
}

async fn bind_invitation(
    tx: &mut sqlx::PgConnection,
    req: &EnrolRequest,
    device: &Pseudonym,
    manifest: &str,
) -> sqlx::Result<bool> {
    sqlx::query(
        "UPDATE devices SET invitation = $1, enrol_owner_signature = $2, enrol_device_signature = $3 \
         WHERE pseudonym = $4 AND manifest_hash = $5",
    )
    .bind(req.invitation_code.hash().as_str())
    .bind(String::from(req.owner_signature.clone()))
    .bind(String::from(req.device_signature.clone()))
    .bind(device.as_str())
    .bind(manifest)
    .execute(tx)
    .await
    .map(|r| r.rows_affected() == 1)
}

/// The same answer for an unknown, expired, used and someone else's invitation.
fn invalid_invitation() -> Reply {
    denied(vec!["invalid or used invitation".into()])
}

/// What `App::checkpoint` serves: an enrolment signs the size it read; a claim counts the lines under
/// the manifest the device signed, and may advance once.
enum Mode<'a> {
    Enroll,
    Claim { policy: Option<&'a LogPolicy> },
}

impl App {
    fn metrics(&self) -> Option<&metrics::Metrics> {
        self.observe.as_deref()?.metrics()
    }

    /// The committed log with base database limits, for the handlers that never waited on a
    /// witness. It shares the cache and the one-batch bound with every other tree step.
    async fn tree(&self) -> Result<Tree, Reply> {
        #[cfg(test)]
        if self.owners.hooks().fault_in_tree() {
            return Err(internal("a test fault in tree()"));
        }
        let step = tree_step(
            self.read_db.clone(),
            self.enforced.clone(),
            TreeSql::Base,
            self.owners.hooks(),
        );
        let tree = step.await.map_err(internal)?.map_err(internal)?;
        if let Some(metrics) = self.metrics() {
            metrics.log_size(tree.size());
        }
        Ok(tree)
    }

    /// The checkpoint of `tree` signed by the log key, and, when it is the first call for this
    /// size, the replies of the Push that this call queued at every owner. The Push is queued
    /// while the cache lock still decides "fresh", so a later call that sees "not fresh" queues
    /// its Join after it.
    fn signed(
        &self,
        tree: &Tree,
        keys: &Arc<[WitnessKey]>,
    ) -> (
        Checkpoint,
        Note,
        Option<Vec<tokio::sync::oneshot::Receiver<Outcome>>>,
    ) {
        let mut cache = locks::lock(&self.log.cache, "log cache");
        if let Some((cp, note)) = cache
            .signed
            .clone()
            .filter(|(cp, _)| cp.size == tree.size())
        {
            return (cp, note, None);
        }
        let checkpoint = Checkpoint {
            origin: self.log.key.origin().to_string(),
            size: tree.size(),
            root: tree.root(),
        };
        let note = self.log.key.sign(&self.log.signer, &checkpoint);
        cache.signed = Some((checkpoint.clone(), note.clone()));
        let pending = self.owners.push_all(&checkpoint, &note, tree, keys);
        (checkpoint, note, Some(pending))
    }

    /// The current checkpoint for an enrolment or a claim: the log-signed note, extended with the
    /// witness lines stored for it, and what the witnesses gave. A new checkpoint goes to the
    /// witnesses before any client sees it. The handler counts the result with `count_served`.
    async fn checkpoint(&self, mode: Mode<'_>) -> Result<(Note, metrics::Served), Reply> {
        self.owners.hooks().hit("checkpoint_entered").await;
        let (policy, claim) = match mode {
            Mode::Enroll => (self.manifest.body().log.as_ref(), false),
            Mode::Claim { policy } => (policy, true),
        };
        let keys: Arc<[WitnessKey]> = policy
            .map_or(vec![], |p| {
                p.witnesses.iter().map(|w| w.key.clone()).collect()
            })
            .into();
        let quorum = policy.map_or(0, |p| p.witness_quorum);
        let tree = self.tree().await?;
        self.owners.hooks().hit("checkpoint_tree_read").await;
        let (checkpoint, note, pending) = self.signed(&tree, &keys);
        let (mut reply, mut count, _) = self.assembled(policy, &checkpoint, &note).await?;
        let short = count < quorum;
        if pending.is_some() || (short && self.log.witnesses.retry_due()) {
            let pending =
                pending.unwrap_or_else(|| self.owners.push_all(&checkpoint, &note, &tree, &keys));
            let outcomes = self.pushed(&checkpoint, pending).await?;
            (reply, count, _) = self.assembled(policy, &checkpoint, &note).await?;
            let behind = outcomes.iter().find_map(|o| match o {
                Outcome::Behind { floor } => Some(*floor),
                _ => None,
            });
            if claim
                && count < quorum
                && let Some(floor) = behind
                && let Some(advanced) = self.advance(policy, &keys, floor).await
            {
                reply = advanced.0;
                count = advanced.1;
            }
        } else if short {
            // Another request may be pushing this checkpoint right now.
            for joined in self.owners.join_all() {
                // A joined push that was dropped has nothing left to wait for.
                joined.await.ok();
            }
            (reply, count, _) = self.assembled(policy, &checkpoint, &note).await?;
        }
        let served = if quorum == 0 {
            metrics::Served::LogSigned
        } else if count < quorum {
            metrics::Served::NotYet
        } else {
            metrics::Served::Witnessed
        };
        Ok((reply, served))
    }

    /// Awaits the owners' replies together and writes the lines they returned, as base did: awaited
    /// on the pool with base limits.
    async fn pushed(
        &self,
        checkpoint: &Checkpoint,
        pending: Vec<tokio::sync::oneshot::Receiver<Outcome>>,
    ) -> Result<Vec<Outcome>, Reply> {
        let mut outcomes = vec![];
        for reply in pending {
            outcomes.push(reply.await.unwrap_or(Outcome::Failed));
        }
        #[cfg(test)]
        if self.owners.hooks().fault_after_read() {
            return Err(internal("a test fault in pushed()"));
        }
        for outcome in &outcomes {
            let Outcome::Cosigned(lines) = outcome else {
                continue;
            };
            for (key, line) in lines.iter().filter(|_| checkpoint.size > 0) {
                sqlx::query(witness::UPSERT)
                    .bind(i64::try_from(checkpoint.size).map_err(internal)?)
                    .bind(checkpoint.root.to_string())
                    .bind(key.vkey())
                    .bind(line.to_string().trim_end())
                    .execute(&self.db)
                    .await
                    .map_err(internal)?;
            }
        }
        Ok(outcomes)
    }

    /// The log-signed note extended with the stored lines that `policy` counts, and their count.
    async fn assembled(
        &self,
        policy: Option<&LogPolicy>,
        checkpoint: &Checkpoint,
        note: &Note,
    ) -> Result<(Note, usize, Vec<served::Kept>), Reply> {
        let lines = self.stored_lines(checkpoint).await?;
        Ok(served::assemble(
            &self.log.key,
            policy,
            checkpoint,
            note.clone(),
            &lines,
            served::now_secs(),
            &self.owners.hooks(),
        ))
    }

    async fn stored_lines(&self, checkpoint: &Checkpoint) -> Result<Vec<NoteSignature>, Reply> {
        self.owners.hooks().hit("stored_lines_read").await;
        #[cfg(test)]
        if self.owners.hooks().fault_in_read() {
            return Err(internal("a test fault in the stored-line read"));
        }
        let lines: Vec<String> = sqlx::query_scalar(
            "SELECT signature FROM log_cosignatures WHERE size = $1 AND root = $2 ORDER BY witness",
        )
        .bind(i64::try_from(checkpoint.size).map_err(internal)?)
        .bind(checkpoint.root.to_string())
        .fetch_all(&self.db)
        .await
        .map_err(internal)?;
        lines
            .iter()
            .map(|l| NoteSignature::parse(l).map_err(internal))
            .collect()
    }

    /// A claim whose Push was answered `Behind` advances once to the newer tree. It answers the
    /// advanced note only when the client would accept it; any failure answers none, and the caller
    /// keeps the note of the size it read.
    async fn advance(
        &self,
        policy: Option<&LogPolicy>,
        keys: &Arc<[WitnessKey]>,
        floor: u64,
    ) -> Option<(Note, usize)> {
        let tree = self.tree().await.ok()?;
        self.owners.hooks().hit("checkpoint_advance_read").await;
        if tree.size() < floor {
            return None;
        }
        let (checkpoint, note, pending) = self.signed(&tree, keys);
        let pending =
            pending.unwrap_or_else(|| self.owners.push_all(&checkpoint, &note, &tree, keys));
        self.pushed(&checkpoint, pending).await.ok()?;
        let (reply, count, kept) = self.assembled(policy, &checkpoint, &note).await.ok()?;
        served::usable(
            &self.log.key,
            policy,
            &reply,
            &kept,
            served::now_secs(),
            &self.owners.hooks(),
        )
        .then_some((reply, count))
    }

    /// Counts a checkpoint that an answer went out with.
    fn count_served(&self, caller: metrics::Caller, served: metrics::Served) {
        if let Some(metrics) = self.metrics() {
            metrics.checkpoint_served(caller, served);
        }
    }

    /// A transaction on the pool, with the time it took to get a connection. It is pinned to READ
    /// COMMITTED, so after a row lock every statement reads what the previous holder committed.
    async fn begin(
        &self,
        site: metrics::Site,
    ) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, Reply> {
        let mut tx = metrics::timed(
            self.metrics(),
            |m, secs| m.db_acquire(site, secs),
            self.db.begin(),
        )
        .await
        .map_err(internal)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        Ok(tx)
    }

    async fn conn(&self) -> Result<sqlx::pool::PoolConnection<sqlx::Postgres>, Reply> {
        metrics::timed(
            self.metrics(),
            |m, secs| m.db_acquire(metrics::Site::Conn, secs),
            self.db.acquire(),
        )
        .await
        .map_err(internal)
    }
}

async fn healthz(Extension(app): Extension<App>) -> impl IntoResponse {
    match sqlx::query("SELECT 1").execute(&app.db).await {
        Ok(_) => (StatusCode::OK, "ok"),
        Err(_) => (StatusCode::SERVICE_UNAVAILABLE, "db unavailable"),
    }
}

async fn manifest(Extension(app): Extension<App>) -> Json<Value> {
    Json(json!({"toml": &*app.toml, "company": app.company}))
}

async fn legacy_log() -> Reply {
    (
        StatusCode::GONE,
        Json(json!({
            "status": "gone",
            "reason": "the transparency log is now a Merkle tree with signed checkpoints; update open-pact-client and run join again",
        })),
    )
}

async fn log_key_text(Extension(app): Extension<App>) -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        format!("{}\n", app.log.key.vkey()),
    )
}

/// The 503 of both read routes. The client retries it once, after the delay it names.
fn unavailable(why: served::Why) -> axum::response::Response {
    diag::line(format!("checkpoint not served: {why:?}"));
    let headers = [(header::RETRY_AFTER, "5")];
    (
        StatusCode::SERVICE_UNAVAILABLE,
        headers,
        Json(json!({"status": "error", "reason": served::reason(why)})),
    )
        .into_response()
}

async fn log_checkpoint(
    Extension(app): Extension<App>,
    RawQuery(query): RawQuery,
) -> Result<axum::response::Response, Reply> {
    let deadline = Instant::now() + app.wait;
    let requested = served::request_policy(query.as_deref())?;
    let policy = requested.as_ref().or(app.manifest.body().log.as_ref());
    let has_witnesses = policy.is_some_and(|p| !p.witnesses.is_empty());
    match app.served(policy, deadline).await {
        served::Answer::Witnessed { note, .. } => {
            let served = if has_witnesses {
                metrics::Served::Witnessed
            } else {
                metrics::Served::LogSigned
            };
            app.count_served(metrics::Caller::Checkpoint, served);
            Ok((
                [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                note.to_string(),
            )
                .into_response())
        }
        served::Answer::Unavailable(why) => {
            app.count_served(metrics::Caller::Checkpoint, metrics::Served::NotYet);
            let headers = [
                (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                (header::RETRY_AFTER, "5"),
            ];
            diag::line(format!("checkpoint not served: {why:?}"));
            Ok((
                StatusCode::SERVICE_UNAVAILABLE,
                headers,
                format!("{}\n", served::reason(why)),
            )
                .into_response())
        }
    }
}

async fn consistency(
    Extension(app): Extension<App>,
    Query(q): Query<RangeQuery>,
) -> Result<Json<Value>, Reply> {
    let tree = app.tree().await?;
    let (Some(from), to) = (q.from, q.to.unwrap_or(tree.size())) else {
        return Err(bad_request("from is required"));
    };
    if to > tree.size() {
        return Err(bad_request(format!("the log has {} entries", tree.size())));
    }
    let proof = tree
        .cache()
        .consistency_proof(from, to)
        .map_err(bad_request)?;
    Ok(Json(json!({"from": from, "to": to, "proof": proof})))
}

fn too_many(reason: &str) -> Reply {
    (
        StatusCode::TOO_MANY_REQUESTS,
        Json(json!({"status": "denied", "reasons": [reason]})),
    )
}

async fn nonce(
    Extension(app): Extension<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Result<Json<Value>, Reply> {
    let now = Instant::now();
    if app.nonce_limiter.blocked(peer.ip(), now) {
        if let Some(metrics) = app.metrics() {
            metrics.nonce_issue(metrics::NonceResult::RateLimited);
        }
        return Err(too_many(
            "too many nonces requested from this address; try again later",
        ));
    }
    app.nonce_limiter.record(peer.ip(), now);
    let issued = nonces::issue(&app.db, app.max_nonces, app.metrics())
        .await
        .map_err(internal)?;
    if let Some(metrics) = app.metrics() {
        metrics.nonce_issue(if issued.is_some() {
            metrics::NonceResult::Issued
        } else {
            metrics::NonceResult::CapReached
        });
    }
    match issued {
        Some(nonce) => Ok(Json(json!({ "nonce": nonce }))),
        None => Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(
                json!({"status": "error", "reason": "too many outstanding nonces; try again later"}),
            ),
        )),
    }
}

/// Hourly, so a purge entry in the log is at most an hour late and the log does not grow per tick.
async fn enforce_retention(app: App) {
    let mut tick = tokio::time::interval(Duration::from_secs(3600));
    loop {
        tick.tick().await;
        let enforced = locks::read(&app.current, "manifest snapshot").clone();
        match claims::purge(
            &app.db,
            &enforced.manifest.body().claim_retention,
            OffsetDateTime::now_utc(),
        )
        .await
        {
            Ok(purged) if purged.claims > 0 || purged.period_keys > 0 => eprintln!(
                "retention_purge: {} claims, {} period keys",
                purged.claims, purged.period_keys
            ),
            Ok(_) => {}
            Err(e) => eprintln!("retention purge: {e:#}"),
        }
    }
}

/// How often a server looks for devices that stopped sending claims.
const INACTIVE_SWEEP: Duration = Duration::from_secs(60);

/// Marks the devices that went inactive and sends one `inactive` event for each, through the
/// queued exporter. A run is a loop of statements, each of which commits on its own: one selects at
/// most `devices::SWEEP_BATCH` approved, not revoked devices registered under the manifest this
/// gateway enforces (`file_hash`: the file manifest it runs, unless the database has an active
/// manifest version) whose last claim, by the clock of the database, is older than their threshold,
/// then one SQL statement locks exactly those rows and marks the ones that still pass. The next
/// statement goes on after the last candidate of this one, so a device that was skipped does not
/// hold the run back. The run ends with a statement that saw fewer candidates than a batch. The
/// statements read no manifest document. A claim, a revocation or an acceptance waits for it only
/// when it wants one of its at most `devices::SWEEP_BATCH` devices. The events of a batch go out
/// after its commit, with the times as stored, so no failure loses a mark that was committed, and
/// with no sink the devices are still marked.
async fn report_inactive(
    db: &PgPool,
    siem: Option<&siem::Exporter>,
    hooks: &hooks::Hooks,
    file_hash: &str,
) -> anyhow::Result<()> {
    let mut after = None;
    loop {
        let swept = devices::mark_silent(db, hooks, file_hash, after.as_ref()).await?;
        if let Some(exporter) = siem {
            let invitations: Vec<String> = swept
                .gone
                .iter()
                .filter_map(|device| device.invitation.clone())
                .collect();
            let notes = devices::invitation_notes(db, &invitations).await;
            for device in swept.gone {
                let note = device
                    .invitation
                    .as_ref()
                    .and_then(|invitation| notes.get(invitation))
                    .map_or("", String::as_str);
                exporter.submit(siem::activity_event(
                    &device.device,
                    note,
                    siem::Activity::Inactive,
                    device.inactive_at,
                    device.last_claim_at,
                    device.state_seq,
                ));
            }
        }
        match swept.next {
            Some(next) => after = Some(next),
            None => return Ok(()),
        }
    }
}

async fn report_inactive_devices(app: App) {
    let mut tick = tokio::time::interval(INACTIVE_SWEEP);
    loop {
        tick.tick().await;
        let enforced = locks::read(&app.current, "manifest snapshot").clone();
        if let Err(error) = report_inactive(
            &app.db,
            enforced.siem.as_ref(),
            &app.owners.hooks(),
            enforced.manifest.hash().as_str(),
        )
        .await
        {
            eprintln!("inactive devices: {error:#}");
        }
    }
}

/// Expired nonces are refused anyway; deleting them keeps the table and the cap count small.
async fn delete_expired_nonces(db: PgPool) {
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    loop {
        tick.tick().await;
        if let Err(e) = nonces::delete_expired(&db).await {
            eprintln!("deleting expired nonces: {e}");
        }
    }
}

/// Every refused enrolment counts against the address, whether the body, a signature, the
/// manifest or the invitation was wrong. Server errors do not count.
async fn enroll(
    Extension(app): Extension<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    body: Result<Json<EnrolRequest>, JsonRejection>,
) -> Result<Json<Value>, Reply> {
    if app.limiter.blocked(peer.ip(), Instant::now()) {
        return Err(too_many(
            "too many failed enrolments from this address; try again later",
        ));
    }
    let result = try_enroll(&app, body).await;
    if matches!(&result, Err((status, _)) if status.is_client_error()) {
        app.limiter.record(peer.ip(), Instant::now());
    }
    result
}

async fn try_enroll(
    app: &App,
    body: Result<Json<EnrolRequest>, JsonRejection>,
) -> Result<Json<Value>, Reply> {
    let Json(req) = body.map_err(|e| denied(vec![e.body_text()]))?;
    let signed = &req.signed_manifest;
    let manifest = req.verify().map_err(|e| denied(vec![e.to_string()]))?;
    if signed.company.key != app.company.key {
        return Err(denied(vec![
            "manifest is not signed by this gateway's company key".into(),
        ]));
    }
    if manifest.hash() != app.manifest.hash() {
        return Err(denied(vec![format!(
            "owner signed {}, gateway enforces {}",
            manifest.hash(),
            app.manifest.hash()
        )]));
    }
    let device = Pseudonym::of(&req.device_key);
    let invitation = req.invitation_code.hash();
    let owner_key = serde_json::to_value(&signed.owner.key).map_err(internal)?;

    let mut tx = app.begin(metrics::Site::OtherTx).await?;
    translog::lock(&mut tx).await.map_err(internal)?;
    let existing: Option<(Value, String, String, Option<String>)> = sqlx::query_as(
        "SELECT owner_key, salt, state, invitation FROM devices WHERE pseudonym = $1 AND manifest_hash = $2 FOR UPDATE",
    )
    .bind(device.as_str())
    .bind(app.manifest.hash().as_str())
    .fetch_optional(&mut *tx)
    .await
    .map_err(internal)?;
    // The index of the DeviceApproved entry that this enrolment wrote when the gateway approves it.
    let mut approved_index: Option<u64> = None;
    let (salt, state, log_index) = match existing {
        Some((existing_owner, salt, state, stored_invitation)) => {
            if existing_owner != owner_key {
                return Err((
                    StatusCode::CONFLICT,
                    Json(
                        json!({"status": "denied", "reasons": ["device is enrolled by another owner key"]}),
                    ),
                ));
            }
            let accepted = match stored_invitation {
                Some(_) => invitations::used_by(&mut tx, &invitation, &device)
                    .await
                    .map_err(internal)?,
                // Enrolled before invitations existed: a fresh invitation binds the row and
                // pins the client, and the device keeps its state.
                None => {
                    invitations::consume(&mut tx, &invitation, &device)
                        .await
                        .map_err(internal)?
                        .is_some()
                        && bind_invitation(&mut tx, &req, &device, app.manifest.hash().as_str())
                            .await
                            .map_err(internal)?
                }
            };
            if !accepted {
                return Err(invalid_invitation());
            }
            let index: i64 = sqlx::query_scalar(
                "SELECT idx FROM log_entries WHERE kind = 'device_enrolled' AND data->>'commitment' = $1",
            )
            .bind(commitment(&salt, device.as_str()).map_err(internal)?)
            .fetch_one(&mut *tx)
            .await
            .map_err(internal)?;
            let state = DeviceState::parse(&state).map_err(internal)?;
            (salt, state, u64::try_from(index).map_err(internal)?)
        }
        None => {
            if devices::revoked_anywhere(&mut tx, &device)
                .await
                .map_err(internal)?
            {
                return Err(denied(vec!["device revoked".into()]));
            }
            let Some(consumed) = invitations::consume(&mut tx, &invitation, &device)
                .await
                .map_err(internal)?
            else {
                return Err(invalid_invitation());
            };
            let salt = hex::encode(rand::random::<[u8; 32]>());
            let approve = app.auto_approve == entra::AutoApprove::On
                || (consumed.entra && app.entra.as_ref().is_some_and(|e| e.auto_approve));
            let state = if approve {
                DeviceState::Approved
            } else {
                DeviceState::Pending
            };
            sqlx::query(
                "INSERT INTO devices (pseudonym, manifest_hash, owner_key, owner_signature, salt, state, invitation, \
                 enrol_owner_signature, enrol_device_signature) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
            )
            .bind(device.as_str())
            .bind(app.manifest.hash().as_str())
            .bind(&owner_key)
            .bind(String::from(signed.owner.signature.clone()))
            .bind(&salt)
            .bind(state.as_str())
            .bind(invitation.as_str())
            .bind(String::from(req.owner_signature.clone()))
            .bind(String::from(req.device_signature.clone()))
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
            let committed =
                json!({ "commitment": commitment(&salt, device.as_str()).map_err(internal)? });
            let entry = translog::append(&mut tx, EntryKind::DeviceEnrolled, committed.clone())
                .await
                .map_err(internal)?;
            if state == DeviceState::Approved {
                let approved = translog::append(&mut tx, EntryKind::DeviceApproved, committed)
                    .await
                    .map_err(internal)?;
                approved_index = Some(approved.index);
            }
            (salt, state, entry.index)
        }
    };
    // The time of the approval, taken right before the commit.
    let approved_at = OffsetDateTime::now_utc();
    tx.commit().await.map_err(internal)?;
    if let Some(index) = approved_index
        && let Some(exporter) = &app.siem
    {
        // The enrolment is committed. A failed note read must not fail it, so it only warns.
        match device_state_event(
            &app.db,
            &device,
            app.manifest.hash().as_str(),
            DeviceState::Approved,
            index,
            approved_at,
        )
        .await
        {
            Ok(event) => exporter.submit(event),
            Err(error) => eprintln!(
                "WARNING: {} is approved, but the SIEM event was not queued: {error:#}",
                device.as_str()
            ),
        }
    }
    let manifest_index: i64 = sqlx::query_scalar(
        "SELECT idx FROM log_entries WHERE kind = 'manifest_published' AND data->>'manifest' = $1",
    )
    .bind(app.manifest.hash().as_str())
    .fetch_one(&app.db)
    .await
    .map_err(internal)?;
    let (checkpoint, served) = app.checkpoint(Mode::Enroll).await?;
    app.count_served(metrics::Caller::Enroll, served);
    Ok(Json(json!({
        "status": "enrolled",
        "device": device,
        "state": state.as_str(),
        "salt": salt,
        "log_index": log_index,
        "manifest_log_index": manifest_index,
        "log_checkpoint": checkpoint.to_string(),
    })))
}

fn device_denied() -> Reply {
    denied(vec!["device access denied".into()])
}

async fn consume_nonce(app: &App, nonce: &str) -> Result<(), Reply> {
    match nonces::consume(&app.db, nonce).await.map_err(internal)? {
        Some(true) => Ok(()),
        Some(false) => Err(denied(vec![open_pact_core::NONCE_EXPIRED.into()])),
        None => Err(denied(vec![open_pact_core::NONCE_UNKNOWN.into()])),
    }
}

async fn authenticate_device(
    app: &App,
    request: &MyEntriesRequest,
    purpose: DeviceAuthPurpose,
) -> Result<(), Reply> {
    request.verify(purpose).map_err(|_| device_denied())?;
    consume_nonce(app, &request.nonce)
        .await
        .map_err(|_| device_denied())
}

async fn device_status(
    Extension(app): Extension<App>,
    body: Result<Json<MyEntriesRequest>, JsonRejection>,
) -> Result<Json<Value>, Reply> {
    let Json(request) = body.map_err(|_| device_denied())?;
    authenticate_device(&app, &request, DeviceAuthPurpose::DeviceStatus).await?;
    let mut conn = app.conn().await?;
    let enforced = app.manifest.hash();
    let enrolment = devices::bound(&mut conn, &request.pseudonym, enforced.as_str())
        .await
        .map_err(internal)?
        .ok_or_else(device_denied)?;
    let mut answer = json!({"state": enrolment.state.as_str()});
    // A device under an older manifest owes its owner's consent to the one the gateway enforces. The
    // deadline is what the last claim evaluation said, replayed: the earliest end of a grace of a
    // control the signed manifest does not collect, only while that claim judged this manifest.
    if enrolment.manifest != enforced.as_str() {
        let deadline = devices::consent_deadline(
            &mut conn,
            &request.pseudonym,
            &enrolment.manifest,
            enforced.as_str(),
        )
        .await
        .map_err(internal)?;
        answer["consent"] = json!({"manifest": enforced, "deadline": deadline.map(results::stamp)});
    }
    Ok(Json(answer))
}

/// Moves an enrolled device to the manifest the gateway enforces, once its owner and device both
/// signed the acceptance. The state, salt and grace clocks stay. Every other enrolment of the
/// device goes, so one row remains. A repeat answers the same, and a lost response can be retried.
async fn accept_manifest(
    Extension(app): Extension<App>,
    body: Result<Json<AcceptRequest>, JsonRejection>,
) -> Result<Json<Value>, Reply> {
    let Json(req) = body.map_err(|e| denied(vec![e.body_text()]))?;
    req.verify().map_err(|e| denied(vec![e.to_string()]))?;
    let current = app.manifest.hash();
    if &req.manifest != current {
        return Err(denied(vec![format!(
            "owner accepted {}, gateway enforces {current}",
            req.manifest
        )]));
    }
    consume_nonce(&app, &req.nonce).await?;
    let owner_key = serde_json::to_value(&req.owner.key).map_err(internal)?;
    let mut tx = app.begin(metrics::Site::OtherTx).await?;
    translog::lock(&mut tx).await.map_err(internal)?;
    let locked = devices::lock_all(&mut tx, req.pseudonym.as_str())
        .await
        .map_err(internal)?;
    let bound = devices::bound_in(&locked, current.as_str())
        .ok_or_else(device_denied)?
        .clone();
    if bound.owner_key != owner_key {
        return Err(denied(vec![
            "the owner key differs from the one that enrolled this device".into(),
        ]));
    }
    let repeat = bound.manifest == current.as_str();
    if !repeat && req.previous.as_str() != bound.manifest {
        return Err(denied(vec![format!(
            "the acceptance names {}, but this device's enrolment in use is {}",
            req.previous, bound.manifest
        )]));
    }
    sqlx::query("DELETE FROM devices WHERE pseudonym = $1 AND manifest_hash <> $2")
        .bind(req.pseudonym.as_str())
        .bind(&bound.manifest)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    if !repeat {
        // The pair of the manifest left goes with it, in the same transaction.
        sqlx::query(
            "UPDATE devices SET manifest_hash = $1, owner_signature = $2, \
             accept_owner_signature = $3, accept_device_signature = $4, \
             consent_manifest = NULL, consent_until = NULL \
             WHERE pseudonym = $5 AND manifest_hash = $6",
        )
        .bind(current.as_str())
        .bind(String::from(req.owner.signature.clone()))
        .bind(String::from(req.owner_signature.clone()))
        .bind(String::from(req.device_signature.clone()))
        .bind(req.pseudonym.as_str())
        .bind(&bound.manifest)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
        translog::append(
            &mut tx,
            EntryKind::ManifestAccepted,
            json!({
                "commitment": commitment(&bound.salt, req.pseudonym.as_str()).map_err(internal)?,
                "manifest": current,
            }),
        )
        .await
        .map_err(internal)?;
    }
    // The registration is under the new manifest now, so its starts are too. Every acceptance ends
    // the wait for it, a repeat too: a pod of an older version can save a start again after the
    // first one. The gateway holds no copy of the earlier manifest, so it drops every start that is
    // not known to come from a failing value. That covers the controls the signed manifest did not
    // collect, and the rows of an older pod, which have no cause. A failing value after it starts
    // its own grace.
    sqlx::query(
        "DELETE FROM control_failures WHERE pseudonym = $1 AND manifest_hash = $2 \
         AND cause IS DISTINCT FROM 'value'",
    )
    .bind(req.pseudonym.as_str())
    .bind(current.as_str())
    .execute(&mut *tx)
    .await
    .map_err(internal)?;
    tx.commit().await.map_err(internal)?;
    Ok(Json(
        json!({"status": "accepted", "state": bound.state.as_str(), "manifest": current}),
    ))
}

/// The device's enrolment under the current manifest, when it is approved; otherwise the 403.
async fn approved_enrolment(
    app: &App,
    conn: &mut sqlx::PgConnection,
    pseudonym: &Pseudonym,
) -> Result<devices::Enrolment, Reply> {
    devices::bound(conn, pseudonym, app.manifest.hash().as_str())
        .await
        .map_err(internal)?
        .filter(|e| e.state == DeviceState::Approved)
        .ok_or_else(device_denied)
}

/// What a device's entry read proves against: the checkpoint its read waited for, the tree that
/// signed it, and the count of the answer.
struct Waited {
    note: Note,
    tree: Tree,
    cp: Checkpoint,
    served: metrics::Served,
}

/// Authenticates the request for `purpose`, refuses a device that is not approved before any wait,
/// and waits for a checkpoint the policy accepts. Ok(Err(response)) is the 503 answer.
async fn served_for_device(
    app: &App,
    query: Option<&str>,
    request: &MyEntriesRequest,
    purpose: DeviceAuthPurpose,
    caller: metrics::Caller,
) -> Result<Result<Waited, axum::response::Response>, Reply> {
    authenticate_device(app, request, purpose).await?;
    let requested = served::request_policy(query)?;
    let policy = requested.as_ref().or(app.manifest.body().log.as_ref());
    let has_witnesses = policy.is_some_and(|p| !p.witnesses.is_empty());
    // A pending or revoked device gets the base 403 whether or not a checkpoint is ready. The
    // connection goes back to the pool before any wait for a witness.
    {
        let mut conn = app.conn().await?;
        approved_enrolment(app, &mut conn, &request.pseudonym).await?;
    }
    app.owners.hooks().hit("served_entered").await;
    let deadline = Instant::now() + app.wait;
    let (note, tree) = match app.served(policy, deadline).await {
        served::Answer::Witnessed { note, tree } => (note, tree),
        served::Answer::Unavailable(why) => {
            app.count_served(caller, metrics::Served::NotYet);
            return Ok(Err(unavailable(why)));
        }
    };
    let served = if has_witnesses {
        metrics::Served::Witnessed
    } else {
        metrics::Served::LogSigned
    };
    let cp = Checkpoint::parse(&note.text).map_err(internal)?;
    Ok(Ok(Waited {
        note,
        tree,
        cp,
        served,
    }))
}

async fn log_mine(
    Extension(app): Extension<App>,
    RawQuery(query): RawQuery,
    body: Result<Json<MyEntriesRequest>, JsonRejection>,
) -> Result<axum::response::Response, Reply> {
    let Json(request) = body.map_err(|_| device_denied())?;
    let waited = match served_for_device(
        &app,
        query.as_deref(),
        &request,
        DeviceAuthPurpose::LogMine,
        metrics::Caller::Mine,
    )
    .await?
    {
        Ok(waited) => waited,
        Err(response) => return Ok(response),
    };
    let Waited {
        note,
        tree,
        cp,
        served,
    } = waited;
    // The wait above can last seconds, so the approval is read again on the connection that reads
    // the entries: a device revoked during the wait gets the 403, not its entries.
    let mut tx = metrics::timed(
        app.metrics(),
        |m, secs| m.db_acquire(metrics::Site::OtherTx, secs),
        translog::begin_proof(&app.db),
    )
    .await
    .map_err(internal)?;
    let enrolment = approved_enrolment(&app, &mut tx, &request.pseudonym).await?;
    let commitment =
        devices::commitment(&enrolment.salt, request.pseudonym.as_str()).map_err(internal)?;
    let entries = translog::mine(&mut tx, cp.size, &enrolment.manifest, &commitment)
        .await
        .map_err(internal)?;
    tx.commit().await.map_err(internal)?;
    let with_proof = |entry: Entry| -> Result<EntryWithProof, Reply> {
        let proof = tree
            .cache()
            .inclusion_proof(cp.size, entry.index)
            .map_err(internal)?;
        Ok(EntryWithProof { entry, proof })
    };
    let mut manifest = None;
    let mut device = Vec::new();
    for entry in entries {
        if entry.kind == EntryKind::ManifestPublished {
            manifest = Some(with_proof(entry)?);
        } else {
            device.push(with_proof(entry)?);
        }
    }
    let manifest = manifest.ok_or_else(|| internal("manifest log entry missing"))?;
    app.count_served(metrics::Caller::Mine, served);
    Ok(Json(MyEntries {
        checkpoint: note.to_string(),
        manifest,
        device,
    })
    .into_response())
}

/// The stored manifest versions, the manifest_published entries of their hashes, and this device's
/// own entries, each with its proof against one checkpoint. Approved devices only.
async fn manifest_history(
    Extension(app): Extension<App>,
    RawQuery(query): RawQuery,
    body: Result<Json<MyEntriesRequest>, JsonRejection>,
) -> Result<axum::response::Response, Reply> {
    let Json(request) = body.map_err(|_| device_denied())?;
    let waited = match served_for_device(
        &app,
        query.as_deref(),
        &request,
        DeviceAuthPurpose::ManifestHistory,
        metrics::Caller::History,
    )
    .await?
    {
        Ok(waited) => waited,
        Err(response) => return Ok(response),
    };
    let Waited {
        note,
        tree,
        cp,
        served,
    } = waited;
    // As in log_mine, the approval is read again on the connection that reads the rows.
    let mut tx = metrics::timed(
        app.metrics(),
        |m, secs| m.db_acquire(metrics::Site::OtherTx, secs),
        translog::begin_proof(&app.db),
    )
    .await
    .map_err(internal)?;
    let enrolment = approved_enrolment(&app, &mut tx, &request.pseudonym).await?;
    let commitment =
        devices::commitment(&enrolment.salt, request.pseudonym.as_str()).map_err(internal)?;
    let entries = translog::mine(&mut tx, cp.size, &enrolment.manifest, &commitment)
        .await
        .map_err(internal)?;
    let (versions, more) = manifests::for_device(&mut tx).await.map_err(internal)?;
    let hashes: Vec<String> = versions
        .iter()
        .map(|version| version.manifest_hash.as_str().to_owned())
        .collect();
    let published = translog::published(&mut tx, cp.size, &hashes)
        .await
        .map_err(internal)?;
    tx.commit().await.map_err(internal)?;
    let with_proof = |entry: Entry| -> Result<EntryWithProof, Reply> {
        let proof = tree
            .cache()
            .inclusion_proof(cp.size, entry.index)
            .map_err(internal)?;
        Ok(EntryWithProof { entry, proof })
    };
    let published = published
        .into_iter()
        .map(&with_proof)
        .collect::<Result<Vec<_>, _>>()?;
    let device = entries
        .into_iter()
        .filter(|entry| entry.kind != EntryKind::ManifestPublished)
        .map(&with_proof)
        .collect::<Result<Vec<_>, _>>()?;
    app.count_served(metrics::Caller::History, served);
    Ok(Json(ManifestHistory {
        checkpoint: note.to_string(),
        // The manifest this instance enforces, not the database flag: a new version that the
        // reload has not picked up yet is stored as active but not enforced.
        enforced: app.manifest.hash().clone(),
        // The number of the row that the reload loaded: the file manifest of a start has none.
        enforced_version: app.version,
        versions,
        more,
        published,
        device,
    })
    .into_response())
}

/// A stored claim decision of an enrolled device means the device was heard: it sets the claim
/// time of the device by the clock of the database, with `threshold`, the inactive threshold of the
/// manifest the claim was evaluated under, whatever the state of the enrolment. When the device was
/// reported inactive, it also clears the mark, whatever the state of the enrolment. The result is
/// what the `active` event carries, or None when the device was not reported inactive.
async fn record_heard(
    tx: &mut sqlx::PgConnection,
    device: &Pseudonym,
    manifest: &str,
    threshold: Option<i64>,
) -> anyhow::Result<Option<devices::Returned>> {
    devices::heard(
        tx,
        &devices::Hearing {
            device,
            manifest,
            threshold,
        },
    )
    .await
}

/// Sends the `active` event after the claim committed, when the claim cleared a mark, with the times
/// the claim stored. It is as at-most-once as every other event: a restart or a full queue can
/// lose it, and the next transition sends again.
async fn send_active(app: &App, device: &Pseudonym, came_back: Option<devices::Returned>) {
    let (Some(back), Some(exporter)) = (came_back, &app.siem) else {
        return;
    };
    let invitations: Vec<String> = back.invitation.iter().cloned().collect();
    let notes = devices::invitation_notes(&app.db, &invitations).await;
    let note = back
        .invitation
        .as_ref()
        .and_then(|invitation| notes.get(invitation))
        .map_or("", String::as_str);
    exporter.submit(siem::activity_event(
        device,
        note,
        siem::Activity::Active,
        back.last_claim_at,
        back.last_claim_at,
        back.state_seq,
    ));
}

async fn claim(
    Extension(app): Extension<App>,
    body: Result<Json<ClaimRequest>, JsonRejection>,
) -> Result<Json<Value>, Reply> {
    let Ok(Json(ClaimRequest {
        jws,
        csr_pem,
        manifest_toml,
    })) = body
    else {
        return Err(denied(vec![
            "body must be {\"jws\": \"<compact JWS>\", \"csr_pem\": \"<PEM>\", \"manifest_toml\": \"<TOML>\"}, csr_pem and manifest_toml optional"
                .into(),
        ]));
    };
    let mut clock = metrics::StageClock::new(app.metrics());
    let verified = verify_claim(&jws).map_err(|e| denied(vec![e.to_string()]))?;
    let claim = verified.claim();
    clock.mark(metrics::Stage::Verify);
    consume_nonce(&app, &claim.nonce).await?;
    clock.mark(metrics::Stage::Nonce);
    let foreign = match &claim.log_checkpoint {
        Some(cp) => foreign_checkpoint(&app.tree().await?, cp),
        None => None,
    };
    clock.mark(metrics::Stage::Tree);
    let manifest_hash = claim.manifest.as_str();
    let mut tx = app.begin(metrics::Site::ClaimTx).await?;
    clock.mark(metrics::Stage::Begin);
    // The first lock of the claim: every enrolment of the device in one order, as in `devices
    // approve`, `devices revoke` and an acceptance, so none waits on another in a cycle.
    let locked = devices::lock_all(&mut tx, claim.device.as_str())
        .await
        .map_err(internal)?;
    let bound = devices::bound_in(&locked, app.manifest.hash().as_str());
    let own = devices::under(&locked, manifest_hash);
    clock.mark(metrics::Stage::Lock);
    app.owners.hooks().hit("claim_locked").await;
    let enrolled = own.is_some();
    // The invitation of the enrolment the claim is made under, captured while the enrolment is
    // locked: an acceptance after the commit can delete the enrolment, not change this.
    let invitation = own.and_then(|own| own.invitation.clone());
    let state = bound.filter(|_| enrolled).map(|b| b.state);
    let mut reasons: Vec<String> = match state {
        None => vec!["device not enrolled".into()],
        Some(state) => state.denial().map(str::to_string).into_iter().collect(),
    };
    // A device can hold one enrolment per manifest it joined under. Only the enrolment in use
    // counts, so a claim under an older one cannot take a fresh grace clock or dodge the denial
    // of the enrolment in use.
    if let (true, Some(bound)) = (enrolled, bound)
        && bound.manifest != manifest_hash
    {
        reasons.push(format!(
            "the claim is under {manifest_hash}, but this device's enrolment in use is {}",
            bound.manifest
        ));
    }
    let consented = if enrolled && &claim.manifest != app.manifest.hash() {
        match consented_manifest(&app.manifest, &claim.manifest, manifest_toml.as_deref()) {
            Ok(manifest) => Arc::new(manifest),
            Err(reason) => {
                reasons.push(reason);
                let at = OffsetDateTime::now_utc();
                devices::record_refusal(&mut tx, &claim.device, manifest_hash, at, &reasons)
                    .await
                    .map_err(internal)?;
                // The consent of the manifest in use is unknown now: the claim wrote no pair.
                devices::record_consent(
                    &mut tx,
                    &claim.device,
                    manifest_hash,
                    Some((app.manifest.hash().as_str(), None)),
                )
                .await
                .map_err(internal)?;
                let came_back = record_heard(
                    &mut tx,
                    &claim.device,
                    manifest_hash,
                    app.rule().seconds(Some(app.manifest.as_ref())),
                )
                .await
                .map_err(internal)?;
                tx.commit().await.map_err(internal)?;
                send_active(&app, &claim.device, came_back).await;
                return Err(denied(reasons));
            }
        }
    } else {
        app.manifest.clone()
    };
    let now = OffsetDateTime::now_utc();
    let (first_failures, stored_not_collected, stored_value_seen, value_starts) = if enrolled {
        grace::load_state(&mut tx, &claim.device, manifest_hash)
            .await
            .map_err(internal)?
    } else {
        (
            FirstFailures::new(),
            NotCollected::new(),
            ValueSeen::new(),
            FirstFailures::new(),
        )
    };

    let Evaluation {
        decision,
        controls,
        first_failures,
        not_collected,
        value_seen,
        grace_ends,
        omitted,
    } = evaluate_under(
        &consented,
        &app.manifest,
        claim,
        now,
        &first_failures,
        &stored_not_collected,
        &stored_value_seen,
        &value_starts,
    );
    clock.mark(metrics::Stage::Evaluate);
    let oversharing = matches!(&decision, Decision::Deny { reasons, .. } if reasons.iter().any(Reason::breaks_disclosure_contract));
    let strings = |rs: &[Reason]| rs.iter().map(ToString::to_string).collect::<Vec<_>>();
    let nearest_deadline = nearest_grace_deadline(&decision, now);
    let (warnings, decision_reasons) = match &decision {
        Decision::Allow { warnings } => (strings(warnings), vec![]),
        // A claim that disclosed too much returns no warning: a warning can quote its data too.
        Decision::Deny { reasons, warnings } if !oversharing => {
            (strings(warnings), strings(reasons))
        }
        Decision::Deny { reasons, .. } => (vec![], strings(reasons)),
    };
    let decided = decision_reasons.len();
    reasons.extend(decision_reasons);
    reasons.extend(foreign);
    let csr = match (&claim.csr_sha256, &csr_pem) {
        (None, None) => None,
        (Some(hash), Some(pem)) => match keys::bare_csr_der(pem) {
            Ok(der) if CsrHash::of(&der) == *hash => match keys::verified_csr(pem) {
                Ok(_) => Some(pem),
                Err(e) => {
                    reasons.push(e);
                    None
                }
            },
            Ok(_) => {
                reasons.push("csr_pem does not match the claim's csr_sha256".into());
                None
            }
            Err(e) => {
                reasons.push(e);
                None
            }
        },
        (Some(_), None) => {
            reasons.push("the claim signs csr_sha256 but the request has no csr_pem".into());
            None
        }
        (None, Some(_)) => {
            reasons.push("csr_pem needs its csr_sha256 in the signed claim".into());
            None
        }
    };
    let mut certificate_pem = None;
    let mut access_until = None;
    if let (true, Some(csr)) = (reasons.is_empty(), csr)
        && let Some(not_after) = certificate_expiry(&app.manifest, nearest_deadline, now)
    {
        let cn = claim.device.as_str().trim_start_matches("pseudonym:");
        match app.keys.ca.issue(csr, cn, not_after) {
            Ok(pem) => {
                access_until = Some(keys::certificate_not_after(&pem).map_err(internal)?);
                certificate_pem = Some(pem);
            }
            Err(e) => reasons.push(e),
        }
    }
    clock.mark(metrics::Stage::Certificate);
    // Only a claim that nothing rejected may clear a known failure: the checks before the controls,
    // the foreign checkpoint, the certificate request and the issuing. A control that still fails
    // leaves a pass of another control standing, so the reasons of the decision do not count.
    let admitted = reasons.len() == decided;
    let mut consent_pair = None;
    if enrolled {
        let (result, listed) = devices::claim_outcome(
            &warnings,
            &reasons,
            if oversharing {
                devices::Disclosure::Oversharing
            } else {
                devices::Disclosure::Within
            },
        );
        // A claim that ends denied, here or at the certificate step, leaves no grace to count.
        let claim_denied = result == devices::ClaimResult::Denied;
        let grace_ends = if claim_denied {
            first_failures.keys().map(|id| (id.clone(), None)).collect()
        } else {
            grace_ends
        };
        // Only a claim with a clean envelope reaches the control verdict. A claim the gateway
        // refuses before it (time window, disclosure, client, manifest) writes no start, so it
        // cannot give an old wait the cause of a failing value.
        if let Some(omitted) = &omitted {
            let cleared: BTreeSet<String> = controls
                .iter()
                .filter(|(_, standing)| matches!(standing, ControlStanding::Pass))
                .map(|(id, _)| id.clone())
                .filter(|_| admitted)
                .collect();
            grace::save(
                &mut tx,
                &claim.device,
                manifest_hash,
                &first_failures,
                &not_collected,
                &value_seen,
                &grace_ends,
                &cleared,
            )
            .await
            .map_err(internal)?;
            grace::save_omissions(&mut tx, &claim.device, manifest_hash, omitted, now)
                .await
                .map_err(internal)?;
        }
        // The consent deadline of the device status replays this evaluation, also when the gateway
        // refused the envelope before it. A denied claim stores no deadline, under the manifest
        // enforced now.
        consent_pair = if claim_denied {
            Some((app.manifest.hash().as_str(), None))
        } else {
            consent_replay(&decision, now).map(|until| (app.manifest.hash().as_str(), until))
        };
        devices::record_claim(
            &mut tx,
            &claim.device,
            manifest_hash,
            now,
            result,
            access_until,
            &listed,
        )
        .await
        .map_err(internal)?;
    }
    if enrolled && !oversharing {
        let payload =
            stored_claim(claim, certificate_pem.as_deref(), access_until).map_err(internal)?;
        claims::store(
            &mut tx,
            &app.kek,
            &consented.body().claim_retention,
            now,
            &claim.device,
            &payload,
            verified.jws(),
            if reasons.is_empty() {
                claims::Verdict::Allowed
            } else {
                claims::Verdict::Rejected
            },
        )
        .await
        .map_err(internal)?;
    }
    if enrolled {
        devices::record_consent(&mut tx, &claim.device, manifest_hash, consent_pair)
            .await
            .map_err(internal)?;
    }
    let came_back = if enrolled {
        record_heard(
            &mut tx,
            &claim.device,
            manifest_hash,
            app.rule().seconds(Some(consented.as_ref())),
        )
        .await
        .map_err(internal)?
    } else {
        None
    };
    clock.mark(metrics::Stage::Store);
    tx.commit().await.map_err(internal)?;
    clock.mark(metrics::Stage::Commit);
    // The optional note is read after the commit: a failed read never undoes the decision.
    app.owners.hooks().hit("claim_committed_before_note").await;
    let device_note = if enrolled && !oversharing && app.siem.is_some() {
        devices::note_of_invitation(&app.db, invitation.as_deref()).await
    } else {
        String::new()
    };
    app.owners.hooks().hit("claim_committed").await;
    if enrolled
        && !oversharing
        && let Some(exporter) = &app.siem
    {
        exporter.submit(siem::event(
            &consented,
            claim,
            &device_note,
            &reasons,
            &warnings,
            access_until,
            &controls,
        ));
    }
    send_active(&app, &claim.device, came_back).await;
    clock.mark(metrics::Stage::Siem);
    if !reasons.is_empty() {
        return Err(denied_with(reasons, &warnings));
    }
    let policy = consented.body().log.as_ref();
    let (checkpoint, served) = app.checkpoint(Mode::Claim { policy }).await?;
    app.owners.hooks().hit("claim_checkpointed").await;
    clock.mark(metrics::Stage::Checkpoint);
    app.count_served(metrics::Caller::Claim, served);
    Ok(Json(json!({
        "status": "accepted",
        "warnings": warnings,
        "certificate_pem": certificate_pem,
        "ca_pem": app.keys.ca.cert_pem,
        "log_checkpoint": checkpoint.to_string(),
    })))
}

/// The manifest a device enrolled under `signed` consented to, while the gateway enforces
/// `enforced`. The device row holds only the hash, and the gateway set that hash only after it
/// checked the company signature at enrolment, so text with the same hash is that manifest.
fn consented_manifest(
    enforced: &Manifest,
    signed: &open_pact_core::ManifestHash,
    toml: Option<&str>,
) -> Result<Manifest, String> {
    let run_accept = format!(
        "this device signed manifest {signed}, the gateway now enforces {}; \
         run `open-pact-client accept`",
        enforced.hash()
    );
    let toml = toml.ok_or_else(|| {
        format!("{run_accept}; update open-pact-client if it does not send its signed manifest")
    })?;
    let manifest = Manifest::parse(toml.as_bytes())
        .map_err(|_| "manifest_toml is not a valid manifest".to_string())?;
    if manifest.hash() != signed {
        return Err(format!(
            "manifest_toml is {}, not the manifest this device signed; {run_accept}",
            manifest.hash()
        ));
    }
    Ok(manifest)
}

/// The claim as the company keeps it, with the fingerprint of the certificate issued for it. The
/// client's `trust_level` is kept as `asserted_trust_level`, next to the level the gateway verified.
fn stored_claim(
    claim: &Claim,
    certificate_pem: Option<&str>,
    access_until: Option<OffsetDateTime>,
) -> anyhow::Result<Value> {
    let mut payload = serde_json::to_value(claim)?;
    let fields = payload
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("a claim is a JSON object"))?;
    let asserted = fields.remove("trust_level");
    fields.insert("asserted_trust_level".into(), asserted.into());
    fields.insert(
        "verified_trust_level".into(),
        serde_json::to_value(verified_trust_level(claim))?,
    );
    if let Some(pem) = certificate_pem {
        payload["certificate_sha256"] = keys::certificate_sha256(pem)?.into();
    }
    if let Some(until) = access_until {
        payload["certificate_not_after"] = results::stamp(until).into();
    }
    Ok(payload)
}

/// When the VPN certificate of a claim accepted at `now` ends, or None when none may be issued. The
/// gateway decides it from the manifest it enforces, never from the one the device signed, so a
/// shorter send interval takes effect before the device accepts it. The end is one absolute time,
/// in whole seconds as X.509 holds them: it is never after `nearest_deadline`, however late the
/// signer runs.
fn certificate_expiry(
    enforced: &Manifest,
    nearest_deadline: Option<OffsetDateTime>,
    now: OffsetDateTime,
) -> Option<OffsetDateTime> {
    let lease = open_pact_core::vpn_lease(
        enforced.body().schedule.as_ref(),
        &enforced.body().claim_max_age,
        nearest_deadline,
        now,
    );
    let end = OffsetDateTime::from_unix_timestamp((now + lease).unix_timestamp()).ok()?;
    (end > now).then_some(end)
}

/// What a claim evaluation said about the owner's consent to the enforced manifest. None when no
/// `NotAccepted` reason came up. Otherwise the earliest end of the grace of one that still runs; that
/// is None when one already denies, and when no grace ends.
fn consent_replay(
    decision: &open_pact_core::Decision,
    now: OffsetDateTime,
) -> Option<Option<OffsetDateTime>> {
    use open_pact_core::{Decision, Grace, Reason, timestamp::MAX};
    let (reasons, warnings): (&[Reason], &[Reason]) = match decision {
        Decision::Allow { warnings } => (&[], warnings),
        Decision::Deny { reasons, warnings } => (reasons, warnings),
    };
    let is_wait = |reason: &&Reason| matches!(reason, Reason::NotAccepted { .. });
    let ended = reasons.iter().any(|reason| is_wait(&reason));
    if !ended && !warnings.iter().any(|reason| is_wait(&reason)) {
        return None;
    }
    let end = warnings
        .iter()
        .filter_map(|reason| match reason {
            Reason::NotAccepted {
                grace: Grace::Left(left),
                ..
            } if *left != MAX => now.checked_add(*left),
            _ => None,
        })
        .min();
    Some(end.filter(|_| !ended))
}

/// When the first warning of an accepted claim turns into a denial. None when no warning has a
/// grace that ends.
fn nearest_grace_deadline(
    decision: &open_pact_core::Decision,
    now: OffsetDateTime,
) -> Option<OffsetDateTime> {
    let open_pact_core::Decision::Allow { warnings } = decision else {
        return None;
    };
    warnings
        .iter()
        .filter_map(|reason| match reason {
            open_pact_core::Reason::NotAccepted { grace, .. }
            | open_pact_core::Reason::Failed { grace, .. }
            | open_pact_core::Reason::Unknown { grace, .. } => match grace {
                open_pact_core::Grace::Left(left) if *left != open_pact_core::timestamp::MAX => {
                    now.checked_add(*left)
                }
                _ => None,
            },
            open_pact_core::Reason::ClientOutdated {
                by, left: Some(_), ..
            } => Some(*by),
            _ => None,
        })
        .min()
}

async fn index(Extension(app): Extension<App>) -> Result<Html<String>, Reply> {
    let tree = app.tree().await?;
    Ok(Html(format!(
        include_str!("index.html"),
        manifest = app.manifest.hash(),
        company = app.company.key.fingerprint(),
        log_size = tree.size(),
        log_root = {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode(tree.root().0)
        },
        log_witnesses = app.log.witnesses.keys().len(),
        ca = app.keys.ca.fingerprint,
    )))
}

async fn publish_manifest(db: &PgPool, manifest: &Manifest) -> anyhow::Result<()> {
    let mut tx = db.begin().await?;
    publish_manifest_in(&mut tx, manifest).await?;
    tx.commit().await?;
    Ok(())
}

async fn publish_manifest_in(
    tx: &mut sqlx::PgConnection,
    manifest: &Manifest,
) -> anyhow::Result<()> {
    translog::lock(tx).await?;
    let published: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM log_entries WHERE kind = 'manifest_published' AND data->>'manifest' = $1)",
    )
    .bind(manifest.hash().as_str())
    .fetch_one(&mut *tx)
    .await?;
    if !published {
        let entry = translog::append(
            &mut *tx,
            EntryKind::ManifestPublished,
            json!({ "manifest": manifest.hash() }),
        )
        .await?;
        eprintln!(
            "log entry {}: manifest_published {}",
            entry.index,
            manifest.hash()
        );
    }
    Ok(())
}

/// Connections of the read pool: the read routes and every tree step use it, so a write path that
/// stalls PostgreSQL leaves them a connection.
const DEFAULT_READ_POOL: u32 = 4;

fn read_pool_connections() -> anyhow::Result<u32> {
    let connections: u32 = env_number("READ_POOL_CONNECTIONS", DEFAULT_READ_POOL)?;
    anyhow::ensure!(connections > 0, "READ_POOL_CONNECTIONS must be at least 1");
    Ok(connections)
}

/// A pool of up to `connections` connections with the options of `db`. It opens no connection
/// until a read needs one.
fn read_pool(db: &PgPool, connections: u32) -> PgPool {
    PgPoolOptions::new()
        .max_connections(connections)
        .connect_lazy_with(db.connect_options().as_ref().clone())
}

async fn connect(url: &str) -> anyhow::Result<PgPool> {
    let max_connections: u32 = env_number("DATABASE_MAX_CONNECTIONS", 10)?;
    anyhow::ensure!(
        max_connections > 0,
        "DATABASE_MAX_CONNECTIONS must be at least 1"
    );
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        match PgPoolOptions::new()
            .max_connections(max_connections)
            .connect(url)
            .await
        {
            Ok(db) => return Ok(db),
            Err(e) if tokio::time::Instant::now() < deadline => {
                eprintln!("database not ready, retrying: {e}");
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
            Err(e) => return Err(e.into()),
        }
    }
}

fn witness_urls() -> Vec<String> {
    std::env::var("WITNESS_URLS")
        .unwrap_or_default()
        .split([',', ' ', '\n'])
        .filter(|u| !u.is_empty())
        .map(String::from)
        .collect()
}

/// Whether the gateway has witnesses to cosign its checkpoint (`WITNESS_URLS`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum WitnessUrls {
    Listed,
    Unlisted,
}

impl WitnessUrls {
    /// The witnesses of `count` listed URLs or owner tasks.
    fn of(count: usize) -> Self {
        if count == 0 {
            WitnessUrls::Unlisted
        } else {
            WitnessUrls::Listed
        }
    }
}

/// Re-sends the current checkpoint so the cosignatures stay younger than checkpoint_max_age
/// while the log does not grow.
fn witness_refresh(
    manifest: &Manifest,
    witnesses: WitnessUrls,
) -> anyhow::Result<Option<Duration>> {
    match manifest
        .body()
        .log
        .as_ref()
        .and_then(|p| p.checkpoint_max_age.min_duration())
    {
        Some(age) if witnesses == WitnessUrls::Listed => {
            let quarter = u64::try_from(age.whole_seconds() / 4).unwrap_or(600);
            Ok(Some(Duration::from_secs(env_number(
                "WITNESS_REFRESH_SECS",
                quarter.clamp(10, 600),
            )?)))
        }
        _ => Ok(None),
    }
}

async fn refresh_cosignatures(mut app: App) {
    let mut last = Instant::now();
    let mut version = app.version;
    loop {
        let delay = witness_refresh(&app.manifest, WitnessUrls::of(app.owners.len()))
            .ok()
            .flatten()
            .map(|every| every.saturating_sub(last.elapsed()))
            .unwrap_or(Duration::from_secs(10))
            .min(Duration::from_secs(10));
        tokio::time::sleep(delay).await;
        app.enforced = locks::read(&app.current, "manifest snapshot").clone();
        let Ok(Some(every)) = witness_refresh(&app.manifest, WitnessUrls::of(app.owners.len()))
        else {
            continue;
        };
        if version == app.version && last.elapsed() < every {
            continue;
        }
        version = app.version;
        last = Instant::now();
        app.owners.refresh_all();
    }
}

/// Denies a claim whose checkpoint is not a state of this gateway's log.
fn foreign_checkpoint(tree: &Tree, cp: &LogCheckpoint) -> Option<String> {
    let known = cp.size > 0 && cp.size <= tree.size() && tree.root_at(cp.size) == cp.root;
    (!known).then(|| {
        format!(
            "the claim's log checkpoint (size {}) is not a state of this gateway's log (size {})",
            cp.size,
            tree.size()
        )
    })
}

fn log_origin() -> anyhow::Result<String> {
    parse_log_origin(std::env::var("LOG_ORIGIN").ok())
}

fn parse_log_origin(origin: Option<String>) -> anyhow::Result<String> {
    let origin =
        origin.ok_or_else(|| anyhow::anyhow!("LOG_ORIGIN is required to start the gateway"))?;
    if origin.is_empty() || origin.contains(|c: char| c.is_whitespace() || c == '+') {
        anyhow::bail!("LOG_ORIGIN must be non-empty, without spaces or '+': {origin:?}");
    }
    Ok(origin)
}

/// `INACTIVE_AFTER`, read where the claims and the device list run. Unset means no override.
fn inactive_after() -> anyhow::Result<Option<time::Duration>> {
    inactive_after_from(std::env::var("INACTIVE_AFTER"))
}

/// The value of `INACTIVE_AFTER`. Empty or non-UTF-8 text is an error, never the default.
fn inactive_after_from(
    value: Result<String, std::env::VarError>,
) -> anyhow::Result<Option<time::Duration>> {
    match value {
        Ok(text) => standing::parse_inactive_after(Some(&text)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            anyhow::bail!("INACTIVE_AFTER must be valid UTF-8")
        }
    }
}

#[cfg(test)]
mod inactive_after_tests {
    use super::*;

    #[test]
    fn only_an_unset_variable_means_the_default() {
        use std::os::unix::ffi::OsStringExt;
        assert_eq!(
            inactive_after_from(Err(std::env::VarError::NotPresent)).unwrap(),
            None
        );
        for text in ["", "  ", "7d"] {
            let error = inactive_after_from(Ok(text.to_owned()))
                .unwrap_err()
                .to_string();
            assert!(error.contains("INACTIVE_AFTER"), "{error}");
        }
        let raw = std::ffi::OsString::from_vec(vec![0xff, 0xfe]);
        let error = inactive_after_from(Err(std::env::VarError::NotUnicode(raw)))
            .unwrap_err()
            .to_string();
        assert!(error.contains("INACTIVE_AFTER"), "{error}");
    }
}

fn parse_flag(name: &str, value: Option<&str>) -> anyhow::Result<bool> {
    match value {
        None | Some("" | "false" | "0") => Ok(false),
        Some("true" | "1") => Ok(true),
        Some(other) => anyhow::bail!("{name} must be true or false, got {other:?}"),
    }
}

fn env_number<T: std::str::FromStr>(name: &str, default: T) -> anyhow::Result<T> {
    match std::env::var(name) {
        Err(_) => Ok(default),
        Ok(v) => v
            .parse()
            .map_err(|_| anyhow::anyhow!("{name} must be a number, got {v:?}")),
    }
}

fn log_key(keys: &Keys) -> anyhow::Result<LogKey> {
    Ok(LogKey::new(&log_origin()?, &PublicKey::from(&keys.log)))
}

/// What `invite --json` prints.
#[derive(serde::Serialize)]
struct InviteDocument {
    invitation: String,
    expires_at: String,
    company_key_fingerprint: String,
    note: String,
}

/// How a command prints its result: the JSON document of `--json`, or the text for a person.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Output {
    Json,
    Text,
}

impl From<bool> for Output {
    /// `json` is the `--json` flag of the command.
    fn from(json: bool) -> Self {
        if json { Output::Json } else { Output::Text }
    }
}

async fn invite(
    db: &PgPool,
    kek: &SealingKey,
    url: &str,
    ttl: time::Duration,
    note: &str,
    output: Output,
    out: &mut impl std::io::Write,
) -> anyhow::Result<()> {
    let parsed = url.parse::<axum::http::Uri>()?;
    if !matches!(parsed.scheme_str(), Some("https" | "http")) || parsed.host().is_none() {
        anyhow::bail!("--url must be an http(s) URL, got {url:?}");
    }
    let keys = Keys::load_or_create(db, kek).await?;
    let (code, expires) = invitations::create(db, ttl, note, None).await?;
    let company = PublicKey::from(&keys.manifest);
    let invitation = Invitation::new(url, &company, &log_key(&keys)?, code);
    let expires_at = open_pact_core::timestamp::rfc3339_secs(expires);
    if output == Output::Json {
        let document = InviteDocument {
            invitation: invitation.encode(),
            expires_at,
            company_key_fingerprint: company.fingerprint(),
            note: note.to_owned(),
        };
        writeln!(out, "{}", serde_json::to_string_pretty(&document)?)?;
        return Ok(());
    }
    eprint!(
        "One-time invitation, valid until {expires_at}{}\n{}",
        if note.is_empty() {
            String::new()
        } else {
            format!(", for {note}")
        },
        invitation.describe()
    );
    eprintln!(
        "Send the opi1: line to the owner. Confirm the company key fingerprint over a second channel.\n\
         Approve the device with: open-pact-gateway devices approve <first 8+ hex digits of its pseudonym>"
    );
    writeln!(out, "{}", invitation.encode())?;
    Ok(())
}

/// What `status --json` prints.
#[derive(serde::Serialize)]
struct StatusDocument {
    version: &'static str,
    manifest_hash: String,
    auto_approve: bool,
    devices: devices::StateCounts,
    company_key_fingerprint: String,
    manifest_source: &'static str,
    manifest_version: Option<i64>,
    /// The Microsoft Entra ID sign-in, or `null` when it is off.
    entra: Option<entra::Summary>,
}

async fn status(
    db: &PgPool,
    kek: &SealingKey,
    manifest: &Manifest,
    auto_approve: entra::AutoApprove,
    entra: Option<entra::Summary>,
) -> anyhow::Result<StatusDocument> {
    let keys = Keys::load_or_create(db, kek).await?;
    let active = manifests::active(db).await?;
    Ok(StatusDocument {
        entra,
        version: env!("CARGO_PKG_VERSION"),
        manifest_hash: active
            .as_ref()
            .map_or_else(|| manifest.hash().to_string(), |row| row.hash.clone()),
        manifest_source: if active.is_some() {
            "database"
        } else if std::env::var_os("MANIFEST_PATH").is_some() {
            "file"
        } else {
            "builtin"
        },
        manifest_version: active.map(|row| row.version),
        auto_approve: auto_approve == entra::AutoApprove::On,
        devices: devices::counts(db).await?,
        company_key_fingerprint: PublicKey::from(&keys.manifest).fingerprint(),
    })
}

fn manifest_path() -> String {
    std::env::var("MANIFEST_PATH").unwrap_or_else(|_| "examples/manifest.toml".into())
}

/// The manifest this process enforces, chosen the one way everywhere: the active database
/// version, else the file at `path` (`MANIFEST_PATH`, or the example manifest). Returns where it
/// came from, its text and the parsed manifest. The server start and the `claims` and
/// `devices` commands all use it.
fn select_manifest(
    active: Option<&manifests::Version>,
    path: &str,
) -> anyhow::Result<(String, String, Manifest)> {
    match active {
        Some(row) => Ok((
            "database".into(),
            row.toml.clone(),
            Manifest::parse(row.toml.as_bytes())?,
        )),
        None => {
            let toml = std::fs::read_to_string(path)?;
            let manifest = Manifest::parse(toml.as_bytes())?;
            Ok((path.to_owned(), toml, manifest))
        }
    }
}

/// The manifest the gateway serves, for a command that can do without it: None when no
/// database version is active and the file is missing or invalid.
async fn serving_manifest(db: &PgPool, path: &str) -> anyhow::Result<Option<Manifest>> {
    let active = manifests::active(db).await?;
    Ok(select_manifest(active.as_ref(), path)
        .ok()
        .map(|(_, _, manifest)| manifest))
}

/// The hash of the startup file, or None when that file does not exist. Only a missing file is
/// tolerated: `manifest set` reports this hash and must not fail for want of it.
fn startup_manifest_hash() -> anyhow::Result<Option<String>> {
    match std::fs::read_to_string(manifest_path()) {
        Ok(toml) => Ok(Some(Manifest::parse(toml.as_bytes())?.hash().to_string())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

async fn admin_devices(db: &PgPool, command: DevicesCommand) -> anyhow::Result<()> {
    let (device, action) = match command {
        DevicesCommand::List { json: false } => {
            let startup = serving_manifest(db, &manifest_path()).await?;
            print!(
                "{}",
                devices::list(db, startup.as_ref(), inactive_after()?).await?
            );
            return Ok(());
        }
        DevicesCommand::List { json: true } => {
            let startup = serving_manifest(db, &manifest_path()).await?;
            print!(
                "{}",
                devices::list_json(db, startup.as_ref(), inactive_after()?).await?
            );
            return Ok(());
        }
        DevicesCommand::Approve { prefix } => (
            devices::pending_by_prefix(db, &prefix).await?,
            Action::Approve,
        ),
        DevicesCommand::Revoke { pseudonym } => {
            (devices::full_pseudonym(&pseudonym)?, Action::Revoke)
        }
    };
    let applied = devices::apply(db, &device, action).await?;
    for (manifest, state) in &applied.states {
        println!("{} {device} for {manifest}", state.as_str());
    }
    if let Some(change) = &applied.change {
        // The change is committed. A SIEM that cannot be reached must not make the command fail.
        if let Err(error) = announce_state(db, &device, change).await {
            eprintln!(
                "WARNING: {device} is {state}, but the SIEM event was not sent: {error:#}",
                state = change.state.as_str()
            );
        }
    }
    Ok(())
}

/// Sends one `device_state` event to the SIEM the server is configured with, if there is one.
async fn announce_state(db: &PgPool, device: &str, change: &devices::Change) -> anyhow::Result<()> {
    let Some(sink) = siem::OneShot::from_env()? else {
        return Ok(());
    };
    let pseudonym = Pseudonym::try_from(device.to_owned()).map_err(anyhow::Error::msg)?;
    let event = device_state_event(
        db,
        &pseudonym,
        &change.manifest,
        change.state,
        change.log_index,
        change.at,
    )
    .await?;
    tokio::task::spawn_blocking(move || sink.send(&event)).await?
}

/// The `device_state` event for `device` under `manifest`, with the note of its invitation. It
/// carries the log entry `log_index` that recorded the change, and the time `at` of the change.
async fn device_state_event(
    db: &PgPool,
    device: &Pseudonym,
    manifest: &str,
    state: devices::State,
    log_index: u64,
    at: OffsetDateTime,
) -> anyhow::Result<Value> {
    let note = devices::note(&mut *db.acquire().await?, device, manifest).await?;
    Ok(siem::state_event(
        device,
        &note,
        state.as_str(),
        log_index,
        at,
    ))
}

fn router(app: App) -> Router {
    let observation = app.observe.clone();
    let router = Router::new()
        .route("/", get(index))
        .route("/healthz", get(healthz))
        .route("/v1/manifest", get(self::manifest))
        .route("/v1/enroll", post(enroll))
        .route("/v1/log", get(legacy_log))
        .route("/v1/log/key", get(self::log_key_text))
        .route("/v1/log/checkpoint", get(log_checkpoint))
        .route("/v1/log/proof/consistency", get(consistency))
        .route("/v1/nonce", post(nonce))
        .route("/v1/claim", post(claim))
        .route("/v1/log/mine", post(log_mine))
        .route("/v1/manifest/history", post(manifest_history))
        .route("/v1/device/status", post(device_status))
        .route("/v1/device/accept", post(accept_manifest))
        .route("/join", get(entra::join).head(entra::join_head))
        .route("/v1/entra/callback", get(entra::callback))
        .layer(axum::middleware::from_fn_with_state(app, snapshot));
    match observation {
        Some(observation) => metrics::layer(router, observation),
        None => router,
    }
}

async fn snapshot(
    State(mut app): State<App>,
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    app.enforced = locks::read(&app.current, "manifest snapshot").clone();
    request.extensions_mut().insert(app);
    next.run(request).await
}

async fn reload_manifest(app: &App) -> anyhow::Result<()> {
    let Some(row) = manifests::active(&app.db).await? else {
        return Ok(());
    };
    let current = locks::read(&app.current, "manifest snapshot").clone();
    if current.version == Some(row.version) {
        return Ok(());
    }
    let mut enforced = manifests::enforced(&row.toml, &app.keys, Some(row.version))?;
    devices::check_threshold(
        standing::inactive_after(Some(&enforced.manifest), app.inactive_after),
        &format!(
            "the [schedule] of database manifest version {}",
            row.version
        ),
    )?;
    enforced.siem = current.siem.clone();
    enforced.revision = current.revision + 1;
    publish_manifest(&app.db, &enforced.manifest).await?;
    eprintln!(
        "enforcing database manifest version {} {}",
        row.version,
        enforced.manifest.hash()
    );
    // The owners accept a line of the new manifest's witnesses before the snapshot that asks for it.
    app.owners.add_keys(enforced.log.witnesses.keys());
    let enforced = Arc::new(enforced);
    *locks::write(&app.current, "manifest snapshot") = enforced.clone();
    app.owners.hooks().hit("reload_published").await;
    app.owners.reload_all();
    Ok(())
}

async fn poll_manifest(app: App) {
    let mut tick = tokio::time::interval(Duration::from_secs(10));
    loop {
        tick.tick().await;
        if let Err(error) = reload_manifest(&app).await {
            eprintln!("manifest reload: {error:#}");
        }
    }
}

async fn serve(db: PgPool, read_connections: u32) -> anyhow::Result<()> {
    let read_db = read_pool(&db, read_connections);
    let addr = std::env::var("LISTEN_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".into());
    // Checked first: a bad token or certificate refuses startup before any other work.
    let observation = metrics::Settings::from_env()?;
    // The diagnostic writer starts before the listener, so its start failure is reported here.
    diag::start();
    let registry = observation
        .listener
        .is_some()
        .then(|| Arc::new(metrics::Metrics::new()));
    let observe = metrics::Observation::new(registry.clone(), observation.slow_ms);
    if let (Some(listener), Some(registry)) = (observation.listener, registry) {
        let bound = metrics::start(listener, registry, db.clone(), read_db.clone()).await?;
        eprintln!("metrics on {bound}");
    }
    if let Some(ms) = observation.slow_ms {
        eprintln!("logging requests slower than {ms} ms");
    }
    let active = manifests::active(&db).await?;
    let (manifest_path, toml, manifest) = select_manifest(active.as_ref(), &manifest_path())?;
    eprintln!("enforcing {manifest_path} {}", manifest.hash());
    if manifest.body().min_trust_level > open_pact_core::TrustLevel::L0 {
        eprintln!(
            "min_trust_level {:?} needs attestation, which is not available: every claim will be denied",
            manifest.body().min_trust_level
        );
    }
    let auto_approve = auto_approve_setting(&|name| std::env::var(name).ok())?;
    let inactive_after = inactive_after()?;
    devices::check_threshold(
        standing::inactive_after(Some(&manifest), inactive_after),
        if inactive_after.is_some() {
            "INACTIVE_AFTER"
        } else {
            "the [schedule] of the manifest"
        },
    )?;
    let limiter = Limiter::new(
        env_number("ENROL_MAX_FAILURES", 10)?,
        Duration::from_secs(env_number("ENROL_FAILURE_WINDOW_SECS", 600)?),
        100_000,
    );
    let nonce_limiter = Limiter::new(
        env_number("NONCE_MAX_PER_WINDOW", 600)?,
        Duration::from_secs(env_number("NONCE_WINDOW_SECS", 60)?),
        100_000,
    );
    let max_nonces = env_number("NONCE_MAX_OUTSTANDING", 10_000)?;
    let kek = SealingKey::kek_from_env()?;
    let keys = Keys::load_or_create(&db, &kek).await?;
    let policy = manifest.body().log.as_ref();
    let wait_ms: u64 = env_number("CHECKPOINT_WAIT_MS", 3000)?;
    if !(500..=3000).contains(&wait_ms) {
        anyhow::bail!(
            "CHECKPOINT_WAIT_MS {wait_ms} is outside 500 to 3000: the client's status timeout is built on the upper end"
        );
    }
    let urls = witness::normalize_urls(witness_urls());
    let log = Log::new(keys.log.clone(), log_key(&keys)?, Witnesses::new(policy));
    eprintln!("log key {}", log.key.vkey());
    for w in log.witnesses.keys() {
        eprintln!("manifest witness {}", w.vkey());
    }
    for url in &urls {
        eprintln!("pushing checkpoints to {url}");
    }
    if urls.len() < log.witnesses.quorum {
        eprintln!(
            "WARNING: the manifest requires {} witness cosignatures but WITNESS_URLS lists {} witnesses; clients will raise a log alarm",
            log.witnesses.quorum,
            urls.len()
        );
    }
    witness_refresh(&manifest, WitnessUrls::of(urls.len()))?;
    publish_manifest(&db, &manifest).await?;
    let company = Endorsement::sign(&keys.manifest, manifest.hash());
    eprintln!("company key {}", company.key.fingerprint());
    eprintln!("CA {}", keys.ca.fingerprint);
    if auto_approve == entra::AutoApprove::On {
        eprintln!("AUTO_APPROVE=true: enrolled devices are approved without IT");
    }
    let download_url = entra::download_url_from_env()?;
    let entra =
        entra::Entra::from_env()?.map(|sign_in| Arc::new(sign_in.with_download_url(download_url)));
    if let Some(entra) = &entra {
        eprintln!("{}", entra.describe());
    }
    let retention = &manifest.body().claim_retention;
    let sealed = claims::seal_plaintext(&db, &kek, manifest.hash(), retention).await?;
    if sealed > 0 {
        eprintln!("sealed {sealed} plaintext claims from an earlier version");
    }
    eprintln!(
        "claim_retention {retention}: database backups hold sealed month keys, so a backup made \
         before a purge still decrypts its claims with the KEK until the backup expires; keep \
         database backups only as long as device owners were told"
    );
    let dated = claims::set_missing_deadlines(&db, &kek, manifest.hash(), retention).await?;
    if dated > 0 {
        eprintln!(
            "gave {dated} claims from an earlier version a deadline: {retention} after receipt \
             under the current manifest, due now under any other manifest"
        );
    }
    tokio::spawn(delete_expired_nonces(db.clone()));
    let siem = siem::from_env(&manifest);
    let enforced = Arc::new(Enforced {
        siem,
        manifest: Arc::new(manifest),
        toml: toml.into(),
        company,
        log: Arc::new(log),
        version: active.map(|row| row.version),
        revision: 0,
    });
    let current = Arc::new(RwLock::new(enforced.clone()));
    let owners = Owners::start(
        urls,
        enforced.log.witnesses.keys().to_vec(),
        current.clone(),
        db.clone(),
        read_db.clone(),
        observe.clone(),
    )?;
    let app = App {
        enforced,
        current,
        owners: Arc::new(owners),
        wait: Duration::from_millis(wait_ms),
        db,
        read_db,
        keys: Arc::new(keys),
        auto_approve,
        limiter: Arc::new(limiter),
        nonce_limiter: Arc::new(nonce_limiter),
        max_nonces,
        kek: Arc::new(kek),
        observe,
        entra,
        inactive_after,
    };
    // A row that migration 0015 wrote has no threshold yet: INACTIVE_AFTER, else the stored manifest
    // of the registration it was built from, gives it one until a claim stores one.
    let thresholded =
        devices::set_missing_thresholds(&app.db, &app.owners.hooks(), app.rule()).await?;
    if thresholded > 0 {
        eprintln!("gave {thresholded} devices from an earlier version an inactive threshold");
    }
    tokio::spawn(enforce_retention(app.clone()));
    tokio::spawn(poll_manifest(app.clone()));
    tokio::spawn(refresh_cosignatures(app.clone()));
    tokio::spawn(report_inactive_devices(app.clone()));
    let app = router(app);
    let shutdown = shutdown_signal()?;
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    let served = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await;
    // The queued diagnostic lines are written before the process exits, for at most two seconds.
    // The writer thread ending abnormally leaves no lines to wait for.
    tokio::task::spawn_blocking(|| diag::shutdown(diag::SHUTDOWN_WAIT))
        .await
        .ok();
    served?;
    Ok(())
}

async fn log_entries(
    db: &PgPool,
    from: u64,
    limit: u64,
    output: &mut impl std::io::Write,
) -> anyhow::Result<()> {
    let to = from
        .checked_add(limit)
        .ok_or_else(|| anyhow::anyhow!("from + limit exceeds the log index range"))?;
    for entry in translog::range(&mut *db.acquire().await?, from, to).await? {
        serde_json::to_writer(&mut *output, &entry)?;
        writeln!(output)?;
    }
    Ok(())
}

/// The Entra sign-in that `status` reports, read through `get`: None when it is off. A refused or
/// half-set sign-in is an error, as it is for `serve`.
fn sign_in_status(get: impl Fn(&str) -> Option<String>) -> anyhow::Result<Option<entra::Summary>> {
    let auto_approve = auto_approve_setting(&get)?;
    Ok(entra::Entra::from_lookup(&get)?.map(|sign_in| sign_in.summary(auto_approve)))
}

/// The `AUTO_APPROVE` setting, read through `get`.
fn auto_approve_setting(
    get: &impl Fn(&str) -> Option<String>,
) -> anyhow::Result<entra::AutoApprove> {
    Ok(
        if parse_flag("AUTO_APPROVE", get("AUTO_APPROVE").as_deref())? {
            entra::AutoApprove::On
        } else {
            entra::AutoApprove::Off
        },
    )
}

/// What `status` prints, with its settings read through `get`: the `status` command passes the
/// process environment.
async fn status_command(
    db: &PgPool,
    kek: &SealingKey,
    manifest: &Manifest,
    output: Output,
    get: impl Fn(&str) -> Option<String>,
    out: &mut impl std::io::Write,
) -> anyhow::Result<()> {
    let entra = sign_in_status(&get)?;
    let auto_approve = auto_approve_setting(&get)?;
    let document = status(db, kek, manifest, auto_approve, entra).await?;
    if output == Output::Json {
        writeln!(out, "{}", serde_json::to_string_pretty(&document)?)?;
    } else {
        writeln!(
            out,
            "version {}\nmanifest {}\ncompany key {}\nauto approve {}\ndevices: {} pending, {} approved, {} revoked\n{}",
            document.version,
            document.manifest_hash,
            document.company_key_fingerprint,
            document.auto_approve,
            document.devices.pending,
            document.devices.approved,
            document.devices.revoked,
            document
                .entra
                .as_ref()
                .map_or_else(|| "entra off".to_owned(), |sign_in| sign_in.line())
        )?;
    }
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    use std::io::Write;

    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let cli = match Cli::try_parse_from(&args) {
        Ok(cli) => cli,
        Err(error) => match usage_error_line(&args, &error) {
            Some(line) => {
                // A closed stdout leaves nowhere to print the usage error.
                writeln!(std::io::stdout(), "{line}").ok();
                std::process::exit(2)
            }
            None => error.exit(),
        },
    };
    let output = Output::from(cli.prints_json());
    match run(cli).await {
        Err(error) => match json_failure(output, &error) {
            Some((line, code)) => {
                // A closed stdout leaves nowhere to print the failure.
                writeln!(std::io::stdout(), "{line}").ok();
                std::process::exit(code)
            }
            None => Err(error),
        },
        result => result,
    }
}

/// The line a failed command prints, and its exit code, for a command that prints JSON: one error
/// object and exit 1. A command without JSON output returns none, and `main` returns its error.
fn json_failure(output: Output, error: &anyhow::Error) -> Option<(String, i32)> {
    (output == Output::Json).then(|| (json!({ "error": format!("{error:#}") }).to_string(), 1))
}

/// The claims commands only read, so they do not migrate. A schema older than this gateway fails
/// with a hint, and nothing is written.
async fn check_schema_current(db: &PgPool) -> anyhow::Result<()> {
    let table: bool = sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations') IS NOT NULL")
        .fetch_one(db)
        .await?;
    let applied: Vec<i64> = if table {
        sqlx::query_scalar("SELECT version FROM _sqlx_migrations WHERE success")
            .fetch_all(db)
            .await?
    } else {
        Vec::new()
    };
    let older = sqlx::migrate!("./migrations")
        .migrations
        .iter()
        .any(|migration| !applied.contains(&migration.version));
    if older {
        anyhow::bail!(
            "the database schema is older than this gateway; start the gateway once to migrate it"
        );
    }
    Ok(())
}

/// The error line for a command line that does not parse, when it asked for JSON. Help and version
/// output, and the errors of a command line that did not ask for JSON, stay as clap prints them.
fn usage_error_line(args: &[std::ffi::OsString], error: &clap::Error) -> Option<String> {
    let asked = args
        .iter()
        .skip(1)
        .take_while(|arg| *arg != "--")
        .any(|arg| arg == "--json");
    if !error.use_stderr() || !asked {
        return None;
    }
    let text = error.to_string();
    let first = text.split("\n\n").next().unwrap_or_default().trim();
    let first = first.strip_prefix("error: ").unwrap_or(first);
    Some(json!({ "error": first }).to_string())
}

async fn run(cli: Cli) -> anyhow::Result<()> {
    let command = cli.command.unwrap_or(Command::Serve);
    // A bad pool size refuses startup before any connection is made.
    let read_connections = matches!(command, Command::Serve)
        .then(read_pool_connections)
        .transpose()?;
    let db = connect(&std::env::var("DATABASE_URL")?).await?;
    if matches!(command, Command::Claims { .. }) {
        check_schema_current(&db).await?;
    } else {
        sqlx::migrate!("./migrations").run(&db).await?;
    }
    match command {
        Command::Serve => serve(db, read_connections.unwrap_or(DEFAULT_READ_POOL)).await,
        Command::Invite {
            json,
            ttl,
            note,
            url,
        } => {
            invite(
                &db,
                &SealingKey::kek_from_env()?,
                &url,
                ttl,
                note.trim(),
                Output::from(json),
                &mut std::io::stdout(),
            )
            .await
        }
        Command::Manifest { command } => manifests::run(&db, command).await,
        Command::Devices { command } => admin_devices(&db, command).await,
        Command::Claims { command } => {
            let startup = serving_manifest(&db, &manifest_path()).await?;
            let inactive_after = inactive_after()?;
            results::run(
                &db,
                &SealingKey::kek_from_env()?,
                startup.as_ref(),
                inactive_after,
                command,
            )
            .await
        }
        Command::Status { json } => {
            let active = manifests::active(&db).await?;
            let manifest = select_manifest(active.as_ref(), &manifest_path())?.2;
            status_command(
                &db,
                &SealingKey::kek_from_env()?,
                &manifest,
                Output::from(json),
                |name| std::env::var(name).ok(),
                &mut std::io::stdout(),
            )
            .await
        }
        Command::Log {
            command: LogCommand::Entries { from, limit },
        } => log_entries(&db, from, limit, &mut std::io::stdout()).await,
    }
}

/// Installs the SIGTERM and SIGINT handlers, and returns the future that ends when one arrives.
/// Installing here, not inside the future, lets `serve` refuse to start when the system refuses a
/// handler: a handler that fails inside the task of `axum::serve` would end that task and look like a
/// shutdown request.
fn shutdown_signal() -> std::io::Result<impl std::future::Future<Output = ()>> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    Ok(async move {
        tokio::select! {
            _ = term.recv() => eprintln!("SIGTERM: finishing open requests"),
            _ = interrupt.recv() => eprintln!("SIGINT: finishing open requests"),
        }
    })
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    use super::*;

    pub(crate) const DEMO: &str = include_str!("../../../examples/manifest.toml");
    pub(crate) const TEST_KEK: [u8; 32] = [5; 32];

    #[tokio::test]
    async fn the_shutdown_future_ends_when_sigterm_arrives() {
        // The handler is installed before the signal is sent, so the test process survives it.
        let shutdown = shutdown_signal().unwrap();
        let sent = std::process::Command::new("kill")
            .args(["-TERM", &std::process::id().to_string()])
            .status()
            .unwrap();
        assert!(sent.success());
        tokio::time::timeout(Duration::from_secs(5), shutdown)
            .await
            .unwrap();
    }

    /// Owners for `urls`, enforcing the keys of the snapshot in `current`.
    fn owners_for(
        current: &Arc<RwLock<Arc<Enforced>>>,
        db: &PgPool,
        read_db: &PgPool,
        urls: Vec<String>,
        observe: Option<Arc<metrics::Observation>>,
    ) -> Arc<Owners> {
        let keys = current.read().unwrap().log.witnesses.keys().to_vec();
        Arc::new(
            Owners::start(
                urls,
                keys,
                current.clone(),
                db.clone(),
                read_db.clone(),
                observe,
            )
            .unwrap(),
        )
    }

    fn tree_of(leaves: Vec<LogHash>) -> Tree {
        Tree {
            view: Arc::new(LogView {
                root: root(&leaves),
                cache: leaves.into_iter().collect(),
                roots: VecDeque::new(),
            }),
            revision: 0,
        }
    }

    async fn manifest_app(toml: &str) -> App {
        let db = testdb::fresh().await;
        let kek = SealingKey::new(&TEST_KEK);
        let keys = Keys::load_or_create(&db, &kek).await.unwrap();
        let enforced = Arc::new(manifests::enforced(toml, &keys, None).unwrap());
        let current = Arc::new(RwLock::new(enforced.clone()));
        let read_db = testdb::read_pool(&db, 2);
        App {
            owners: owners_for(&current, &db, &read_db, vec![], None),
            wait: Duration::from_secs(3),
            db,
            read_db,
            enforced,
            current,
            keys: Arc::new(keys),
            auto_approve: entra::AutoApprove::Off,
            limiter: Arc::new(Limiter::new(100, Duration::from_secs(60), 100)),
            nonce_limiter: Arc::new(Limiter::new(100, Duration::from_secs(60), 100)),
            max_nonces: 10000,
            kek: Arc::new(kek),
            observe: None,
            entra: None,
            inactive_after: None,
        }
    }

    /// The commands judge inactivity by the manifest the gateway serves: the active database version
    /// comes before the file, so a missing `MANIFEST_PATH` does not hide it.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
    async fn the_commands_use_the_active_database_manifest_when_the_file_is_missing() {
        let db = testdb::fresh().await;
        let keys = Keys::load_or_create(&db, &SealingKey::new(&TEST_KEK))
            .await
            .unwrap();
        manifests::set_for_test(&db, &keys, DEMO).await;
        let device = format!("pseudonym:{}", hex::encode([7u8; 32]));
        let replaced = format!("sha256:{}", "ab".repeat(32));
        testdb::enrolled_device(&db, &device, &replaced).await;
        sqlx::query(
            "UPDATE devices SET last_claim_at = now() - interval '10 hours', last_result = 'accepted', \
             last_access_until = now() - interval '9 hours' WHERE pseudonym = $1",
        )
        .bind(&device)
        .execute(&db)
        .await
        .unwrap();
        let missing = "/nonexistent/manifest.toml";
        let startup = serving_manifest(&db, missing).await.unwrap();
        assert_eq!(
            startup.as_ref().map(|manifest| manifest.hash().to_string()),
            Some(Manifest::parse(DEMO.as_bytes()).unwrap().hash().to_string())
        );
        let listed: Value = serde_json::from_str(
            &devices::list_json(&db, startup.as_ref(), None)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(listed[0]["standing"], "inactive");
        let without: Value =
            serde_json::from_str(&devices::list_json(&db, None, None).await.unwrap()).unwrap();
        assert_eq!(without[0]["standing"], "compliant");
    }

    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
    async fn manifest_reloads_keep_one_siem_sink() {
        let mut app = manifest_app(DEMO).await;
        let path =
            std::env::temp_dir().join(format!("open-pact-siem-{}.ndjson", std::process::id()));
        let sink = siem::Exporter::file_for_test(path);
        let mut enforced = manifests::enforced(DEMO, &app.keys, None).unwrap();
        enforced.siem = Some(sink.clone());
        app.enforced = Arc::new(enforced);
        *app.current.write().unwrap() = app.enforced.clone();
        let mut sinks = std::collections::HashSet::from([sink.sink_id()]);
        for toml in [DEMO.to_owned(), manifest_a(), DEMO.to_owned()] {
            manifests::set_for_test(&app.db, &app.keys, &toml).await;
            reload_manifest(&app).await.unwrap();
            let current = app.current.read().unwrap();
            let sink = current
                .siem
                .as_ref()
                .expect("reload keeps the configured sink");
            sinks.insert(sink.sink_id());
        }
        assert_eq!(sinks.len(), 1, "reload must not create another SIEM sink");
    }

    #[test]
    fn invalid_supplied_manifest_has_a_fixed_reason() {
        let enforced = Manifest::parse(DEMO.as_bytes()).unwrap();
        let signed = Manifest::parse(manifest_a().as_bytes()).unwrap();
        let reason = consented_manifest(
            &enforced,
            signed.hash(),
            Some("fictional_private_marker = \"fictional-private-value\"\n"),
        )
        .err()
        .unwrap();
        assert_eq!(reason, "manifest_toml is not a valid manifest");
    }

    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn invalid_supplied_manifest_does_not_store_parser_text() {
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        let a = manifest_a();
        let owned = device_on(&db, &a).await;
        let claim = claim_under(&app, &owned.device, &a).await;
        let (status, _) = send_claim(
            &app,
            &owned.device,
            &claim,
            Some("fictional_private_marker = \"fictional-private-value\"\n"),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let reasons: Vec<String> =
            sqlx::query_scalar("SELECT last_reasons FROM devices WHERE pseudonym = $1")
                .bind(owned.pseudonym.as_str())
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(reasons, ["manifest_toml is not a valid manifest"]);
        let listed = devices::list_json(&db, None, None).await.unwrap();
        assert!(!listed.contains("fictional_private_marker"), "{listed}");
        assert!(!listed.contains("fictional-private-value"), "{listed}");
    }

    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn an_early_denial_keeps_the_grace_ends_a_claim_stored() {
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        let a = manifest_a();
        let owned = device_on(&db, &a).await;
        let hash = Manifest::parse(a.as_bytes()).unwrap().hash().to_string();
        sqlx::query(
            "INSERT INTO control_failures (pseudonym, manifest_hash, control, first_failed_at, grace_ends_at) \
             VALUES ($1, $2, 'firewall', now() - interval '1 day', now() + interval '3 days')",
        )
        .bind(owned.pseudonym.as_str())
        .bind(&hash)
        .execute(&db)
        .await
        .unwrap();
        let stored: Option<OffsetDateTime> =
            sqlx::query_scalar("SELECT grace_ends_at FROM control_failures WHERE pseudonym = $1")
                .bind(owned.pseudonym.as_str())
                .fetch_one(&db)
                .await
                .unwrap();
        assert!(stored.is_some(), "the seeded grace end");
        let claim = claim_under(&app, &owned.device, &a).await;
        // The enforced manifest changed and the client sent no manifest_toml: denied before evaluation.
        let (status, _) = send_claim(&app, &owned.device, &claim, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let ends: Vec<Option<OffsetDateTime>> =
            sqlx::query_scalar("SELECT grace_ends_at FROM control_failures WHERE pseudonym = $1")
                .bind(owned.pseudonym.as_str())
                .fetch_all(&db)
                .await
                .unwrap();
        // A refusal before the control verdict says nothing about the controls: the stored end stays.
        assert_eq!(ends, [stored]);
        let listed: Value =
            serde_json::from_str(&devices::list_json(&db, None, None).await.unwrap()).unwrap();
        assert_eq!(listed[0]["failing"][0]["deadline"], Value::Null, "{listed}");
    }

    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
    async fn witness_refresh_keeps_a_one_second_interval() {
        const CHILD: &str = "OPEN_PACT_TEST_WITNESS_REFRESH_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--ignored",
                    "--exact",
                    "tests::witness_refresh_keeps_a_one_second_interval",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .env("WITNESS_REFRESH_SECS", "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let pushes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = pushes.clone();
        let witness = Router::new().route(
            "/add-checkpoint",
            post(move || {
                let seen = seen.clone();
                async move {
                    seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    StatusCode::INTERNAL_SERVER_ERROR
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, witness).await.unwrap() });
        let mut app = manifest_app(DEMO).await;
        app.owners = owners_for(&app.current, &app.db, &app.read_db, vec![url], None);
        let refresh = tokio::spawn(refresh_cosignatures(app));
        let result = tokio::time::timeout(Duration::from_secs(4), async {
            while pushes.load(std::sync::atomic::Ordering::Relaxed) < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        refresh.abort();
        server.abort();
        let _ = refresh.await;
        let _ = server.await;
        assert!(
            result.is_ok(),
            "expected two witness pushes within four seconds, saw {}",
            pushes.load(std::sync::atomic::Ordering::Relaxed)
        );
    }

    /// Three mock witnesses: one fails, one refuses the proof, one is ahead. The app pushes to them.
    async fn app_with_broken_witnesses(
        observe: Option<Arc<metrics::Observation>>,
    ) -> (App, tokio::task::JoinHandle<()>) {
        let witness = Router::new()
            .route(
                "/failing/add-checkpoint",
                post(|| async { StatusCode::INTERNAL_SERVER_ERROR }),
            )
            .route(
                "/refusing/add-checkpoint",
                post(|| async { (StatusCode::UNPROCESSABLE_ENTITY, "bad proof") }),
            )
            .route(
                "/ahead/add-checkpoint",
                post(|| async { (StatusCode::CONFLICT, "0") }),
            )
            .route("/empty/add-checkpoint", post(|| async { StatusCode::OK }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, witness).await.unwrap() });
        let mut app = manifest_app(DEMO).await;
        app.observe = observe.clone();
        let urls = ["failing", "refusing", "ahead", "empty"].map(|name| format!("{base}/{name}"));
        app.owners = owners_for(&app.current, &app.db, &app.read_db, urls.to_vec(), observe);
        (app, server)
    }

    /// Each add-checkpoint answer of a witness is counted under its own result.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
    async fn witness_pushes_are_counted_by_result() {
        let metrics = Arc::new(metrics::Metrics::new());
        let observation = metrics::Observation::new(Some(metrics.clone()), None);
        let (app, server) = app_with_broken_witnesses(observation).await;
        app.checkpoint(Mode::Enroll).await.unwrap();
        server.abort();
        let text = metrics.scrape(&app.db, &app.read_db);
        for result in ["error", "refused", "conflict", "invalid"] {
            let line = format!("openpact_witness_push_seconds_count{{result=\"{result}\"}} 1");
            assert!(text.contains(&line), "{result} missing: {text}");
        }
        assert!(!text.contains("result=\"cosigned\""), "{text}");
    }

    /// With observation off, the witness pushes and the checkpoint read no clock.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
    async fn witness_pushes_read_no_clock_when_observation_is_off() {
        let (app, server) = app_with_broken_witnesses(None).await;
        let before = metrics::clock_reads();
        app.checkpoint(Mode::Enroll).await.unwrap();
        server.abort();
        assert_eq!(metrics::clock_reads(), before);
    }

    /// With observation off, a claim, its nonce and its checkpoint read no clock.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
    async fn a_claim_reads_no_clock_when_observation_is_off() {
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        let (key, claim) = enrolled_claim(&app, &db, DEMO).await;
        let before = metrics::clock_reads();
        let (status, body) = send_claim(&app, &key, &claim, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(metrics::clock_reads(), before);
    }

    /// The index of the one log entry of `kind`.
    async fn log_index_of(db: &sqlx::PgPool, kind: &str) -> i64 {
        sqlx::query_scalar("SELECT idx FROM log_entries WHERE kind = $1")
            .bind(kind)
            .fetch_one(db)
            .await
            .unwrap()
    }

    /// An enrolment that the gateway approves by itself sends one approved `device_state` event
    /// after it commits, with the note of the invitation it used.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn an_auto_approved_enrolment_sends_one_approved_event() {
        let sink = std::env::temp_dir().join(format!(
            "open-pact-auto-approve-{:032x}.ndjson",
            rand::random::<u128>()
        ));
        let (app, db) = test_app_configured(
            DEMO,
            100,
            100,
            10,
            entra::AutoApprove::On,
            Some(siem::Exporter::file_for_test(sink.clone())),
        )
        .await;
        let manifest = Manifest::parse(DEMO.as_bytes()).unwrap();
        let mut tx = db.begin().await.unwrap();
        translog::append(
            &mut tx,
            EntryKind::ManifestPublished,
            json!({"manifest": manifest.hash().as_str()}),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let keys = Keys::load_or_create(&db, &SealingKey::new(&TEST_KEK))
            .await
            .unwrap();
        let owner = open_pact_core::dev_key::generate();
        let device_key = open_pact_core::dev_key::generate();
        let note = "Laptop, Example Person";
        let (code, _) = invitations::create(&db, time::Duration::hours(1), note, None)
            .await
            .unwrap();
        let signed = open_pact_core::SignedManifest {
            toml: DEMO.into(),
            company: Endorsement::sign(&keys.manifest, manifest.hash()),
            owner: Endorsement::sign(&owner, manifest.hash()),
        };
        let request = EnrolRequest::sign(signed, code, &owner, &device_key).unwrap();
        let (status, body) =
            post_json(&app, "/v1/enroll", &serde_json::to_value(request).unwrap()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["state"], "approved");

        // The exporter delivers on its own thread, so wait for the whole first line.
        let text = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let text = std::fs::read_to_string(&sink).unwrap_or_default();
                if text.ends_with('\n') {
                    return text;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the SIEM exporter delivers the event");
        let _ = std::fs::remove_file(&sink);
        let sent: Vec<Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(sent.len(), 1, "{sent:?}");
        let event = &sent[0]["open_pact"];
        assert_eq!(event["event"], "device_state");
        assert_eq!(event["state"], "approved");
        assert_eq!(
            event["device_pseudonym"],
            Pseudonym::of(&PublicKey::from(&device_key)).as_str()
        );
        assert_eq!(event["device_note"], note);
        // The event names the DeviceApproved entry that the enrolment wrote.
        assert_eq!(
            event["log_index"],
            log_index_of(&db, "device_approved").await
        );
    }

    /// The `device_state` events in the file sink, once at least `count` have arrived. The exporter
    /// delivers on its own thread.
    async fn sink_events(sink: &std::path::Path, count: usize) -> Vec<Value> {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let text = std::fs::read_to_string(sink).unwrap_or_default();
                if text.ends_with('\n') && text.lines().count() >= count {
                    return text
                        .lines()
                        .map(|line| serde_json::from_str(line).unwrap())
                        .collect();
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the SIEM exporter delivers the events")
    }

    fn temporary_sink(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "open-pact-{name}-{:032x}.ndjson",
            rand::random::<u128>()
        ))
    }

    /// The inactive threshold of the demo manifest in seconds: twice its 55 minute interval.
    const DEMO_THRESHOLD: i64 = 6600;

    /// The device claimed `age` ago: its enrolments say so, and so does its row in `device_activity`.
    async fn set_last_claim(db: &PgPool, pseudonym: &str, age: &str, result: &str) {
        sqlx::query(
            "UPDATE devices SET last_claim_at = now() - $2::interval, last_result = $3 \
             WHERE pseudonym = $1",
        )
        .bind(pseudonym)
        .bind(age)
        .bind(result)
        .execute(db)
        .await
        .unwrap();
        set_activity(db, pseudonym, age, Some(DEMO_THRESHOLD)).await;
    }

    /// The row of the device in `device_activity`: last heard `age` ago, with the threshold in
    /// seconds, none for a manifest without an inactivity rule. A mark and a counter stay. The demo
    /// manifest is the enforced one unless a test chose another.
    async fn set_activity(db: &PgPool, pseudonym: &str, age: &str, threshold: Option<i64>) {
        sqlx::query(
            "INSERT INTO device_activity (pseudonym, last_claim_at, threshold, no_rule) \
             VALUES ($1, now() - $2::interval, $3::bigint * interval '1 second', \
                     $3::bigint IS NULL) \
             ON CONFLICT (pseudonym) DO UPDATE SET last_claim_at = EXCLUDED.last_claim_at, \
                 threshold = EXCLUDED.threshold, no_rule = EXCLUDED.no_rule",
        )
        .bind(pseudonym)
        .bind(age)
        .bind(threshold)
        .execute(db)
        .await
        .unwrap();
    }

    /// The manifest the gateways enforce: a database manifest version with this hash is the active
    /// one, as an activation makes it. Without one, the sweep of these tests runs the demo manifest
    /// as its file manifest.
    async fn enforce(db: &PgPool, hash: &str) {
        sqlx::query("UPDATE manifest_versions SET active = false WHERE active")
            .execute(db)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO manifest_versions (toml, hash, note, active) \
             VALUES ('set by a test', $1, 'test', true)",
        )
        .bind(hash)
        .execute(db)
        .await
        .unwrap();
    }

    /// A stored manifest version that is not the active one, as a publication leaves it.
    async fn store_version(db: &PgPool, toml: &str) {
        sqlx::query(
            "INSERT INTO manifest_versions (toml, hash, note, active) VALUES ($1, $2, 'test', false)",
        )
        .bind(toml)
        .bind(hash_of(toml))
        .execute(db)
        .await
        .unwrap();
    }

    /// The sweep of a gateway without a pause point, running the demo manifest from its file.
    async fn report_inactive(db: &PgPool, siem: Option<&siem::Exporter>) -> anyhow::Result<()> {
        super::report_inactive(db, siem, &hooks::Hooks::default(), &hash_of(DEMO)).await
    }

    /// One hearing of a claim under `manifest`, committed on its own, with the demo threshold. It
    /// locks the registrations of the device first, as the claim handler does; the tests of the
    /// order of locks and of the note go through `/v1/claim` itself.
    async fn hear(db: &PgPool, device: &str, manifest: &str) -> Option<devices::Returned> {
        let mut tx = db.begin().await.unwrap();
        devices::lock_all(&mut tx, device).await.unwrap();
        let back = devices::heard(
            &mut tx,
            &devices::Hearing {
                device: &Pseudonym::try_from(device.to_owned()).unwrap(),
                manifest,
                threshold: Some(DEMO_THRESHOLD),
            },
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        back
    }

    async fn last_heard(db: &PgPool, pseudonym: &str) -> OffsetDateTime {
        sqlx::query_scalar("SELECT last_claim_at FROM device_activity WHERE pseudonym = $1")
            .bind(pseudonym)
            .fetch_one(db)
            .await
            .unwrap()
    }

    /// The mark and the transition counter of a device. A device without a row has no mark and 0.
    async fn activity(db: &PgPool, pseudonym: &str) -> (Option<OffsetDateTime>, i64) {
        sqlx::query_as(
            "SELECT inactive_reported_at, state_seq FROM device_activity WHERE pseudonym = $1",
        )
        .bind(pseudonym)
        .fetch_optional(db)
        .await
        .unwrap()
        .unwrap_or((None, 0))
    }

    async fn inactive_mark(db: &PgPool, pseudonym: &str) -> Option<OffsetDateTime> {
        activity(db, pseudonym).await.0
    }

    async fn has_row(db: &PgPool, pseudonym: &str) -> bool {
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM device_activity WHERE pseudonym = $1)")
            .bind(pseudonym)
            .fetch_one(db)
            .await
            .unwrap()
    }

    /// The threshold in seconds that the row of the device holds.
    async fn stored_threshold(db: &PgPool, pseudonym: &str) -> Option<i64> {
        sqlx::query_scalar(
            "SELECT extract(epoch FROM threshold)::bigint FROM device_activity WHERE pseudonym = $1",
        )
        .bind(pseudonym)
        .fetch_one(db)
        .await
        .unwrap()
    }

    /// The `(state, state_seq)` of the `device_state` events of one device, in file order.
    fn device_states(events: &[Value], device: &str) -> Vec<(String, i64)> {
        events
            .iter()
            .map(|event| &event["open_pact"])
            .filter(|event| event["event"] == "device_state" && event["device_pseudonym"] == device)
            .map(|event| {
                (
                    event["state"].as_str().unwrap().to_owned(),
                    event["state_seq"].as_i64().unwrap_or(-1),
                )
            })
            .collect()
    }

    /// Waits until the exporter has written everything it is going to write, then reads the sink.
    async fn settled_events(sink: &std::path::Path, at_least: usize) -> Vec<Value> {
        let _ = sink_events(sink, at_least).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let sent = sink_events(sink, at_least).await;
        let _ = std::fs::remove_file(sink);
        sent
    }

    async fn set_last_claim_of(db: &PgPool, pseudonym: &str, manifest: &str, age: &str) {
        sqlx::query(
            "UPDATE devices SET last_claim_at = now() - $3::interval, last_result = 'accepted' \
             WHERE pseudonym = $1 AND manifest_hash = $2",
        )
        .bind(pseudonym)
        .bind(manifest)
        .bind(age)
        .execute(db)
        .await
        .unwrap();
        set_activity(db, pseudonym, age, Some(DEMO_THRESHOLD)).await;
    }

    fn id(n: u8) -> String {
        format!("pseudonym:{}", hex::encode([n; 32]))
    }

    fn demo_without_schedule() -> String {
        let without_schedule = DEMO.replace(
            "[schedule]\nmode = \"vpn\"\nvpn_probe = \"10.0.0.1:443\"\nvpn_probe_name = \"vpn.example.org\"\ninterval = \"55m\"\n",
            "",
        );
        assert!(!without_schedule.contains("[schedule]"));
        without_schedule
    }

    /// A device that has been silent for longer than its threshold gets one `inactive` event, even
    /// when two sweeps run at once. The threshold is the one its row holds: 110 minutes. The times
    /// of the event are the times the database stores.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_silent_device_is_reported_inactive_once_by_concurrent_sweeps() {
        let db = testdb::fresh().await;
        let manifest = Manifest::parse(DEMO.as_bytes()).unwrap();
        let sink = temporary_sink("inactive-once");
        let exporter = siem::Exporter::file_for_test(sink.clone());
        let device = id(3);
        testdb::enrolled_device(&db, &device, manifest.hash().as_str()).await;
        set_last_claim(&db, &device, "10 hours", "accepted").await;
        let last = last_heard(&db, &device).await;

        let (first, second) = tokio::join!(
            report_inactive(&db, Some(&exporter)),
            report_inactive(&db, Some(&exporter)),
        );
        first.unwrap();
        second.unwrap();
        report_inactive(&db, Some(&exporter)).await.unwrap();

        let sent = settled_events(&sink, 1).await;
        assert_eq!(sent.len(), 1, "{sent:?}");
        let event = &sent[0]["open_pact"];
        assert_eq!(event["event"], "device_state");
        assert_eq!(event["state"], "inactive");
        assert_eq!(event["state_seq"], 1);
        assert_eq!(event["device_pseudonym"], device.as_str());
        assert!(event.get("log_index").is_none());
        // The export carries the times the database stores, read back here.
        let marked = inactive_mark(&db, &device).await.unwrap();
        assert_eq!(
            event["last_claim_at"],
            open_pact_core::timestamp::rfc3339_auto(last)
        );
        assert_eq!(
            event["time"],
            open_pact_core::timestamp::rfc3339_auto(marked)
        );
    }

    /// A device that never claimed has no row. One that claimed a minute ago, and one whose manifest
    /// has no inactivity rule (no threshold in its row), are not reported however long they are
    /// silent. A silent device with a threshold is, and it is marked even when no sink is
    /// configured.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn only_a_silent_device_with_a_threshold_is_reported() {
        let db = testdb::fresh().await;
        let manifest = Manifest::parse(DEMO.as_bytes()).unwrap();
        let hash = manifest.hash().as_str();
        let sink = temporary_sink("inactive-none");
        let exporter = siem::Exporter::file_for_test(sink.clone());
        testdb::enrolled_device(&db, &id(1), hash).await;
        testdb::enrolled_device(&db, &id(4), hash).await;
        set_last_claim(&db, &id(4), "1 minute", "accepted").await;
        testdb::enrolled_device(&db, &id(5), hash).await;
        set_last_claim(&db, &id(5), "10 hours", "accepted").await;
        testdb::enrolled_device(&db, &id(6), hash).await;
        set_activity(&db, &id(6), "10 hours", None).await;

        report_inactive(&db, Some(&exporter)).await.unwrap();
        assert!(
            !has_row(&db, &id(1)).await,
            "a device that never claimed has no row"
        );
        assert!(inactive_mark(&db, &id(5)).await.is_some());
        for n in [1, 4, 6] {
            assert!(inactive_mark(&db, &id(n)).await.is_none(), "device {n}");
        }
        let sent = settled_events(&sink, 1).await;
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0]["open_pact"]["device_pseudonym"], id(5).as_str());

        // With no sink the silent device is marked all the same.
        testdb::enrolled_device(&db, &id(7), hash).await;
        set_last_claim(&db, &id(7), "10 hours", "accepted").await;
        report_inactive(&db, None).await.unwrap();
        assert!(inactive_mark(&db, &id(7)).await.is_some());
    }

    /// The threshold is stored with each claim, from the manifest the claim was evaluated under, so
    /// a later change of the manifest the gateway reads (a file that an upgrade replaces) does not
    /// change what the sweep does for a device that has not claimed since. A manifest without a rule
    /// stores none, and its device is never reported.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_claim_stores_the_threshold_of_its_manifest_and_a_file_change_keeps_it() {
        let plain = demo_without_schedule();
        let (app, db) =
            test_app_configured(&plain, 100, 100, 10, entra::AutoApprove::Off, None).await;
        let plain_manifest = Manifest::parse(plain.as_bytes()).unwrap();
        let (key, _) = enrolled_claim(&app, &db, &plain).await;
        let device = Pseudonym::of(&PublicKey::from(&key));
        let claim = fresh_claim(&app, &key, &plain_manifest).await;
        let (status, body) = send_claim(&app, &key, &claim, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(stored_threshold(&db, device.as_str()).await, None);
        let no_rule: bool =
            sqlx::query_scalar("SELECT no_rule FROM device_activity WHERE pseudonym = $1")
                .bind(device.as_str())
                .fetch_one(&db)
                .await
                .unwrap();
        assert!(
            no_rule,
            "the claim was evaluated under a manifest without a rule"
        );

        // The device is silent for ten hours and the gateways now enforce a threshold for its
        // manifest. The row says the claim had no rule, so nothing is reported.
        enforce(&db, plain_manifest.hash().as_str()).await;
        sqlx::query("UPDATE device_activity SET last_claim_at = now() - interval '10 hours'")
            .execute(&db)
            .await
            .unwrap();
        report_inactive(&db, None).await.unwrap();
        assert!(inactive_mark(&db, device.as_str()).await.is_none());

        // The reverse: a row with a threshold keeps it when the gateways enforce a manifest without one.
        enforce(&db, plain_manifest.hash().as_str()).await;
        sqlx::query(
            "UPDATE device_activity SET threshold = interval '110 minutes', no_rule = false",
        )
        .execute(&db)
        .await
        .unwrap();
        report_inactive(&db, None).await.unwrap();
        assert!(inactive_mark(&db, device.as_str()).await.is_some());

        // The next claim stores the threshold of the manifest it is evaluated under: INACTIVE_AFTER
        // wins over the schedule, as everywhere.
        let rule = devices::Rule {
            inactive_after: Some(time::Duration::hours(25)),
        };
        assert_eq!(rule.seconds(Some(&plain_manifest)), Some(25 * 3600));
        let demo = Manifest::parse(DEMO.as_bytes()).unwrap();
        assert_eq!(rule.seconds(Some(&demo)), Some(25 * 3600));
        let rule = devices::Rule {
            inactive_after: None,
        };
        assert_eq!(rule.seconds(Some(&demo)), Some(DEMO_THRESHOLD));
        assert_eq!(rule.seconds(Some(&plain_manifest)), None);
    }

    /// A device that was reported inactive sends a claim: the gateway clears the mark with it and
    /// sends one `active` event after the `inactive` one. A second claim sends nothing more. The
    /// events carry the device's counter, 1 and 2, and the times the database stores.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_claim_after_the_silence_sends_the_active_event_and_clears_the_mark() {
        let sink = temporary_sink("active-again");
        let exporter = siem::Exporter::file_for_test(sink.clone());
        let (app, db) = test_app_configured(
            DEMO,
            100,
            100,
            10,
            entra::AutoApprove::Off,
            Some(exporter.clone()),
        )
        .await;
        let manifest = Manifest::parse(DEMO.as_bytes()).unwrap();
        let (key, _) = enrolled_claim(&app, &db, DEMO).await;
        let device = Pseudonym::of(&PublicKey::from(&key));
        set_last_claim(&db, device.as_str(), "10 hours", "accepted").await;
        report_inactive(&db, Some(&exporter)).await.unwrap();
        assert!(inactive_mark(&db, device.as_str()).await.is_some());

        let claim = fresh_claim(&app, &key, &manifest).await;
        let (status, body) = send_claim(&app, &key, &claim, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(inactive_mark(&db, device.as_str()).await.is_none());
        let stored = last_heard(&db, device.as_str()).await;
        assert_eq!(
            stored_threshold(&db, device.as_str()).await,
            Some(DEMO_THRESHOLD)
        );
        let again = fresh_claim(&app, &key, &manifest).await;
        let (status, body) = send_claim(&app, &key, &again, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");

        // Two device_state events and the two claim events: the claim events have no `event`.
        let sent = settled_events(&sink, 4).await;
        assert_eq!(sent.len(), 4, "{sent:?}");
        assert_eq!(
            device_states(&sent, device.as_str()),
            [("inactive".to_owned(), 1), ("active".to_owned(), 2)]
        );
        let active = sent
            .iter()
            .map(|event| &event["open_pact"])
            .find(|event| event["state"] == "active")
            .unwrap();
        assert!(active.get("log_index").is_none());
        assert_eq!(active["last_claim_at"], active["time"]);
        // The first claim after the silence stored this time. The second claim moved it on.
        let first_return = open_pact_core::timestamp::rfc3339_auto(stored);
        assert!(
            active["time"].as_str().unwrap() <= first_return.as_str(),
            "{} {first_return}",
            active["time"]
        );
    }

    /// Each silence and each return moves the counter of the device by one, so the SIEM can order
    /// the events of a device by it.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn the_counter_of_a_device_grows_with_each_transition() {
        let sink = temporary_sink("state-seq");
        let exporter = siem::Exporter::file_for_test(sink.clone());
        let (app, db) = test_app_configured(
            DEMO,
            100,
            100,
            10,
            entra::AutoApprove::Off,
            Some(exporter.clone()),
        )
        .await;
        let manifest = Manifest::parse(DEMO.as_bytes()).unwrap();
        let (key, _) = enrolled_claim(&app, &db, DEMO).await;
        let device = Pseudonym::of(&PublicKey::from(&key));
        for _ in 0..2 {
            set_last_claim(&db, device.as_str(), "10 hours", "accepted").await;
            report_inactive(&db, Some(&exporter)).await.unwrap();
            let claim = fresh_claim(&app, &key, &manifest).await;
            let (status, body) = send_claim(&app, &key, &claim, None).await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
        assert_eq!(activity(&db, device.as_str()).await, (None, 4));
        let sent = settled_events(&sink, 6).await;
        assert_eq!(
            device_states(&sent, device.as_str()),
            [
                ("inactive".to_owned(), 1),
                ("active".to_owned(), 2),
                ("inactive".to_owned(), 3),
                ("active".to_owned(), 4),
            ]
        );
    }

    /// A device that was reported inactive and then sends a claim that the gateway denies, here
    /// because the grace of a failing control ended, is no longer inactive: its standing in the list
    /// is non_compliant, so the SIEM gets `active` too.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_denied_claim_after_the_silence_sends_the_active_event() {
        let sink = temporary_sink("active-denied");
        let exporter = siem::Exporter::file_for_test(sink.clone());
        let (app, db) = test_app_configured(
            DEMO,
            100,
            100,
            10,
            entra::AutoApprove::Off,
            Some(exporter.clone()),
        )
        .await;
        let owned = device_on(&db, DEMO).await;
        let short_password = |claim: &mut Claim| {
            claim.results.insert("password_min_length".into(), 5.into());
        };
        let mut claim = claim_under(&app, &owned.device, DEMO).await;
        short_password(&mut claim);
        let (status, body) = send_claim(&app, &owned.device, &claim, Some(DEMO)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        end_graces(&db).await;
        set_last_claim(
            &db,
            owned.pseudonym.as_str(),
            "10 hours",
            "accepted_with_warnings",
        )
        .await;
        report_inactive(&db, Some(&exporter)).await.unwrap();
        assert!(inactive_mark(&db, owned.pseudonym.as_str()).await.is_some());

        let mut claim = claim_under(&app, &owned.device, DEMO).await;
        short_password(&mut claim);
        let (status, body) = send_claim(&app, &owned.device, &claim, Some(DEMO)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(activity(&db, owned.pseudonym.as_str()).await, (None, 2));
        let sent = settled_events(&sink, 4).await;
        assert_eq!(
            device_states(&sent, owned.pseudonym.as_str()),
            [("inactive".to_owned(), 1), ("active".to_owned(), 2)]
        );
    }

    /// The claim that the gateway refuses because it was made under a manifest the gateway cannot
    /// check is a stored decision too. It ends the silence of an approved device.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_refused_manifest_after_the_silence_sends_the_active_event() {
        let sink = temporary_sink("active-refused");
        let exporter = siem::Exporter::file_for_test(sink.clone());
        let (app, db) = test_app_configured(
            DEMO,
            100,
            100,
            10,
            entra::AutoApprove::Off,
            Some(exporter.clone()),
        )
        .await;
        let a = manifest_a();
        let owned = device_on(&db, &a).await;
        let claim = claim_under(&app, &owned.device, &a).await;
        let (status, body) = send_claim(&app, &owned.device, &claim, Some(&a)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        set_last_claim(&db, owned.pseudonym.as_str(), "10 hours", "accepted").await;
        enforce(&db, &hash_of(&a)).await;
        report_inactive(&db, Some(&exporter)).await.unwrap();
        assert!(inactive_mark(&db, owned.pseudonym.as_str()).await.is_some());

        let claim = claim_under(&app, &owned.device, &a).await;
        let (status, body) = send_claim(&app, &owned.device, &claim, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(
            body["reasons"]
                .to_string()
                .contains("open-pact-client accept"),
            "{body}"
        );
        assert_eq!(activity(&db, owned.pseudonym.as_str()).await, (None, 2));
        let sent = settled_events(&sink, 3).await;
        assert_eq!(
            device_states(&sent, owned.pseudonym.as_str()),
            [("inactive".to_owned(), 1), ("active".to_owned(), 2)]
        );
    }

    /// A revocation keeps the row, the mark and the counter of the device. The next claim of the
    /// revoked device is denied, and the gateway stored it, so it clears the mark and sends the
    /// `active` event. A revoked device is not reported again, however long it is silent.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_revoked_device_that_claims_is_heard_and_never_reported_again() {
        let sink = temporary_sink("active-revoked");
        let exporter = siem::Exporter::file_for_test(sink.clone());
        let (app, db) = test_app_configured(
            DEMO,
            100,
            100,
            10,
            entra::AutoApprove::Off,
            Some(exporter.clone()),
        )
        .await;
        let manifest = Manifest::parse(DEMO.as_bytes()).unwrap();
        let (key, _) = enrolled_claim(&app, &db, DEMO).await;
        let device = Pseudonym::of(&PublicKey::from(&key));
        set_last_claim(&db, device.as_str(), "10 hours", "accepted").await;
        report_inactive(&db, Some(&exporter)).await.unwrap();
        devices::apply(&db, device.as_str(), Action::Revoke)
            .await
            .unwrap();
        let (mark, seq) = activity(&db, device.as_str()).await;
        assert!(mark.is_some());
        assert_eq!(seq, 1);

        let claim = fresh_claim(&app, &key, &manifest).await;
        let (status, _) = send_claim(&app, &key, &claim, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(activity(&db, device.as_str()).await, (None, 2));
        assert!(
            last_heard_age_of(&db, device.as_str(), 0).await,
            "the denied claim was heard"
        );
        set_last_claim(&db, device.as_str(), "10 hours", "accepted").await;
        report_inactive(&db, Some(&exporter)).await.unwrap();
        assert_eq!(
            activity(&db, device.as_str()).await,
            (None, 2),
            "a revoked device is never reported"
        );
        let sent = settled_events(&sink, 3).await;
        assert_eq!(
            device_states(&sent, device.as_str()),
            [("inactive".to_owned(), 1), ("active".to_owned(), 2)]
        );
    }

    /// The version of the row of the device in `device_activity`: it changes with every write.
    async fn row_version(db: &PgPool, pseudonym: &str) -> String {
        sqlx::query_scalar("SELECT xmin::text FROM device_activity WHERE pseudonym = $1")
            .bind(pseudonym)
            .fetch_one(db)
            .await
            .unwrap()
    }

    /// A device that claimed while it was pending has its row from that claim, with the claim time
    /// and the threshold of the manifest the claim was evaluated under. It is not reported while it
    /// is pending, however long it is silent. An approval writes nothing to `device_activity`: the
    /// sweep reads the registration, so the device is watched from its old claim at once.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn an_approval_after_a_pending_claim_needs_no_write_to_the_row() {
        let sink = temporary_sink("approve-after-pending");
        let exporter = siem::Exporter::file_for_test(sink.clone());
        let (app, db) = test_app_configured(
            DEMO,
            100,
            100,
            10,
            entra::AutoApprove::Off,
            Some(exporter.clone()),
        )
        .await;
        let manifest = Manifest::parse(DEMO.as_bytes()).unwrap();
        let key = open_pact_core::dev_key::generate();
        let device = Pseudonym::of(&PublicKey::from(&key));
        testdb::device_in_state(&db, device.as_str(), manifest.hash().as_str(), "pending").await;
        let claim = fresh_claim(&app, &key, &manifest).await;
        let (status, _) = send_claim(&app, &key, &claim, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(last_heard_age_of(&db, device.as_str(), 0).await);
        assert_eq!(
            stored_threshold(&db, device.as_str()).await,
            Some(DEMO_THRESHOLD)
        );

        enforce(&db, manifest.hash().as_str()).await;
        sqlx::query("UPDATE device_activity SET last_claim_at = now() - interval '10 hours'")
            .execute(&db)
            .await
            .unwrap();
        report_inactive(&db, Some(&exporter)).await.unwrap();
        assert_eq!(
            activity(&db, device.as_str()).await,
            (None, 0),
            "a pending device is not reported"
        );

        let before = row_version(&db, device.as_str()).await;
        devices::apply(&db, device.as_str(), Action::Approve)
            .await
            .unwrap();
        assert_eq!(
            row_version(&db, device.as_str()).await,
            before,
            "an approval does not write the row"
        );
        report_inactive(&db, Some(&exporter)).await.unwrap();
        let sent = settled_events(&sink, 2).await;
        assert_eq!(
            device_states(&sent, device.as_str()),
            [("inactive".to_owned(), 1)]
        );
    }

    /// The transaction that makes a manifest version active moves the sweep with it: a device whose
    /// registration under the new manifest is pending is not reported, one whose registration is
    /// approved is. The counter of the device never repeats a value.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_manifest_activation_moves_the_sweep_and_the_counter_never_repeats() {
        let sink = temporary_sink("switch-pending");
        let exporter = siem::Exporter::file_for_test(sink.clone());
        let db = testdb::fresh().await;
        let keys = Keys::load_or_create(&db, &SealingKey::new(&TEST_KEK))
            .await
            .unwrap();
        let (a, b) = (manifest_a(), manifest_a_with_retention("3mo"));
        let owned = device_on(&db, &a).await;
        another_enrolment(&db, &owned, &hash_of(&a), &b, 0).await;
        let device = owned.pseudonym.as_str();
        sqlx::query(
            "UPDATE devices SET state = 'pending' WHERE pseudonym = $1 AND manifest_hash = $2",
        )
        .bind(device)
        .bind(hash_of(&b))
        .execute(&db)
        .await
        .unwrap();
        set_last_claim_of(&db, device, &hash_of(&a), "10 hours").await;

        manifests::set_for_test(&db, &keys, &a).await;
        report_inactive(&db, Some(&exporter)).await.unwrap();
        assert_eq!(activity(&db, device).await.1, 1, "reported inactive");

        manifests::set_for_test(&db, &keys, &b).await;
        let (mark, seq) = activity(&db, device).await;
        assert!(mark.is_some() && seq == 1, "the activation keeps the mark");

        // The device is heard under A: the claim clears the mark with the next number. B is
        // enforced and its registration is pending, so the silence that follows is not reported.
        let back = hear(&db, device, &hash_of(&a)).await;
        assert_eq!(back.map(|returned| returned.state_seq), Some(2));
        sqlx::query("UPDATE device_activity SET last_claim_at = now() - interval '10 hours'")
            .execute(&db)
            .await
            .unwrap();
        report_inactive(&db, Some(&exporter)).await.unwrap();
        assert_eq!(activity(&db, device).await, (None, 2));

        // A is enforced again: its registration is approved, so the device is reported, and the
        // counter continues from where it stopped.
        manifests::set_for_test(&db, &keys, &a).await;
        report_inactive(&db, Some(&exporter)).await.unwrap();
        let sent = settled_events(&sink, 2).await;
        assert_eq!(
            device_states(&sent, device),
            [("inactive".to_owned(), 1), ("inactive".to_owned(), 3)]
        );
    }

    /// The gateway still enforces the old manifest in memory when the database makes a new version
    /// active: a claim that runs then is judged under the old one, approved. The claim clears the
    /// mark it found and sends `active`, and the device is not reported again while its
    /// registration under the new enforced manifest is pending.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_claim_under_the_old_snapshot_after_an_activation_clears_the_mark() {
        let sink = temporary_sink("old-snapshot");
        let exporter = siem::Exporter::file_for_test(sink.clone());
        let (app, db) = test_app_configured(
            DEMO,
            100,
            100,
            10,
            entra::AutoApprove::Off,
            Some(exporter.clone()),
        )
        .await;
        let manifest = Manifest::parse(DEMO.as_bytes()).unwrap();
        let b = manifest_a_with_retention("3mo");
        let owned = device_on(&db, DEMO).await;
        another_enrolment(&db, &owned, &hash_of(DEMO), &b, 0).await;
        let device = owned.pseudonym.as_str();
        sqlx::query(
            "UPDATE devices SET state = 'pending' WHERE pseudonym = $1 AND manifest_hash = $2",
        )
        .bind(device)
        .bind(hash_of(&b))
        .execute(&db)
        .await
        .unwrap();
        set_last_claim_of(&db, device, &hash_of(DEMO), "10 hours").await;
        report_inactive(&db, Some(&exporter)).await.unwrap();
        assert_eq!(activity(&db, device).await.1, 1);

        let keys = Keys::load_or_create(&db, &SealingKey::new(&TEST_KEK))
            .await
            .unwrap();
        manifests::set_for_test(&db, &keys, &b).await;

        let claim = fresh_claim(&app, &owned.device, &manifest).await;
        let (status, body) = send_claim(&app, &owned.device, &claim, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(activity(&db, device).await, (None, 2));
        sqlx::query("UPDATE device_activity SET last_claim_at = now() - interval '10 hours'")
            .execute(&db)
            .await
            .unwrap();
        report_inactive(&db, Some(&exporter)).await.unwrap();
        assert_eq!(
            activity(&db, device).await,
            (None, 2),
            "B is enforced and its registration is pending: not reported"
        );
        let sent = settled_events(&sink, 2).await;
        assert_eq!(
            device_states(&sent, device),
            [("inactive".to_owned(), 1), ("active".to_owned(), 2)]
        );
    }

    /// Each gateway sweeps by the manifest it enforces: the active database manifest version when
    /// there is one, else the file manifest it runs. During a rolling update between two file
    /// manifests each pod sweeps its own, and an activation moves every pod to the new version. The
    /// registrations under the manifest decide, and nothing else keeps a copy of it.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_gateway_sweeps_by_its_file_manifest_until_the_database_activates_one() {
        let db = testdb::fresh().await;
        let (a, b, c) = (
            manifest_a(),
            manifest_a_with_retention("3mo"),
            manifest_a_with_retention("12mo"),
        );
        let on_a = device_on(&db, &a).await;
        let on_b = device_on(&db, &b).await;
        let on_c = device_on(&db, &c).await;
        for owned in [&on_a, &on_b, &on_c] {
            set_activity(
                &db,
                owned.pseudonym.as_str(),
                "10 hours",
                Some(DEMO_THRESHOLD),
            )
            .await;
        }
        let sweep = |file: String| {
            let db = db.clone();
            async move {
                super::report_inactive(&db, None, &hooks::Hooks::default(), &file)
                    .await
                    .unwrap();
            }
        };
        let marked = |owned: &Owned| {
            let (db, device) = (db.clone(), owned.pseudonym.as_str().to_owned());
            async move { inactive_mark(&db, &device).await.is_some() }
        };

        // No database version: the pod that runs the file manifest A reports the devices under A.
        sweep(hash_of(&a)).await;
        assert!(marked(&on_a).await);
        assert!(!marked(&on_b).await && !marked(&on_c).await);
        // The pod that already runs the file manifest B reports the devices under B.
        sweep(hash_of(&b)).await;
        assert!(marked(&on_b).await);
        assert!(!marked(&on_c).await);

        // The database activates C: every pod follows it, whatever its file says. A device under A
        // that went silent meanwhile is no longer the business of the pod that runs A.
        let on_a_late = device_on(&db, &a).await;
        set_activity(
            &db,
            on_a_late.pseudonym.as_str(),
            "10 hours",
            Some(DEMO_THRESHOLD),
        )
        .await;
        enforce(&db, &hash_of(&c)).await;
        sweep(hash_of(&a)).await;
        assert!(marked(&on_c).await);
        assert!(!marked(&on_a_late).await);
    }

    /// A row that migration 0015 wrote holds no threshold: the sweep leaves it alone, and the first
    /// start that can name one gives it that threshold, once. `INACTIVE_AFTER` names it for every row;
    /// a start without it and without the stored manifest of the registration names none. A row that
    /// a claim gave a threshold, and a row whose manifest has no inactivity rule, stay as they are.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_row_without_a_threshold_takes_the_one_of_the_first_start_that_has_it() {
        let db = testdb::fresh().await;
        let hash = hash_of(DEMO);
        for n in 1..=4 {
            testdb::enrolled_device(&db, &id(n), &hash).await;
        }
        for (n, age) in [(1, "10 hours"), (2, "1 hour")] {
            sqlx::query(
                "INSERT INTO device_activity (pseudonym, last_claim_at, threshold_manifest) \
                 VALUES ($1, now() - $2::interval, $3)",
            )
            .bind(id(n))
            .bind(age)
            .bind(&hash)
            .execute(&db)
            .await
            .unwrap();
        }
        set_activity(&db, &id(3), "10 hours", None).await;
        set_activity(&db, &id(4), "10 hours", Some(3 * 3600)).await;
        report_inactive(&db, None).await.unwrap();
        for n in [1, 2, 3] {
            assert_eq!(
                activity(&db, &id(n)).await,
                (None, 0),
                "no threshold: device {n}"
            );
        }
        assert!(
            inactive_mark(&db, &id(4)).await.is_some(),
            "its own threshold"
        );

        // A start without INACTIVE_AFTER, whose manifest file has the hash of the registrations of
        // the rows while the database stores no version of it, changes nothing: only a stored
        // version names a threshold.
        assert_eq!(
            devices::set_missing_thresholds(
                &db,
                &hooks::Hooks::default(),
                devices::Rule::default()
            )
            .await
            .unwrap(),
            0
        );
        assert_eq!(stored_threshold(&db, &id(1)).await, None);
        report_inactive(&db, None).await.unwrap();
        assert_eq!(activity(&db, &id(1)).await, (None, 0));

        // A start with five hours: the device silent for ten is marked, the one silent for one is not.
        let five = devices::Rule {
            inactive_after: Some(time::Duration::hours(5)),
        };
        assert_eq!(
            devices::set_missing_thresholds(&db, &hooks::Hooks::default(), five)
                .await
                .unwrap(),
            2
        );
        assert_eq!(stored_threshold(&db, &id(1)).await, Some(5 * 3600));
        assert_eq!(stored_threshold(&db, &id(3)).await, None, "no rule stays");
        assert_eq!(stored_threshold(&db, &id(4)).await, Some(3 * 3600));
        let seven = devices::Rule {
            inactive_after: Some(time::Duration::hours(7)),
        };
        assert_eq!(
            devices::set_missing_thresholds(&db, &hooks::Hooks::default(), seven)
                .await
                .unwrap(),
            0,
            "a second start finds nothing to give"
        );
        report_inactive(&db, None).await.unwrap();
        assert_eq!(activity(&db, &id(1)).await.1, 1);
        assert_eq!(activity(&db, &id(2)).await, (None, 0));
        assert_eq!(activity(&db, &id(3)).await, (None, 0));
    }

    /// A device claimed under manifest A (a 24 hour interval, so 48 hours) and also holds a
    /// registration under B (a 1 hour interval, so 2 hours), which the gateway enforces now. Its row
    /// was built from the registration of its newest time, the one under A: without
    /// `INACTIVE_AFTER` it keeps 48 hours while A is stored, so the first sweep does not report it
    /// after ten hours; a device whose row came from B takes 2 hours; a device whose manifest is
    /// stored nowhere keeps no threshold. `INACTIVE_AFTER` wins for all of them.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
    async fn a_row_takes_the_threshold_of_the_stored_manifest_of_its_registration() {
        let db = testdb::fresh().await;
        let keys = Keys::load_or_create(&db, &SealingKey::new(&TEST_KEK))
            .await
            .unwrap();
        let long = DEMO.replacen("interval = \"55m\"", "interval = \"24h\"", 1);
        let short = DEMO.replacen("interval = \"55m\"", "interval = \"1h\"", 1);
        manifests::set_for_test(&db, &keys, &long).await;
        manifests::set_for_test(&db, &keys, &short).await;
        let (long_hash, short_hash) = (hash_of(&long), hash_of(&short));
        let unknown = format!("sha256:{}", "cd".repeat(32));
        // Device 1: enrolled under B 20 hours ago, under A 15 hours ago, claimed under A 10 hours
        // ago. Device 2: claimed under B. Device 3: its only registration is stored nowhere.
        for (n, hash, enrolled, claimed) in [
            (1, &long_hash, "15 hours", Some("10 hours")),
            (1, &short_hash, "20 hours", None),
            (2, &short_hash, "15 hours", Some("10 hours")),
            (3, &unknown, "15 hours", Some("10 hours")),
        ] {
            testdb::enrolled_device(&db, &id(n), hash).await;
            sqlx::query(
                "UPDATE devices SET enrolled_at = now() - $3::interval, \
                 last_claim_at = now() - $4::interval WHERE pseudonym = $1 AND manifest_hash = $2",
            )
            .bind(id(n))
            .bind(hash)
            .bind(enrolled)
            .bind(claimed)
            .execute(&db)
            .await
            .unwrap();
        }
        // The rows as the migration builds them: device 1 from its registration under A (the
        // newest time), the others from their only registration.
        for (n, hash) in [(1, &long_hash), (2, &short_hash), (3, &unknown)] {
            sqlx::query(
                "INSERT INTO device_activity (pseudonym, last_claim_at, threshold_manifest) \
                 VALUES ($1, now() - interval '10 hours', $2)",
            )
            .bind(id(n))
            .bind(hash)
            .execute(&db)
            .await
            .unwrap();
        }
        assert_eq!(
            devices::set_missing_thresholds(
                &db,
                &hooks::Hooks::default(),
                devices::Rule::default()
            )
            .await
            .unwrap(),
            2
        );
        assert_eq!(stored_threshold(&db, &id(1)).await, Some(48 * 3600));
        assert_eq!(stored_threshold(&db, &id(2)).await, Some(2 * 3600));
        assert_eq!(stored_threshold(&db, &id(3)).await, None);
        // The enforced manifest is B, the active stored version.
        super::report_inactive(&db, None, &hooks::Hooks::default(), &short_hash)
            .await
            .unwrap();
        assert_eq!(
            activity(&db, &id(1)).await,
            (None, 0),
            "48 hours: not silent yet"
        );
        assert_eq!(activity(&db, &id(2)).await.1, 1, "2 hours: silent");

        sqlx::query(
            "UPDATE device_activity SET threshold = NULL, inactive_reported_at = NULL, state_seq = 0",
        )
        .execute(&db)
        .await
        .unwrap();
        let three = devices::Rule {
            inactive_after: Some(time::Duration::hours(3)),
        };
        assert_eq!(
            devices::set_missing_thresholds(&db, &hooks::Hooks::default(), three)
                .await
                .unwrap(),
            3
        );
        for n in 1..=3 {
            assert_eq!(
                stored_threshold(&db, &id(n)).await,
                Some(3 * 3600),
                "device {n}"
            );
        }
    }

    /// A row that migration 0015 built from registration A, which has no inactivity rule, keeps no
    /// threshold for good: the device accepts manifest B (2 hours) afterwards and sends no claim, and
    /// the next start still reads A, the hash that the migration stored, not the hash that the
    /// acceptance wrote into the registration.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
    async fn an_acceptance_after_the_migration_does_not_change_the_source_of_a_threshold() {
        let db = testdb::fresh().await;
        let keys = Keys::load_or_create(&db, &SealingKey::new(&TEST_KEK))
            .await
            .unwrap();
        let plain = demo_without_schedule();
        let short = DEMO.replacen("interval = \"55m\"", "interval = \"1h\"", 1);
        manifests::set_for_test(&db, &keys, &plain).await;
        manifests::set_for_test(&db, &keys, &short).await;
        let (plain_hash, short_hash) = (hash_of(&plain), hash_of(&short));
        testdb::enrolled_device(&db, &id(1), &plain_hash).await;
        sqlx::query(
            "INSERT INTO device_activity (pseudonym, last_claim_at, threshold_manifest) \
             VALUES ($1, now() - interval '10 hours', $2)",
        )
        .bind(id(1))
        .bind(&plain_hash)
        .execute(&db)
        .await
        .unwrap();
        assert_eq!(
            devices::set_missing_thresholds(
                &db,
                &hooks::Hooks::default(),
                devices::Rule::default()
            )
            .await
            .unwrap(),
            0
        );
        assert_eq!(stored_threshold(&db, &id(1)).await, None);

        // The acceptance moves the registration to B and stores the signature of the device.
        sqlx::query(
            "UPDATE devices SET manifest_hash = $2, accept_device_signature = 'signature' \
             WHERE pseudonym = $1",
        )
        .bind(id(1))
        .bind(&short_hash)
        .execute(&db)
        .await
        .unwrap();
        assert_eq!(
            devices::set_missing_thresholds(
                &db,
                &hooks::Hooks::default(),
                devices::Rule::default()
            )
            .await
            .unwrap(),
            0
        );
        assert_eq!(stored_threshold(&db, &id(1)).await, None, "A has no rule");
        super::report_inactive(&db, None, &hooks::Hooks::default(), &short_hash)
            .await
            .unwrap();
        assert_eq!(activity(&db, &id(1)).await, (None, 0));
    }

    /// A start fills the thresholds of any number of rows, in statements of at most 500 rows, until
    /// none is left, and a row that a claim gave a threshold keeps it.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn the_start_fills_the_thresholds_in_batches() {
        let db = testdb::fresh().await;
        sqlx::query(
            "INSERT INTO device_activity (pseudonym, last_claim_at, threshold, threshold_manifest) \
             SELECT 'pseudonym:' || lpad(to_hex(n), 64, '0'), now() - interval '10 hours', \
                    CASE WHEN n = 1 THEN interval '1 hour' END, \
                    'sha256:' || repeat('ab', 32) \
             FROM generate_series(1, 1203) n",
        )
        .execute(&db)
        .await
        .unwrap();
        let three = devices::Rule {
            inactive_after: Some(time::Duration::hours(3)),
        };
        assert_eq!(
            devices::set_missing_thresholds(&db, &hooks::Hooks::default(), three)
                .await
                .unwrap(),
            1202
        );
        let (missing, kept): (i64, i64) = sqlx::query_as(
            "SELECT count(*) FILTER (WHERE threshold IS NULL), \
                    count(*) FILTER (WHERE threshold = interval '1 hour') \
             FROM device_activity",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!((missing, kept), (0, 1));
    }

    /// A start that meets a row held by another transaction leaves it for a later look, and fills it
    /// once the other transaction has ended: no claim is needed.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_row_held_at_the_start_is_filled_by_a_later_look() {
        let db = testdb::fresh().await;
        sqlx::query(
            "INSERT INTO device_activity (pseudonym, last_claim_at) \
             VALUES ('held-a', now()), ('held-b', now()), ('held-c', now())",
        )
        .execute(&db)
        .await
        .unwrap();
        // This transaction holds the row of held-b until the start has looked at least once.
        let mut holder = db.begin().await.unwrap();
        sqlx::query("SELECT pseudonym FROM device_activity WHERE pseudonym = 'held-b' FOR UPDATE")
            .execute(&mut *holder)
            .await
            .unwrap();
        let three = devices::Rule {
            inactive_after: Some(time::Duration::hours(3)),
        };
        let hooks = Arc::new(hooks::Hooks::default());
        let waiting = hooks.arm("fill_retry_wait");
        let start = tokio::spawn({
            let (db, hooks) = (db.clone(), hooks.clone());
            async move { devices::set_missing_thresholds(&db, &hooks, three).await }
        });
        // The start has passed over the held row twice and entered the delayed retry.
        waiting.reached().await;
        holder.commit().await.unwrap();
        waiting.release();
        assert_eq!(start.await.unwrap().unwrap(), 3, "every row is filled once");
        let missing: i64 =
            sqlx::query_scalar("SELECT count(*) FROM device_activity WHERE threshold IS NULL")
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(missing, 0);
    }

    /// The start waits for held rows with one budget for all manifest hashes together: two hashes
    /// whose rows stay held cost ten waits, not ten for each, so the port opens in about ten seconds.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
    async fn the_start_waits_for_held_rows_with_one_budget_for_every_manifest() {
        let db = testdb::fresh().await;
        let keys = Keys::load_or_create(&db, &SealingKey::new(&TEST_KEK))
            .await
            .unwrap();
        let long = DEMO.replacen("interval = \"55m\"", "interval = \"24h\"", 1);
        let short = DEMO.replacen("interval = \"55m\"", "interval = \"1h\"", 1);
        manifests::set_for_test(&db, &keys, &long).await;
        manifests::set_for_test(&db, &keys, &short).await;
        let mut holders = vec![];
        for (n, hash) in [(1, hash_of(&long)), (2, hash_of(&short))] {
            sqlx::query(
                "INSERT INTO device_activity (pseudonym, last_claim_at, threshold_manifest) \
                 VALUES ($1, now(), $2)",
            )
            .bind(id(n))
            .bind(hash)
            .execute(&db)
            .await
            .unwrap();
            let mut holder = db.begin().await.unwrap();
            sqlx::query("SELECT pseudonym FROM device_activity WHERE pseudonym = $1 FOR UPDATE")
                .bind(id(n))
                .execute(&mut *holder)
                .await
                .unwrap();
            holders.push(holder);
        }
        let hooks = hooks::Hooks::default();
        let began = std::time::Instant::now();
        let changed = devices::set_missing_thresholds(&db, &hooks, devices::Rule::default())
            .await
            .unwrap();
        let waited = began.elapsed();
        assert_eq!(changed, 0, "both rows stayed held");
        assert_eq!(
            hooks.count("fill_retry_wait"),
            10,
            "one budget for both hashes"
        );
        assert!(
            waited < std::time::Duration::from_secs(15),
            "the start waited {waited:?}"
        );
        for holder in holders {
            holder.commit().await.unwrap();
        }
    }

    /// The reader of the sweep is the registrations: an enrolment that is pending under the enforced
    /// manifest next to an approved one under an older manifest is never marked, and is as soon as
    /// the enrolment under the enforced manifest is approved.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_pending_registration_under_the_enforced_manifest_is_never_marked() {
        let db = testdb::fresh().await;
        let (old, new) = (manifest_a(), manifest_a_with_retention("3mo"));
        let owned = device_on(&db, &old).await;
        another_enrolment(&db, &owned, &hash_of(&old), &new, 0).await;
        let device = owned.pseudonym.as_str();
        sqlx::query(
            "UPDATE devices SET state = 'pending' WHERE pseudonym = $1 AND manifest_hash = $2",
        )
        .bind(device)
        .bind(hash_of(&new))
        .execute(&db)
        .await
        .unwrap();
        set_last_claim_of(&db, device, &hash_of(&old), "10 hours").await;
        enforce(&db, &hash_of(&new)).await;
        report_inactive(&db, None).await.unwrap();
        assert_eq!(activity(&db, device).await, (None, 0));

        sqlx::query("UPDATE devices SET state = 'approved' WHERE pseudonym = $1")
            .bind(device)
            .execute(&db)
            .await
            .unwrap();
        report_inactive(&db, None).await.unwrap();
        assert_eq!(activity(&db, device).await.1, 1);
    }

    /// A device that was reported inactive and whose next claim finds its enrolment pending is
    /// heard all the same: the stored claim clears the mark and sends `active`.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_pending_claim_after_the_silence_sends_the_active_event() {
        let sink = temporary_sink("active-pending");
        let exporter = siem::Exporter::file_for_test(sink.clone());
        let (app, db) = test_app_configured(
            DEMO,
            100,
            100,
            10,
            entra::AutoApprove::Off,
            Some(exporter.clone()),
        )
        .await;
        let manifest = Manifest::parse(DEMO.as_bytes()).unwrap();
        let (key, _) = enrolled_claim(&app, &db, DEMO).await;
        let device = Pseudonym::of(&PublicKey::from(&key));
        set_last_claim(&db, device.as_str(), "10 hours", "accepted").await;
        report_inactive(&db, Some(&exporter)).await.unwrap();
        assert_eq!(activity(&db, device.as_str()).await.1, 1);

        sqlx::query("UPDATE devices SET state = 'pending' WHERE pseudonym = $1")
            .bind(device.as_str())
            .execute(&db)
            .await
            .unwrap();
        let claim = fresh_claim(&app, &key, &manifest).await;
        let (status, _) = send_claim(&app, &key, &claim, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(activity(&db, device.as_str()).await, (None, 2));
        let sent = settled_events(&sink, 3).await;
        assert_eq!(
            device_states(&sent, device.as_str()),
            [("inactive".to_owned(), 1), ("active".to_owned(), 2)]
        );
    }

    /// A claim that commits after the sweep selected its candidates leaves the device unmarked:
    /// the lock step sees the new claim time. A claim that still holds the row makes the sweep skip
    /// the device, without a wait.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_claim_after_the_selection_leaves_the_device_unmarked() {
        let db = testdb::fresh().await;
        let hash = hash_of(DEMO);
        for device in [id(1), id(2), id(3)] {
            testdb::enrolled_device(&db, &device, &hash).await;
            set_last_claim(&db, &device, "10 hours", "accepted").await;
        }
        let hooks = Arc::new(hooks::Hooks::default());
        let point = hooks.arm("sweep_selected");
        let sweep = tokio::spawn({
            let (db, hooks) = (db.clone(), Arc::clone(&hooks));
            async move { super::report_inactive(&db, None, &hooks, &hash_of(DEMO)).await }
        });
        point.reached().await;
        hear(&db, &id(1), &hash).await;
        let mut claiming = db.begin().await.unwrap();
        devices::heard(
            &mut claiming,
            &devices::Hearing {
                device: &Pseudonym::try_from(id(2)).unwrap(),
                manifest: &hash,
                threshold: Some(DEMO_THRESHOLD),
            },
        )
        .await
        .unwrap();
        point.release();
        tokio::time::timeout(Duration::from_secs(5), sweep)
            .await
            .expect("the sweep does not wait for the claim in flight")
            .unwrap()
            .unwrap();
        assert_eq!(
            activity(&db, &id(1)).await,
            (None, 0),
            "claimed before the lock"
        );
        assert_eq!(
            activity(&db, &id(2)).await,
            (None, 0),
            "skipped: the claim holds it"
        );
        assert_eq!(activity(&db, &id(3)).await.1, 1, "the silent one is marked");
        claiming.commit().await.unwrap();
        report_inactive(&db, None).await.unwrap();
        assert_eq!(activity(&db, &id(2)).await, (None, 0), "claimed");
    }

    /// A revocation that commits after the selection makes the re-check skip the device.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_revocation_after_the_selection_makes_the_recheck_skip_the_device() {
        let db = testdb::fresh().await;
        let hash = hash_of(DEMO);
        for device in [id(1), id(2)] {
            testdb::enrolled_device(&db, &device, &hash).await;
            set_last_claim(&db, &device, "10 hours", "accepted").await;
        }
        let hooks = Arc::new(hooks::Hooks::default());
        let point = hooks.arm("sweep_selected");
        let sweep = tokio::spawn({
            let (db, hooks) = (db.clone(), Arc::clone(&hooks));
            async move { super::report_inactive(&db, None, &hooks, &hash_of(DEMO)).await }
        });
        point.reached().await;
        devices::apply(&db, &id(1), Action::Revoke).await.unwrap();
        point.release();
        sweep.await.unwrap().unwrap();
        assert_eq!(
            activity(&db, &id(1)).await,
            (None, 0),
            "revoked before the lock"
        );
        assert_eq!(activity(&db, &id(2)).await.1, 1);
    }

    /// A revocation that wants a device the sweep statement holds waits for that one statement and
    /// finishes after it: the device is marked, then revoked.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_revocation_waits_for_the_sweep_statement() {
        let db = testdb::fresh().await;
        let hash = hash_of(DEMO);
        testdb::enrolled_device(&db, &id(1), &hash).await;
        // An older registration under another manifest: the revocation locks it first, and waits
        // for the enforced registration that the statement holds.
        sqlx::query(
            "INSERT INTO devices (pseudonym, manifest_hash, owner_key, owner_signature, salt, state, \
                                  enrolled_at) \
             VALUES ($1, $2, '{}', '', '00', 'approved', now() - interval '1 day')",
        )
        .bind(id(1))
        .bind(hash_of(&manifest_a()))
        .execute(&db)
        .await
        .unwrap();
        set_last_claim(&db, &id(1), "10 hours", "accepted").await;
        let hooks = Arc::new(hooks::Hooks::default());
        let point = hooks.arm("sweep_locked");
        let sweep = tokio::spawn({
            let (db, hooks) = (db.clone(), Arc::clone(&hooks));
            async move { super::report_inactive(&db, None, &hooks, &hash_of(DEMO)).await }
        });
        point.reached().await;
        let revoking = tokio::spawn({
            let db = db.clone();
            async move { devices::apply(&db, &id(1), Action::Revoke).await }
        });
        until_a_backend_waits(&db).await;
        assert!(
            !revoking.is_finished(),
            "the revocation waits for the statement"
        );
        point.release();
        sweep.await.unwrap().unwrap();
        tokio::time::timeout(Duration::from_secs(10), revoking)
            .await
            .expect("the revocation ends after the statement")
            .unwrap()
            .unwrap();
        assert_eq!(activity(&db, &id(1)).await.1, 1, "marked by the statement");
        let state: String = sqlx::query_scalar("SELECT state FROM devices WHERE pseudonym = $1")
            .bind(id(1))
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(state, "revoked");
    }

    /// A second registration under `old` for each of the devices `id_of(first..=last)`, approved,
    /// enrolled before the first one: the old registration of a device that is waiting to accept the
    /// manifest the gateways enforce.
    async fn old_registrations(db: &PgPool, old: &str, first: i32, last: i32) {
        sqlx::query(
            "INSERT INTO devices (pseudonym, manifest_hash, owner_key, owner_signature, salt, state, \
                                  enrolled_at) \
             SELECT 'pseudonym:' || lpad(to_hex(n), 64, '0'), $1, '{}', '', '00', 'approved', \
                    now() - interval '1 day' \
             FROM generate_series($2::int, $3::int) n",
        )
        .bind(old)
        .bind(first)
        .bind(last)
        .execute(db)
        .await
        .unwrap();
    }

    /// The rows that the transaction of one backend holds a row lock on, counted from the lock
    /// marks in the rows: the transaction waits at a pause point, the only one that is idle in a
    /// transaction. Returns the rows of `device_activity`, the registrations under `enforced`, and
    /// the registrations under any other manifest. A statement locks at most its batch of
    /// `device_activity` rows and, of each of those devices, the one registration under the
    /// enforced manifest.
    async fn locked_by_the_idle_transaction(db: &PgPool, enforced: &str) -> (i64, i64, i64) {
        let xids: Vec<String> = sqlx::query_scalar(
            "SELECT backend_xid::text FROM pg_stat_activity \
             WHERE datname = current_database() AND state = 'idle in transaction' \
               AND backend_xid IS NOT NULL",
        )
        .fetch_all(db)
        .await
        .unwrap();
        assert_eq!(
            xids.len(),
            1,
            "one transaction waits at the pause point: {xids:?}"
        );
        let rows = |table: &'static str, filter: &'static str| {
            let xid = xids[0].clone();
            let enforced = enforced.to_owned();
            async move {
                sqlx::query_scalar::<_, i64>(&format!(
                    "SELECT count(*) FROM {table} WHERE xmax::text = $1 AND {filter}"
                ))
                .bind(xid)
                .bind(enforced)
                .fetch_one(db)
                .await
                .unwrap()
            }
        };
        (
            rows("device_activity", "$2::text IS NOT NULL").await,
            rows("devices", "manifest_hash = $2").await,
            rows("devices", "manifest_hash <> $2").await,
        )
    }

    /// One statement never locks more than 50 devices: 120 silent devices, each with two
    /// registrations (an old one and one under the enforced manifest), take three statements. At the
    /// pause after each statement the sweep holds at most 50 rows of `device_activity` and 50
    /// registrations, the ones under the enforced manifest, and none of the old ones.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn one_sweep_statement_never_locks_more_than_a_batch() {
        let db = testdb::fresh().await;
        many_devices(&db, &hash_of(DEMO), 3, 1, 120, Some(DEMO_THRESHOLD)).await;
        old_registrations(&db, &hash_of(&manifest_a()), 1, 120).await;
        let hooks = Arc::new(hooks::Hooks::default());
        let point = hooks.arm_always("sweep_locked");
        let sweep = tokio::spawn({
            let (db, hooks) = (db.clone(), Arc::clone(&hooks));
            async move { super::report_inactive(&db, None, &hooks, &hash_of(DEMO)).await }
        });
        let mut seen = vec![];
        for _ in 0..3 {
            point.reached().await;
            seen.push(locked_by_the_idle_transaction(&db, &hash_of(DEMO)).await);
            point.release();
        }
        point.disarm();
        sweep.await.unwrap().unwrap();
        assert_eq!(seen, [(50, 50, 0), (50, 50, 0), (20, 20, 0)]);
        let marked: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM device_activity WHERE inactive_reported_at IS NOT NULL",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(marked, 120);
    }

    /// A run goes on after the last candidate of a statement even when all of them were skipped:
    /// the 50 oldest devices are held by a transaction, the run still marks the 10 newer ones, and
    /// the next run marks the rest.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_run_goes_on_after_candidates_that_were_skipped() {
        let db = testdb::fresh().await;
        many_devices(&db, &hash_of(DEMO), 3, 1, 60, Some(DEMO_THRESHOLD)).await;
        // The later the number, the older the claim: 11 to 60 are the 50 oldest.
        let mut holder = db.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM device_activity WHERE pseudonym >= $1 FOR UPDATE")
            .bind(id_of(11))
            .execute(&mut *holder)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(10), report_inactive(&db, None))
            .await
            .expect("the run does not wait for a held row")
            .unwrap();
        let marked = || async {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM device_activity WHERE inactive_reported_at IS NOT NULL",
            )
            .fetch_one(&db)
            .await
            .unwrap()
        };
        assert_eq!(marked().await, 10, "the 10 newer devices were reached");
        holder.rollback().await.unwrap();
        report_inactive(&db, None).await.unwrap();
        assert_eq!(marked().await, 60);
    }

    /// The claim time of the row is about `hours` hours ago.
    async fn last_heard_age_of(db: &PgPool, pseudonym: &str, hours: i64) -> bool {
        let age = OffsetDateTime::now_utc() - last_heard(db, pseudonym).await;
        age > time::Duration::hours(hours - 1) && age < time::Duration::hours(hours + 1)
    }

    /// A device whose row a transaction holds is skipped, and the run does not wait for it. What the
    /// holder commits decides the next run: a revocation or a claim keeps the device unmarked, a
    /// rollback leaves it silent and the next run marks it.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn the_sweep_skips_a_locked_row_and_respects_what_commits() {
        let db = testdb::fresh().await;
        let manifest = Manifest::parse(DEMO.as_bytes()).unwrap();
        let hash = manifest.hash().as_str();
        let (revoked, claimed, rolled_back) = (id(1), id(2), id(3));
        for device in [&revoked, &claimed, &rolled_back] {
            testdb::enrolled_device(&db, device, hash).await;
            set_last_claim(&db, device, "10 hours", "accepted").await;
        }
        // A revocation: it holds the registration.
        let mut revoking = db.begin().await.unwrap();
        sqlx::query("UPDATE devices SET state = 'revoked' WHERE pseudonym = $1")
            .bind(&revoked)
            .execute(&mut *revoking)
            .await
            .unwrap();
        // A claim: it sets the claim time now.
        let mut claiming = db.begin().await.unwrap();
        devices::heard(
            &mut claiming,
            &devices::Hearing {
                device: &Pseudonym::try_from(claimed.clone()).unwrap(),
                manifest: hash,
                threshold: Some(DEMO_THRESHOLD),
            },
        )
        .await
        .unwrap();
        // A holder that changes nothing.
        let mut idle = db.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM device_activity WHERE pseudonym = $1 FOR UPDATE")
            .bind(&rolled_back)
            .execute(&mut *idle)
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(20), report_inactive(&db, None))
            .await
            .expect("the run does not wait for a held row")
            .unwrap();
        for device in [&claimed, &rolled_back] {
            assert!(inactive_mark(&db, device).await.is_none(), "{device}");
        }

        revoking.commit().await.unwrap();
        claiming.commit().await.unwrap();
        idle.rollback().await.unwrap();
        report_inactive(&db, None).await.unwrap();
        assert!(
            inactive_mark(&db, &revoked).await.is_none(),
            "revoked, never marked"
        );
        assert!(
            inactive_mark(&db, &claimed).await.is_none(),
            "claimed again"
        );
        assert!(
            inactive_mark(&db, &rolled_back).await.is_some(),
            "still silent"
        );
    }

    /// What `heard` reads when it runs for a device: the row of a device without one is created. A
    /// claim that finds no row while another transaction inserts one, marked, waits for it and then
    /// sees the mark: the `active` event is still sent.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_claim_that_finds_no_row_while_a_marked_one_is_inserted_still_sees_the_mark() {
        let db = testdb::fresh().await;
        let hash = hash_of(DEMO);
        let hear_in = |db: PgPool, device: String| {
            let hash = hash_of(DEMO);
            async move { hear(&db, &device, &hash).await }
        };

        // No row yet: the claim creates it, never marked, whatever the state of the enrolment.
        testdb::enrolled_device(&db, &id(1), &hash).await;
        testdb::device_in_state(&db, &id(2), &hash, "pending").await;
        assert_eq!(hear_in(db.clone(), id(1)).await, None);
        assert_eq!(hear_in(db.clone(), id(2)).await, None);
        assert_eq!(stored_threshold(&db, &id(2)).await, Some(DEMO_THRESHOLD));

        // The race: the other transaction inserts the row between the claim's lock attempt and its
        // insert. The insert waits for it, does nothing, and the claim goes on with the marked row.
        testdb::enrolled_device(&db, &id(3), &hash).await;
        let mut inserting = db.begin().await.unwrap();
        sqlx::query(
            "INSERT INTO device_activity \
                 (pseudonym, last_claim_at, threshold, inactive_reported_at, state_seq) \
             VALUES ($1, now() - interval '10 hours', interval '110 minutes', now(), 1)",
        )
        .bind(id(3))
        .execute(&mut *inserting)
        .await
        .unwrap();
        let claim = tokio::spawn(hear_in(db.clone(), id(3)));
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(
            !claim.is_finished(),
            "the claim waits for the inserting transaction"
        );
        inserting.commit().await.unwrap();
        let back = tokio::time::timeout(Duration::from_secs(10), claim)
            .await
            .expect("the claim ends after the commit")
            .unwrap();
        assert_eq!(back.map(|returned| returned.state_seq), Some(2));
        assert_eq!(activity(&db, &id(3)).await, (None, 2));
    }

    /// The number of backends that wait for a lock another backend holds.
    async fn lock_waiters(db: &PgPool) -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
             WHERE datname = current_database() AND cardinality(pg_blocking_pids(pid)) > 0",
        )
        .fetch_one(db)
        .await
        .unwrap()
    }

    /// Waits until a backend waits for a lock, as `pg_blocking_pids` says; fails after five seconds.
    async fn until_a_backend_waits(db: &PgPool) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while lock_waiters(db).await == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("no backend waits for a lock");
    }

    /// A claim that wants a row the real sweep statement holds waits for that statement, as
    /// `pg_blocking_pids` confirms, and then sees its row as the sweep left it: marked, so the claim
    /// clears the mark with the next number.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_claim_waits_for_the_sweep_statement_and_then_sees_its_row() {
        let db = testdb::fresh().await;
        let hash = hash_of(DEMO);
        testdb::enrolled_device(&db, &id(1), &hash).await;
        set_last_claim(&db, &id(1), "10 hours", "accepted").await;
        // The sweep statement has run and has not committed.
        let hooks = Arc::new(hooks::Hooks::default());
        let point = hooks.arm("sweep_locked");
        let sweep = tokio::spawn({
            let (db, hooks) = (db.clone(), Arc::clone(&hooks));
            async move { super::report_inactive(&db, None, &hooks, &hash_of(DEMO)).await }
        });
        point.reached().await;
        let claim = tokio::spawn({
            let db = db.clone();
            async move { hear(&db, &id(1), &hash_of(DEMO)).await }
        });
        until_a_backend_waits(&db).await;
        assert!(!claim.is_finished(), "the claim waits for the held row");
        point.release();
        sweep.await.unwrap().unwrap();
        let back = tokio::time::timeout(Duration::from_secs(5), claim)
            .await
            .expect("the claim ends with the statement")
            .unwrap();
        assert_eq!(back.map(|returned| returned.state_seq), Some(2));
        assert_eq!(activity(&db, &id(1)).await, (None, 2));
    }

    /// A claim locks all enrolments of its device first and decides from the rows that statement
    /// returned. The test sends two requests to `/v1/claim`. The first stops with its enrolments
    /// locked; an enrolment that commits meanwhile sorts before the one the first holds. The second
    /// claim locks that new enrolment first and waits for the old one, as `pg_blocking_pids` shows.
    /// The first goes on without ever wanting the new row, so no cycle forms: both requests end with
    /// a decision and none with a deadlock error.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn an_enrolment_that_appears_after_the_lock_is_not_locked_out_of_order() {
        let (app, db, hooks) = test_app_hooked(
            DEMO,
            100,
            1000,
            10,
            entra::AutoApprove::Off,
            None,
            None,
            None,
        )
        .await;
        let (a, b) = (manifest_a(), manifest_a_with_retention("3mo"));
        let owned = device_on(&db, &a).await;
        let first_claim = claim_under(&app, &owned.device, &a).await;
        let second_claim = claim_under(&app, &owned.device, &b).await;

        let locked = hooks.arm("claim_locked");
        let first = tokio::spawn({
            let (app, device) = (app.clone(), owned.device.clone());
            let a = a.clone();
            async move { send_claim(&app, &device, &first_claim, Some(&a)).await }
        });
        locked.reached().await;
        // A registration under B commits meanwhile, and it is older than the one the first holds.
        another_enrolment(&db, &owned, &hash_of(&a), &b, 5).await;
        let second = tokio::spawn({
            let (app, device) = (app.clone(), owned.device.clone());
            let b = b.clone();
            async move { send_claim(&app, &device, &second_claim, Some(&b)).await }
        });
        until_a_backend_waits(&db).await;
        assert!(
            !second.is_finished(),
            "the second claim waits for the first"
        );
        locked.release();
        for (name, request) in [("first", first), ("second", second)] {
            let (status, body) = tokio::time::timeout(Duration::from_secs(10), request)
                .await
                .unwrap_or_else(|_| panic!("the {name} claim ends: no cycle"))
                .unwrap();
            assert!(
                status == StatusCode::OK || status == StatusCode::FORBIDDEN,
                "the {name} claim: {status} {body}"
            );
        }
        // Both decisions are stored: the claim time follows the last of them.
        assert!(has_row(&db, owned.pseudonym.as_str()).await);
    }

    /// The note of a claim event is the one of the invitation that the claim transaction captured
    /// under the lock, whatever happens to the enrolments after the commit. The claim goes to
    /// `/v1/claim` under the older enrolment B (invitation two) while A (invitation one) is in use,
    /// and stops after its commit and before it reads the note. A manifest acceptance through
    /// `/v1/device/accept` then deletes B and keeps A. The event still carries the note of B.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn the_note_of_a_claim_event_is_the_one_of_the_captured_invitation() {
        let sink = temporary_sink("claim-note");
        let (app, db, hooks) = test_app_hooked(
            DEMO,
            100,
            1000,
            10,
            entra::AutoApprove::Off,
            Some(siem::Exporter::file_for_test(sink.clone())),
            None,
            None,
        )
        .await;
        let (a, b) = (manifest_a(), manifest_a_with_retention("3mo"));
        let owned = device_on(&db, &a).await;
        another_enrolment(&db, &owned, &hash_of(&a), &b, 5).await;
        for (hash, note, manifest) in [("inv-one", "Note one", &a), ("inv-two", "Note two", &b)] {
            sqlx::query("INSERT INTO invitations (hash, note, expires_at) VALUES ($1, $2, now() + interval '1 day')")
                .bind(hash)
                .bind(note)
                .execute(&db)
                .await
                .unwrap();
            sqlx::query(
                "UPDATE devices SET invitation = $1 WHERE pseudonym = $2 AND manifest_hash = $3",
            )
            .bind(hash)
            .bind(owned.pseudonym.as_str())
            .bind(hash_of(manifest))
            .execute(&db)
            .await
            .unwrap();
        }
        let claim = claim_under(&app, &owned.device, &b).await;
        let accept = accept_request(&app, &owned, &a).await;

        let committed = hooks.arm("claim_committed_before_note");
        let sending = tokio::spawn({
            let (app, device, b) = (app.clone(), owned.device.clone(), b.clone());
            async move { send_claim(&app, &device, &claim, Some(&b)).await }
        });
        committed.reached().await;
        let (status, body) = post_accept(&app, &accept).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let kept: Vec<String> =
            sqlx::query_scalar("SELECT manifest_hash FROM devices WHERE pseudonym = $1")
                .bind(owned.pseudonym.as_str())
                .fetch_all(&db)
                .await
                .unwrap();
        assert_eq!(
            kept,
            [hash_of(DEMO)],
            "the acceptance deleted B and kept A under the new hash"
        );
        committed.release();
        let (status, _) = tokio::time::timeout(Duration::from_secs(10), sending)
            .await
            .expect("the claim ends")
            .unwrap();
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "a claim under the older enrolment is denied"
        );
        let sent = settled_events(&sink, 1).await;
        let event = sent
            .iter()
            .map(|event| &event["open_pact"])
            .find(|event| event["device_pseudonym"] == owned.pseudonym.as_str())
            .unwrap_or_else(|| panic!("no event for the device: {sent:?}"));
        assert_eq!(event["device_note"], "Note two", "{event}");
    }

    /// A claim that commits while a sweep runs is never judged silent from its old time: whichever
    /// comes first, the sweep skips the fresh row, or the claim sees the mark and clears it. The
    /// device ends unmarked with an even counter, in every round.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_claim_committed_during_a_sweep_leaves_the_device_unmarked() {
        let db = testdb::fresh().await;
        let hash = hash_of(DEMO);
        for round in 1..=40u8 {
            let device = id(round);
            testdb::enrolled_device(&db, &device, &hash).await;
            set_last_claim(&db, &device, "10 hours", "accepted").await;
            let claim = {
                let (db, device, hash) = (db.clone(), device.clone(), hash.clone());
                async move {
                    hear(&db, &device, &hash).await;
                }
            };
            let hooks = hooks::Hooks::default();
            let file = hash_of(DEMO);
            let (_, swept) = tokio::join!(claim, devices::mark_silent(&db, &hooks, &file, None));
            swept.unwrap();
            let (mark, seq) = activity(&db, &device).await;
            assert!(mark.is_none(), "round {round}: marked after the claim");
            assert_eq!(seq % 2, 0, "round {round}: an inactive without its active");
        }
    }

    /// With a pool of one connection, the writers that hold a transaction need no second connection:
    /// an approval, a claim, the start and the sweep. A wait for the pool would end only at its 30
    /// second limit.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn the_writers_of_a_device_need_no_second_connection() {
        let db = testdb::fresh_with_max_connections(1).await;
        let manifest = Manifest::parse(DEMO.as_bytes()).unwrap();
        let hash = manifest.hash().as_str();
        let limit = Duration::from_secs(5);
        testdb::device_in_state(&db, &id(1), hash, "pending").await;
        testdb::enrolled_device(&db, &id(2), hash).await;
        sqlx::query(
            "UPDATE devices SET last_claim_at = now() - interval '5 hours' WHERE pseudonym = $1",
        )
        .bind(id(2))
        .execute(&db)
        .await
        .unwrap();

        // The start gives the rows without a threshold theirs, from the stored manifest of their
        // registration, and the sweep runs its statements one after another.
        store_version(&db, DEMO).await;
        sqlx::query(
            "INSERT INTO device_activity (pseudonym, last_claim_at, threshold_manifest) \
             VALUES ($1, now() - interval '5 hours', $2)",
        )
        .bind(id(2))
        .bind(hash)
        .execute(&db)
        .await
        .unwrap();
        tokio::time::timeout(
            limit,
            devices::set_missing_thresholds(
                &db,
                &hooks::Hooks::default(),
                devices::Rule::default(),
            ),
        )
        .await
        .expect("the start waits for no second connection")
        .unwrap();
        assert_eq!(stored_threshold(&db, &id(2)).await, Some(DEMO_THRESHOLD));
        sqlx::query("UPDATE device_activity SET threshold = interval '1 hour'")
            .execute(&db)
            .await
            .unwrap();
        tokio::time::timeout(limit, report_inactive(&db, None))
            .await
            .expect("the sweep waits for no second connection")
            .unwrap();
        assert_eq!(activity(&db, &id(2)).await.1, 1);

        tokio::time::timeout(limit, devices::apply(&db, &id(1), Action::Approve))
            .await
            .expect("an approval waits for no second connection")
            .unwrap();

        let enrol_and_claim = async {
            let mut tx = db.begin().await.unwrap();
            devices::lock_all(&mut tx, &id(2)).await.unwrap();
            devices::heard(
                &mut tx,
                &devices::Hearing {
                    device: &Pseudonym::try_from(id(2)).unwrap(),
                    manifest: hash,
                    threshold: Some(DEMO_THRESHOLD),
                },
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        };
        tokio::time::timeout(limit, enrol_and_claim)
            .await
            .expect("a writer waits for no second connection");
    }

    /// The acceptance of a manifest, through the handler, with a pool of one connection: the handler
    /// holds the connection of its transaction and needs no other.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn an_acceptance_waits_for_no_second_connection() {
        let (app, db) = test_app_configured(DEMO, 100, 100, 1, entra::AutoApprove::Off, None).await;
        let a = manifest_a();
        let owned = device_on(&db, &a).await;
        set_last_claim_of(&db, owned.pseudonym.as_str(), &hash_of(&a), "1 hour").await;
        let request = accept_request(&app, &owned, &a).await;
        let (status, body) =
            tokio::time::timeout(Duration::from_secs(5), post_accept(&app, &request))
                .await
                .expect("the acceptance waits for no second connection");
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// A claim and a sweep of one device run at once, with a revocation in some rounds. None of them
    /// waits on another for ever or fails with a deadlock. After an accepted claim the device is
    /// never left marked inactive, and every inactive transition has its active one. A device that
    /// was revoked is not marked by a later silence.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_sweep_a_claim_and_a_revocation_at_once_leave_no_false_inactive_and_no_deadlock() {
        let sink = temporary_sink("race");
        let exporter = siem::Exporter::file_for_test(sink.clone());
        let (app, db) = test_app_configured(
            DEMO,
            100,
            100,
            10,
            entra::AutoApprove::Off,
            Some(exporter.clone()),
        )
        .await;
        let manifest = Manifest::parse(DEMO.as_bytes()).unwrap();
        let a = manifest_a();
        for round in 0..30 {
            let owned = device_on(&db, DEMO).await;
            another_enrolment(&db, &owned, &hash_of(DEMO), &a, 1).await;
            let device = owned.pseudonym.clone();
            set_last_claim_of(&db, device.as_str(), &hash_of(DEMO), "10 hours").await;
            let claim = fresh_claim(&app, &owned.device, &manifest).await;
            let revoke = round % 3 == 0;
            let outcome = tokio::time::timeout(Duration::from_secs(20), async {
                tokio::join!(
                    send_claim(&app, &owned.device, &claim, None),
                    report_inactive(&db, Some(&exporter)),
                    async {
                        if revoke {
                            devices::apply(&db, device.as_str(), Action::Revoke)
                                .await
                                .map(|_| ())
                        } else {
                            Ok(())
                        }
                    },
                )
            })
            .await
            .expect("no deadlock: the three finished in time");
            let ((status, body), swept, revoked) = outcome;
            swept.unwrap();
            revoked.unwrap();
            assert!(
                status == StatusCode::OK || status == StatusCode::FORBIDDEN,
                "{status} {body}"
            );
            if revoke {
                // Whatever the order was, a revoked device is not marked or cleared by a later
                // silence: its counter stays where the race left it.
                let (_, before) = activity(&db, device.as_str()).await;
                set_last_claim_of(&db, device.as_str(), &hash_of(DEMO), "10 hours").await;
                report_inactive(&db, Some(&exporter)).await.unwrap();
                assert_eq!(
                    activity(&db, device.as_str()).await.1,
                    before,
                    "round {round}: a revoked device was marked"
                );
                continue;
            }
            let (mark, seq) = activity(&db, device.as_str()).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert!(
                mark.is_none(),
                "round {round}: marked after an accepted claim"
            );
            assert_eq!(seq % 2, 0, "round {round}: an inactive without its active");
        }
        let _ = std::fs::remove_file(&sink);
    }

    /// Approved devices whose claim was `n` minutes plus `base` hours ago, `first..=last`, with the
    /// threshold in seconds (none: a manifest without a rule), in one statement each for `devices` and
    /// `device_activity`. Their pseudonyms are `id_of(n)`. `manifest` is enforced unless a test chose
    /// another manifest.
    async fn many_devices(
        db: &PgPool,
        manifest: &str,
        base_hours: i32,
        first: i32,
        last: i32,
        threshold: Option<i64>,
    ) {
        sqlx::query(
            "INSERT INTO devices (pseudonym, manifest_hash, owner_key, owner_signature, salt, state, \
                                  last_claim_at, last_result) \
             SELECT 'pseudonym:' || lpad(to_hex(n), 64, '0'), $1, '{}', '', '00', 'approved', \
                    now() - make_interval(hours => $2, mins => n), 'accepted' \
             FROM generate_series($3::int, $4::int) n",
        )
        .bind(manifest)
        .bind(base_hours)
        .bind(first)
        .bind(last)
        .execute(db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO device_activity (pseudonym, last_claim_at, threshold, no_rule) \
             SELECT 'pseudonym:' || lpad(to_hex(n), 64, '0'), \
                    now() - make_interval(hours => $2, mins => n), \
                    $5::bigint * interval '1 second', $5::bigint IS NULL \
             FROM generate_series($3::int, $4::int) n",
        )
        .bind(manifest)
        .bind(base_hours)
        .bind(first)
        .bind(last)
        .bind(threshold)
        .execute(db)
        .await
        .unwrap();
    }

    /// One run marks more than a batch of silent devices, in several statements that each commit on
    /// their own, those with the oldest claim first. A marked device leaves the candidate set, so
    /// each statement goes on with the rest, and the run ends when a statement marks fewer than a
    /// batch.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_run_marks_more_than_a_batch_in_several_statements() {
        let db = testdb::fresh().await;
        // Claims between 3 and 1008 hours ago: all older than the 110 minutes of DEMO.
        many_devices(&db, &hash_of(DEMO), 3, 1, 1205, Some(DEMO_THRESHOLD)).await;
        report_inactive(&db, None).await.unwrap();
        let (marked, statements): (i64, i64) = sqlx::query_as(
            "SELECT count(*), count(DISTINCT xmin::text) FROM device_activity \
             WHERE inactive_reported_at IS NOT NULL",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(marked, 1205, "one run marks every silent device");
        assert_eq!(statements, 25, "twenty-four batches of 50 and one of 5");
        // The oldest claims were marked first.
        let (oldest, newest): (OffsetDateTime, OffsetDateTime) = sqlx::query_as(
            "SELECT (SELECT inactive_reported_at FROM device_activity WHERE pseudonym = $1), \
                    (SELECT inactive_reported_at FROM device_activity WHERE pseudonym = $2)",
        )
        .bind(id_of(1205))
        .bind(id_of(1))
        .fetch_one(&db)
        .await
        .unwrap();
        assert!(oldest < newest, "{oldest} {newest}");
        let seq: i64 = sqlx::query_scalar("SELECT sum(state_seq)::bigint FROM device_activity")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(seq, 1205);
        report_inactive(&db, None).await.unwrap();
        let seq: i64 = sqlx::query_scalar("SELECT sum(state_seq)::bigint FROM device_activity")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(seq, 1205, "a second run marks nothing more");
    }

    /// The oldest 1000 devices can never be inactive: their manifest has no inactivity rule, so their
    /// rows hold no threshold. They are not candidates, so a silent device with a newer claim is
    /// reached in the first run. A device that claims all the time does not hold the others back
    /// either.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn devices_without_a_threshold_and_fresh_claims_do_not_starve_a_silent_device() {
        let db = testdb::fresh().await;
        let hash = hash_of(DEMO);
        many_devices(&db, &hash, 1000, 1, 1000, None).await;
        for n in [2001, 2002] {
            testdb::enrolled_device(&db, &id_of(n), &hash).await;
            set_last_claim(&db, &id_of(n), "10 hours", "accepted").await;
        }
        // A thousand devices that claim all the time, and one more silent device.
        many_devices(&db, &hash, 0, 3001, 4000, Some(DEMO_THRESHOLD)).await;
        sqlx::query("UPDATE device_activity SET last_claim_at = now() WHERE pseudonym >= $1")
            .bind(id_of(3001))
            .execute(&db)
            .await
            .unwrap();
        testdb::enrolled_device(&db, &id_of(2003), &hash).await;
        set_last_claim(&db, &id_of(2003), "9 hours", "accepted").await;

        report_inactive(&db, None).await.unwrap();
        for n in [2001, 2002, 2003] {
            assert!(inactive_mark(&db, &id_of(n)).await.is_some(), "device {n}");
        }
        let marked: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM device_activity WHERE inactive_reported_at IS NOT NULL",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(
            marked, 3,
            "no device without a threshold and none that claims is marked"
        );
    }

    /// A row whose pseudonym is not in the format of a pseudonym (a manual import) is marked and has
    /// no event, with one bounded warning: the run marks the other devices and does not fail.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_row_with_a_bad_pseudonym_is_skipped_and_the_others_are_marked() {
        let sink = temporary_sink("bad-pseudonym");
        let exporter = siem::Exporter::file_for_test(sink.clone());
        let db = testdb::fresh().await;
        let hash = hash_of(DEMO);
        let bad = format!("pseudonym:{}", "G".repeat(64));
        for pseudonym in ["not a pseudonym", bad.as_str(), id(2).as_str()] {
            testdb::enrolled_device(&db, pseudonym, &hash).await;
        }
        set_activity(&db, "not a pseudonym", "30 hours", Some(60)).await;
        set_activity(&db, &bad, "30 hours", Some(60)).await;
        set_activity(&db, &id(2), "10 hours", Some(DEMO_THRESHOLD)).await;
        report_inactive(&db, Some(&exporter)).await.unwrap();
        assert!(inactive_mark(&db, &id(2)).await.is_some());
        assert!(inactive_mark(&db, "not a pseudonym").await.is_some());
        let sent = settled_events(&sink, 1).await;
        assert_eq!(sent.len(), 1, "{sent:?}");
    }

    /// The note of the event is the one of the invitation that the row holds, the enrolment that the
    /// claim was made under, also when an acceptance has deleted that enrolment since. A device
    /// whose enrolment has no invitation gets a null note.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn the_note_comes_from_the_invitation_of_the_stored_claim() {
        let sink = temporary_sink("inactive-note");
        let exporter = siem::Exporter::file_for_test(sink.clone());
        let db = testdb::fresh().await;
        let (a, b) = (manifest_a(), manifest_a_with_retention("3mo"));
        let owned = device_on(&db, &a).await;
        another_enrolment(&db, &owned, &hash_of(&a), &b, 5).await;
        for (hash, note, manifest) in [("inv-one", "Note one", &a), ("inv-two", "Note two", &b)] {
            sqlx::query("INSERT INTO invitations (hash, note, expires_at) VALUES ($1, $2, now() + interval '1 day')")
                .bind(hash)
                .bind(note)
                .execute(&db)
                .await
                .unwrap();
            sqlx::query(
                "UPDATE devices SET invitation = $1 WHERE pseudonym = $2 AND manifest_hash = $3",
            )
            .bind(hash)
            .bind(owned.pseudonym.as_str())
            .bind(hash_of(manifest))
            .execute(&db)
            .await
            .unwrap();
        }
        // The claim was made under the enrolment B. An acceptance then deletes it.
        let mut tx = db.begin().await.unwrap();
        devices::heard(
            &mut tx,
            &devices::Hearing {
                device: &owned.pseudonym,
                manifest: &hash_of(&b),
                threshold: Some(60),
            },
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        sqlx::query("DELETE FROM devices WHERE pseudonym = $1 AND manifest_hash = $2")
            .bind(owned.pseudonym.as_str())
            .bind(hash_of(&b))
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("UPDATE device_activity SET last_claim_at = now() - interval '2 hours'")
            .execute(&db)
            .await
            .unwrap();
        let plain = id(9);
        testdb::enrolled_device(&db, &plain, &hash_of(&a)).await;
        set_activity(&db, &plain, "2 hours", Some(60)).await;
        enforce(&db, &hash_of(&a)).await;
        report_inactive(&db, Some(&exporter)).await.unwrap();
        let sent = settled_events(&sink, 2).await;
        let note_of = |device: &str| {
            sent.iter()
                .map(|event| &event["open_pact"])
                .find(|event| event["device_pseudonym"] == device)
                .map(|event| event["device_note"].clone())
        };
        assert_eq!(note_of(owned.pseudonym.as_str()), Some(json!("Note two")));
        assert_eq!(note_of(&plain), Some(Value::Null));
    }

    fn id_of(n: u32) -> String {
        format!("pseudonym:{n:064x}")
    }

    /// The time of a claim is the clock of the database, taken in the claim transaction: it lies
    /// between two readings of the database clock around the claim. A claim for a pending enrolment
    /// stores its time too, and clears no mark.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn the_claim_time_comes_from_the_database_clock() {
        let (app, db) =
            test_app_configured(DEMO, 100, 100, 10, entra::AutoApprove::Off, None).await;
        let manifest = Manifest::parse(DEMO.as_bytes()).unwrap();
        let (key, _) = enrolled_claim(&app, &db, DEMO).await;
        let device = Pseudonym::of(&PublicKey::from(&key));
        set_activity(&db, device.as_str(), "10 hours", Some(DEMO_THRESHOLD)).await;
        let before: OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&db)
            .await
            .unwrap();
        let claim = fresh_claim(&app, &key, &manifest).await;
        let (status, body) = send_claim(&app, &key, &claim, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let after: OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&db)
            .await
            .unwrap();
        let heard = last_heard(&db, device.as_str()).await;
        assert!(
            before <= heard && heard <= after,
            "{before} {heard} {after}"
        );

        sqlx::query("UPDATE devices SET state = 'pending' WHERE pseudonym = $1")
            .bind(device.as_str())
            .execute(&db)
            .await
            .unwrap();
        let claim = fresh_claim(&app, &key, &manifest).await;
        let (status, _) = send_claim(&app, &key, &claim, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let pending = last_heard(&db, device.as_str()).await;
        let end: OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&db)
            .await
            .unwrap();
        assert!(heard < pending && pending <= end, "{heard} {pending} {end}");
    }

    /// A device that claims after a silence is never marked from its old claim time: the new time
    /// is in the row before any later run reads it, so a fresh claim cannot be judged silent.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_fresh_claim_is_not_judged_silent() {
        let (app, db) =
            test_app_configured(DEMO, 100, 100, 10, entra::AutoApprove::Off, None).await;
        let manifest = Manifest::parse(DEMO.as_bytes()).unwrap();
        let (key, _) = enrolled_claim(&app, &db, DEMO).await;
        let device = Pseudonym::of(&PublicKey::from(&key));
        set_last_claim(&db, device.as_str(), "10 hours", "accepted").await;
        let claim = fresh_claim(&app, &key, &manifest).await;
        let (status, body) = send_claim(&app, &key, &claim, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        report_inactive(&db, None).await.unwrap();
        assert_eq!(activity(&db, device.as_str()).await, (None, 0));
    }

    /// The mark belongs to the device. An acceptance of the current manifest deletes the other
    /// enrolments, and the one with the newest claim is among them, yet the row of the device, its
    /// claim time and its mark stay, and the next claim still sends `active`.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn an_acceptance_keeps_the_row_and_the_mark_of_the_device() {
        let sink = temporary_sink("accept-mark");
        let exporter = siem::Exporter::file_for_test(sink.clone());
        let (app, db) = test_app_configured(
            DEMO,
            100,
            100,
            10,
            entra::AutoApprove::Off,
            Some(exporter.clone()),
        )
        .await;
        let manifest = Manifest::parse(DEMO.as_bytes()).unwrap();
        let (a1, a2) = (manifest_a(), manifest_a_with_retention("3mo"));
        let owned = device_on(&db, &a1).await;
        another_enrolment(&db, &owned, &hash_of(&a1), &a2, 5).await;
        let device = owned.pseudonym.as_str();
        set_last_claim_of(&db, device, &hash_of(&a2), "10 hours").await;
        enforce(&db, &hash_of(&a2)).await;
        report_inactive(&db, Some(&exporter)).await.unwrap();
        assert!(inactive_mark(&db, device).await.is_some());

        let (status, body) = post_accept(&app, &accept_request(&app, &owned, &a1).await).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM devices WHERE pseudonym = $1")
            .bind(device)
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(rows, 1);
        assert!(inactive_mark(&db, device).await.is_some());

        let claim = fresh_claim(&app, &owned.device, &manifest).await;
        let (status, body) = send_claim(&app, &owned.device, &claim, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(activity(&db, device).await, (None, 2));
        let sent = settled_events(&sink, 3).await;
        assert_eq!(
            device_states(&sent, device),
            [("inactive".to_owned(), 1), ("active".to_owned(), 2)]
        );
    }

    /// A manifest acceptance deletes the other enrolments of the device, with the claim times they
    /// hold. The last claim time of the device is in its own row, so the sweep still sees the fresh
    /// claim and does not mark the device, whatever the enrolments say.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn an_acceptance_does_not_lose_the_last_claim_time() {
        let (app, db) =
            test_app_configured(DEMO, 100, 100, 10, entra::AutoApprove::Off, None).await;
        let (a1, a2) = (manifest_a(), manifest_a_with_retention("3mo"));
        let owned = device_on(&db, &a1).await;
        another_enrolment(&db, &owned, &hash_of(&a1), &a2, 5).await;
        let device = owned.pseudonym.as_str();
        sqlx::query("UPDATE devices SET last_claim_at = now() - interval '10 hours', last_result = 'accepted' WHERE pseudonym = $1")
            .bind(device)
            .execute(&db)
            .await
            .unwrap();
        // The device claimed a minute ago, under the enrolment the acceptance deletes.
        set_activity(&db, device, "1 minute", Some(DEMO_THRESHOLD)).await;
        let (status, body) = post_accept(&app, &accept_request(&app, &owned, &a1).await).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM devices WHERE pseudonym = $1")
            .bind(device)
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(rows, 1);
        report_inactive(&db, None).await.unwrap();
        assert_eq!(activity(&db, device).await, (None, 0));
        let heard = last_heard(&db, device).await;
        assert!(
            OffsetDateTime::now_utc() - heard < time::Duration::minutes(5),
            "{heard}"
        );
    }

    /// A claim signed under an older enrolment, while another is in use, runs at once with a
    /// revocation or a manifest acceptance of the same device. They lock the enrolments in
    /// different orders, so without the common lock they wait on each other. A statement timeout
    /// makes a wait that never ends fail the test.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_claim_under_the_older_enrolment_does_not_deadlock_with_revoke_and_accept() {
        let (app, db) =
            test_app_configured(DEMO, 100, 1000, 10, entra::AutoApprove::Off, None).await;
        with_statement_timeout(&db, "10s").await;
        let (a1, a2) = (manifest_a(), manifest_a_with_retention("3mo"));
        for batch in 0..25 {
            let mut prepared = vec![];
            for n in 0..8 {
                let owned = device_on(&db, &a1).await;
                another_enrolment(&db, &owned, &hash_of(&a1), &a2, 5).await;
                let claim = claim_under(&app, &owned.device, &a2).await;
                let accept = accept_request(&app, &owned, &a1).await;
                prepared.push((owned, claim, accept, n % 2 == 0));
            }
            let outcomes = tokio::time::timeout(
                Duration::from_secs(30),
                futures_util::future::join_all(prepared.iter().map(
                    |(owned, claim, accept, revoke)| async {
                        tokio::join!(send_claim(&app, &owned.device, claim, Some(&a2)), async {
                            if *revoke {
                                devices::apply(&db, owned.pseudonym.as_str(), Action::Revoke)
                                    .await
                                    .map(|_| StatusCode::OK)
                                    .map_err(|error| format!("{error:#}"))
                            } else {
                                Ok(post_accept(&app, accept).await.0)
                            }
                        },)
                    },
                )),
            )
            .await
            .expect("no deadlock: all finished in time");
            for (n, ((status, body), other)) in outcomes.into_iter().enumerate() {
                assert_eq!(other, Ok(StatusCode::OK), "batch {batch} device {n}");
                assert!(
                    status == StatusCode::OK || status == StatusCode::FORBIDDEN,
                    "batch {batch} device {n}: {status} {body}"
                );
            }
        }
    }

    /// Closes the open connections of the pool and gives the new ones a statement timeout.
    async fn with_statement_timeout(db: &PgPool, timeout: &str) {
        sqlx::query(&format!(
            "DO $$ BEGIN EXECUTE format('ALTER DATABASE %I SET statement_timeout = %L', \
             current_database(), '{timeout}'); END $$"
        ))
        .execute(db)
        .await
        .unwrap();
        sqlx::query(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
             WHERE datname = current_database() AND pid <> pg_backend_pid()",
        )
        .execute(db)
        .await
        .unwrap();
    }

    /// Migration 0018 starts every grace again at the upgrade: it deletes the stored starts, because a
    /// row from before the cause column does not say whether it waits for an acceptance. The test
    /// migrates to 0017, stores a start, then runs 0018 and expects no row.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn migration_0018_starts_every_grace_again() {
        let scratch = std::env::temp_dir().join(format!(
            "open-pact-migration-0018-{:032x}",
            rand::random::<u128>()
        ));
        let (before, all) = (scratch.join("before"), scratch.join("all"));
        std::fs::create_dir_all(&before).unwrap();
        std::fs::create_dir_all(&all).unwrap();
        let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
        for entry in std::fs::read_dir(&source).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            std::fs::copy(entry.path(), all.join(&name)).unwrap();
            if !name.starts_with("0018_") {
                std::fs::copy(entry.path(), before.join(&name)).unwrap();
            }
        }
        let db = testdb::empty().await;
        sqlx::migrate::Migrator::new(before.as_path())
            .await
            .unwrap()
            .run(&db)
            .await
            .expect("migrate up to 0017");
        let manifest = format!("sha256:{}", "a1".repeat(32));
        testdb::enrolled_device(&db, &id(1), &manifest).await;
        sqlx::query(
            "INSERT INTO control_failures (pseudonym, manifest_hash, control, first_failed_at) \
             VALUES ($1, $2, 'disk_encryption', now())",
        )
        .bind(id(1))
        .bind(&manifest)
        .execute(&db)
        .await
        .unwrap();
        sqlx::migrate::Migrator::new(all.as_path())
            .await
            .unwrap()
            .run(&db)
            .await
            .expect("migrate 0018");
        let _ = std::fs::remove_dir_all(&scratch);
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM control_failures")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(
            rows, 0,
            "a start from before the cause column must not survive 0018"
        );
    }

    /// Migration 0015 applies after a 0014 file that another branch adds, also to a database where
    /// 0014 is already applied. The test uses the real `0014_entra_join.sql` when the branch has
    /// it, and a stand-in otherwise.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn the_activity_migration_applies_after_another_migration_14() {
        let scratch = std::env::temp_dir().join(format!(
            "open-pact-migrations-{:032x}",
            rand::random::<u128>()
        ));
        let (before, all) = (scratch.join("before"), scratch.join("all"));
        std::fs::create_dir_all(&before).unwrap();
        std::fs::create_dir_all(&all).unwrap();
        let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
        let mut numbers = std::collections::BTreeSet::new();
        for entry in std::fs::read_dir(&source).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            let number = name.split('_').next().unwrap().to_owned();
            assert!(
                numbers.insert(number.clone()),
                "two migrations share the number of {name}"
            );
            std::fs::copy(entry.path(), all.join(&name)).unwrap();
            if number != "0015" {
                std::fs::copy(entry.path(), before.join(&name)).unwrap();
            }
        }
        assert!(numbers.contains("0015"), "{numbers:?}");
        if !all.join("0014_entra_join.sql").exists() {
            for dir in [&before, &all] {
                std::fs::write(
                    dir.join("0014_entra_join.sql"),
                    "CREATE TABLE entra_probe (id int PRIMARY KEY);\n",
                )
                .unwrap();
            }
        }
        let db = testdb::empty().await;
        sqlx::migrate::Migrator::new(before.as_path())
            .await
            .unwrap()
            .run(&db)
            .await
            .expect("migrate up to 0014");
        // A device with two enrolments that claimed (1), one with an enrolment that never claimed
        // (2), one that claimed under a single enrolment (3), one that claimed under a manifest A,
        // enrolled under B and accepted C from B: the acceptance deleted the enrolment under A with
        // its claim time, so its only enrolment holds no claim time but the acceptance signature of
        // the device (4; C is `hash_b` here), and one whose enrolment under A holds a claim time
        // older than its enrolment time, beside a newer enrolment under B with another invitation
        // (5).
        let (hash_a, hash_b) = (
            format!("sha256:{}", "a1".repeat(32)),
            format!("sha256:{}", "b2".repeat(32)),
        );
        let (invitation_a, invitation_b) = (
            format!("sha256:{}", "c3".repeat(32)),
            format!("sha256:{}", "d4".repeat(32)),
        );
        for invitation in [&invitation_a, &invitation_b] {
            sqlx::query(
                "INSERT INTO invitations (hash, note, expires_at) \
                 VALUES ($1, 'Laptop, Example Person', now() + interval '1 day')",
            )
            .bind(invitation)
            .execute(&db)
            .await
            .unwrap();
        }
        for (pseudonym, manifest, claimed, enrolled, invitation, accepted) in [
            (id(1), &hash_a, Some("5 hours"), "9 hours", None, false),
            (id(1), &hash_b, Some("2 hours"), "6 hours", None, false),
            (id(2), &hash_a, None, "9 hours", None, false),
            (id(3), &hash_b, Some("30 minutes"), "9 hours", None, false),
            (id(4), &hash_b, None, "6 hours", None, true),
            (
                id(5),
                &hash_a,
                Some("8 hours"),
                "1 hour",
                Some(&invitation_a),
                false,
            ),
            (id(5), &hash_b, None, "5 hours", Some(&invitation_b), false),
        ] {
            sqlx::query(
                "INSERT INTO devices (pseudonym, manifest_hash, owner_key, owner_signature, salt, \
                                      state, enrolled_at, last_claim_at, last_result, invitation, \
                                      accept_device_signature) \
                 VALUES ($1, $2, '{}', '', '00', 'approved', now() - $4::interval, \
                         now() - $3::interval, CASE WHEN $3::text IS NULL THEN NULL ELSE 'accepted' END, \
                         $5, CASE WHEN $6 THEN 'signature' END)",
            )
            .bind(&pseudonym)
            .bind(manifest)
            .bind(claimed)
            .bind(enrolled)
            .bind(invitation)
            .bind(accepted)
            .execute(&db)
            .await
            .unwrap();
        }
        sqlx::migrate::Migrator::new(all.as_path())
            .await
            .unwrap()
            .run(&db)
            .await
            .expect("migrate 0015 after an applied 0014");
        let _ = std::fs::remove_dir_all(&scratch);
        let column: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM information_schema.columns \
             WHERE table_name = 'devices' AND column_name = 'inactive_reported_at'",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(column, 0);
        // The migration writes one row for each device, from the newest of the times its enrolments
        // hold (the later of the claim time and the enrolment time), with no threshold and no mark.
        // A device is heard when one of its enrolments has a claim time or an acceptance signature.
        let rows: Vec<(String, bool, bool, bool, String, Option<String>)> = sqlx::query_as(
            "SELECT pseudonym, inactive_reported_at IS NULL AND state_seq = 0, threshold IS NULL, \
                    first_claim_seen, threshold_manifest, invitation \
             FROM device_activity ORDER BY pseudonym",
        )
        .fetch_all(&db)
        .await
        .unwrap();
        assert_eq!(
            rows,
            [
                (id(1), true, true, true, hash_b.clone(), None),
                (id(2), true, true, false, hash_a.clone(), None),
                (id(3), true, true, true, hash_b.clone(), None),
                (id(4), true, true, true, hash_b.clone(), None),
                (
                    id(5),
                    true,
                    true,
                    true,
                    hash_a.clone(),
                    Some(invitation_a.clone())
                ),
            ]
        );
        let time_of = |hash: String| {
            let db = db.clone();
            async move {
                sqlx::query_scalar::<_, String>(
                    "SELECT string_agg(a.pseudonym, ',' ORDER BY a.pseudonym) FROM device_activity a \
                     JOIN devices d ON d.pseudonym = a.pseudonym AND d.manifest_hash = $1 \
                      AND GREATEST(d.last_claim_at, d.enrolled_at) = a.last_claim_at",
                )
                .bind(hash)
                .fetch_one(&db)
                .await
                .unwrap()
            }
        };
        // Devices 1 and 3 hold the time of their claim under B, device 4 the enrolment time of its
        // only enrolment, device 2 the enrolment time under A, and device 5 the enrolment time
        // under A, because the claim time of that enrolment is older than the enrolment itself.
        assert_eq!(
            time_of(hash_b.clone()).await,
            [id(1), id(3), id(4)].join(",")
        );
        assert_eq!(time_of(hash_a.clone()).await, [id(2), id(5)].join(","));
        // A gateway with a threshold of three hours: the gateways of manifest A skip device 2, whose
        // enrolment is nine hours old and that never ran past it; the gateways of manifest B report
        // device 4, whose acceptance shows that it ran, and neither device 1 and 3, which claimed
        // two hours and 30 minutes ago, nor device 5, whose time is one hour old.
        let three = devices::Rule {
            inactive_after: Some(time::Duration::hours(3)),
        };
        assert_eq!(
            devices::set_missing_thresholds(&db, &hooks::Hooks::default(), three)
                .await
                .unwrap(),
            5
        );
        let sweep = |hash: String| {
            let db = db.clone();
            async move {
                super::report_inactive(&db, None, &hooks::Hooks::default(), &hash)
                    .await
                    .unwrap();
            }
        };
        sweep(hash_a.clone()).await;
        assert_eq!(activity(&db, &id(2)).await, (None, 0), "never heard");
        sweep(hash_b.clone()).await;
        assert_eq!(activity(&db, &id(4)).await.1, 1, "silent for six hours");
        for n in [1, 2, 3, 5] {
            assert_eq!(activity(&db, &id(n)).await, (None, 0), "device {n}");
        }
        // The first claim of device 2 ends that: nine silent hours later it is reported.
        hear(&db, &id(2), &hash_a).await;
        assert_eq!(activity(&db, &id(2)).await, (None, 0), "heard just now");
        set_activity(&db, &id(2), "4 hours", Some(3 * 3600)).await;
        sweep(hash_a.clone()).await;
        assert_eq!(
            activity(&db, &id(2)).await.1,
            1,
            "heard once, silent for four hours"
        );
    }

    /// `devices approve` and `devices revoke` send one `device_state` event for a change and none for
    /// an action that changes nothing. The child process reads `GATEWAY_SIEM_FILE` as the CLI does.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn device_commands_send_one_event_per_real_change() {
        const CHILD: &str = "OPEN_PACT_TEST_DEVICE_EVENTS_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let sink = std::env::temp_dir().join(format!(
                "open-pact-device-events-{:032x}.ndjson",
                rand::random::<u128>()
            ));
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--ignored",
                    "--exact",
                    "tests::device_commands_send_one_event_per_real_change",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .env("GATEWAY_SIEM_FILE", &sink)
                .output()
                .unwrap();
            let _ = std::fs::remove_file(&sink);
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let sink = std::path::PathBuf::from(std::env::var_os("GATEWAY_SIEM_FILE").unwrap());
        let events = || -> Vec<Value> {
            std::fs::read_to_string(&sink)
                .unwrap_or_default()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        };
        let db = testdb::fresh().await;
        let manifest = format!("sha256:{}", "ab".repeat(32));
        let device = format!("pseudonym:{}", "01".repeat(32));
        testdb::enrolled_device(&db, &device, &manifest).await;
        let invitation = format!("sha256:{}", "cd".repeat(32));
        sqlx::query("INSERT INTO invitations (hash, note, expires_at) VALUES ($1, 'Laptop, Example Person', now() + interval '1 day')")
            .bind(&invitation)
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("UPDATE devices SET state = 'pending', invitation = $1 WHERE pseudonym = $2")
            .bind(&invitation)
            .bind(&device)
            .execute(&db)
            .await
            .unwrap();
        let approve = || DevicesCommand::Approve {
            prefix: "01010101".into(),
        };
        let revoke = || DevicesCommand::Revoke {
            pseudonym: device.clone(),
        };

        admin_devices(&db, approve()).await.unwrap();
        let sent = events();
        assert_eq!(sent.len(), 1, "{sent:?}");
        let body = &sent[0]["open_pact"];
        assert_eq!(body["event"], "device_state");
        assert_eq!(body["state"], "approved");
        assert_eq!(body["device_pseudonym"], device);
        assert_eq!(body["device_note"], "Laptop, Example Person");
        let approved_index = log_index_of(&db, "device_approved").await;
        assert_eq!(body["log_index"], approved_index);

        // The command refuses a device that is no longer pending. The change itself is a no-op.
        assert!(admin_devices(&db, approve()).await.is_err());
        let again = devices::apply(&db, &device, Action::Approve).await.unwrap();
        assert!(again.change.is_none());
        assert_eq!(events().len(), 1);

        admin_devices(&db, revoke()).await.unwrap();
        let sent = events();
        assert_eq!(sent.len(), 2, "{sent:?}");
        assert_eq!(sent[1]["open_pact"]["state"], "revoked");
        // Revocation is logged after approval, so its event orders after the approval's.
        let revoked_index = log_index_of(&db, "device_revoked").await;
        assert_eq!(sent[1]["open_pact"]["log_index"], revoked_index);
        assert!(
            revoked_index > approved_index,
            "{revoked_index} <= {approved_index}"
        );

        admin_devices(&db, revoke()).await.unwrap();
        assert_eq!(events().len(), 2);
    }

    /// R4-L2: `invite --ttl` is checked where the command line is read, before any database or
    /// key is touched, and bad input is an error message, never a panic.
    #[test]
    fn invite_refuses_a_bad_ttl_on_the_command_line() {
        let invite = |ttl: &str| {
            Cli::try_parse_from([
                "open-pact-gateway",
                "invite",
                &format!("--ttl={ttl}"),
                "--url=https://pact.example.com",
            ])
        };
        assert!(invite("7d").is_ok());
        for bad in ["", "é", "9223372036854775807d", "-5h", "FICTIONAL"] {
            let Err(err) = invite(bad) else {
                panic!("{bad:?} accepted");
            };
            assert!(err.to_string().contains("TTL"), "{bad:?}: {err}");
        }
    }

    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
    async fn reloaded_manifest_requires_an_old_device_to_accept() {
        let db = testdb::fresh().await;
        let kek = SealingKey::new(&TEST_KEK);
        let keys = Keys::load_or_create(&db, &kek).await.unwrap();
        let old = manifest_a();
        let enforced = Arc::new(manifests::enforced(&old, &keys, None).unwrap());
        let current = Arc::new(RwLock::new(enforced.clone()));
        let read_db = testdb::read_pool(&db, 2);
        let app = App {
            owners: owners_for(&current, &db, &read_db, vec![], None),
            wait: Duration::from_secs(3),
            db: db.clone(),
            read_db,
            enforced,
            current,
            keys: Arc::new(keys),
            auto_approve: entra::AutoApprove::Off,
            limiter: Arc::new(Limiter::new(100, Duration::from_secs(60), 100)),
            nonce_limiter: Arc::new(Limiter::new(100, Duration::from_secs(60), 100)),
            max_nonces: 10000,
            kek: Arc::new(kek),
            observe: None,
            entra: None,
            inactive_after: None,
        };
        let router = router(app.clone());
        let (key, _) = enrolled_claim(&router, &db, &old).await;
        manifests::set_for_test(&db, &app.keys, DEMO).await;
        reload_manifest(&app).await.unwrap();
        let response = router
            .clone()
            .oneshot(Request::get("/v1/manifest").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let document: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(document["toml"], DEMO);
        let claim = fresh_claim(&router, &key, &Manifest::parse(old.as_bytes()).unwrap()).await;
        let (_, body) = send_claim(&router, &key, &claim, None).await;
        assert!(
            body.to_string().contains("open-pact-client accept"),
            "{body}"
        );
        let status = status(&db, &app.kek, &app.manifest, entra::AutoApprove::Off, None)
            .await
            .unwrap();
        assert_eq!(status.manifest_source, "database");
        assert_eq!(status.manifest_version, Some(1));
        assert_eq!(
            status.manifest_hash,
            Manifest::parse(DEMO.as_bytes()).unwrap().hash().as_str()
        );
    }

    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn closed_log_routes_and_operator_entries() {
        let (app, db) = test_app_with(DEMO, 100, 100).await;
        let mut conn = db.acquire().await.unwrap();
        let first = translog::append(
            &mut conn,
            EntryKind::ManifestPublished,
            json!({"manifest":"fictional"}),
        )
        .await
        .unwrap();
        let second = translog::append(
            &mut conn,
            EntryKind::DeviceEnrolled,
            json!({"commitment":"fictional"}),
        )
        .await
        .unwrap();
        drop(conn);
        for (path, expected) in [
            ("/v1/log/entries", StatusCode::NOT_FOUND),
            ("/v1/log/proof/inclusion?index=0", StatusCode::NOT_FOUND),
            ("/v1/log/key", StatusCode::OK),
            ("/v1/log/checkpoint", StatusCode::OK),
            ("/v1/log/proof/consistency?from=1", StatusCode::OK),
        ] {
            let response = app
                .clone()
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), expected, "{path}");
        }
        let cli = Cli::try_parse_from([
            "open-pact-gateway",
            "log",
            "entries",
            "--from",
            "1",
            "--limit",
            "1",
        ])
        .unwrap();
        let Some(Command::Log {
            command: LogCommand::Entries { from, limit },
        }) = cli.command
        else {
            panic!("log entries command")
        };
        let mut output = Vec::new();
        log_entries(&db, from, limit, &mut output).await.unwrap();
        assert_eq!(
            String::from_utf8(output).unwrap(),
            format!("{}\n", serde_json::to_string(&second).unwrap())
        );
        let mut output = Vec::new();
        log_entries(&db, 0, 256, &mut output).await.unwrap();
        assert_eq!(
            String::from_utf8(output).unwrap(),
            format!(
                "{}\n{}\n",
                serde_json::to_string(&first).unwrap(),
                serde_json::to_string(&second).unwrap()
            )
        );
        assert!(
            log_entries(&db, u64::MAX, 1, &mut Vec::new())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn public_summary_page_does_not_show_counts() {
        let (app, _) = test_app_with(DEMO, 100, 100).await;
        let response = app
            .oneshot(Request::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let page = String::from_utf8(
            axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        for label in [
            "devices approved",
            "stored claims allowed",
            "stored claims denied",
        ] {
            assert!(!page.contains(label), "public page contains {label}");
        }
        assert!(page.contains("Transparency log checkpoint"));
    }

    async fn test_app(enrol_limit: u32, nonce_limit: u32) -> Router {
        test_app_with(DEMO, enrol_limit, nonce_limit).await.0
    }

    async fn test_app_with(toml: &str, enrol_limit: u32, nonce_limit: u32) -> (Router, PgPool) {
        test_app_with_pool_limit(toml, enrol_limit, nonce_limit, 10).await
    }

    async fn test_app_with_pool_limit(
        toml: &str,
        enrol_limit: u32,
        nonce_limit: u32,
        max_connections: u32,
    ) -> (Router, PgPool) {
        test_app_configured(
            toml,
            enrol_limit,
            nonce_limit,
            max_connections,
            entra::AutoApprove::Off,
            None,
        )
        .await
    }

    async fn test_app_configured(
        toml: &str,
        enrol_limit: u32,
        nonce_limit: u32,
        max_connections: u32,
        auto_approve: entra::AutoApprove,
        siem: Option<siem::Exporter>,
    ) -> (Router, PgPool) {
        test_app_observed(
            toml,
            enrol_limit,
            nonce_limit,
            max_connections,
            auto_approve,
            siem,
            None,
        )
        .await
    }

    async fn test_app_observed(
        toml: &str,
        enrol_limit: u32,
        nonce_limit: u32,
        max_connections: u32,
        auto_approve: entra::AutoApprove,
        siem: Option<siem::Exporter>,
        observe: Option<Arc<metrics::Observation>>,
    ) -> (Router, PgPool) {
        test_app_entra(
            toml,
            enrol_limit,
            nonce_limit,
            max_connections,
            auto_approve,
            siem,
            observe,
            None,
        )
        .await
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "a test app is these settings; each test sets only the ones it needs"
    )]
    pub(crate) async fn test_app_entra(
        toml: &str,
        enrol_limit: u32,
        nonce_limit: u32,
        max_connections: u32,
        auto_approve: entra::AutoApprove,
        siem: Option<siem::Exporter>,
        observe: Option<Arc<metrics::Observation>>,
        entra: Option<Arc<entra::Entra>>,
    ) -> (Router, PgPool) {
        let (app, db, _) = test_app_hooked(
            toml,
            enrol_limit,
            nonce_limit,
            max_connections,
            auto_approve,
            siem,
            observe,
            entra,
        )
        .await;
        (app, db)
    }

    /// `test_app_entra` with the pause points of the app, for a test that stops a request.
    #[allow(
        clippy::too_many_arguments,
        reason = "a test app is these settings; each test sets only the ones it needs"
    )]
    async fn test_app_hooked(
        toml: &str,
        enrol_limit: u32,
        nonce_limit: u32,
        max_connections: u32,
        auto_approve: entra::AutoApprove,
        siem: Option<siem::Exporter>,
        observe: Option<Arc<metrics::Observation>>,
        entra: Option<Arc<entra::Entra>>,
    ) -> (Router, PgPool, Arc<hooks::Hooks>) {
        let db = testdb::fresh_with_max_connections(max_connections).await;
        let kek = SealingKey::new(&TEST_KEK);
        let keys = Keys::load_or_create(&db, &kek).await.unwrap();
        let manifest = Manifest::parse(toml.as_bytes()).unwrap();
        let log_key = LogKey::new("log.example.org/test", &PublicKey::from(&keys.log));
        // A manifest that lists the demo witness gets a healthy fake one for the whole test.
        let mut urls = vec![];
        if manifest
            .body()
            .log
            .as_ref()
            .is_some_and(|p| p.witnesses.iter().any(|w| w.name == testwitness::DEMO_NAME))
        {
            let witness = testwitness::FakeWitness::demo(&log_key).await;
            urls.push(witness.url.clone());
            std::mem::forget(witness);
        }
        let log = Log::new(
            keys.log.clone(),
            log_key,
            Witnesses::new(manifest.body().log.as_ref()),
        );
        let minute = Duration::from_secs(60);
        let enforced = Arc::new(Enforced {
            siem,
            company: Endorsement::sign(&keys.manifest, manifest.hash()),
            manifest: Arc::new(manifest),
            toml: toml.into(),
            log: Arc::new(log),
            version: None,
            revision: 0,
        });
        let current = Arc::new(RwLock::new(enforced.clone()));
        let read_db = testdb::read_pool(&db, max_connections.min(2));
        let owners = owners_for(&current, &db, &read_db, urls, observe.clone());
        let hooks = owners.hooks();
        let app = router(App {
            owners,
            wait: Duration::from_secs(3),
            enforced,
            current,
            db: db.clone(),
            read_db,
            keys: Arc::new(keys),
            auto_approve,
            limiter: Arc::new(Limiter::new(enrol_limit, minute, 100)),
            nonce_limiter: Arc::new(Limiter::new(nonce_limit, minute, 100)),
            max_nonces: 10_000,
            kek: Arc::new(kek),
            observe,
            entra,
            inactive_after: None,
        });
        (app, db, hooks)
    }

    async fn observed_app(nonce_limit: u32) -> (Router, PgPool, Arc<metrics::Metrics>) {
        let metrics = Arc::new(metrics::Metrics::new());
        let observation = metrics::Observation::new(Some(metrics.clone()), None);
        let (app, db) = test_app_observed(
            DEMO,
            10,
            nonce_limit,
            10,
            entra::AutoApprove::Off,
            None,
            observation,
        )
        .await;
        (app, db, metrics)
    }

    fn class(status: StatusCode) -> String {
        format!("{}xx", status.as_u16() / 100)
    }

    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
    async fn a_claim_and_a_reused_nonce_are_counted_by_status_class_and_stage() {
        let (app, db, metrics) = observed_app(100).await;
        let (key, claim) = enrolled_claim(&app, &db, DEMO).await;
        let (first, body) = send_claim(&app, &key, &claim, None).await;
        assert_eq!(first, StatusCode::OK, "{body}");
        let (second, _) = send_claim(&app, &key, &claim, None).await;
        assert_eq!(second, StatusCode::FORBIDDEN);
        let text = metrics.scrape(&db, &db);
        let count = |route: &str, status: &str| {
            format!(
                "openpact_http_request_duration_seconds_count{{route=\"{route}\",method=\"POST\",status=\"{status}\"}}"
            )
        };
        assert!(
            text.contains(&format!("{} 1", count("/v1/claim", &class(first)))),
            "{text}"
        );
        assert!(
            text.contains(&format!("{} 1", count("/v1/claim", &class(second)))),
            "{text}"
        );
        assert!(
            text.contains(&format!("{} 1", count("/v1/nonce", "2xx"))),
            "{text}"
        );
        for stage in [
            "verify",
            "nonce",
            "begin",
            "lock",
            "evaluate",
            "commit",
            "siem",
            "checkpoint",
        ] {
            assert!(
                text.contains(&format!(
                    "openpact_claim_stage_seconds_count{{stage=\"{stage}\"}}"
                )),
                "stage {stage} missing: {text}"
            );
        }
        // The demo manifest asks for a witness quorum and no witness is configured.
        assert!(
            text.contains(
                "openpact_checkpoint_served_total{caller=\"claim\",result=\"not_yet\"} 1"
            ),
            "{text}"
        );
        assert!(
            text.contains("openpact_nonce_issue_total{result=\"issued\"} 1"),
            "{text}"
        );
        assert!(
            text.contains("openpact_nonce_lock_wait_seconds_count 1"),
            "{text}"
        );
        assert!(
            text.contains("openpact_db_acquire_seconds_count{site=\"nonce_tx\"} 1"),
            "{text}"
        );
        assert!(
            text.contains("openpact_db_acquire_seconds_count{site=\"claim_tx\"} 1"),
            "{text}"
        );
        assert!(text.contains("openpact_db_pool_max 10"), "{text}");
        assert!(text.contains("openpact_log_size "), "{text}");
        assert!(!text.contains("aborted_total{"), "{text}");
    }

    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
    async fn a_nonce_request_over_the_limit_is_counted_as_rate_limited() {
        let (app, db, metrics) = observed_app(1).await;
        assert_eq!(
            post_json(&app, "/v1/nonce", &Value::Null).await.0,
            StatusCode::OK
        );
        assert_eq!(
            post_json(&app, "/v1/nonce", &Value::Null).await.0,
            StatusCode::TOO_MANY_REQUESTS
        );
        let text = metrics.scrape(&db, &db);
        assert!(
            text.contains("openpact_nonce_issue_total{result=\"issued\"} 1"),
            "{text}"
        );
        assert!(
            text.contains("openpact_nonce_issue_total{result=\"rate_limited\"} 1"),
            "{text}"
        );
        assert!(
            text.contains("route=\"/v1/nonce\",method=\"POST\",status=\"4xx\"} 1"),
            "{text}"
        );
    }

    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
    async fn the_public_router_has_no_metrics_path_and_without_observation_it_records_nothing() {
        let (observed, _db, _metrics) = observed_app(100).await;
        let (plain, _db) = test_app_with(DEMO, 10, 100).await;
        for app in [&observed, &plain] {
            let request = Request::get("/metrics").body(Body::empty()).unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
        }
        assert_eq!(
            post_json(&plain, "/v1/nonce", &Value::Null).await.0,
            StatusCode::OK
        );
    }

    pub(crate) async fn post_json(app: &Router, path: &str, body: &Value) -> (StatusCode, Value) {
        let mut req = Request::post(path)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([192, 0, 2, 7], 40000))));
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    /// An approved device under `toml` and a compliant claim from it with a fresh nonce.
    async fn enrolled_claim(app: &Router, db: &PgPool, toml: &str) -> (SigningKey, Claim) {
        let manifest = Manifest::parse(toml.as_bytes()).unwrap();
        let key = open_pact_core::dev_key::generate();
        let device = Pseudonym::of(&PublicKey::from(&key));
        testdb::enrolled_device(db, device.as_str(), manifest.hash().as_str()).await;
        let claim = fresh_claim(app, &key, &manifest).await;
        (key, claim)
    }

    /// A compliant claim under the demo manifest from `key`, made for `manifest`, with a fresh nonce.
    async fn fresh_claim(app: &Router, key: &SigningKey, manifest: &Manifest) -> Claim {
        let device_key = PublicKey::from(key);
        let device = Pseudonym::of(&device_key);
        let (_, nonce) = post_json(app, "/v1/nonce", &Value::Null).await;
        Claim {
            manifest: manifest.hash().clone(),
            device,
            device_key,
            nonce: nonce["nonce"].as_str().unwrap().into(),
            time: OffsetDateTime::from_unix_timestamp(OffsetDateTime::now_utc().unix_timestamp())
                .unwrap(),
            client: "open-pact-client 0.0.1".into(),
            os: open_pact_core::Os::Linux,
            trust_level: open_pact_core::TrustLevel::L0,
            virtualized: Some(open_pact_core::Virtualized::No),
            results: [
                ("disk_encryption", "full"),
                ("firewall", "on"),
                ("screen_lock", "le_5min"),
                ("os_supported", "yes"),
                ("antimalware_active", "yes"),
                ("preboot_auth", "user_secret"),
                ("os_auto_updates", "on"),
                ("antimalware_realtime", "on"),
                ("process_audit", "n/a"),
                ("remote_wipe", "n/a"),
                ("powershell_logging", "n/a"),
                ("log_cleared", "n/a"),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.into()))
            .chain([
                ("os_patch_age_days".into(), 14.into()),
                ("antimalware_signature_age_days".into(), 0.into()),
                ("password_min_length".into(), 12.into()),
            ])
            .collect(),
            csr_sha256: None,
            log_checkpoint: None,
        }
    }

    async fn auth_request(app: &Router, key: &SigningKey, purpose: DeviceAuthPurpose) -> Value {
        let (_, nonce) = post_json(app, "/v1/nonce", &Value::Null).await;
        let nonce = nonce["nonce"].as_str().unwrap().to_string();
        let device_key = PublicKey::from(key);
        let pseudonym = Pseudonym::of(&device_key);
        let statement = open_pact_core::device_auth_statement(purpose, &pseudonym, &nonce);
        serde_json::to_value(MyEntriesRequest {
            pseudonym,
            nonce,
            device_key,
            signature: open_pact_core::Signature::sign(key, &statement),
        })
        .unwrap()
    }

    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn concurrent_log_mine_requests_do_not_exhaust_the_pool() {
        let (app, db) = test_app_with_pool_limit(DEMO, 100, 100, 1).await;
        let manifest = Manifest::parse(DEMO.as_bytes()).unwrap();
        let mut tx = db.begin().await.unwrap();
        translog::append(
            &mut tx,
            EntryKind::ManifestPublished,
            json!({"manifest": manifest.hash().as_str()}),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();

        let mut devices = Vec::new();
        for _ in 0..20 {
            let key = open_pact_core::dev_key::generate();
            let pseudonym = Pseudonym::of(&PublicKey::from(&key));
            testdb::enrolled_device(&db, pseudonym.as_str(), manifest.hash().as_str()).await;
            devices.push((key, pseudonym));
        }
        let mut tx = db.begin().await.unwrap();
        for (_, pseudonym) in &devices {
            let commitment = devices::commitment("00", pseudonym.as_str()).unwrap();
            for kind in [EntryKind::DeviceEnrolled, EntryKind::DeviceApproved] {
                translog::append(&mut tx, kind, json!({"commitment": commitment}))
                    .await
                    .unwrap();
            }
        }
        tx.commit().await.unwrap();

        let mut requests = Vec::new();
        for (key, _) in devices {
            requests.push(auth_request(&app, &key, DeviceAuthPurpose::LogMine).await);
        }

        let mut tasks = tokio::task::JoinSet::new();
        for request in requests {
            let app = app.clone();
            tasks.spawn(async move { post_json(&app, "/v1/log/mine", &request).await });
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(!tasks.is_empty(), "log requests must still be in flight");
        let nonce = tokio::time::timeout(
            Duration::from_secs(5),
            post_json(&app, "/v1/nonce", &Value::Null),
        )
        .await
        .expect("nonce endpoint must remain available during log requests");
        assert_eq!(nonce.0, StatusCode::OK);

        tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(result) = tasks.join_next().await {
                let (status, body) = result.unwrap();
                assert_eq!(status, StatusCode::OK, "{body}");
            }
        })
        .await
        .expect("all log requests must complete promptly");
    }

    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn own_log_is_isolated_and_status_is_private() {
        let (app, db) = test_app_with(DEMO, 100, 100).await;
        let (first, first_claim) = enrolled_claim(&app, &db, DEMO).await;
        let (second, second_claim) = enrolled_claim(&app, &db, DEMO).await;
        sqlx::query("DELETE FROM devices")
            .execute(&db)
            .await
            .unwrap();
        let mut tx = db.begin().await.unwrap();
        translog::append(
            &mut tx,
            EntryKind::ManifestPublished,
            json!({"manifest": first_claim.manifest.as_str()}),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let keys = Keys::load_or_create(&db, &SealingKey::new(&TEST_KEK))
            .await
            .unwrap();
        let mut private_values = Vec::new();
        for key in [&first, &second] {
            let owner = open_pact_core::dev_key::generate();
            let note = "private owner at example.org";
            let (code, _) = invitations::create(&db, time::Duration::hours(1), note, None)
                .await
                .unwrap();
            private_values.extend([
                note.to_string(),
                code.hash().to_string(),
                String::from(code.clone()),
            ]);
            let signed = open_pact_core::SignedManifest {
                toml: DEMO.into(),
                company: Endorsement::sign(&keys.manifest, &first_claim.manifest),
                owner: Endorsement::sign(&owner, &first_claim.manifest),
            };
            let request = EnrolRequest::sign(signed, code, &owner, key).unwrap();
            let (status, body) =
                post_json(&app, "/v1/enroll", &serde_json::to_value(request).unwrap()).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            devices::apply(
                &db,
                Pseudonym::of(&PublicKey::from(key)).as_str(),
                devices::Action::Approve,
            )
            .await
            .unwrap();
        }
        for (key, own, other) in [
            (&first, &first_claim, &second_claim),
            (&second, &second_claim, &first_claim),
        ] {
            let request = auth_request(&app, key, DeviceAuthPurpose::LogMine).await;
            let (status, response) = post_json(&app, "/v1/log/mine", &request).await;
            assert_eq!(status, StatusCode::OK, "{response}");
            let mine: MyEntries = serde_json::from_value(response.clone()).unwrap();
            let cp = LogKey::new("log.example.org/test", &PublicKey::from(&keys.log))
                .verify(&Note::parse(&mine.checkpoint).unwrap())
                .unwrap();
            let salt: String = sqlx::query_scalar("SELECT salt FROM devices WHERE pseudonym = $1")
                .bind(own.device.as_str())
                .fetch_one(&db)
                .await
                .unwrap();
            let other_salt: String =
                sqlx::query_scalar("SELECT salt FROM devices WHERE pseudonym = $1")
                    .bind(other.device.as_str())
                    .fetch_one(&db)
                    .await
                    .unwrap();
            let own = devices::commitment(&salt, own.device.as_str()).unwrap();
            let other = devices::commitment(&other_salt, other.device.as_str()).unwrap();
            assert_eq!(mine.device.len(), 2);
            assert!(!response.to_string().contains(&other));
            assert!(!response.to_string().contains("invitation"));
            for value in &private_values {
                assert!(!response.to_string().contains(value));
            }
            for item in &mine.device {
                assert_eq!(item.entry.data["commitment"], own);
            }
            for item in std::iter::once(&mine.manifest).chain(&mine.device) {
                open_pact_core::verify_inclusion(
                    &item.entry.leaf_hash(),
                    item.entry.index,
                    cp.size,
                    &item.proof,
                    &cp.root,
                )
                .unwrap();
            }
            assert_eq!(
                post_json(&app, "/v1/log/mine", &request).await.0,
                StatusCode::FORBIDDEN
            );
        }
        let mut denial = None;
        for state in ["pending", "approved", "revoked"] {
            sqlx::query("UPDATE devices SET state = $1 WHERE pseudonym = $2")
                .bind(state)
                .bind(first_claim.device.as_str())
                .execute(&db)
                .await
                .unwrap();
            let request = auth_request(&app, &first, DeviceAuthPurpose::DeviceStatus).await;
            let (status, body) = post_json(&app, "/v1/device/status", &request).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(body, json!({"state": state}));
            if state != "approved" {
                let request = auth_request(&app, &first, DeviceAuthPurpose::LogMine).await;
                let (status, body) = post_json(&app, "/v1/log/mine", &request).await;
                assert_eq!(status, StatusCode::FORBIDDEN);
                if let Some(previous) = &denial {
                    assert_eq!(&body, previous);
                }
                denial = Some(body);
            }
        }
        let unknown = open_pact_core::dev_key::generate();
        for path in ["/v1/log/mine", "/v1/device/status"] {
            let purpose = if path == "/v1/log/mine" {
                DeviceAuthPurpose::LogMine
            } else {
                DeviceAuthPurpose::DeviceStatus
            };
            let request = auth_request(&app, &unknown, purpose).await;
            let (status, body) = post_json(&app, path, &request).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert_eq!(Some(body), denial);
        }
        for (path, wrong_purpose) in [
            ("/v1/log/mine", DeviceAuthPurpose::DeviceStatus),
            ("/v1/device/status", DeviceAuthPurpose::LogMine),
            ("/v1/manifest/history", DeviceAuthPurpose::LogMine),
        ] {
            let request = auth_request(&app, &second, wrong_purpose).await;
            assert_eq!(
                post_json(&app, path, &request).await.0,
                StatusCode::FORBIDDEN
            );
            let mut request = auth_request(&app, &second, wrong_purpose).await;
            request["signature"] = open_pact_core::sign_claim(&second_claim, &second)
                .unwrap()
                .into();
            assert_eq!(
                post_json(&app, path, &request).await.0,
                StatusCode::FORBIDDEN
            );
        }
    }

    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn manifest_history_serves_an_approved_device_without_the_note() {
        let (app, db) = test_app_with(DEMO, 100, 100).await;
        let (key, _) = enrolled_claim(&app, &db, DEMO).await;
        let keys = Keys::load_or_create(&db, &SealingKey::new(&TEST_KEK))
            .await
            .unwrap();
        let newer = format!("{DEMO}\n# FICTIONAL revision\n");
        manifests::set_for_test(&db, &keys, &newer).await;
        sqlx::query("UPDATE manifest_versions SET note = 'fictional admin note' WHERE active")
            .execute(&db)
            .await
            .unwrap();
        let request = auth_request(&app, &key, DeviceAuthPurpose::ManifestHistory).await;
        let (status, body) = post_json(&app, "/v1/manifest/history", &request).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(!body.to_string().contains("fictional admin note"), "{body}");
        assert!(
            body["versions"]
                .as_array()
                .unwrap()
                .iter()
                .all(|version| version.get("note").is_none())
        );
        let history: ManifestHistory = serde_json::from_value(body).unwrap();
        let newer_hash = Manifest::parse(newer.as_bytes()).unwrap().hash().clone();
        assert_eq!(history.versions[0].manifest_hash, newer_hash);
        // The database flag moved to the new version. This instance never reloaded, so it still
        // enforces the manifest it started with, and the answer says so in its own field.
        assert!(history.versions[0].active);
        assert_eq!(
            history.enforced,
            *Manifest::parse(DEMO.as_bytes()).unwrap().hash()
        );
        assert_ne!(history.enforced, newer_hash);
        assert!(
            history
                .versions
                .windows(2)
                .all(|pair| pair[0].version > pair[1].version)
        );
        assert!(
            history
                .published
                .iter()
                .any(|item| item.entry.data["manifest"] == newer_hash.as_str())
        );
        assert!(
            history
                .device
                .iter()
                .all(|item| item.entry.kind != EntryKind::ManifestPublished)
        );
        let cp = LogKey::new("log.example.org/test", &PublicKey::from(&keys.log))
            .verify(&Note::parse(&history.checkpoint).unwrap())
            .unwrap();
        for item in history.published.iter().chain(&history.device) {
            open_pact_core::verify_inclusion(
                &item.entry.leaf_hash(),
                item.entry.index,
                cp.size,
                &item.proof,
                &cp.root,
            )
            .unwrap();
        }
    }

    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
    async fn manifest_history_names_the_manifest_this_instance_enforces_until_it_reloads() {
        let db = testdb::fresh().await;
        let kek = SealingKey::new(&TEST_KEK);
        let keys = Keys::load_or_create(&db, &kek).await.unwrap();
        // Two manifests that need no witness, so the answer waits for none.
        let open = |toml: &str| {
            let witnesses = toml
                .lines()
                .filter(|line| line.starts_with("witness"))
                .collect::<Vec<_>>();
            assert_eq!(
                witnesses.len(),
                2,
                "the demo lists one witness and a quorum"
            );
            let mut open = toml.to_owned();
            for line in witnesses {
                open = open.replace(line, "");
            }
            open.replace(
                "[log]",
                "[log]\nallow_split_views = true\nwitnesses = []\nwitness_quorum = 0",
            )
        };
        let (old, new) = (open(&manifest_a()), open(DEMO));
        let enforced = Arc::new(manifests::enforced(&old, &keys, None).unwrap());
        let current = Arc::new(RwLock::new(enforced.clone()));
        let read_db = testdb::read_pool(&db, 2);
        let app = App {
            owners: owners_for(&current, &db, &read_db, vec![], None),
            wait: Duration::from_secs(3),
            db: db.clone(),
            read_db,
            enforced,
            current,
            keys: Arc::new(keys),
            auto_approve: entra::AutoApprove::Off,
            limiter: Arc::new(Limiter::new(100, Duration::from_secs(60), 100)),
            nonce_limiter: Arc::new(Limiter::new(100, Duration::from_secs(60), 100)),
            max_nonces: 10000,
            kek: Arc::new(kek),
            observe: None,
            entra: None,
            inactive_after: None,
        };
        let router = router(app.clone());
        let (key, _) = enrolled_claim(&router, &db, &old).await;
        manifests::set_for_test(&db, &app.keys, &new).await;
        let old_hash = Manifest::parse(old.as_bytes()).unwrap().hash().clone();
        let new_hash = Manifest::parse(new.as_bytes()).unwrap().hash().clone();
        for (reloaded, expected) in [(false, &old_hash), (true, &new_hash)] {
            if reloaded {
                reload_manifest(&app).await.unwrap();
            }
            let request = auth_request(&router, &key, DeviceAuthPurpose::ManifestHistory).await;
            let (status, body) = post_json(&router, "/v1/manifest/history", &request).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let history: ManifestHistory = serde_json::from_value(body).unwrap();
            assert_eq!(&history.enforced, expected, "reloaded: {reloaded}");
            // The stored flag is on the new version in both answers.
            assert_eq!(history.versions[0].manifest_hash, new_hash);
            assert!(history.versions[0].active);
        }
    }

    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
    async fn manifest_history_names_the_version_of_the_row_it_loaded_when_rows_share_a_hash() {
        let db = testdb::fresh().await;
        let kek = SealingKey::new(&TEST_KEK);
        let keys = Keys::load_or_create(&db, &kek).await.unwrap();
        // A manifest that needs no witness, so the answer waits for none.
        let witnesses = DEMO
            .lines()
            .filter(|line| line.starts_with("witness"))
            .collect::<Vec<_>>();
        let mut text = DEMO.to_owned();
        for line in witnesses {
            text = text.replace(line, "");
        }
        let text = text.replace(
            "[log]",
            "[log]\nallow_split_views = true\nwitnesses = []\nwitness_quorum = 0",
        );
        let enforced = Arc::new(manifests::enforced(&text, &keys, None).unwrap());
        let current = Arc::new(RwLock::new(enforced.clone()));
        let read_db = testdb::read_pool(&db, 2);
        let app = App {
            owners: owners_for(&current, &db, &read_db, vec![], None),
            wait: Duration::from_secs(3),
            db: db.clone(),
            read_db,
            enforced,
            current,
            keys: Arc::new(keys),
            auto_approve: entra::AutoApprove::Off,
            limiter: Arc::new(Limiter::new(100, Duration::from_secs(60), 100)),
            nonce_limiter: Arc::new(Limiter::new(100, Duration::from_secs(60), 100)),
            max_nonces: 10000,
            kek: Arc::new(kek),
            observe: None,
            entra: None,
            inactive_after: None,
        };
        let router = router(app.clone());
        let (key, _) = enrolled_claim(&router, &db, &text).await;
        // The same manifest is saved as versions 1 and 2, then version 1 is active again.
        manifests::set_for_test(&db, &app.keys, &text).await;
        manifests::set_for_test(&db, &app.keys, &text).await;
        manifests::activate_for_test(&db, &app.keys, 1).await;
        reload_manifest(&app).await.unwrap();
        let request = auth_request(&router, &key, DeviceAuthPurpose::ManifestHistory).await;
        let (status, body) = post_json(&router, "/v1/manifest/history", &request).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let history: ManifestHistory = serde_json::from_value(body).unwrap();
        assert_eq!(
            history.versions[0].manifest_hash,
            history.versions[1].manifest_hash
        );
        assert_eq!(&history.enforced, &history.versions[0].manifest_hash);
        assert_eq!(history.enforced_version, Some(1));
    }

    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn manifest_history_refuses_a_pending_and_a_revoked_device() {
        let (app, db) = test_app_with(DEMO, 100, 100).await;
        let (key, _) = enrolled_claim(&app, &db, DEMO).await;
        let device = Pseudonym::of(&PublicKey::from(&key));
        for state in ["pending", "revoked"] {
            sqlx::query("UPDATE devices SET state = $1 WHERE pseudonym = $2")
                .bind(state)
                .bind(device.as_str())
                .execute(&db)
                .await
                .unwrap();
            let request = auth_request(&app, &key, DeviceAuthPurpose::ManifestHistory).await;
            let (status, body) = post_json(&app, "/v1/manifest/history", &request).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{state}");
            assert!(body.to_string().contains("device access denied"), "{body}");
        }
    }

    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn manifest_history_marks_more_after_the_limit() {
        let (app, db) = test_app_with(DEMO, 100, 100).await;
        let (key, _) = enrolled_claim(&app, &db, DEMO).await;
        // One published entry first, so the log has a checkpoint the witnesses cosign.
        let keys = Keys::load_or_create(&db, &SealingKey::new(&TEST_KEK))
            .await
            .unwrap();
        manifests::set_for_test(&db, &keys, &format!("{DEMO}\n# FICTIONAL revision\n")).await;
        let hash = Manifest::parse(DEMO.as_bytes()).unwrap().hash().to_string();
        sqlx::query(
            "INSERT INTO manifest_versions (toml, hash, note, active) \
             SELECT $1, $2, '', false FROM generate_series(1, $3)",
        )
        .bind(DEMO)
        .bind(&hash)
        .bind(open_pact_core::MANIFEST_HISTORY_LIMIT + 1)
        .execute(&db)
        .await
        .unwrap();
        let request = auth_request(&app, &key, DeviceAuthPurpose::ManifestHistory).await;
        let (status, body) = post_json(&app, "/v1/manifest/history", &request).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let history: ManifestHistory = serde_json::from_value(body).unwrap();
        assert_eq!(
            history.versions.len(),
            usize::try_from(open_pact_core::MANIFEST_HISTORY_LIMIT).unwrap()
        );
        assert!(history.more);
    }

    const PASSWORD_RULE: &str = r#"[[control]]
id = "password_min_length"
source = "company_policy"
check = "builtin:password_min_length@1"
output = { integer = { min = 0, max = 2147483647 }, values = ["none"] }
required = { macos = { min = 10 }, windows = { min = 10 }, linux = { min = 10 } }
grace = "1d"
"#;

    /// Manifest A: the demo before IT added the password rule, with claims kept for 6 months.
    fn manifest_a() -> String {
        let toml = DEMO
            .replace(PASSWORD_RULE, "")
            .replace(r#"claim_retention = "12mo""#, r#"claim_retention = "6mo""#);
        assert!(!toml.contains("password_min_length") && toml.contains(r#""6mo""#));
        toml
    }

    struct Owned {
        device: SigningKey,
        owner: SigningKey,
        pseudonym: Pseudonym,
    }

    /// An approved device enrolled under `toml` by a real owner key.
    async fn device_on(db: &PgPool, toml: &str) -> Owned {
        let (device, owner) = (
            open_pact_core::dev_key::generate(),
            open_pact_core::dev_key::generate(),
        );
        let pseudonym = Pseudonym::of(&PublicKey::from(&device));
        let hash = Manifest::parse(toml.as_bytes()).unwrap().hash().clone();
        sqlx::query(
            "INSERT INTO devices (pseudonym, manifest_hash, owner_key, owner_signature, salt, state) \
             VALUES ($1, $2, $3, $4, '00', 'approved')",
        )
        .bind(pseudonym.as_str())
        .bind(hash.as_str())
        .bind(serde_json::to_value(PublicKey::from(&owner)).unwrap())
        .bind(String::from(Endorsement::sign(&owner, &hash).signature))
        .execute(db)
        .await
        .unwrap();
        Owned {
            device,
            owner,
            pseudonym,
        }
    }

    /// A claim under manifest `toml` that reports only the controls `toml` lists.
    async fn claim_under(app: &Router, device: &SigningKey, toml: &str) -> Claim {
        let manifest = Manifest::parse(toml.as_bytes()).unwrap();
        let mut claim = fresh_claim(app, device, &manifest).await;
        claim
            .results
            .retain(|id, _| manifest.body().control(id).is_some());
        claim
    }

    async fn send_claim(
        app: &Router,
        device: &SigningKey,
        claim: &Claim,
        toml: Option<&str>,
    ) -> (StatusCode, Value) {
        let jws = open_pact_core::sign_claim(claim, device).unwrap();
        post_json(
            app,
            "/v1/claim",
            &json!({"jws": jws, "manifest_toml": toml}),
        )
        .await
    }

    async fn accept_request(app: &Router, owned: &Owned, previous: &str) -> AcceptRequest {
        let (_, nonce) = post_json(app, "/v1/nonce", &Value::Null).await;
        AcceptRequest::sign_with(
            Manifest::parse(previous.as_bytes()).unwrap().hash().clone(),
            Manifest::parse(DEMO.as_bytes()).unwrap().hash().clone(),
            nonce["nonce"].as_str().unwrap().into(),
            &owned.owner,
            &PublicKey::from(&owned.device),
            |s| Ok::<_, open_pact_core::Error>(open_pact_core::Signature::sign(&owned.device, s)),
        )
        .unwrap()
    }

    async fn post_accept(app: &Router, req: &AcceptRequest) -> (StatusCode, Value) {
        post_json(
            app,
            "/v1/device/accept",
            &serde_json::to_value(req).unwrap(),
        )
        .await
    }

    async fn bound_hash(db: &PgPool, device: &Pseudonym) -> (String, String) {
        sqlx::query_as("SELECT manifest_hash, state FROM devices WHERE pseudonym = $1")
            .bind(device.as_str())
            .fetch_one(db)
            .await
            .unwrap()
    }

    fn demo_with(replacements: &[(&str, &str)]) -> Manifest {
        let mut toml = DEMO.to_string();
        for (from, to) in replacements {
            assert!(toml.contains(from), "{from} is not in the demo");
            toml = toml.replacen(from, to, 1);
        }
        Manifest::parse(toml.as_bytes()).unwrap()
    }

    fn at(text: &str) -> OffsetDateTime {
        open_pact_core::timestamp::parse_rfc3339(text).unwrap()
    }

    /// The demo sends every 55 minutes on the VPN, so its certificate lasts 110 minutes.
    #[test]
    fn the_certificate_lasts_twice_the_vpn_interval() {
        let now = at("2026-11-17T09:00:00Z");
        assert_eq!(
            certificate_expiry(&demo_with(&[]), None, now),
            Some(now + time::Duration::minutes(110))
        );
    }

    #[test]
    fn claim_max_age_bounds_the_certificate() {
        let now = at("2026-11-17T09:00:00Z");
        let short = demo_with(&[("claim_max_age = \"24h\"", "claim_max_age = \"1h\"")]);
        assert_eq!(
            certificate_expiry(&short, None, now),
            Some(now + time::Duration::hours(1))
        );
    }

    #[test]
    fn a_day_bounds_the_certificate() {
        let now = at("2026-11-17T09:00:00Z");
        let long = demo_with(&[
            ("claim_max_age = \"24h\"", "claim_max_age = \"7d\""),
            ("interval = \"55m\"", "interval = \"24h\""),
        ]);
        assert_eq!(
            certificate_expiry(&long, None, now),
            Some(now + time::Duration::hours(24))
        );
    }

    #[test]
    fn the_nearest_grace_deadline_bounds_the_certificate() {
        let now = at("2026-11-17T09:00:00Z");
        let demo = demo_with(&[]);
        let deadline = now + time::Duration::minutes(25);
        assert_eq!(
            certificate_expiry(&demo, Some(deadline), now),
            Some(deadline)
        );
        assert_eq!(
            certificate_expiry(&demo, Some(now), now),
            None,
            "a deadline that has come gives no certificate"
        );
    }

    /// The end is whole seconds and one absolute time, so a clock reading with a fraction can never
    /// put it after the grace deadline.
    #[test]
    fn the_certificate_never_ends_after_the_grace_deadline() {
        let demo = demo_with(&[]);
        let now = at("2026-11-17T09:00:00.900Z");
        let deadline = at("2026-11-17T09:00:30.500Z");
        let end = certificate_expiry(&demo, Some(deadline), now).unwrap();
        assert_eq!(end, at("2026-11-17T09:00:30Z"));
        assert!(end <= deadline);
        assert_eq!(
            certificate_expiry(&demo, Some(now + time::Duration::milliseconds(50)), now),
            None,
            "less than a second of grace left gives no certificate"
        );
    }

    #[test]
    fn a_manifest_without_a_schedule_gives_claim_max_age_up_to_a_day() {
        let now = at("2026-11-17T09:00:00Z");
        let head = DEMO.split("\n[schedule]").next().unwrap();
        let without = Manifest::parse(head.as_bytes()).unwrap();
        assert_eq!(
            certificate_expiry(&without, None, now),
            Some(now + time::Duration::hours(24))
        );
    }

    #[test]
    fn the_warning_that_runs_out_first_sets_the_deadline() {
        let now = at("2026-11-17T09:00:00Z");
        let warning = |grace: open_pact_core::Grace| open_pact_core::Reason::NotAccepted {
            id: "firewall".into(),
            grace,
        };
        let left = |length: time::Duration| open_pact_core::Grace::Left(length);
        let allowed = open_pact_core::Decision::Allow {
            warnings: vec![
                warning(left(time::Duration::hours(3))),
                warning(left(time::Duration::minutes(40))),
            ],
        };
        assert_eq!(
            nearest_grace_deadline(&allowed, now),
            Some(now + time::Duration::minutes(40))
        );
        let endless = open_pact_core::Decision::Allow {
            warnings: vec![warning(left(open_pact_core::timestamp::MAX))],
        };
        assert_eq!(nearest_grace_deadline(&endless, now), None);
        let clean = open_pact_core::Decision::Allow { warnings: vec![] };
        assert_eq!(nearest_grace_deadline(&clean, now), None);
        let denied = open_pact_core::Decision::Deny {
            reasons: vec![warning(left(time::Duration::minutes(1)))],
            warnings: vec![],
        };
        assert_eq!(nearest_grace_deadline(&denied, now), None);
    }

    /// Sends a claim under DEMO with a certificate request, after it sets `results`.
    async fn send_with_csr(
        app: &Router,
        owned: &Owned,
        results: &[(&str, &str)],
    ) -> (StatusCode, Value) {
        let mut claim = claim_under(app, &owned.device, DEMO).await;
        for (id, value) in results {
            claim.results.insert(id.to_string(), (*value).into());
        }
        let (pem, der) = bare_csr();
        claim.csr_sha256 = Some(CsrHash::of(&der));
        let jws = open_pact_core::sign_claim(&claim, &owned.device).unwrap();
        post_json(app, "/v1/claim", &json!({"jws": jws, "csr_pem": pem})).await
    }

    fn certificate_end(body: &Value) -> OffsetDateTime {
        keys::certificate_not_after(body["certificate_pem"].as_str().expect("a certificate"))
            .unwrap()
    }

    /// A clean claim gets a certificate for twice the VPN interval. A failing control inside its
    /// grace gets one that ends at the grace deadline, and the device row keeps that end.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_certificate_ends_at_twice_the_vpn_interval_or_at_the_grace_deadline() {
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        let owned = device_on(&db, DEMO).await;

        let (status, body) = send_with_csr(&app, &owned, &[]).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let left = certificate_end(&body) - OffsetDateTime::now_utc();
        assert!(
            left > time::Duration::minutes(109) && left <= time::Duration::minutes(110),
            "a clean claim: {left}"
        );

        let (status, body) = send_with_csr(&app, &owned, &[("firewall", "off")]).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(
            body["warnings"].to_string().contains("access ends in"),
            "{body}"
        );
        let left = certificate_end(&body) - OffsetDateTime::now_utc();
        assert!(
            left > time::Duration::minutes(109) && left <= time::Duration::minutes(110),
            "a warning with a day of grace left still gets the interval: {left}"
        );

        for table in ["control_failures", "known_failures"] {
            sqlx::query(&format!(
                "UPDATE {table} SET first_failed_at = now() - interval '23 hours 30 minutes'"
            ))
            .execute(&db)
            .await
            .unwrap();
        }
        let (status, body) = send_with_csr(&app, &owned, &[("firewall", "off")]).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let left = certificate_end(&body) - OffsetDateTime::now_utc();
        assert!(
            left > time::Duration::minutes(29) && left <= time::Duration::minutes(30),
            "the grace deadline is 30 minutes away: {left}"
        );
        let stored: Option<OffsetDateTime> =
            sqlx::query_scalar("SELECT last_access_until FROM devices WHERE pseudonym = $1")
                .bind(owned.pseudonym.as_str())
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(stored, Some(certificate_end(&body)));
    }

    fn demo_with_minimum(by: OffsetDateTime) -> String {
        let text = DEMO.replacen(
            r#"min_trust_level = "L0""#,
            &format!(
                "min_trust_level = \"L0\"\nmin_client = {{ version = \"99.0.0\", by = \"{}\" }}",
                open_pact_core::timestamp::rfc3339_secs(by)
            ),
            1,
        );
        assert_ne!(text, DEMO);
        text
    }

    /// An old client is warned until the deadline of `min_client`, with a certificate that ends no
    /// later, and denied after it. The deadline is the same for every device and stores no failure.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn an_old_client_is_warned_until_the_minimum_deadline_and_denied_after_it() {
        let by = OffsetDateTime::now_utc() + time::Duration::minutes(30);
        let manifest = demo_with_minimum(by);
        let (app, db) = test_app_with(&manifest, 10, 100).await;
        let owned = device_on(&db, &manifest).await;
        let (pem, der) = bare_csr();
        let mut claim = claim_under(&app, &owned.device, &manifest).await;
        claim.csr_sha256 = Some(CsrHash::of(&der));
        let jws = open_pact_core::sign_claim(&claim, &owned.device).unwrap();
        let (status, body) =
            post_json(&app, "/v1/claim", &json!({"jws": jws, "csr_pem": pem})).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let warnings = body["warnings"].to_string();
        assert!(
            warnings.contains("client_version = 0.0.1, 99.0.0 or newer required, access ends in "),
            "{body}"
        );
        assert!(
            certificate_end(&body) <= by,
            "the certificate outlives the deadline"
        );
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM control_failures")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(rows, 0, "a fixed deadline stores no failure");

        let ended = demo_with_minimum(OffsetDateTime::now_utc() - time::Duration::minutes(1));
        let (app, db) = test_app_with(&ended, 10, 100).await;
        let owned = device_on(&db, &ended).await;
        let claim = claim_under(&app, &owned.device, &ended).await;
        let jws = open_pact_core::sign_claim(&claim, &owned.device).unwrap();
        let (status, body) = post_json(&app, "/v1/claim", &json!({"jws": jws})).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(
            body["reasons"]
                .to_string()
                .contains("client_version = 0.0.1, 99.0.0 or newer required, by "),
            "{body}"
        );
    }

    /// The SIEM event reports the client version result of the enforced manifest, also for a device
    /// whose signed manifest is older and has no `min_client`: warn with the deadline before `by`,
    /// fail after it. A claim with an unreadable client version breaks the disclosure contract and is
    /// not exported at all, so `siem::event` never meets it.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn the_siem_event_carries_the_client_version_result_for_a_device_on_an_older_manifest() {
        for (case, by, status, verdict) in [
            (
                "before by",
                OffsetDateTime::now_utc() + time::Duration::hours(2),
                "warn",
                StatusCode::OK,
            ),
            (
                "after by",
                OffsetDateTime::now_utc() - time::Duration::minutes(1),
                "fail",
                StatusCode::FORBIDDEN,
            ),
        ] {
            let enforced = demo_with_minimum(by);
            let sink = temporary_sink("siem-client-version");
            let exporter = siem::Exporter::file_for_test(sink.clone());
            let (app, db) = test_app_configured(
                &enforced,
                10,
                100,
                10,
                entra::AutoApprove::Off,
                Some(exporter),
            )
            .await;
            // The device holds the manifest without the key and the gateway sends it along.
            let owned = device_on(&db, DEMO).await;
            let claim = claim_under(&app, &owned.device, DEMO).await;
            let (code, body) = send_claim(&app, &owned.device, &claim, Some(DEMO)).await;
            assert_eq!(code, verdict, "{case}: {body}");
            let sent = settled_events(&sink, 1).await;
            let event = &sent[0]["open_pact"];
            assert_eq!(event["status_client_version"], status, "{case}: {event}");
            if status == "warn" {
                assert_eq!(
                    event["deadline_client_version"],
                    open_pact_core::timestamp::rfc3339_secs(by),
                    "{case}"
                );
            } else {
                assert!(
                    event["deadline_client_version"].is_null(),
                    "{case}: {event}"
                );
            }
        }
    }

    #[test]
    fn the_minimum_client_deadline_bounds_the_certificate() {
        let now = at("2026-11-17T09:00:00Z");
        let by = now + time::Duration::minutes(40);
        let outdated = |left: Option<time::Duration>| open_pact_core::Reason::ClientOutdated {
            version: "0.10.2".parse().unwrap(),
            min: "0.11.0".parse().unwrap(),
            by,
            left,
        };
        let allowed = open_pact_core::Decision::Allow {
            warnings: vec![outdated(Some(time::Duration::minutes(40)))],
        };
        assert_eq!(nearest_grace_deadline(&allowed, now), Some(by));
        let denied = open_pact_core::Decision::Deny {
            reasons: vec![outdated(None)],
            warnings: vec![],
        };
        assert_eq!(nearest_grace_deadline(&denied, now), None);
    }

    /// A denied claim lists the failures that still have a grace beside the one that denied it, so
    /// the device shows every open item at once.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_denied_claim_also_lists_the_failures_with_a_grace() {
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        let owned = device_on(&db, DEMO).await;
        let (status, body) = send_with_csr(
            &app,
            &owned,
            &[("disk_encryption", "none"), ("firewall", "off")],
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["status"], "denied", "{body}");
        assert_eq!(
            body["reasons"],
            json!(["disk_encryption = none, full required"])
        );
        let warnings = body["warnings"].to_string();
        assert!(
            warnings.contains("firewall = off") && warnings.contains("access ends in"),
            "{body}"
        );
    }

    /// IT shortens the send interval and the gateway enforces the new text. A device that has not
    /// accepted it still holds its enrolment under the old text, which the device signed. The
    /// certificate lasts twice the enforced interval, whatever interval the signed text holds.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn the_certificate_follows_the_enforced_schedule_not_the_signed_one() {
        let enforced = DEMO.replacen("interval = \"55m\"", "interval = \"5m\"", 1);
        assert_ne!(enforced, DEMO);
        let without_schedule = DEMO.split("\n[schedule]").next().unwrap().to_string();
        let (app, db) = test_app_with(&enforced, 10, 100).await;
        for (case, signed) in [
            ("a signed 55m schedule", manifest_a()),
            ("a signed manifest without a schedule", without_schedule),
        ] {
            let owned = device_on(&db, &signed).await;
            let mut claim = claim_under(&app, &owned.device, &signed).await;
            let (pem, der) = bare_csr();
            claim.csr_sha256 = Some(CsrHash::of(&der));
            let jws = open_pact_core::sign_claim(&claim, &owned.device).unwrap();
            let (status, body) = post_json(
                &app,
                "/v1/claim",
                &json!({"jws": jws, "csr_pem": pem, "manifest_toml": signed}),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{case}: {body}");
            let left = certificate_end(&body) - OffsetDateTime::now_utc();
            assert!(
                left > time::Duration::minutes(9) && left <= time::Duration::minutes(10),
                "{case}: the enforced 5m interval gives 10 minutes: {left}"
            );
        }
    }

    /// An accepted claim with no certificate ended its access when it was decided, so the device row
    /// records that time. A null end is left for rows written before the gateway kept it.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn an_accepted_claim_without_a_certificate_records_its_own_time_as_the_end() {
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        let owned = device_on(&db, DEMO).await;
        let claim = claim_under(&app, &owned.device, DEMO).await;
        let (status, body) = send_claim(&app, &owned.device, &claim, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (at, until): (Option<OffsetDateTime>, Option<OffsetDateTime>) = sqlx::query_as(
            "SELECT last_claim_at, last_access_until FROM devices WHERE pseudonym = $1",
        )
        .bind(owned.pseudonym.as_str())
        .fetch_one(&db)
        .await
        .unwrap();
        assert!(at.is_some());
        assert_eq!(until, at);
    }

    /// The gateway runs B, which adds a required control with grace 1d, and holds no copy of A.
    /// A device approved under A keeps working inside the grace, is denied after it, and after its
    /// owner accepts B it is on B, still approved, and compliant without a warning.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn an_approved_device_keeps_working_across_a_manifest_change_until_its_owner_accepts() {
        let (a, b) = (manifest_a(), Manifest::parse(DEMO.as_bytes()).unwrap());
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        let owned = device_on(&db, &a).await;

        let mut claim = claim_under(&app, &owned.device, &a).await;
        let (pem, der) = bare_csr();
        claim.csr_sha256 = Some(CsrHash::of(&der));
        let jws = open_pact_core::sign_claim(&claim, &owned.device).unwrap();
        let (status, body) = post_json(
            &app,
            "/v1/claim",
            &json!({"jws": jws, "csr_pem": pem, "manifest_toml": a}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(
            body["certificate_pem"].is_string(),
            "a VPN certificate inside the grace"
        );
        let warnings = body["warnings"].to_string();
        for part in [
            "password_min_length",
            "open-pact-client accept",
            "access ends in",
        ] {
            assert!(warnings.contains(part), "{part} missing from {warnings}");
        }
        let (received, delete_after): (OffsetDateTime, OffsetDateTime) =
            sqlx::query_as("SELECT received_at, delete_after FROM claims")
                .fetch_one(&db)
                .await
                .unwrap();
        let kept = (delete_after - received).whole_days();
        assert!(
            (180..=185).contains(&kept),
            "a claim under A keeps A's 6mo retention, not B's 12mo: {kept} days"
        );

        sqlx::query("UPDATE control_failures SET first_failed_at = now() - interval '2 days'")
            .execute(&db)
            .await
            .unwrap();
        let mut claim = claim_under(&app, &owned.device, &a).await;
        let (pem, der) = bare_csr();
        claim.csr_sha256 = Some(CsrHash::of(&der));
        let jws = open_pact_core::sign_claim(&claim, &owned.device).unwrap();
        let (status, body) = post_json(
            &app,
            "/v1/claim",
            &json!({"jws": jws, "csr_pem": pem, "manifest_toml": a}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(
            body["reasons"].to_string().contains(
                "password_min_length is required by a new manifest that waits for your acceptance; run `open-pact-client accept`, grace 1d ended"
            ),
            "{body}"
        );
        assert!(
            body.get("certificate_pem").is_none(),
            "no VPN certificate after the grace"
        );

        let (status, body) = post_accept(&app, &accept_request(&app, &owned, &a).await).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            bound_hash(&db, &owned.pseudonym).await,
            (b.hash().to_string(), "approved".into())
        );
        let accepted: Vec<Value> =
            sqlx::query_scalar("SELECT data FROM log_entries WHERE kind = 'manifest_accepted'")
                .fetch_all(&db)
                .await
                .unwrap();
        assert_eq!(
            accepted,
            [json!({
                "commitment": devices::commitment("00", owned.pseudonym.as_str()).unwrap(),
                "manifest": b.hash(),
            })]
        );

        let claim = fresh_claim(&app, &owned.device, &b).await;
        let (status, body) = send_claim(&app, &owned.device, &claim, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["warnings"], json!([]));
    }

    /// An acceptance ends the wait for it: the stored starts of the controls that the signed
    /// manifest did not collect go, whatever cause they hold, and a row from before the upgrade has
    /// none. The first failing value after it starts its own grace.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn an_acceptance_ends_the_wait_and_a_failing_value_starts_its_own_grace() {
        let a = manifest_a();
        for cause in [None, Some("not_collected")] {
            let (app, db) = test_app_with(DEMO, 10, 100).await;
            let owned = device_on(&db, &a).await;
            sqlx::query(
                "INSERT INTO control_failures (pseudonym, manifest_hash, control, first_failed_at) \
                 VALUES ($1, $2, 'password_min_length', now() - interval '2 days')",
            )
            .bind(owned.pseudonym.as_str())
            .bind(hash_of(&a))
            .execute(&db)
            .await
            .unwrap();
            if let Some(cause) = cause {
                sqlx::query("UPDATE control_failures SET cause = $1")
                    .bind(cause)
                    .execute(&db)
                    .await
                    .unwrap();
            }

            let (status, body) = post_accept(&app, &accept_request(&app, &owned, &a).await).await;
            assert_eq!(status, StatusCode::OK, "{cause:?}: {body}");
            let left: i64 =
                sqlx::query_scalar("SELECT count(*) FROM control_failures WHERE pseudonym = $1")
                    .bind(owned.pseudonym.as_str())
                    .fetch_one(&db)
                    .await
                    .unwrap();
            assert_eq!(left, 0, "{cause:?}: the acceptance ends the wait");

            let mut claim = claim_under(&app, &owned.device, DEMO).await;
            claim.results.insert("password_min_length".into(), 5.into());
            let (pem, der) = bare_csr();
            claim.csr_sha256 = Some(CsrHash::of(&der));
            let jws = open_pact_core::sign_claim(&claim, &owned.device).unwrap();
            let (status, body) =
                post_json(&app, "/v1/claim", &json!({"jws": jws, "csr_pem": pem})).await;
            assert_eq!(status, StatusCode::OK, "{cause:?}: {body}");
            let warnings = body["warnings"].to_string();
            assert!(
                warnings.contains("password_min_length = 5") && warnings.contains("access ends in"),
                "{cause:?}: {warnings}"
            );
            assert!(body["certificate_pem"].is_string(), "{cause:?}: {body}");
            let (first, end, stored): (OffsetDateTime, Option<OffsetDateTime>, Option<String>) =
                sqlx::query_as(
                    "SELECT first_failed_at, grace_ends_at, cause FROM control_failures WHERE pseudonym = $1",
                )
                .bind(owned.pseudonym.as_str())
                .fetch_one(&db)
                .await
                .unwrap();
            assert!(
                OffsetDateTime::now_utc() - first < time::Duration::minutes(1),
                "{cause:?}: the grace starts at this claim, not two days ago: {first}"
            );
            let grace = end.expect("a grace end") - first;
            assert!(
                grace > time::Duration::hours(23) && grace <= time::Duration::days(1),
                "{cause:?}: the grace of 1d: {grace}"
            );
            assert_eq!(stored.as_deref(), Some("value"), "{cause:?}");
        }
    }

    /// A claim the gateway refuses in its envelope ends denied, and its consent pair holds no date.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_claim_refused_in_its_envelope_clears_the_stored_consent_deadline() {
        let a = manifest_a();
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        store_version(&db, &a).await;
        let older = device_on(&db, &a).await;
        let claim = claim_under(&app, &older.device, &a).await;
        let (status, body) = send_claim(&app, &older.device, &claim, Some(&a)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (_, until): (Option<String>, Option<OffsetDateTime>) = sqlx::query_as(
            "SELECT consent_manifest, consent_until FROM devices WHERE pseudonym = $1",
        )
        .bind(older.pseudonym.as_str())
        .fetch_one(&db)
        .await
        .unwrap();
        assert!(until.is_some(), "the first claim stores a deadline");

        // The claim is two days old: the gateway refuses its envelope before the controls.
        let mut claim = claim_under(&app, &older.device, &a).await;
        claim.time -= time::Duration::days(2);
        let (status, body) = send_claim(&app, &older.device, &claim, Some(&a)).await;
        assert_ne!(status, StatusCode::OK, "{body}");
        let stored: (Option<String>, Option<OffsetDateTime>) = sqlx::query_as(
            "SELECT consent_manifest, consent_until FROM devices WHERE pseudonym = $1",
        )
        .bind(older.pseudonym.as_str())
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(stored, (Some(hash_of(DEMO)), None));
    }

    /// Accepting a manifest clears the consent pair, in the same transaction that moves the device.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn accepting_a_manifest_clears_the_consent_pair() {
        let a = manifest_a();
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        store_version(&db, &a).await;
        let owned = device_on(&db, &a).await;
        let claim = claim_under(&app, &owned.device, &a).await;
        let (status, body) = send_claim(&app, &owned.device, &claim, Some(&a)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let pair = || async {
            sqlx::query_as::<_, (Option<String>, Option<OffsetDateTime>)>(
                "SELECT consent_manifest, consent_until FROM devices WHERE pseudonym = $1",
            )
            .bind(owned.pseudonym.as_str())
            .fetch_one(&db)
            .await
            .unwrap()
        };
        assert!(pair().await.1.is_some(), "the claim stores a deadline");
        let req = accept_request(&app, &owned, &a).await;
        let (status, body) = post_accept(&app, &req).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(pair().await, (None, None));
    }

    /// The consent deadline of the device status replays what the last claim evaluation said, and
    /// only while that claim judged the manifest the gateway enforces now.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn the_device_status_replays_the_consent_deadline_of_the_last_claim_evaluation() {
        let a = manifest_a();
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        store_version(&db, &a).await;
        let older = device_on(&db, &a).await;
        let current = device_on(&db, DEMO).await;
        let status_of = |owned: &Owned| {
            let (app, device) = (app.clone(), owned.device.clone());
            async move {
                let request = auth_request(&app, &device, DeviceAuthPurpose::DeviceStatus).await;
                post_json(&app, "/v1/device/status", &request).await
            }
        };
        let consent_of = |body: &Value| {
            assert_eq!(body["consent"]["manifest"], hash_of(DEMO), "{body}");
            body["consent"]["deadline"].as_str().map(at)
        };
        let day = |deadline: Option<OffsetDateTime>| {
            let left = deadline.expect("a deadline") - OffsetDateTime::now_utc();
            assert!(
                left > time::Duration::hours(23) && left <= time::Duration::days(1),
                "the grace of 1d: {left}"
            );
        };

        // No claim yet: the consent is asked and no date is named.
        let (status, body) = status_of(&older).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(consent_of(&body), None);

        // The claim starts the grace of 1d for the control the signed manifest lacks.
        let claim = claim_under(&app, &older.device, &a).await;
        let (status, body) = send_claim(&app, &older.device, &claim, Some(&a)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, body) = status_of(&older).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        day(consent_of(&body));

        // The gateway moved on from the manifest of that claim (A, then B, now this one): no date
        // until a claim under the enforced manifest says one.
        sqlx::query("UPDATE devices SET consent_manifest = 'sha256:b', consent_until = now() + interval '1 hour' WHERE pseudonym = $1")
            .bind(older.pseudonym.as_str())
            .execute(&db)
            .await
            .unwrap();
        let (_, body) = status_of(&older).await;
        assert_eq!(
            consent_of(&body),
            None,
            "a claim under B says nothing about C"
        );
        let claim = claim_under(&app, &older.device, &a).await;
        let (status, body) = send_claim(&app, &older.device, &claim, Some(&a)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (_, body) = status_of(&older).await;
        day(consent_of(&body));

        // A grace that ended denies the claim: no date.
        sqlx::query(
            "UPDATE control_failures SET first_failed_at = now() - interval '2 days' WHERE pseudonym = $1",
        )
        .bind(older.pseudonym.as_str())
        .execute(&db)
        .await
        .unwrap();
        let claim = claim_under(&app, &older.device, &a).await;
        let (status, _) = send_claim(&app, &older.device, &claim, Some(&a)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (_, body) = status_of(&older).await;
        assert_eq!(consent_of(&body), None);
        let stored: Option<String> =
            sqlx::query_scalar("SELECT consent_manifest FROM devices WHERE pseudonym = $1")
                .bind(older.pseudonym.as_str())
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(stored.as_deref(), Some(hash_of(DEMO).as_str()));

        // A claim with no missing consent clears the pair, and a device on the enforced manifest
        // gets no consent at all.
        sqlx::query("UPDATE devices SET consent_manifest = 'sha256:b', consent_until = now() WHERE pseudonym = $1")
            .bind(current.pseudonym.as_str())
            .execute(&db)
            .await
            .unwrap();
        let claim = claim_under(&app, &current.device, DEMO).await;
        let (status, body) = send_claim(&app, &current.device, &claim, Some(DEMO)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let cleared: (Option<String>, Option<OffsetDateTime>) = sqlx::query_as(
            "SELECT consent_manifest, consent_until FROM devices WHERE pseudonym = $1",
        )
        .bind(current.pseudonym.as_str())
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(cleared, (None, None));
        let (status, body) = status_of(&current).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body, json!({"state": "approved"}));
    }

    /// A device that joined under a new manifest keeps the known failure of its older registration
    /// (the grace of 1d that ended stays ended), and a passing control clears the failure under every
    /// registration: a third registration does not bring it back, and an unknown after the pass gets
    /// the grace of an unknown.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_known_failure_follows_the_device_across_registrations_until_a_pass() {
        let (a, b) = (manifest_a(), manifest_a_with_retention("3mo"));
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        let owned = device_on(&db, &a).await;
        known_failure(&db, &owned, &a, "30 hours", KnownRow::Stored).await;
        another_enrolment(&db, &owned, &hash_of(&a), &b, 2).await;
        another_enrolment(&db, &owned, &hash_of(&a), DEMO, 1).await;

        // Under the registration in use, an unknown inherits the ended grace of the older one.
        let mut claim = claim_under(&app, &owned.device, DEMO).await;
        claim.results.insert("firewall".into(), "unknown".into());
        let (status, body) = send_claim(&app, &owned.device, &claim, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

        // A pass clears the failure under all registrations.
        let mut claim = claim_under(&app, &owned.device, DEMO).await;
        claim.results.insert("firewall".into(), "on".into());
        let (status, body) = send_claim(&app, &owned.device, &claim, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            known_rows(&db, &owned, "firewall").await,
            0,
            "the pass clears the known failure of the device"
        );

        let mut claim = claim_under(&app, &owned.device, DEMO).await;
        claim.results.insert("firewall".into(), "unknown".into());
        let (status, body) = send_claim(&app, &owned.device, &claim, None).await;
        assert_eq!(status, StatusCode::OK, "an unknown after a pass: {body}");
    }

    /// R3-1: a claim that is denied for its registration saves nothing that deletes rows. A result of
    /// a registration not in use, with a passing value, must not clear the known failure of the
    /// registration in use.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_claim_denied_for_its_registration_does_not_clear_a_known_failure() {
        let a = manifest_a();
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        let owned = device_on(&db, &a).await;
        another_enrolment(&db, &owned, &hash_of(&a), DEMO, 1).await;
        known_failure(&db, &owned, DEMO, "30 hours", KnownRow::Stored).await;

        let claim = claim_under(&app, &owned.device, &a).await;
        let (status, body) = send_claim(&app, &owned.device, &claim, Some(&a)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(
            body["reasons"].to_string().contains("enrolment in use"),
            "{body}"
        );
        assert_eq!(known_rows(&db, &owned, "firewall").await, 1, "{body}");

        let mut claim = claim_under(&app, &owned.device, DEMO).await;
        claim.results.insert("firewall".into(), "unknown".into());
        let (status, body) = send_claim(&app, &owned.device, &claim, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(
            body["reasons"].to_string().contains("grace 1d ended"),
            "{body}"
        );
    }

    /// R3-2: a control the manifest does not require on the claim's OS was not evaluated. It is not a
    /// pass, so the known failure stored under another manifest stays.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_control_without_a_requirement_on_the_os_does_not_clear_a_known_failure() {
        let required = r#"required = { macos = "on", windows = "on", linux = "on" }"#;
        let (head, tail) = DEMO.split_once(required).unwrap();
        let b = format!(
            "{head}{}{tail}",
            r#"required = { macos = "on", windows = "on" }"#
        );
        let (app, db) = test_app_with(&b, 10, 100).await;
        let owned = device_on(&db, DEMO).await;
        another_enrolment(&db, &owned, &hash_of(DEMO), &b, 1).await;
        known_failure(&db, &owned, DEMO, "30 hours", KnownRow::Stored).await;

        let mut claim = claim_under(&app, &owned.device, &b).await;
        claim.results.insert("firewall".into(), "unknown".into());
        let (status, body) = send_claim(&app, &owned.device, &claim, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(known_rows(&db, &owned, "firewall").await, 1, "{body}");
    }

    /// DEMO without the firewall control: the registration of a manifest that does not collect it.
    fn demo_without_firewall() -> String {
        let block = "[[control]]\nid = \"firewall\"\nsource = \"company_policy\"\ncheck = \"builtin:firewall@1\"\noutput = [\"on\", \"off\", \"unknown\"]\nrequired = { macos = \"on\", windows = \"on\", linux = \"on\" }\ngrace = \"1d\"\n";
        assert!(DEMO.contains(block));
        DEMO.replace(block, "")
    }

    /// R4-1: a registration that waits for the owner's acceptance holds a `not_collected` row. Accepting
    /// the manifest deletes the registrations that go, and the known failure of the device, which
    /// belongs to no registration, stays: the first unknown after the acceptance reads it.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn accepting_a_manifest_keeps_the_known_failure_of_the_device() {
        let (a, b) = (demo_without_firewall(), manifest_a());
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        let owned = device_on(&db, &a).await;
        another_enrolment(&db, &owned, &hash_of(&a), &b, 1).await;

        let claim = claim_under(&app, &owned.device, &a).await;
        let (status, body) = send_claim(&app, &owned.device, &claim, Some(&a)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let waiting: Vec<(String, Option<String>)> = sqlx::query_as(
            "SELECT manifest_hash, cause FROM control_failures WHERE pseudonym = $1 AND control = 'firewall'",
        )
        .bind(owned.pseudonym.as_str())
        .fetch_all(&db)
        .await
        .unwrap();
        assert_eq!(waiting, [(hash_of(&a), Some("not_collected".to_string()))]);
        known_failure(&db, &owned, &b, "30 hours", KnownRow::Stored).await;

        let (status, body) = post_accept(&app, &accept_request(&app, &owned, &a).await).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let known: Vec<bool> = sqlx::query_scalar(
            "SELECT first_failed_at < now() - interval '29 hours' FROM known_failures WHERE pseudonym = $1 AND control = 'firewall'",
        )
        .bind(owned.pseudonym.as_str())
        .fetch_all(&db)
        .await
        .unwrap();
        assert_eq!(
            known,
            [true],
            "the acceptance leaves the known failure, with its start"
        );

        let mut claim = claim_under(&app, &owned.device, DEMO).await;
        claim.results.insert("firewall".into(), "unknown".into());
        let (status, body) = send_claim(&app, &owned.device, &claim, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(
            body["reasons"].to_string().contains("grace 1d ended"),
            "{body}"
        );
    }

    /// R4-2: a claim of the right registration that the gateway rejects at the certificate request
    /// clears nothing, though its controls pass.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_claim_rejected_at_its_certificate_request_does_not_clear_a_known_failure() {
        let a = demo_without_firewall();
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        let owned = device_on(&db, &a).await;
        another_enrolment(&db, &owned, &hash_of(&a), DEMO, 1).await;
        known_failure(&db, &owned, &a, "30 hours", KnownRow::Stored).await;

        let mut claim = claim_under(&app, &owned.device, DEMO).await;
        claim.results.insert("firewall".into(), "on".into());
        claim.csr_sha256 = Some(CsrHash::of(&bare_csr().1));
        let (status, body) = send_claim(&app, &owned.device, &claim, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(
            body["reasons"]
                .to_string()
                .contains("the claim signs csr_sha256 but the request has no csr_pem"),
            "{body}"
        );
        assert_eq!(known_rows(&db, &owned, "firewall").await, 1, "{body}");

        let mut claim = claim_under(&app, &owned.device, DEMO).await;
        claim.results.insert("firewall".into(), "unknown".into());
        let (status, body) = send_claim(&app, &owned.device, &claim, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(
            body["reasons"].to_string().contains("grace 1d ended"),
            "{body}"
        );
    }

    /// R6-1: a registration that waits for the owner's acceptance holds a `not_collected` row for a
    /// control. When the device also has a known failure of that control, the known failure decides:
    /// the first unknown reads its start, not a new wait.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_known_failure_beats_a_wait_for_the_same_control() {
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        let owned = device_on(&db, DEMO).await;
        sqlx::query(
            "INSERT INTO control_failures (pseudonym, manifest_hash, control, first_failed_at, grace_ends_at, cause) \
             VALUES ($1, $2, 'firewall', now() - interval '2 hours', NULL, 'not_collected')",
        )
        .bind(owned.pseudonym.as_str())
        .bind(hash_of(DEMO))
        .execute(&db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO known_failures (pseudonym, control, first_failed_at) VALUES ($1, 'firewall', now() - interval '30 hours')",
        )
        .bind(owned.pseudonym.as_str())
        .execute(&db)
        .await
        .unwrap();

        let mut claim = claim_under(&app, &owned.device, DEMO).await;
        claim.results.insert("firewall".into(), "unknown".into());
        let (status, body) = send_claim(&app, &owned.device, &claim, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(
            body["reasons"].to_string().contains("grace 1d ended"),
            "{body}"
        );
    }

    /// R6-2: the first known failing value of a control writes the earliest start the device already
    /// has for it, under any registration. Deleting the other registration then leaves that start.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn the_first_known_failure_takes_the_earliest_start_of_the_device() {
        let (a, b) = (manifest_a(), manifest_a_with_retention("3mo"));
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        let owned = device_on(&db, &a).await;
        another_enrolment(&db, &owned, &hash_of(&a), &b, 1).await;
        known_failure(&db, &owned, &a, "10 hours", KnownRow::Missing).await;
        known_failure(&db, &owned, &b, "30 hours", KnownRow::Missing).await;

        let (pem, der) = bare_csr();
        let mut claim = claim_under(&app, &owned.device, &a).await;
        claim.results.insert("firewall".into(), "off".into());
        claim.csr_sha256 = Some(CsrHash::of(&der));
        let jws = open_pact_core::sign_claim(&claim, &owned.device).unwrap();
        let (status, body) = post_json(
            &app,
            "/v1/claim",
            &json!({"jws": jws, "csr_pem": pem, "manifest_toml": a}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(
            body["reasons"].to_string().contains("grace 1d ended"),
            "{body}"
        );
        assert!(
            body.get("certificate_pem").is_none_or(Value::is_null),
            "no certificate: {body}"
        );
        let agree: Vec<bool> = sqlx::query_scalar(
            "SELECT first_failed_at < now() - interval '29 hours' \
                 AND grace_ends_at IS NULL \
             FROM control_failures WHERE pseudonym = $1 AND manifest_hash = $2 AND control = 'firewall'",
        )
        .bind(owned.pseudonym.as_str())
        .bind(hash_of(&a))
        .fetch_all(&db)
        .await
        .unwrap();
        assert_eq!(
            agree,
            [true],
            "the stored start is the earliest and the grace stored as ended, with no end to come"
        );
        let start: Vec<bool> = sqlx::query_scalar(
            "SELECT first_failed_at < now() - interval '29 hours' FROM known_failures WHERE pseudonym = $1 AND control = 'firewall'",
        )
        .bind(owned.pseudonym.as_str())
        .fetch_all(&db)
        .await
        .unwrap();
        assert_eq!(
            start,
            [true],
            "the known failure starts at the earliest start"
        );

        sqlx::query("DELETE FROM devices WHERE pseudonym = $1 AND manifest_hash = $2")
            .bind(owned.pseudonym.as_str())
            .bind(hash_of(&b))
            .execute(&db)
            .await
            .unwrap();
        let mut claim = claim_under(&app, &owned.device, &a).await;
        claim.results.insert("firewall".into(), "unknown".into());
        let (status, body) = send_claim(&app, &owned.device, &claim, Some(&a)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(
            body["reasons"].to_string().contains("grace 1d ended"),
            "{body}"
        );
    }

    /// R8-1: a wait of the registration in use, which the active manifest no longer needs, never
    /// hides the earlier failing value of another registration of the device.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_wait_of_the_registration_in_use_does_not_hide_the_earliest_start_of_the_device() {
        let (a, b) = (manifest_a(), manifest_a_with_retention("3mo"));
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        let owned = device_on(&db, &a).await;
        another_enrolment(&db, &owned, &hash_of(&a), &b, 1).await;
        known_failure(&db, &owned, &a, "10 hours", KnownRow::Missing).await;
        known_failure(&db, &owned, &b, "30 hours", KnownRow::Missing).await;
        sqlx::query(
            "UPDATE control_failures SET cause = 'not_collected' \
             WHERE pseudonym = $1 AND manifest_hash = $2",
        )
        .bind(owned.pseudonym.as_str())
        .bind(hash_of(&a))
        .execute(&db)
        .await
        .unwrap();

        let (pem, der) = bare_csr();
        let mut claim = claim_under(&app, &owned.device, &a).await;
        claim.results.insert("firewall".into(), "off".into());
        claim.csr_sha256 = Some(CsrHash::of(&der));
        let jws = open_pact_core::sign_claim(&claim, &owned.device).unwrap();
        let (status, body) = post_json(
            &app,
            "/v1/claim",
            &json!({"jws": jws, "csr_pem": pem, "manifest_toml": a}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(
            body.get("certificate_pem").is_none_or(Value::is_null),
            "no certificate: {body}"
        );
        let own: Vec<(bool, bool)> = sqlx::query_as(
            "SELECT a.first_failed_at = b.first_failed_at, a.grace_ends_at IS NULL \
             FROM control_failures a, control_failures b \
             WHERE a.pseudonym = $1 AND b.pseudonym = $1 AND a.manifest_hash = $2 \
               AND b.manifest_hash = $3 AND a.control = 'firewall' AND b.control = 'firewall'",
        )
        .bind(owned.pseudonym.as_str())
        .bind(hash_of(&a))
        .bind(hash_of(&b))
        .fetch_all(&db)
        .await
        .unwrap();
        assert_eq!(
            own,
            [(true, true)],
            "the registration in use takes the start of the other one"
        );
        let known: Vec<bool> = sqlx::query_scalar(
            "SELECT k.first_failed_at = b.first_failed_at \
             FROM known_failures k, control_failures b \
             WHERE k.pseudonym = $1 AND b.pseudonym = $1 AND b.manifest_hash = $2 \
               AND k.control = 'firewall' AND b.control = 'firewall'",
        )
        .bind(owned.pseudonym.as_str())
        .bind(hash_of(&b))
        .fetch_all(&db)
        .await
        .unwrap();
        assert_eq!(
            known,
            [true],
            "the known failure starts at the earliest start"
        );
    }

    /// A claim with a bad request signature and the same claim with a good one, both blocked by a
    /// control without grace (`disk_encryption`), while `firewall` passes.
    async fn blocked_claim_with_csr(
        app: &Router,
        owned: &Owned,
        csr_pem: &str,
        csr_der: &[u8],
    ) -> (StatusCode, Value) {
        let mut claim = claim_under(app, &owned.device, DEMO).await;
        claim.results.insert("firewall".into(), "on".into());
        claim
            .results
            .insert("disk_encryption".into(), "none".into());
        claim.csr_sha256 = Some(CsrHash::of(csr_der));
        let jws = open_pact_core::sign_claim(&claim, &owned.device).unwrap();
        post_json(app, "/v1/claim", &json!({"jws": jws, "csr_pem": csr_pem})).await
    }

    /// R6-3: a request whose signature is bad clears nothing, though another control blocks the
    /// certificate and the request is never handed to the CA. A good request still clears the passing
    /// control when another control fails.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_bad_request_signature_clears_nothing_and_a_good_one_clears_the_passing_control() {
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        let owned = device_on(&db, DEMO).await;
        known_failure(&db, &owned, DEMO, "30 hours", KnownRow::Stored).await;

        let (pem, _) = bare_csr();
        let mut lines: Vec<String> = pem.lines().map(str::to_string).collect();
        let last_body = lines.len() - 2;
        let flipped = if lines[last_body].starts_with('A') {
            "B"
        } else {
            "A"
        };
        lines[last_body].replace_range(0..1, flipped);
        let tampered = lines.join("\n") + "\n";
        let der = keys::bare_csr_der(&tampered).expect("a bare request with a bad signature");
        let (status, body) = blocked_claim_with_csr(&app, &owned, &tampered, &der).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(known_rows(&db, &owned, "firewall").await, 1, "{body}");

        let (pem, der) = bare_csr();
        let (status, body) = blocked_claim_with_csr(&app, &owned, &pem, &der).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(known_rows(&db, &owned, "firewall").await, 0, "{body}");
    }

    /// R3-4: a row of the registration in use that never saw a value does not hide the known failure
    /// of another registration of the device.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn an_own_row_without_a_known_value_does_not_hide_a_known_failure() {
        let (a, b) = (manifest_a(), manifest_a_with_retention("3mo"));
        let (app, db) = test_app_with(&a, 10, 100).await;
        let owned = device_on(&db, &a).await;
        another_enrolment(&db, &owned, &hash_of(&a), &b, 1).await;
        known_failure(&db, &owned, &a, "31 hours", KnownRow::Missing).await;
        known_failure(&db, &owned, &b, "30 hours", KnownRow::Stored).await;

        let mut claim = claim_under(&app, &owned.device, &a).await;
        claim.results.insert("firewall".into(), "unknown".into());
        let (status, body) = send_claim(&app, &owned.device, &claim, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(
            body["reasons"].to_string().contains("grace 1d ended"),
            "{body}"
        );
    }

    /// Whether the device also has a `known_failures` row for the firewall.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum KnownRow {
        Stored,
        Missing,
    }

    /// A stored failure of the firewall under the registration with hash of `toml`, begun `ago` ago.
    async fn known_failure(db: &PgPool, owned: &Owned, toml: &str, ago: &str, known_row: KnownRow) {
        sqlx::query(
            "INSERT INTO control_failures (pseudonym, manifest_hash, control, first_failed_at, grace_ends_at, cause) \
             VALUES ($1, $2, 'firewall', now() - $3::interval, NULL, 'value')",
        )
        .bind(owned.pseudonym.as_str())
        .bind(hash_of(toml))
        .bind(ago)
        .execute(db)
        .await
        .unwrap();
        if known_row == KnownRow::Stored {
            sqlx::query(
                "INSERT INTO known_failures (pseudonym, control, first_failed_at) \
                 VALUES ($1, 'firewall', now() - $2::interval) ON CONFLICT DO NOTHING",
            )
            .bind(owned.pseudonym.as_str())
            .bind(ago)
            .execute(db)
            .await
            .unwrap();
        }
    }

    /// The known failure of the device for a control: one row at most, whatever the registrations.
    async fn known_rows(db: &PgPool, owned: &Owned, control: &str) -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM known_failures WHERE pseudonym = $1 AND control = $2",
        )
        .bind(owned.pseudonym.as_str())
        .bind(control)
        .fetch_one(db)
        .await
        .unwrap()
    }

    /// A claim the gateway refuses outright writes nothing to `control_failures`: only a claim that
    /// reaches the control verdict saves or clears a start. A wait of an older pod (no cause) stays
    /// as it was, so the acceptance that follows still ends it.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_refused_claim_leaves_the_stored_starts_as_they_are() {
        let a = manifest_a();
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        let owned = device_on(&db, &a).await;
        sqlx::query(
            "INSERT INTO control_failures (pseudonym, manifest_hash, control, first_failed_at) \
             VALUES ($1, $2, 'password_min_length', now() - interval '2 days')",
        )
        .bind(owned.pseudonym.as_str())
        .bind(hash_of(&a))
        .execute(&db)
        .await
        .unwrap();
        let stored = |db: PgPool| async move {
            sqlx::query_as::<
                _,
                (
                    String,
                    OffsetDateTime,
                    Option<OffsetDateTime>,
                    Option<String>,
                ),
            >(
                "SELECT control, first_failed_at, grace_ends_at, cause FROM control_failures"
            )
            .fetch_all(&db)
            .await
            .unwrap()
        };
        let before = stored(db.clone()).await;
        assert_eq!(before.len(), 1);

        let mut claim = claim_under(&app, &owned.device, &a).await;
        claim.time = OffsetDateTime::from_unix_timestamp(
            (OffsetDateTime::now_utc() + time::Duration::minutes(6)).unix_timestamp(),
        )
        .unwrap();
        let (status, body) = send_claim(&app, &owned.device, &claim, Some(&a)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(
            body["reasons"]
                .to_string()
                .contains("more than 5 minutes in the future"),
            "{body}"
        );
        assert_eq!(
            stored(db.clone()).await,
            before,
            "the refused claim changed the stored wait"
        );
    }

    /// Every acceptance ends the waits, also a repeat of one the device already made, which a pod
    /// of an older version can undo by saving a start again. A start that comes from a failing
    /// value keeps its time.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_repeated_acceptance_ends_the_waits_and_keeps_the_start_of_a_failing_value() {
        let a = manifest_a();
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        let owned = device_on(&db, &a).await;
        let (status, body) = post_accept(&app, &accept_request(&app, &owned, &a).await).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        for (control, cause) in [
            ("password_min_length", None),
            ("os_patch_age_days", Some("value")),
        ] {
            sqlx::query(
                "INSERT INTO control_failures (pseudonym, manifest_hash, control, first_failed_at, cause) \
                 VALUES ($1, $2, $3, now() - interval '2 days', $4)",
            )
            .bind(owned.pseudonym.as_str())
            .bind(hash_of(DEMO))
            .bind(control)
            .bind(cause)
            .execute(&db)
            .await
            .unwrap();
        }
        let before: OffsetDateTime = sqlx::query_scalar(
            "SELECT first_failed_at FROM control_failures WHERE control = 'os_patch_age_days'",
        )
        .fetch_one(&db)
        .await
        .unwrap();

        let (status, body) = post_accept(&app, &accept_request(&app, &owned, &a).await).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let left: Vec<(String, OffsetDateTime)> =
            sqlx::query_as("SELECT control, first_failed_at FROM control_failures")
                .fetch_all(&db)
                .await
                .unwrap();
        assert_eq!(left, [("os_patch_age_days".to_string(), before)]);
    }

    /// Item 8: the gateway holds no copy of A. The device's copy works only if its hash is A's.
    /// Status and the private log answer for the device on A, with A's log entry.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_device_on_an_unknown_earlier_manifest_is_judged_by_the_text_it_signed() {
        let a = manifest_a();
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        let owned = device_on(&db, &a).await;
        for (toml, expected) in [
            (None, "run `open-pact-client accept`"),
            (
                Some(DEMO.to_string()),
                "not the manifest this device signed",
            ),
            (
                Some(format!("{a}\n")),
                "not the manifest this device signed",
            ),
        ] {
            let claim = claim_under(&app, &owned.device, &a).await;
            let (status, body) = send_claim(&app, &owned.device, &claim, toml.as_deref()).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
            assert!(body["reasons"].to_string().contains(expected), "{body}");
        }
        assert_eq!(stored_text(&db).await.len(), 0);

        let a_hash = Manifest::parse(a.as_bytes()).unwrap().hash().clone();
        let mut tx = db.begin().await.unwrap();
        translog::append(
            &mut tx,
            EntryKind::ManifestPublished,
            json!({"manifest": a_hash.as_str()}),
        )
        .await
        .unwrap();
        let commitment = devices::commitment("00", owned.pseudonym.as_str()).unwrap();
        for kind in [EntryKind::DeviceEnrolled, EntryKind::DeviceApproved] {
            translog::append(&mut tx, kind, json!({"commitment": commitment}))
                .await
                .unwrap();
        }
        tx.commit().await.unwrap();
        let request = auth_request(&app, &owned.device, DeviceAuthPurpose::DeviceStatus).await;
        let (status, body) = post_json(&app, "/v1/device/status", &request).await;
        // Every claim above was denied before a grace started, so the consent has no deadline yet.
        assert_eq!(
            (status, body),
            (
                StatusCode::OK,
                json!({
                    "state": "approved",
                    "consent": {"manifest": hash_of(DEMO), "deadline": null},
                })
            )
        );
        let request = auth_request(&app, &owned.device, DeviceAuthPurpose::LogMine).await;
        let (status, body) = post_json(&app, "/v1/log/mine", &request).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let mine: MyEntries = serde_json::from_value(body).unwrap();
        assert_eq!(mine.manifest.entry.data["manifest"], a_hash.as_str());
        assert_eq!(mine.device.len(), 2);
    }

    /// Item 10: a control A collects and B tightens fails under B with its own grace, and is not
    /// reported as missing.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_tightened_control_fails_under_the_new_manifest_with_its_grace() {
        let tightened = DEMO.replace(
            "required = { macos = { max = 30 }, windows = { max = 30 }, linux = { max = 30 } }\ngrace = \"1d\"",
            "required = { macos = { max = 14 }, windows = { max = 14 }, linux = { max = 14 } }\ngrace = \"1d\"",
        );
        assert_ne!(tightened, DEMO);
        let (app, db) = test_app_with(&tightened, 10, 100).await;
        let owned = device_on(&db, DEMO).await;
        let mut claim = claim_under(&app, &owned.device, DEMO).await;
        claim.results.insert("os_patch_age_days".into(), 20.into());
        let (status, body) = send_claim(&app, &owned.device, &claim, Some(DEMO)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["warnings"],
            json!(["os_patch_age_days = 20, <= 14 required, access ends in 24h"])
        );
    }

    /// An acceptance from another device key, with another owner key, a forged owner signature, or
    /// a join or status signature in place of the acceptance signature leaves the device on A.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn an_acceptance_with_a_wrong_device_key_or_owner_signature_is_refused() {
        let a = manifest_a();
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        let owned = device_on(&db, &a).await;
        let a_hash = bound_hash(&db, &owned.pseudonym).await.0;

        let stranger = Owned {
            device: open_pact_core::dev_key::generate(),
            owner: owned.owner.clone(),
            pseudonym: owned.pseudonym.clone(),
        };
        let mut other_device = accept_request(&app, &stranger, &a).await;
        other_device.pseudonym = owned.pseudonym.clone();
        let unknown_device = accept_request(&app, &stranger, &a).await;
        let other_owner = accept_request(
            &app,
            &Owned {
                device: owned.device.clone(),
                owner: open_pact_core::dev_key::generate(),
                pseudonym: owned.pseudonym.clone(),
            },
            &a,
        )
        .await;
        let mut forged_owner = accept_request(&app, &owned, &a).await;
        forged_owner.owner_signature =
            open_pact_core::Signature::sign(&open_pact_core::dev_key::generate(), b"accept");
        let mut status_signature = accept_request(&app, &owned, &a).await;
        status_signature.device_signature = open_pact_core::Signature::sign(
            &owned.device,
            &open_pact_core::device_auth_statement(
                DeviceAuthPurpose::DeviceStatus,
                &owned.pseudonym,
                &status_signature.nonce,
            ),
        );
        let mut join_signature = accept_request(&app, &owned, &a).await;
        let join = open_pact_core::enrol_statement(
            &join_signature.manifest,
            &open_pact_core::InvitationCode::from_bytes([3; 32]).hash(),
            &join_signature.owner.key,
            &join_signature.device_key,
        );
        join_signature.device_signature = open_pact_core::Signature::sign(&owned.device, &join);
        join_signature.owner_signature = open_pact_core::Signature::sign(&owned.owner, &join);
        for (case, req) in [
            ("another device key", other_device),
            ("a device that is not enrolled", unknown_device),
            ("another owner key", other_owner),
            ("a forged owner signature", forged_owner),
            ("a device status signature", status_signature),
            ("a join signature", join_signature),
        ] {
            let (status, body) = post_accept(&app, &req).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{case}: {body}");
            assert_eq!(
                bound_hash(&db, &owned.pseudonym).await,
                (a_hash.clone(), "approved".into()),
                "{case}"
            );
        }

        for _ in 0..2 {
            let (status, body) = post_accept(&app, &accept_request(&app, &owned, &a).await).await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
        let accepted: i64 =
            sqlx::query_scalar("SELECT count(*) FROM log_entries WHERE kind = 'manifest_accepted'")
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(accepted, 1, "a repeated acceptance changes nothing");
    }

    /// Item 7: acceptance moves only the hash; a pending or revoked device stays so.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn acceptance_keeps_a_pending_or_revoked_state() {
        let a = manifest_a();
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        for state in ["pending", "revoked"] {
            let owned = device_on(&db, &a).await;
            sqlx::query("UPDATE devices SET state = $1 WHERE pseudonym = $2")
                .bind(state)
                .bind(owned.pseudonym.as_str())
                .execute(&db)
                .await
                .unwrap();
            let (status, body) = post_accept(&app, &accept_request(&app, &owned, &a).await).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["state"], state);
            assert_eq!(bound_hash(&db, &owned.pseudonym).await.1, state);
        }
    }

    fn hash_of(toml: &str) -> String {
        Manifest::parse(toml.as_bytes()).unwrap().hash().to_string()
    }

    /// Manifest A with another claim retention, so it has a hash of its own.
    fn manifest_a_with_retention(retention: &str) -> String {
        let toml = manifest_a().replace(
            r#"claim_retention = "6mo""#,
            &format!(r#"claim_retention = "{retention}""#),
        );
        assert!(toml.contains(retention));
        toml
    }

    /// A second enrolment of the device of `owned` under `toml`, enrolled `hours_ago` hours before
    /// the first. It copies the owner, state and salt of the row under `from`, as a join under
    /// another manifest does.
    async fn another_enrolment(db: &PgPool, owned: &Owned, from: &str, toml: &str, hours_ago: i32) {
        let hash = Manifest::parse(toml.as_bytes()).unwrap().hash().clone();
        sqlx::query(
            "INSERT INTO devices (pseudonym, manifest_hash, owner_key, owner_signature, salt, state, enrolled_at) \
             SELECT pseudonym, $2, owner_key, owner_signature, salt, state, now() - make_interval(hours => $4) \
             FROM devices WHERE pseudonym = $1 AND manifest_hash = $3",
        )
        .bind(owned.pseudonym.as_str())
        .bind(hash.as_str())
        .bind(from)
        .bind(hours_ago)
        .execute(db)
        .await
        .unwrap();
    }

    /// Ends the grace of every control that failed so far.
    async fn end_graces(db: &PgPool) {
        for table in ["control_failures", "known_failures"] {
            sqlx::query(&format!(
                "UPDATE {table} SET first_failed_at = now() - interval '2 days'"
            ))
            .execute(db)
            .await
            .unwrap();
        }
    }

    /// F1: a device with an approved enrolment under A1 in use and one under A2, older. The gateway
    /// runs C. A claim under A1 is judged by A1's grace. A claim under A2 is refused as not the
    /// enrolment in use, even though A2 has no grace left to lose.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_claim_under_an_enrolment_not_in_use_is_refused() {
        let (a1, a2) = (manifest_a(), manifest_a_with_retention("3mo"));
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        let owned = device_on(&db, &a1).await;
        another_enrolment(&db, &owned, &hash_of(&a1), &a2, 1).await;

        let claim = claim_under(&app, &owned.device, &a1).await;
        let (status, body) = send_claim(&app, &owned.device, &claim, Some(&a1)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        end_graces(&db).await;

        let claim = claim_under(&app, &owned.device, &a1).await;
        let (status, body) = send_claim(&app, &owned.device, &claim, Some(&a1)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(
            body["reasons"].to_string().contains("grace 1d ended"),
            "{body}"
        );

        let claim = claim_under(&app, &owned.device, &a2).await;
        let (status, body) = send_claim(&app, &owned.device, &claim, Some(&a2)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(
            body["reasons"].to_string().contains(&format!(
                "this device's enrolment in use is {}",
                hash_of(&a1)
            )),
            "{body}"
        );
        assert!(body.get("certificate_pem").is_none());
    }

    /// F1: a device approved under A and under B, with the gateway on B. B's grace has ended. A claim
    /// under A, which does not require the control, must not pass in B's place.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_claim_under_an_older_approved_enrolment_cannot_stand_in_for_the_one_in_use() {
        let a = manifest_a();
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        let owned = device_on(&db, DEMO).await;
        another_enrolment(&db, &owned, &hash_of(DEMO), &a, 1).await;
        let short_password = |claim: &mut Claim| {
            claim.results.insert("password_min_length".into(), 5.into());
        };
        let mut claim = claim_under(&app, &owned.device, DEMO).await;
        short_password(&mut claim);
        let (status, body) = send_claim(&app, &owned.device, &claim, Some(DEMO)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        end_graces(&db).await;

        let mut claim = claim_under(&app, &owned.device, DEMO).await;
        short_password(&mut claim);
        let (status, body) = send_claim(&app, &owned.device, &claim, Some(DEMO)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(
            body["reasons"].to_string().contains("grace 1d ended"),
            "{body}"
        );

        let claim = claim_under(&app, &owned.device, &a).await;
        let (status, body) = send_claim(&app, &owned.device, &claim, Some(&a)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(
            body["reasons"].to_string().contains("enrolment in use is"),
            "{body}"
        );
    }

    /// F1: an acceptance leaves one enrolment of the device. An acceptance that names an enrolment
    /// other than the one in use is refused, and a repeat of the accepted one still answers.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn an_acceptance_leaves_exactly_one_enrolment() {
        let a1 = manifest_a();
        let a2 = manifest_a_with_retention("3mo");
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        let owned = device_on(&db, &a1).await;
        another_enrolment(&db, &owned, &hash_of(&a1), &a2, 1).await;

        let (status, body) = post_accept(&app, &accept_request(&app, &owned, &a2).await).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(
            body["reasons"].to_string().contains("enrolment in use is"),
            "{body}"
        );
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM devices WHERE pseudonym = $1")
            .bind(owned.pseudonym.as_str())
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(rows, 2, "a refused acceptance changes nothing");

        let (status, body) = post_accept(&app, &accept_request(&app, &owned, &a1).await).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, body) = post_accept(&app, &accept_request(&app, &owned, &a1).await).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let rows: Vec<(String, String)> =
            sqlx::query_as("SELECT manifest_hash, state FROM devices WHERE pseudonym = $1")
                .bind(owned.pseudonym.as_str())
                .fetch_all(&db)
                .await
                .unwrap();
        assert_eq!(rows, [(hash_of(DEMO), "approved".to_string())]);
    }

    /// S1: a pending device whose manifest changed hears its state before the request to accept.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn a_pending_device_is_told_its_state_before_the_accept_notice() {
        let a = manifest_a();
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        let owned = device_on(&db, &a).await;
        sqlx::query("UPDATE devices SET state = 'pending' WHERE pseudonym = $1")
            .bind(owned.pseudonym.as_str())
            .execute(&db)
            .await
            .unwrap();
        let claim = claim_under(&app, &owned.device, &a).await;
        let (status, body) = send_claim(&app, &owned.device, &claim, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        let reasons = body["reasons"].as_array().unwrap();
        assert_eq!(reasons[0], "device awaiting IT approval", "{body}");
        assert!(
            body["reasons"]
                .to_string()
                .contains("run `open-pact-client accept`"),
            "{body}"
        );
    }

    fn bare_csr() -> (String, Vec<u8>) {
        let mut params = rcgen::CertificateParams::default();
        params.distinguished_name = rcgen::DistinguishedName::new();
        let csr = params
            .serialize_request(&rcgen::KeyPair::generate().unwrap())
            .unwrap();
        (csr.pem().unwrap(), csr.der().to_vec())
    }

    /// Every stored record, and the JSON payload of its JWS, as text.
    async fn stored_text(db: &PgPool) -> Vec<String> {
        let kek = SealingKey::new(&TEST_KEK);
        claims::open_all(db, &kek)
            .await
            .unwrap()
            .into_iter()
            .map(|record| {
                use base64::Engine;
                let payload = record["jws"].as_str().unwrap().split('.').nth(1).unwrap();
                let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(payload)
                    .unwrap();
                format!("{record} {}", String::from_utf8(payload).unwrap())
            })
            .collect()
    }

    /// No sent request is kept in any column of any table, nor in any opened claim or its JWS:
    /// not as PEM, not as base64 of its DER in either alphabet, not under a `csr_pem` key.
    async fn assert_no_request_retained(db: &PgPool, pems: &[String]) {
        use base64::Engine;
        let tables: Vec<String> = sqlx::query_scalar(
            "SELECT table_name::text FROM information_schema.tables WHERE table_schema = 'public'",
        )
        .fetch_all(db)
        .await
        .unwrap();
        let mut texts = stored_text(db).await;
        for table in tables {
            texts.push(
                sqlx::query_scalar(&format!(
                    "SELECT coalesce(string_agg(row_to_json(t)::text, ' '), '') FROM {table} t"
                ))
                .fetch_one(db)
                .await
                .unwrap(),
            );
        }
        let texts = texts.join("\n");
        // The key of a stored request body. A refusal reason in `devices.last_reasons` names the field in words.
        assert!(!texts.contains("\"csr_pem\"") && !texts.contains("CERTIFICATE REQUEST"));
        for pem in pems {
            let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
            let der = base64::engine::general_purpose::STANDARD
                .decode(&body)
                .unwrap();
            let url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&der);
            for encoded in [&body, &url] {
                let chunk = &encoded[encoded.len() / 2..encoded.len() / 2 + 40];
                assert!(!texts.contains(chunk), "a sent request is retained");
            }
        }
    }

    /// M3: the request travels beside the JWS; the company keeps its hash and the certificate's.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn issues_a_certificate_without_storing_the_certificate_request() {
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        let (key, mut claim) = enrolled_claim(&app, &db, DEMO).await;
        let (pem, der) = bare_csr();
        claim.csr_sha256 = Some(CsrHash::of(&der));
        let jws = open_pact_core::sign_claim(&claim, &key).unwrap();
        let (status, body) =
            post_json(&app, "/v1/claim", &json!({"jws": jws, "csr_pem": pem})).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let certificate = body["certificate_pem"].as_str().unwrap();

        let stored = stored_text(&db).await;
        assert_eq!(stored.len(), 1);
        assert!(stored[0].contains(&keys::certificate_sha256(certificate).unwrap()));
        assert_no_request_retained(&db, &[pem]).await;
    }

    /// M3: a request with anything besides its key, or another request than the claim signs, gets no certificate.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn refuses_a_certificate_request_the_claim_does_not_sign_or_that_carries_text() {
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        let mut subject = rcgen::CertificateParams::default();
        subject.distinguished_name = rcgen::DistinguishedName::new();
        subject
            .distinguished_name
            .push(rcgen::DnType::CommonName, "FICTIONAL private note");
        let texty = subject
            .serialize_request(&rcgen::KeyPair::generate().unwrap())
            .unwrap();
        let (other_pem, _) = bare_csr();
        let sent_pems = [texty.pem().unwrap(), other_pem];
        for (signed, sent) in [
            (CsrHash::of(texty.der()), &sent_pems[0]),
            (CsrHash::of(&bare_csr().1), &sent_pems[1]),
        ] {
            let (key, mut claim) = enrolled_claim(&app, &db, DEMO).await;
            claim.csr_sha256 = Some(signed);
            let jws = open_pact_core::sign_claim(&claim, &key).unwrap();
            let (status, body) =
                post_json(&app, "/v1/claim", &json!({"jws": jws, "csr_pem": sent})).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
            assert!(body["reasons"].to_string().contains("csr"), "{body}");
        }
        assert_eq!(
            stored_text(&db).await.len(),
            2,
            "both denied claims are kept"
        );
        assert_no_request_retained(&db, &sent_pems).await;
    }

    async fn post_from(app: &Router, path: &str, body: &str) -> StatusCode {
        let mut req = Request::post(path)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([192, 0, 2, 7], 40000))));
        app.clone().oneshot(req).await.unwrap().status()
    }

    /// M7: refusals before the invitation check (a broken body or signature) also count.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn every_refused_enrolment_counts_towards_the_limit() {
        let app = test_app(3, 100).await;
        for _ in 0..3 {
            assert_eq!(
                post_from(&app, "/v1/enroll", "{}").await,
                StatusCode::FORBIDDEN
            );
        }
        assert_eq!(
            post_from(&app, "/v1/enroll", "{}").await,
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    /// M2: one address cannot fill the nonce table.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn nonces_are_limited_per_address() {
        let app = test_app(10, 2).await;
        for _ in 0..2 {
            assert_eq!(post_from(&app, "/v1/nonce", "").await, StatusCode::OK);
        }
        assert_eq!(
            post_from(&app, "/v1/nonce", "").await,
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    /// H5: a claim with a field the manifest does not list is denied and not stored.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn does_not_store_a_claim_with_metadata_the_manifest_does_not_list() {
        let toml = DEMO.replace(r#""virtualized", "log_checkpoint"]"#, "]");
        assert_ne!(toml, DEMO);
        let (app, db) = test_app_with(&toml, 10, 100).await;
        let (key, mut claim) = enrolled_claim(&app, &db, &toml).await;
        claim.log_checkpoint = Some(open_pact_core::LogCheckpoint {
            size: 1,
            root: LogHash([0; 32]),
        });
        let jws = open_pact_core::sign_claim(&claim, &key).unwrap();
        let (status, body) = post_json(&app, "/v1/claim", &json!({ "jws": jws })).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(
            body["reasons"]
                .to_string()
                .contains("virtualized is not in disclosed_metadata")
        );
        assert!(
            body["reasons"]
                .to_string()
                .contains("log_checkpoint is not in disclosed_metadata")
        );
        assert_eq!(stored_text(&db).await, Vec::<String>::new());
    }

    /// H7: an asserted level cannot meet a policy, and the company keeps it apart from the verified one.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn an_asserted_trust_level_counts_as_l0() {
        let l2 = DEMO.replace(r#"min_trust_level = "L0""#, r#"min_trust_level = "L2""#);
        let (app, db) = test_app_with(&l2, 10, 100).await;
        let (key, mut claim) = enrolled_claim(&app, &db, &l2).await;
        claim.trust_level = open_pact_core::TrustLevel::L2;
        let jws = open_pact_core::sign_claim(&claim, &key).unwrap();
        let (status, body) = post_json(&app, "/v1/claim", &json!({ "jws": jws })).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(
            body["reasons"].to_string().contains("needs attestation"),
            "{body}"
        );

        let (app, db) = test_app_with(DEMO, 10, 100).await;
        let (key, mut claim) = enrolled_claim(&app, &db, DEMO).await;
        claim.trust_level = open_pact_core::TrustLevel::L1;
        let jws = open_pact_core::sign_claim(&claim, &key).unwrap();
        let (status, body) = post_json(&app, "/v1/claim", &json!({ "jws": jws })).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let stored = claims::open_all(&db, &SealingKey::new(&TEST_KEK))
            .await
            .unwrap();
        assert_eq!(stored[0]["claim"]["asserted_trust_level"], "L1");
        assert_eq!(stored[0]["claim"]["verified_trust_level"], "L0");
        assert_eq!(stored[0]["claim"]["trust_level"], Value::Null);
    }

    #[test]
    fn a_claim_checkpoint_must_be_a_state_of_this_log() {
        let tree = tree_of((0u8..5).map(|i| open_pact_core::leaf_hash(&[i])).collect());
        let at = |size: u64| LogCheckpoint {
            size,
            root: tree.root_at(size),
        };
        assert_eq!(foreign_checkpoint(&tree, &at(3)), None);
        assert_eq!(foreign_checkpoint(&tree, &at(5)), None);
        let wrong_root = LogCheckpoint {
            root: at(2).root,
            ..at(3)
        };
        assert!(foreign_checkpoint(&tree, &wrong_root).is_some());
        let beyond = LogCheckpoint {
            size: 999_999,
            root: LogHash([0; 32]),
        };
        assert!(foreign_checkpoint(&tree, &beyond).is_some());
        assert!(foreign_checkpoint(&tree, &at(0)).is_some());
    }

    #[test]
    fn log_origin_requires_a_configured_origin() {
        assert_eq!(
            parse_log_origin(Some("gateway.example.org/log".into())).unwrap(),
            "gateway.example.org/log"
        );
        let error = parse_log_origin(None).unwrap_err().to_string();
        assert!(error.contains("LOG_ORIGIN is required"), "{error}");
    }

    #[test]
    fn gateway_main_semantics_internal_reply_hides_details() {
        let (status, body) = internal("FICTIONAL secret");

        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body.0, json!({"status": "error"}));
    }

    #[test]
    fn gateway_main_semantics_bad_request_reply_includes_reason() {
        let (status, body) = bad_request("FICTIONAL bad input");

        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            body.0,
            json!({"status": "error", "reason": "FICTIONAL bad input"})
        );
    }

    #[test]
    fn gateway_main_semantics_denied_reply_includes_reasons() {
        let (status, body) = denied(vec!["first".into(), "second".into()]);

        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(
            body.0,
            json!({"status": "denied", "reasons": ["first", "second"]})
        );
    }

    #[test]
    fn gateway_main_semantics_invalid_invitation_reply() {
        let (status, body) = invalid_invitation();

        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(
            body.0,
            json!({"status": "denied", "reasons": ["invalid or used invitation"]})
        );
    }

    #[tokio::test]
    async fn gateway_main_semantics_legacy_log_reply() {
        let (status, body) = legacy_log().await;

        assert_eq!(status, StatusCode::GONE);
        assert_eq!(
            body.0,
            json!({
                "status": "gone",
                "reason": "the transparency log is now a Merkle tree with signed checkpoints; update open-pact-client and run join again"
            })
        );
    }

    #[test]
    fn gateway_main_semantics_rate_limit_reply() {
        let (status, body) = too_many("FICTIONAL limit");

        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            body.0,
            json!({"status": "denied", "reasons": ["FICTIONAL limit"]})
        );
    }

    #[test]
    fn gateway_main_semantics_device_denied_reply() {
        let (status, body) = device_denied();

        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(
            body.0,
            json!({"status": "denied", "reasons": ["device access denied"]})
        );
    }

    #[test]
    fn gateway_main_semantics_manifest_consent_matches_signed_manifest() {
        let enforced = Manifest::parse(DEMO.as_bytes()).unwrap();
        let signed_toml = manifest_a();
        let signed = Manifest::parse(signed_toml.as_bytes()).unwrap();

        let accepted = consented_manifest(&enforced, signed.hash(), Some(&signed_toml)).unwrap();
        assert_eq!(accepted.hash(), signed.hash());

        let error = consented_manifest(&enforced, signed.hash(), Some(DEMO))
            .expect_err("a different manifest must require consent");
        assert_eq!(
            error,
            format!(
                "manifest_toml is {}, not the manifest this device signed; this device signed manifest {}, the gateway now enforces {}; run `open-pact-client accept`",
                enforced.hash(),
                signed.hash(),
                enforced.hash()
            )
        );
    }

    #[test]
    fn gateway_main_semantics_log_origin_rejects_empty_value() {
        let error =
            parse_log_origin(Some(String::new())).expect_err("an empty log origin is invalid");

        assert_eq!(
            error.to_string(),
            "LOG_ORIGIN must be non-empty, without spaces or '+': \"\""
        );
    }

    #[test]
    fn gateway_main_semantics_log_origin_rejects_invalid_characters() {
        for (origin, expected) in [
            (
                "fictional+log",
                "LOG_ORIGIN must be non-empty, without spaces or '+': \"fictional+log\"",
            ),
            (
                "fictional log",
                "LOG_ORIGIN must be non-empty, without spaces or '+': \"fictional log\"",
            ),
        ] {
            let error = parse_log_origin(Some(origin.into()))
                .expect_err("invalid log origin characters must be rejected");
            assert_eq!(error.to_string(), expected);
        }

        assert_eq!(
            parse_log_origin(Some("fictional.example/log".into())).unwrap(),
            "fictional.example/log"
        );
    }

    fn gateway_main_in_owned_child(test_name: &str) -> bool {
        use std::process::{Child, Command, Stdio};
        use std::time::{Duration, Instant};

        const MARKER: &str = "OPEN_PACT_PRIVATE_GATEWAY_TEST_CHILD";
        if std::env::var(MARKER).as_deref() == Ok(test_name) {
            return false;
        }

        struct TempDir(std::path::PathBuf);

        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        struct OwnedChild(Option<Child>);

        impl Drop for OwnedChild {
            fn drop(&mut self) {
                if let Some(child) = self.0.as_mut() {
                    if child.try_wait().ok().flatten().is_some() {
                        return;
                    }
                    match child.kill() {
                        Ok(()) => {
                            child.wait().expect("reap the killed fixture child");
                        }
                        Err(error) => {
                            assert!(
                                child.try_wait().ok().flatten().is_some(),
                                "could not stop the fixture child: {error}"
                            );
                        }
                    }
                }
            }
        }

        let directory = std::env::temp_dir().join(format!(
            "open-pact-gateway-fixture-{:032x}",
            rand::random::<u128>()
        ));
        std::fs::create_dir(&directory).expect("create private fixture directory");
        let directory = TempDir(directory);
        let home = directory.0.join("home");
        let temporary = directory.0.join("tmp");
        std::fs::create_dir(&home).unwrap();
        std::fs::create_dir(&temporary).unwrap();
        let stdout_path = directory.0.join("stdout");
        let stderr_path = directory.0.join("stderr");
        let stdout = std::fs::File::create(&stdout_path).unwrap();
        let stderr = std::fs::File::create(&stderr_path).unwrap();
        let exact_name = format!("tests::{test_name}");
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut child = OwnedChild(Some(
            Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &exact_name, "--nocapture", "--format=pretty"])
                .env_clear()
                .env(MARKER, test_name)
                .env("HOME", &home)
                .env("TMPDIR", &temporary)
                .env("PGUSER", "fictional")
                .env("PGHOSTADDR", "127.0.0.1")
                .env("PGHOST", "fictional.invalid")
                .env("PGPORT", "1")
                .env("PGDATABASE", "fictional")
                .env("PGPASSWORD", "fictional")
                .stdin(Stdio::null())
                .stdout(stdout)
                .stderr(stderr)
                .spawn()
                .expect("start the isolated fixture child"),
        ));
        let (status, timed_out) = loop {
            if let Some(status) = child.0.as_mut().unwrap().try_wait().unwrap() {
                child.0 = None;
                break (status, false);
            }
            if Instant::now() >= deadline {
                let process = child.0.as_mut().unwrap();
                process.kill().expect("stop the timed out fixture child");
                let status = process.wait().expect("reap the timed out fixture child");
                child.0 = None;
                break (status, true);
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let stdout = std::fs::read(&stdout_path).unwrap();
        let stderr = std::fs::read(&stderr_path).unwrap();
        let stdout = String::from_utf8_lossy(&stdout);
        let stderr = String::from_utf8_lossy(&stderr);
        assert!(
            !timed_out && status.success(),
            "fixture child: {status}, timed out: {timed_out}\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            stdout.lines().any(|line| line == "running 1 test"),
            "{stdout}"
        );
        let passed = format!("test {exact_name} ... ok");
        assert!(stdout.lines().any(|line| line == passed), "{stdout}");
        assert!(
            stdout.lines().any(|line| line
                .starts_with("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; ")),
            "{stdout}"
        );
        true
    }

    #[tokio::test]
    async fn gateway_main_semantics_invite_rejects_disallowed_scheme_before_database() {
        if gateway_main_in_owned_child(
            "gateway_main_semantics_invite_rejects_disallowed_scheme_before_database",
        ) {
            return;
        }
        let db = PgPoolOptions::new()
            .connect_lazy("postgres://fictional:fictional@127.0.0.1:1/fictional")
            .unwrap();
        db.close().await;

        let error = invite(
            &db,
            &SealingKey::new(&TEST_KEK),
            "ftp://fictional.example/path",
            time::Duration::hours(1),
            "FICTIONAL",
            Output::Text,
            &mut Vec::new(),
        )
        .await
        .expect_err("a disallowed URL scheme must be rejected");

        assert_eq!(
            error.to_string(),
            "--url must be an http(s) URL, got \"ftp://fictional.example/path\""
        );
    }

    #[tokio::test]
    async fn gateway_main_semantics_log_entries_rejects_range_overflow() {
        if gateway_main_in_owned_child("gateway_main_semantics_log_entries_rejects_range_overflow")
        {
            return;
        }
        let db = PgPoolOptions::new()
            .connect_lazy("postgres://fictional:fictional@127.0.0.1:1/fictional")
            .unwrap();
        db.close().await;
        let mut output = vec![b'X'];

        let error = log_entries(&db, u64::MAX, 1, &mut output)
            .await
            .expect_err("an overflowing log range must be rejected");

        assert_eq!(
            error.to_string(),
            "from + limit exceeds the log index range"
        );
        assert_eq!(output, [b'X']);
    }

    #[test]
    fn a_command_line_that_does_not_parse_gets_a_json_error_when_it_asked_for_json() {
        let line = |args: &[&str]| {
            let mut all = vec!["open-pact-gateway"];
            all.extend_from_slice(args);
            let all: Vec<std::ffi::OsString> = all.into_iter().map(Into::into).collect();
            let error = Cli::try_parse_from(&all).map(|_| ()).unwrap_err();
            usage_error_line(&all, &error)
        };
        for args in [
            &[
                "invite",
                "--json",
                "--ttl",
                "invalid",
                "--url",
                "https://pact.example.com",
            ][..],
            &["status", "--json", "--bogus"],
            &["devices", "list", "--json", "--bogus"],
        ] {
            let text = line(args).unwrap_or_else(|| panic!("{args:?} has no JSON error"));
            let document: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(document.as_object().unwrap().len(), 1, "{text}");
            assert!(!document["error"].as_str().unwrap().is_empty(), "{text}");
            assert!(!text.contains('\n'), "{text}");
        }
        assert_eq!(line(&["status", "--bogus"]), None);
        assert_eq!(line(&["invite", "--ttl", "invalid"]), None);
    }

    #[test]
    fn the_json_flags_parse_and_make_failures_json() {
        let parse = |args: &[&str]| {
            let mut all = vec!["open-pact-gateway"];
            all.extend_from_slice(args);
            Cli::try_parse_from(all).unwrap()
        };
        assert!(parse(&["status", "--json"]).prints_json());
        assert!(parse(&["devices", "list", "--json"]).prints_json());
        assert!(parse(&["claims", "list", "--json"]).prints_json());
        assert!(parse(&["claims", "show", "7", "--json"]).prints_json());
        assert!(!parse(&["claims", "list"]).prints_json());
        assert!(!parse(&["claims", "show", "7"]).prints_json());
        assert!(parse(&["invite", "--json", "--url=https://pact.example.com"]).prints_json());
        assert!(!parse(&["status"]).prints_json());
        assert!(!parse(&["devices", "list"]).prints_json());
        assert!(!parse(&["invite", "--url=https://pact.example.com"]).prints_json());
        assert!(!parse(&[]).prints_json());
    }

    /// `claims list --since` read these spellings while clap used chrono's `FromStr`.
    fn since_reads(text: &str, expected: &str) {
        let cli = Cli::try_parse_from(["open-pact-gateway", "claims", "list", "--since", text])
            .unwrap_or_else(|error| panic!("{text:?}: {error}"));
        let Some(Command::Claims {
            command: results::Command::List {
                since: Some(since), ..
            },
        }) = cli.command
        else {
            panic!("claims list command")
        };
        assert_eq!(
            open_pact_core::timestamp::rfc3339_auto(since),
            expected,
            "{text:?}"
        );
    }

    macro_rules! since_spellings {
        ($($name:ident: $text:expr => $expected:expr;)*) => {
            $(
                #[test]
                fn $name() {
                    since_reads($text, $expected);
                }
            )*
        };
    }

    since_spellings! {
        since_reads_rfc3339_with_z: "2026-10-12T09:00:00Z" => "2026-10-12T09:00:00Z";
        since_reads_an_offset_without_a_colon: "2026-10-12T09:00:00+0000" => "2026-10-12T09:00:00Z";
        since_reads_an_offset_with_a_space: "2026-10-12T09:00:00 +00 00" => "2026-10-12T09:00:00Z";
        since_reads_a_utc_suffix_after_a_space: "2026-10-12 09:00:00 UTC" => "2026-10-12T09:00:00Z";
        since_reads_a_lowercase_utc_suffix: "2026-10-12 09:00:00 utc" => "2026-10-12T09:00:00Z";
        since_reads_one_digit_fields: "2026-1-2T3:4:5Z" => "2026-01-02T03:04:05Z";
        since_reads_trailing_white_space: "2026-10-12T09:00:00Z " => "2026-10-12T09:00:00Z";
        since_reads_white_space_between_the_parts: "2026 - 10 - 12T 09 : 00 : 00 Z" => "2026-10-12T09:00:00Z";
        since_reads_a_signed_year: "+2026-10-12T09:00:00Z" => "2026-10-12T09:00:00Z";
        since_reads_a_unicode_minus_in_the_offset: "2026-10-12T09:00:00\u{2212}02:00" => "2026-10-12T11:00:00Z";
        since_reads_a_space_before_the_time: "2026-10-12 09:00:00+02:00" => "2026-10-12T07:00:00Z";
        since_reads_a_lowercase_t_and_z: "2026-10-12t09:00:00z" => "2026-10-12T09:00:00Z";
        since_reads_a_fraction: "2026-10-12T09:00:00.5+02:00" => "2026-10-12T07:00:00.500Z";
        since_reads_a_leap_second: "2016-12-31T23:59:60Z" => "2017-01-01T00:00:00Z";
    }

    #[test]
    fn since_refuses_text_chrono_refused_and_instants_past_the_range_of_time() {
        for text in [
            "2026-10-12",
            "2026-10-12T09:00:00",
            "2026-10-12T09:00:00+24:00",
            "9999-12-31T23:59:59-23:59",
            "+10000-01-01T00:00:00Z",
        ] {
            let error =
                Cli::try_parse_from(["open-pact-gateway", "claims", "list", "--since", text])
                    .map(|_| ())
                    .unwrap_err();
            assert!(
                error.to_string().contains("not an RFC 3339 time"),
                "{text}: {error}"
            );
        }
    }

    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
    async fn invite_json_prints_one_document_and_nothing_else() {
        let db = testdb::fresh().await;
        let kek = SealingKey::new(&TEST_KEK);
        let mut out = Vec::new();

        invite(
            &db,
            &kek,
            "https://pact.example.com",
            time::Duration::hours(72),
            "MacBook, K. Example",
            Output::Json,
            &mut out,
        )
        .await
        .unwrap();

        let document: Value = serde_json::from_slice(&out).expect("one JSON document");
        let invitation = Invitation::decode(document["invitation"].as_str().unwrap()).unwrap();
        assert_eq!(invitation.gateway, "https://pact.example.com");
        assert_eq!(document["note"], "MacBook, K. Example");
        assert_eq!(document["company_key_fingerprint"], invitation.company);
        let expires = document["expires_at"].as_str().unwrap();
        let expires = open_pact_core::timestamp::parse_rfc3339(expires).unwrap();
        let hours = (expires - OffsetDateTime::now_utc()).whole_hours();
        assert!((70..=72).contains(&hours), "{hours}");

        let mut plain = Vec::new();
        invite(
            &db,
            &kek,
            "https://pact.example.com",
            time::Duration::hours(1),
            "",
            Output::Text,
            &mut plain,
        )
        .await
        .unwrap();
        let plain = String::from_utf8(plain).unwrap();
        assert!(
            plain.starts_with("opi1:") && plain.lines().count() == 1,
            "{plain}"
        );
    }

    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn status_reports_version_manifest_and_device_counts() {
        let db = testdb::fresh().await;
        let kek = SealingKey::new(&TEST_KEK);
        let manifest = Manifest::parse(DEMO.as_bytes()).unwrap();
        for (n, state) in [(1u8, "pending"), (2, "approved"), (3, "approved")] {
            let pseudonym = format!("pseudonym:{}", hex::encode([n; 32]));
            testdb::enrolled_device(&db, &pseudonym, manifest.hash().as_str()).await;
            sqlx::query("UPDATE devices SET state = $1 WHERE pseudonym = $2")
                .bind(state)
                .bind(&pseudonym)
                .execute(&db)
                .await
                .unwrap();
        }

        let document = status(&db, &kek, &manifest, entra::AutoApprove::On, None)
            .await
            .unwrap();

        let keys = Keys::load_or_create(&db, &kek).await.unwrap();
        assert_eq!(
            serde_json::to_value(&document).unwrap(),
            json!({
                "version": env!("CARGO_PKG_VERSION"),
                "manifest_hash": manifest.hash().as_str(),
                "manifest_source": "builtin",
                "manifest_version": null,
                "auto_approve": true,
                "devices": {"pending": 1, "approved": 2, "revoked": 0},
                "company_key_fingerprint": PublicKey::from(&keys.manifest).fingerprint(),
                "entra": null,
            })
        );
    }

    #[tokio::test]
    async fn status_reports_a_database_error() {
        let db = PgPoolOptions::new()
            .connect_lazy("postgres://fictional:fictional@127.0.0.1:1/fictional")
            .unwrap();
        db.close().await;
        let manifest = Manifest::parse(DEMO.as_bytes()).unwrap();

        let error = status(
            &db,
            &SealingKey::new(&TEST_KEK),
            &manifest,
            entra::AutoApprove::Off,
            None,
        )
        .await
        .err()
        .expect("a closed pool is an error");

        let printed = json!({ "error": format!("{error:#}") });
        assert!(!printed["error"].as_str().unwrap().is_empty());
        assert_eq!(printed.as_object().unwrap().len(), 1);
    }
    const SIGN_IN_TENANT: &str = "11111111-2222-4333-8444-555555555555";
    const SIGN_IN_CLIENT: &str = "66666666-7777-4888-8999-aaaaaaaaaaaa";
    const SIGN_IN: [(&str, &str); 4] = [
        ("ENTRA_TENANT_ID", SIGN_IN_TENANT),
        ("ENTRA_CLIENT_ID", SIGN_IN_CLIENT),
        ("ENTRA_CLIENT_SECRET", "fictional-client-secret"),
        ("PUBLIC_URL", "https://pact.example.com"),
    ];

    /// Settings as the process environment would read them.
    fn settings(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let owned: Vec<(String, String)> = pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
        move |name| {
            owned
                .iter()
                .find(|(key, _)| key.as_str() == name)
                .map(|(_, value)| value.clone())
        }
    }

    #[test]
    fn the_status_sign_in_is_off_on_or_refused_by_its_settings() {
        assert!(sign_in_status(settings(&[])).unwrap().is_none());
        let on = sign_in_status(settings(&SIGN_IN)).unwrap().unwrap();
        assert_eq!(
            on.line(),
            format!(
                "entra on: tenant {SIGN_IN_TENANT}, auto approve false, join https://pact.example.com/join"
            )
        );
        let mut all = SIGN_IN.to_vec();
        all.push(("AUTO_APPROVE", "true"));
        let approved =
            serde_json::to_value(sign_in_status(settings(&all)).unwrap().unwrap()).unwrap();
        assert_eq!(approved["auto_approve"], false);
        assert_eq!(approved["approves_devices"], true);
        let half = [("ENTRA_TENANT_ID", SIGN_IN_TENANT)];
        let Err(error) = sign_in_status(settings(&half)) else {
            panic!("a half set sign-in is refused");
        };
        let text = format!("{error:#}");
        assert!(text.contains("ENTRA_CLIENT_SECRET"), "{text}");
        assert!(!text.contains(SIGN_IN_TENANT), "{text}");
    }

    #[tokio::test]
    async fn a_half_set_sign_in_fails_status_with_one_json_error_and_exit_code_1() {
        let db = PgPoolOptions::new()
            .connect_lazy("postgres://fictional:fictional@127.0.0.1:1/fictional")
            .unwrap();
        let kek = SealingKey::new(&TEST_KEK);
        let manifest = Manifest::parse(DEMO.as_bytes()).unwrap();
        let half = [("ENTRA_TENANT_ID", SIGN_IN_TENANT)];

        let error = status_command(
            &db,
            &kek,
            &manifest,
            Output::Json,
            settings(&half),
            &mut Vec::new(),
        )
        .await
        .expect_err("a half set sign-in is refused before the database is read");
        let (line, code) = json_failure(Output::Json, &error).expect("status prints JSON");
        assert_eq!(code, 1);
        let document: Value = serde_json::from_str(&line).unwrap();
        let object = document.as_object().unwrap();
        assert_eq!(object.len(), 1, "{line}");
        assert!(
            object["error"]
                .as_str()
                .unwrap()
                .contains("ENTRA_CLIENT_SECRET")
        );
        assert!(!line.contains(SIGN_IN_TENANT), "{line}");
        assert!(json_failure(Output::Text, &error).is_none());
    }

    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn status_command_prints_the_sign_in_and_refuses_a_half_set_one() {
        let db = testdb::fresh().await;
        let kek = SealingKey::new(&TEST_KEK);
        let manifest = Manifest::parse(DEMO.as_bytes()).unwrap();

        let mut as_json = Vec::new();
        status_command(
            &db,
            &kek,
            &manifest,
            Output::Json,
            settings(&SIGN_IN),
            &mut as_json,
        )
        .await
        .unwrap();
        let document: Value = serde_json::from_slice(&as_json).unwrap();
        assert_eq!(
            document["entra"]["join_url"],
            "https://pact.example.com/join"
        );
        assert_eq!(document["entra"]["client_secret"], "set");
        assert_eq!(document["entra"]["approves_devices"], false);
        assert!(
            !String::from_utf8(as_json)
                .unwrap()
                .contains("fictional-client-secret")
        );

        let mut as_text = Vec::new();
        status_command(
            &db,
            &kek,
            &manifest,
            Output::Text,
            settings(&SIGN_IN),
            &mut as_text,
        )
        .await
        .unwrap();
        let text = String::from_utf8(as_text).unwrap();
        assert!(
            text.contains(&format!(
                "entra on: tenant {SIGN_IN_TENANT}, auto approve false, join https://pact.example.com/join"
            )),
            "{text}"
        );
        assert!(!text.contains("fictional-client-secret"), "{text}");

        let mut off = Vec::new();
        status_command(&db, &kek, &manifest, Output::Json, settings(&[]), &mut off)
            .await
            .unwrap();
        let off: Value = serde_json::from_slice(&off).unwrap();
        assert!(off.as_object().unwrap().contains_key("entra"));
        assert!(off["entra"].is_null());

        let half = [("ENTRA_TENANT_ID", SIGN_IN_TENANT)];
        let error = status_command(
            &db,
            &kek,
            &manifest,
            Output::Json,
            settings(&half),
            &mut Vec::new(),
        )
        .await
        .expect_err("a half set sign-in is refused");
        let printed = json!({ "error": format!("{error:#}") }).to_string();
        assert!(printed.contains("ENTRA_CLIENT_SECRET"), "{printed}");
        assert!(!printed.contains(SIGN_IN_TENANT), "{printed}");
    }

    /// What a gateway pod of an earlier version stores for one claim of an enrolled device: the
    /// statements of `origin/main` (`grace::save` and `devices::record_claim`), which know neither
    /// `grace_ends_at` nor `control_omissions`, in one transaction that holds the registration lock
    /// as the claim handler does. `failing` is the failing controls with their starts.
    async fn old_pod_claim(
        db: &PgPool,
        pseudonym: &Pseudonym,
        at: OffsetDateTime,
        result: devices::ClaimResult,
        failing: &[(&str, OffsetDateTime)],
    ) {
        let manifest: String =
            sqlx::query_scalar("SELECT manifest_hash FROM devices WHERE pseudonym = $1")
                .bind(pseudonym.as_str())
                .fetch_one(db)
                .await
                .unwrap();
        let controls: Vec<String> = failing.iter().map(|(c, _)| (*c).to_owned()).collect();
        let starts: Vec<OffsetDateTime> = failing.iter().map(|(_, t)| *t).collect();
        let mut tx = db.begin().await.unwrap();
        sqlx::query(
            "SELECT state FROM devices WHERE pseudonym = $1 AND manifest_hash = $2 FOR UPDATE",
        )
        .bind(pseudonym.as_str())
        .bind(&manifest)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "DELETE FROM control_failures WHERE pseudonym = $1 AND manifest_hash = $2 AND NOT (control = ANY($3))",
        )
        .bind(pseudonym.as_str())
        .bind(&manifest)
        .bind(&controls)
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO control_failures (pseudonym, manifest_hash, control, first_failed_at) \
             SELECT $1, $2, * FROM unnest($3::text[], $4::timestamptz[]) ON CONFLICT DO NOTHING",
        )
        .bind(pseudonym.as_str())
        .bind(&manifest)
        .bind(&controls)
        .bind(&starts)
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE devices SET last_claim_at = $3, last_result = $4, last_reasons = $5, \
             last_access_until = $6 WHERE pseudonym = $1 AND manifest_hash = $2",
        )
        .bind(pseudonym.as_str())
        .bind(&manifest)
        .bind(at)
        .bind(result.as_str())
        .bind(Vec::<String>::new())
        .bind(match result {
            devices::ClaimResult::Denied => None,
            _ => Some(at),
        })
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    /// A claim that does not report a required control is denied at once. `devices list --json`
    /// shows that control with the time of the miss and no deadline. A claim that reports it again
    /// clears the miss.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
    async fn a_claim_missing_a_required_control_lists_it_without_a_deadline() {
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        let (key, first) = enrolled_claim(&app, &db, DEMO).await;
        let pseudonym = Pseudonym::of(&PublicKey::from(&key));
        let startup = Manifest::parse(DEMO.as_bytes()).unwrap();
        let row_of = |listed: &Value| {
            listed
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["pseudonym"] == pseudonym.as_str())
                .unwrap()
                .clone()
        };

        let mut missing = first.clone();
        missing.results.remove("firewall");
        let (_status, _body) = send_claim(&app, &key, &missing, None).await;
        let listed: Value =
            serde_json::from_str(&devices::list_json(&db, Some(&startup), None).await.unwrap())
                .unwrap();
        let row = row_of(&listed);
        assert_eq!(row["last_result"], "denied", "{row}");
        let (stored, seen, claimed): (OffsetDateTime, OffsetDateTime, OffsetDateTime) =
            sqlx::query_as(
                "SELECT o.missing_since, o.seen_at, d.last_claim_at FROM control_omissions o \
                 JOIN devices d ON d.pseudonym = o.pseudonym AND d.manifest_hash = o.manifest_hash \
                 WHERE o.pseudonym = $1 AND o.control = 'firewall'",
            )
            .bind(pseudonym.as_str())
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(
            (stored, seen),
            (claimed, claimed),
            "the gateway stores one decision time for the claim: missing_since, seen_at and last_claim_at"
        );
        assert_eq!(
            row["failing"],
            json!([{
                "control": "firewall",
                "first_failed_at": open_pact_core::timestamp::rfc3339_secs(stored),
                "deadline": null,
            }]),
            "{row}"
        );

        let (_, nonce) = post_json(&app, "/v1/nonce", &Value::Null).await;
        let mut clean = first.clone();
        clean.nonce = nonce["nonce"].as_str().unwrap().into();
        let (status, body) = send_claim(&app, &key, &clean, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let listed: Value =
            serde_json::from_str(&devices::list_json(&db, Some(&startup), None).await.unwrap())
                .unwrap();
        assert_eq!(row_of(&listed)["failing"], json!([]), "{listed}");
        let left: i64 =
            sqlx::query_scalar("SELECT count(*) FROM control_omissions WHERE pseudonym = $1")
                .bind(pseudonym.as_str())
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(left, 0, "a control that reports again leaves the table");
    }

    /// Migrations 0016 and 0017 write no omission. A control that a device missed before the upgrade is
    /// listed from the first claim after it, at the time of that claim.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
    async fn the_first_claim_after_the_upgrade_stores_a_miss_at_its_own_time() {
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        let (key, first) = enrolled_claim(&app, &db, DEMO).await;
        let pseudonym = Pseudonym::of(&PublicKey::from(&key));
        let startup = Manifest::parse(DEMO.as_bytes()).unwrap();
        // The state an earlier gateway left: the last claim was denied for the miss, no omission row.
        sqlx::query(
            "UPDATE devices SET last_claim_at = now() - interval '2 days', last_result = 'denied', \
             last_reasons = ARRAY['firewall missing, required on macos'] WHERE pseudonym = $1",
        )
        .bind(pseudonym.as_str())
        .execute(&db)
        .await
        .unwrap();
        let failing = || async {
            let listed: Vec<Value> =
                serde_json::from_str(&devices::list_json(&db, Some(&startup), None).await.unwrap())
                    .unwrap();
            listed
                .into_iter()
                .find(|row| row["pseudonym"] == pseudonym.as_str())
                .unwrap()["failing"]
                .clone()
        };
        assert_eq!(failing().await, json!([]), "no claim has made the miss yet");

        let mut missing = first.clone();
        missing.results.remove("firewall");
        let before = OffsetDateTime::now_utc() - time::Duration::milliseconds(1);
        let (_status, _body) = send_claim(&app, &key, &missing, None).await;
        let after = OffsetDateTime::now_utc();
        let stored: OffsetDateTime = sqlx::query_scalar(
            "SELECT missing_since FROM control_omissions WHERE pseudonym = $1 AND control = 'firewall'",
        )
        .bind(pseudonym.as_str())
        .fetch_one(&db)
        .await
        .unwrap();
        assert!(
            before <= stored && stored <= after,
            "the miss starts at the time of the claim that made it: {stored} not in {before}..{after}"
        );
        assert_eq!(
            failing().await,
            json!([{
                "control": "firewall",
                "first_failed_at": open_pact_core::timestamp::rfc3339_secs(stored),
                "deadline": null,
            }])
        );
    }

    /// A failure row that a gateway pod of an earlier version inserted during a rolling update has
    /// no grace end. The list shows no end, and the next claim that a new pod stores sets it. A row
    /// that already holds an end keeps it when such a pod writes it again.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
    async fn a_failure_row_without_a_grace_end_lists_no_end_until_the_next_claim_stores_it() {
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        let (key, first) = enrolled_claim(&app, &db, DEMO).await;
        let pseudonym = Pseudonym::of(&PublicKey::from(&key));
        let startup = Manifest::parse(DEMO.as_bytes()).unwrap();
        let mut stale = first.clone();
        stale.results.insert("os_patch_age_days".into(), 40.into());
        let (status, body) = send_claim(&app, &key, &stale, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        // An old pod saw the control pass and fail again: its own statements delete the row and insert
        // it as a new one, which knows no end.
        let start: OffsetDateTime =
            sqlx::query_scalar("SELECT first_failed_at FROM control_failures WHERE pseudonym = $1")
                .bind(pseudonym.as_str())
                .fetch_one(&db)
                .await
                .unwrap();
        let now = OffsetDateTime::now_utc();
        old_pod_claim(&db, &pseudonym, now, devices::ClaimResult::Accepted, &[]).await;
        old_pod_claim(
            &db,
            &pseudonym,
            now,
            devices::ClaimResult::AcceptedWithWarnings,
            &[("os_patch_age_days", start)],
        )
        .await;
        let stored: Option<OffsetDateTime> =
            sqlx::query_scalar("SELECT grace_ends_at FROM control_failures WHERE pseudonym = $1")
                .bind(pseudonym.as_str())
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(stored, None, "the old pod inserted the row without an end");
        let row = || async {
            let listed: Vec<Value> =
                serde_json::from_str(&devices::list_json(&db, Some(&startup), None).await.unwrap())
                    .unwrap();
            listed
                .into_iter()
                .find(|row| row["pseudonym"] == pseudonym.as_str())
                .unwrap()
        };
        let before = row().await;
        assert_eq!(before["failing"][0]["deadline"], Value::Null, "{before}");
        let text = devices::list(&db, Some(&startup), None).await.unwrap();
        assert!(
            text.lines()
                .any(|line| line.starts_with("    os_patch_age_days since ")
                    && !line.contains("grace ends")),
            "{text}"
        );

        let (_, nonce) = post_json(&app, "/v1/nonce", &Value::Null).await;
        let mut next = stale.clone();
        next.nonce = nonce["nonce"].as_str().unwrap().into();
        let (status, body) = send_claim(&app, &key, &next, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let stored: Option<OffsetDateTime> =
            sqlx::query_scalar("SELECT grace_ends_at FROM control_failures WHERE pseudonym = $1")
                .bind(pseudonym.as_str())
                .fetch_one(&db)
                .await
                .unwrap();
        let stored = stored.expect("the next claim stores the end");
        let after = row().await;
        assert_eq!(
            after["failing"][0]["deadline"],
            json!(open_pact_core::timestamp::rfc3339_secs(stored)),
            "{after}"
        );
        assert_eq!(
            after["failing"][0]["first_failed_at"], before["failing"][0]["first_failed_at"],
            "the start stays"
        );

        // The old pod writes the same failure again: the existing row keeps its start and its end.
        old_pod_claim(
            &db,
            &pseudonym,
            OffsetDateTime::now_utc(),
            devices::ClaimResult::AcceptedWithWarnings,
            &[("os_patch_age_days", start + time::Duration::hours(5))],
        )
        .await;
        assert_eq!(
            row().await["failing"],
            after["failing"],
            "an old pod leaves the stored end"
        );
    }

    /// A miss that spans a claim an old pod handled restarts at the next claim a new pod stores:
    /// the old pod records no omission, so the list must not join two separate misses.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
    async fn a_miss_that_spans_a_claim_an_old_pod_handled_restarts_at_the_next_new_pod_claim() {
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        let (key, first) = enrolled_claim(&app, &db, DEMO).await;
        let pseudonym = Pseudonym::of(&PublicKey::from(&key));
        let startup = Manifest::parse(DEMO.as_bytes()).unwrap();
        let listed_start = || async {
            let listed: Vec<Value> =
                serde_json::from_str(&devices::list_json(&db, Some(&startup), None).await.unwrap())
                    .unwrap();
            let failing = listed
                .into_iter()
                .find(|row| row["pseudonym"] == pseudonym.as_str())
                .unwrap()["failing"]
                .clone();
            failing[0]["first_failed_at"].clone()
        };
        let stored_start = || async {
            let at: OffsetDateTime = sqlx::query_scalar(
                "SELECT missing_since FROM control_omissions WHERE pseudonym = $1 AND control = 'firewall'",
            )
            .bind(pseudonym.as_str())
            .fetch_one(&db)
            .await
            .unwrap();
            at
        };
        let mut missing = first.clone();
        missing.results.remove("firewall");

        let (_status, _body) = send_claim(&app, &key, &missing, None).await;
        let second = stored_start().await;
        assert_eq!(
            listed_start().await,
            json!(open_pact_core::timestamp::rfc3339_secs(second))
        );

        // An old pod handles the next claim, which reports the control again: it knows no omissions.
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        old_pod_claim(
            &db,
            &pseudonym,
            OffsetDateTime::now_utc(),
            devices::ClaimResult::Accepted,
            &[],
        )
        .await;

        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        let (_, nonce) = post_json(&app, "/v1/nonce", &Value::Null).await;
        missing.nonce = nonce["nonce"].as_str().unwrap().into();
        let (_status, _body) = send_claim(&app, &key, &missing, None).await;
        let (third, seen, claimed): (OffsetDateTime, OffsetDateTime, OffsetDateTime) =
            sqlx::query_as(
                "SELECT o.missing_since, o.seen_at, d.last_claim_at FROM control_omissions o \
                 JOIN devices d ON d.pseudonym = o.pseudonym AND d.manifest_hash = o.manifest_hash \
                 WHERE o.pseudonym = $1 AND o.control = 'firewall'",
            )
            .bind(pseudonym.as_str())
            .fetch_one(&db)
            .await
            .unwrap();
        assert!(
            third > second,
            "the miss starts again: {third} is not after {second}"
        );
        assert_eq!((third, seen), (claimed, claimed));
        assert_eq!(
            listed_start().await,
            json!(open_pact_core::timestamp::rfc3339_secs(third)),
            "the list shows the third claim's time"
        );

        // Two claims that a new pod stores one after the other keep the start.
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        let (_, nonce) = post_json(&app, "/v1/nonce", &Value::Null).await;
        missing.nonce = nonce["nonce"].as_str().unwrap().into();
        let (_status, _body) = send_claim(&app, &key, &missing, None).await;
        assert_eq!(stored_start().await, third, "the miss keeps its start");
    }

    /// The list shows a miss only while the newest claim still misses it. A claim an old pod handled
    /// reports the control as passing. The device also holds an enrolment under an older manifest, and
    /// a signed claim under that manifest, sent without manifest_toml, is denied at the claim endpoint
    /// before it evaluates anything: the omission stays stored, but no claim has missed the control
    /// since, so the list does not show it.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
    async fn the_list_hides_a_miss_after_an_old_pod_claim_and_a_new_pod_denial_before_evaluation() {
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        let (key, first) = enrolled_claim(&app, &db, DEMO).await;
        let pseudonym = Pseudonym::of(&PublicKey::from(&key));
        let startup = Manifest::parse(DEMO.as_bytes()).unwrap();
        let demo_hash = startup.hash().as_str().to_owned();
        let failing = || async {
            let listed: Vec<Value> =
                serde_json::from_str(&devices::list_json(&db, Some(&startup), None).await.unwrap())
                    .unwrap();
            let text = devices::list(&db, Some(&startup), None).await.unwrap();
            let row = listed
                .into_iter()
                .find(|row| {
                    row["pseudonym"] == pseudonym.as_str()
                        && row["manifest_hash"] == demo_hash.as_str()
                })
                .unwrap();
            (row["failing"].clone(), text)
        };
        let mut missing = first.clone();
        missing.results.remove("firewall");
        let (_status, _body) = send_claim(&app, &key, &missing, None).await;
        let (listed, text) = failing().await;
        assert_eq!(listed[0]["control"], "firewall", "{listed}");
        assert!(text.contains("firewall since"), "{text}");

        // An old pod handles the next claim, which reports the control as passing.
        old_pod_claim(
            &db,
            &pseudonym,
            OffsetDateTime::now_utc(),
            devices::ClaimResult::Accepted,
            &[],
        )
        .await;

        // The device also holds an enrolment under an older manifest. A claim under it, sent without
        // manifest_toml, is denied by the new pod at the claim endpoint before evaluation.
        let older = manifest_a();
        let older_hash = Manifest::parse(older.as_bytes())
            .unwrap()
            .hash()
            .as_str()
            .to_owned();
        testdb::enrolled_device(&db, pseudonym.as_str(), &older_hash).await;
        let older_claim = claim_under(&app, &key, &older).await;
        let (status, _) = send_claim(&app, &key, &older_claim, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (result, reasons): (String, Vec<String>) = sqlx::query_as(
            "SELECT last_result, last_reasons FROM devices WHERE pseudonym = $1 AND manifest_hash = $2",
        )
        .bind(pseudonym.as_str())
        .bind(&older_hash)
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(result, "denied");
        assert!(!reasons.is_empty(), "the denial keeps its reasons");

        let stored: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM control_omissions WHERE pseudonym = $1 AND control = 'firewall'",
        )
        .bind(pseudonym.as_str())
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(stored, 1, "the omission row stays until a claim evaluates");
        let (listed, text) = failing().await;
        assert_eq!(
            listed,
            json!([]),
            "no claim since the miss has missed the control"
        );
        assert!(!text.contains("firewall since"), "{text}");
    }

    /// A claim that the gateway denies before evaluation, such as one from a device clock more than
    /// five minutes ahead, leaves the list as the last evaluated claim left it: the miss stays listed
    /// with its start, and the next miss does not move it.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
    async fn a_claim_from_a_clock_ahead_keeps_the_listed_miss_and_its_start() {
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        let (key, first) = enrolled_claim(&app, &db, DEMO).await;
        let pseudonym = Pseudonym::of(&PublicKey::from(&key));
        let startup = Manifest::parse(DEMO.as_bytes()).unwrap();
        let mut missing = first.clone();
        missing.results.remove("firewall");
        let (_status, _body) = send_claim(&app, &key, &missing, None).await;
        let stored_start = || async {
            let at: OffsetDateTime = sqlx::query_scalar(
                "SELECT missing_since FROM control_omissions WHERE pseudonym = $1 AND control = 'firewall'",
            )
            .bind(pseudonym.as_str())
            .fetch_one(&db)
            .await
            .unwrap();
            at
        };
        let start = stored_start().await;
        let listed = || async {
            let rows: Vec<Value> =
                serde_json::from_str(&devices::list_json(&db, Some(&startup), None).await.unwrap())
                    .unwrap();
            rows[0]["failing"].clone()
        };
        assert_eq!(
            listed().await[0]["first_failed_at"],
            json!(open_pact_core::timestamp::rfc3339_secs(start))
        );

        // A claim whose time is more than five minutes ahead of the gateway is denied.
        let (_, nonce) = post_json(&app, "/v1/nonce", &Value::Null).await;
        let mut ahead = missing.clone();
        ahead.nonce = nonce["nonce"].as_str().unwrap().into();
        ahead.time = OffsetDateTime::now_utc() + time::Duration::minutes(10);
        let (status, _) = send_claim(&app, &key, &ahead, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        assert_eq!(stored_start().await, start, "the miss keeps its start");
        let failing = listed().await;
        assert_eq!(failing[0]["control"], "firewall", "{failing}");
        assert_eq!(
            failing[0]["first_failed_at"],
            json!(open_pact_core::timestamp::rfc3339_secs(start)),
            "{failing}"
        );
        assert_eq!(failing[0]["deadline"], Value::Null, "{failing}");
    }

    /// A claim denied for a missing control lists that control in the text list, and every control
    /// of the device has no deadline, also one that is still inside its grace.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
    async fn a_denied_claim_lists_every_control_without_a_deadline() {
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        let (key, first) = enrolled_claim(&app, &db, DEMO).await;
        let pseudonym = Pseudonym::of(&PublicKey::from(&key));
        let startup = Manifest::parse(DEMO.as_bytes()).unwrap();

        let mut both = first.clone();
        both.results.remove("firewall");
        both.results.insert("os_patch_age_days".into(), 40.into());
        let (_status, _body) = send_claim(&app, &key, &both, None).await;
        let listed: Vec<Value> =
            serde_json::from_str(&devices::list_json(&db, Some(&startup), None).await.unwrap())
                .unwrap();
        let row = listed
            .iter()
            .find(|row| row["pseudonym"] == pseudonym.as_str())
            .unwrap();
        assert_eq!(row["last_result"], "denied", "{row}");
        let failing = row["failing"].as_array().unwrap();
        let named: Vec<_> = failing
            .iter()
            .map(|f| f["control"].as_str().unwrap())
            .collect();
        assert_eq!(named.len(), 2, "{row}");
        assert!(
            named.contains(&"firewall") && named.contains(&"os_patch_age_days"),
            "{row}"
        );
        assert!(
            failing.iter().all(|f| f["deadline"].is_null()),
            "access is denied, so no control has a deadline left: {row}"
        );
        let text = devices::list(&db, Some(&startup), None).await.unwrap();
        assert!(
            text.lines()
                .any(|line| line.starts_with("    firewall since ") && line.ends_with(" UTC")),
            "{text}"
        );
    }

    /// `devices list --json` names each failing control with its start and deadline, and the text
    /// list names the same controls with the time they began.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn devices_list_names_each_failing_control_with_its_start() {
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        let (key, first) = enrolled_claim(&app, &db, DEMO).await;
        let mut stale = first.clone();
        stale.results.insert("os_patch_age_days".into(), 40.into());
        let (status, body) = send_claim(&app, &key, &stale, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let pseudonym = Pseudonym::of(&PublicKey::from(&key));
        let startup = Manifest::parse(DEMO.as_bytes()).unwrap();
        let listed: Vec<Value> =
            serde_json::from_str(&devices::list_json(&db, Some(&startup), None).await.unwrap())
                .unwrap();
        let row = listed
            .iter()
            .find(|row| row["pseudonym"] == pseudonym.as_str())
            .unwrap();
        let failing = row["failing"].as_array().unwrap();
        assert_eq!(failing.len(), 1, "{row}");
        assert_eq!(failing[0]["control"], "os_patch_age_days");
        let since = failing[0]["first_failed_at"].as_str().unwrap();
        assert!(since.ends_with('Z') && since.len() == 20, "{since}");
        let (stored_since, stored_deadline): (OffsetDateTime, Option<OffsetDateTime>) =
            sqlx::query_as(
                "SELECT first_failed_at, grace_ends_at FROM control_failures \
                 WHERE pseudonym = $1 AND control = 'os_patch_age_days'",
            )
            .bind(pseudonym.as_str())
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(
            since,
            open_pact_core::timestamp::rfc3339_secs(stored_since),
            "the start is the one the gateway stores"
        );
        assert_eq!(
            failing[0]["deadline"],
            json!(stored_deadline.map(open_pact_core::timestamp::rfc3339_secs)),
            "the deadline is the end the claim stored"
        );
        let text = devices::list(&db, Some(&startup), None).await.unwrap();
        assert!(
            text.lines().any(|line| {
                line.starts_with("    os_patch_age_days since ") && line.ends_with(" UTC")
            }),
            "{text}"
        );
    }

    /// `devices list --json` shows how the gateway decided the last claim of each enrolment.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn devices_list_shows_the_last_claim_decision_of_each_device() {
        let (app, db) = test_app_with(DEMO, 10, 100).await;
        let manifest = Manifest::parse(DEMO.as_bytes()).unwrap();
        let (key, first) = enrolled_claim(&app, &db, DEMO).await;
        let (idle, _) = enrolled_claim(&app, &db, DEMO).await;
        let last = |rows: Vec<Value>, key: &SigningKey| {
            let pseudonym = Pseudonym::of(&PublicKey::from(key));
            rows.into_iter()
                .find(|row| row["pseudonym"] == pseudonym.as_str())
                .unwrap()
        };
        let listed = || async {
            let text = devices::list_json(&db, None, None).await.unwrap();
            serde_json::from_str::<Vec<Value>>(&text).unwrap()
        };

        let row = last(listed().await, &key);
        assert_eq!(row["last_claim_at"], Value::Null);
        assert_eq!(row["last_result"], Value::Null);
        assert_eq!(row["last_reasons"], json!([]));

        let mut stale = first.clone();
        stale.results.insert("os_patch_age_days".into(), 40.into());
        let (status, body) = send_claim(&app, &key, &stale, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let row = last(listed().await, &key);
        assert_eq!(row["last_result"], "accepted_with_warnings");
        assert_eq!(row["last_reasons"], body["warnings"]);
        assert!(!row["last_reasons"].as_array().unwrap().is_empty());
        let at = row["last_claim_at"].as_str().unwrap().to_owned();
        assert!(at.ends_with('Z') && at.len() == 20, "{at}");

        let clean = fresh_claim(&app, &key, &manifest).await;
        let (status, body) = send_claim(&app, &key, &clean, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let row = last(listed().await, &key);
        assert_eq!(row["last_result"], "accepted");
        assert_eq!(row["last_reasons"], json!([]));

        let mut leaking = fresh_claim(&app, &key, &manifest).await;
        leaking
            .results
            .insert("firewall".into(), "fictional-secret-value".into());
        let (status, body) = send_claim(&app, &key, &leaking, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        let row = last(listed().await, &key);
        assert_eq!(row["last_result"], "denied");
        assert!(!row.to_string().contains("fictional-secret-value"), "{row}");

        sqlx::query("UPDATE devices SET state = 'revoked' WHERE pseudonym = $1")
            .bind(Pseudonym::of(&PublicKey::from(&key)).as_str())
            .execute(&db)
            .await
            .unwrap();
        let revoked = fresh_claim(&app, &key, &manifest).await;
        let (status, _) = send_claim(&app, &key, &revoked, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let row = last(listed().await, &key);
        assert_eq!(row["last_result"], "denied");
        assert_eq!(row["last_reasons"], json!(["device revoked"]));

        let row = last(listed().await, &idle);
        assert_eq!(
            row["last_result"],
            Value::Null,
            "another device is untouched"
        );
    }
}
