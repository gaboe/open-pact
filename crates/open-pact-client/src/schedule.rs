#![cfg_attr(
    dylint_lib = "gmac_lints",
    allow(large_file, reason = "split pending; tracked by the 800-line cap")
)]
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use open_pact_core::{CheckPeriod, Manifest, ManifestHash, OnConnect, Place, Schedule};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::ItText;
use crate::checks;
use crate::claim::{self, NotSent, Outcome};
use crate::device_config::{self, DeviceConfig, RunAs};
use crate::home::Home;
use crate::machine::{MachineClient, MachineState, same_windows_path};

const STATE: &str = "report-state.json";
/// What the job tells the owner: manifest changes, denials, log alarms and errors. The OS also
/// sends the job's output here where it can.
const JOB_LOG: &str = "schedule.log";
const JOB_LOG_LIMIT: u64 = 256 * 1024;
/// Files an earlier client left. `schedule off` removes them.
pub(crate) const HOME_LEFTOVER_FILES: &[&str] = &[
    "report-schedule.json",
    STATE,
    JOB_WAKE,
    "reports.jsonl",
    "reports.jsonl.tmp",
];
pub(crate) const HOME_REMOVE_FILES: &[&str] = &[
    "report-schedule.json",
    STATE,
    JOB_WAKE,
    "report-state.json.tmp",
    "report-schedule.json.tmp",
    "reports.jsonl",
    "reports.jsonl.tmp",
    JOB_LOG,
    "schedule.log.1",
    JOB_REFRESH,
];
/// How often the OS wakes the job. Each wake costs one process start and one probe; the check and
/// send periods come from the signed manifest, and a wake with nothing due exits at once.
const WAKE_MINUTES: u32 = 1;
const WAKE_SECS: u32 = WAKE_MINUTES * 60;
/// The wake period as Task Scheduler reports a trigger's repeat interval.
const WAKE_ISO: &str = "PT1M";
const LOCK: &str = "report-schedule.lock";
/// The format of `State` this client writes.
const STATE_FORMAT: u32 = 1;
/// The client version and path that last compared the job with its own definition.
const JOB_REFRESH: &str = "job-refresh.json";
/// The empty file whose modification time is the last wake of the job (see `touch_wake`). It holds
/// no data, so the background indicator reads the time of a wake without a write of the state. A
/// file of this name that holds data is not the client's (`wake_file_is_ours`): the client reads it
/// as no wake, never writes it and never removes it.
pub(crate) const JOB_WAKE: &str = "job-wake";

/// The `schedule` commands of the CLI, without the parser.
#[derive(Clone, Debug)]
pub enum Command {
    On {
        system: bool,
        user: bool,
        dry_run: bool,
        /// The profile a SYSTEM job reads. Only with `system`.
        user_home: Option<PathBuf>,
    },
    Off {
        dry_run: bool,
        /// Remove only the SYSTEM job of this home. When the home has no such job, the command
        /// changes nothing and fails with `SystemJobRefused`.
        system: bool,
    },
    Status,
    Run {
        system: bool,
        user_home: Option<PathBuf>,
    },
    Probe {
        address: String,
        name: Option<String>,
    },
}

/// Which OS job `schedule off` may remove: any job of this home, or only its SYSTEM job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OffScope {
    AnyJob,
    SystemJob,
}

/// Decides what a scoped `schedule off` does with the task it found. `Ok(false)` goes on with the
/// removal, `Ok(true)` means the home has no task at all, so there is nothing to remove. A task
/// that is not the SYSTEM job of this client (a user task, or a SYSTEM task with other actions)
/// fails with `SystemJobRefused`.
fn scoped_off(scope: OffScope, task: &SystemTask) -> Result<bool> {
    match (scope, task) {
        (OffScope::AnyJob, _) | (OffScope::SystemJob, SystemTask::Ours { .. }) => Ok(false),
        (OffScope::SystemJob, SystemTask::Missing) => Ok(true),
        (OffScope::SystemJob, _) => Err(crate::SystemJobRefused.into()),
    }
}

enum Operation {
    Install {
        system: bool,
        user_home: Option<PathBuf>,
        /// A SYSTEM update keeps the state of the running job.
        keep_state: bool,
    },
    Uninstall {
        system: bool,
    },
    Run {
        system: bool,
        user_home: Option<PathBuf>,
    },
}

/// Why a scheduled run sends a claim. It never leaves the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Trigger {
    Connect,
    Event,
    Periodic,
}

impl Trigger {
    fn name(self) -> &'static str {
        match self {
            Trigger::Connect => "connect",
            Trigger::Event => "event",
            Trigger::Periodic => "periodic",
        }
    }
}

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
struct State {
    /// Whether the last wake found the VPN answering.
    vpn_up: bool,
    #[serde(default)]
    reconnect_pending: bool,
    last_success: Option<i64>,
    /// The last time the gateway answered an attempt, with a verdict or without one (waiting for
    /// approval, revoked, accept pending). No periodic or connect claim comes sooner than
    /// `interval` after it.
    #[serde(default)]
    last_attempt: Option<i64>,
    /// What the job log last said about the outcome, so the same news is written once.
    #[serde(default)]
    last_note: Option<String>,
    #[serde(default)]
    last_events: Option<checks::EventMarkers>,
    #[serde(default)]
    event_baseline: Option<EventBaseline>,
    /// The results of the last claim the gateway answered with a verdict to this job: what the
    /// job knows the gateway holds. A manual `check` never changes it.
    #[serde(default)]
    last_compliance: Option<BTreeMap<String, bool>>,
    /// The results of the last attempt that ended without a verdict. It tells the gateway nothing,
    /// so it never replaces `last_compliance`. A claim the gateway answers clears it.
    #[serde(default)]
    last_attempted_compliance: Option<BTreeMap<String, bool>>,
    /// The signed manifest of the last wake that checked. An attempt that ended without a verdict
    /// holds only under it: `accept` signs a new one, and the pass that attempt carried is
    /// claimed at the next check.
    #[serde(default)]
    checked_under: Option<ManifestHash>,
    /// The results of the last check, whether or not a claim followed.
    #[serde(default)]
    last_observed_compliance: Option<BTreeMap<String, bool>>,
    /// What each control found at the last check, whether or not a claim followed. The account that
    /// a SYSTEM job runs for reads it, so the app shows the values that the job measured, not only
    /// the ones of the last claim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_results: Option<BTreeMap<String, open_pact_core::ControlValue>>,
    /// What the checks found behind the values of `last_results` that fail, for the controls that
    /// have a cause. The app shows why a value fails from it. A state of an older client has none.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::checks::lenient_causes"
    )]
    last_causes: Option<BTreeMap<String, Vec<crate::checks::Cause>>>,
    /// A news the job owes besides a pass or fail change: a log event, a forced removal.
    #[serde(default)]
    event_pending: bool,
    /// A result got worse, or a failing control passes again, and no claim carried that yet.
    #[serde(default)]
    change_pending: bool,
    /// 0 for a file that an earlier client wrote; see `State::migrate`.
    #[serde(default)]
    format: u32,
    /// When the last wake that checked started, so the period counts from the wake and not from
    /// the end of its check. A connect clears it, so the first wake on the VPN checks.
    #[serde(default)]
    last_check: Option<i64>,
    /// When each control that fails now first failed on this device, for the local grace.
    #[serde(default)]
    first_failed: BTreeMap<String, i64>,
    /// The controls of `first_failed` that showed a known failing value (not `unknown`) since their
    /// start. An `unknown` of such a control keeps the control's own grace, as the gateway counts it.
    /// A file without the field has no mark: today's `unknown_grace` for an `unknown`.
    #[serde(default)]
    value_seen: BTreeSet<String>,
    /// A removal at grace expiry failed and its claim was already forced, so the next check that
    /// fails the same way does not force another.
    #[serde(default)]
    removal_failed: bool,
    /// The client version that last ran this job, so the job log names each version once.
    #[serde(default)]
    client_version: Option<String>,
    /// When the job last told the user that the company requires a newer client, so it tells once
    /// in 24 hours. Cleared by a claim that the gateway answers without the client-version reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    version_notice: Option<crate::notify::Told>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
struct EventBaseline {
    security_log_cleared: bool,
    antimalware_detection: bool,
}

impl State {
    fn observe(&mut self, vpn_up: bool) {
        if vpn_up && !self.vpn_up {
            self.reconnect_pending = true;
            self.last_check = None;
        }
        self.vpn_up = vpn_up;
    }

    /// The last answered attempt is older than the interval, or there is none, or the clock ran
    /// back past it.
    fn interval_elapsed(&self, now: i64, interval: i64) -> bool {
        self.last_attempt
            .max(self.last_success)
            .is_none_or(|last| now < last || now.saturating_sub(last) >= interval)
    }

    /// The gateway answered an attempt less than `within` seconds ago.
    fn answered_within(&self, now: i64, within: i64) -> bool {
        self.last_attempt
            .max(self.last_success)
            .is_some_and(|last| now >= last && now - last < within)
    }

    /// The last checking wake started `period` ago less the margin, or there is none, or the
    /// clock ran back.
    fn check_older_than(&self, now: i64, period: i64) -> bool {
        let due_after = period - CHECK_MARGIN_SECS.min((period - WAKE_SECS as i64).max(0));
        self.last_check
            .is_none_or(|last| now < last || now - last >= due_after)
    }

    /// Notes when each control first failed on this device, and forgets a control that passes or
    /// is no longer required. A known failing value in `results` marks the failure: an `unknown`
    /// after it keeps the grace of the control. The mark goes with the start.
    fn observe_failures(
        &mut self,
        compliance: &BTreeMap<String, bool>,
        results: &BTreeMap<String, open_pact_core::ControlValue>,
        now: i64,
    ) {
        self.first_failed
            .retain(|id, _| compliance.get(id) == Some(&false));
        self.value_seen
            .retain(|id| self.first_failed.contains_key(id));
        for (id, compliant) in compliance {
            if !compliant {
                self.first_failed.entry(id.clone()).or_insert(now);
                if results.get(id).is_some_and(|value| value != "unknown") {
                    self.value_seen.insert(id.clone());
                }
            }
        }
    }

    fn new_events(&self, current: checks::EventMarkerReads) -> bool {
        let baseline = self.baseline();
        let previous = self.last_events.unwrap_or_default();
        newer(
            current.security_log_cleared,
            baseline.security_log_cleared,
            previous.security_log_cleared,
        ) || newer(
            current.antimalware_detection,
            baseline.antimalware_detection,
            previous.antimalware_detection,
        )
    }

    /// A result that gets worse than the last check, or a control that the last sent claim showed
    /// failing and that passes now, makes the next claim due at once. A pass or fail that stays the
    /// same does not, and neither does a pass that the last attempt without a verdict already
    /// carried: that attempt waits for its interval.
    fn observe_compliance(&mut self, current: &BTreeMap<String, bool>) {
        if let Some(previous) = self
            .last_observed_compliance
            .as_ref()
            .or(self.last_compliance.as_ref())
            && current
                .iter()
                .any(|(id, compliant)| !compliant && previous.get(id) == Some(&true))
        {
            self.change_pending = true;
        }
        if let Some(sent) = self.last_compliance.as_ref()
            && current.iter().any(|(id, compliant)| {
                *compliant
                    && sent.get(id) == Some(&false)
                    && self
                        .last_attempted_compliance
                        .as_ref()
                        .and_then(|attempted| attempted.get(id))
                        != Some(&true)
            })
        {
            self.change_pending = true;
        }
        self.last_observed_compliance = Some(current.clone());
    }

    /// A claim is owed at once: a pass or fail change, or other news.
    fn claim_pending(&self) -> bool {
        self.event_pending || self.change_pending
    }

    /// A state file of the first format (no `format` field) wrote the result of an attempt that
    /// ended without a verdict into `last_compliance`, and its timestamps cannot tell which
    /// record that is. Keep no baseline, so no recovery claim fires until the next claim the
    /// gateway answers sets one.
    fn migrate(&mut self) {
        if self.format >= STATE_FORMAT {
            return;
        }
        self.last_compliance = None;
        self.format = STATE_FORMAT;
    }

    /// The wake starts its checks under the signed `manifest`. A new manifest ends the
    /// suppression of a repeated attempt: `accept` signs it, and the pass that attempt carried
    /// goes out at the next check.
    fn begin_check(&mut self, manifest: &ManifestHash) {
        if self.checked_under.as_ref() != Some(manifest) {
            self.last_attempted_compliance = None;
            self.checked_under = Some(manifest.clone());
        }
    }

    fn acknowledged(&mut self, now: i64, events: checks::EventMarkerReads) {
        self.last_success = Some(now);
        self.last_attempt = Some(now);
        self.reconnect_pending = false;
        self.merge_events(events);
    }

    /// The gateway answered without a verdict on the claim: the device waits for approval, IT
    /// revoked it, or the manifest awaits `accept`. That counts as the attempt, so the job asks
    /// again only after the interval. The gateway learned no result, so the sent result stays.
    fn attempted(
        &mut self,
        now: i64,
        events: checks::EventMarkerReads,
        compliance: BTreeMap<String, bool>,
    ) {
        self.last_attempt = Some(now);
        self.reconnect_pending = false;
        self.merge_events(events);
        self.last_attempted_compliance = Some(compliance);
        self.event_pending = false;
        self.change_pending = false;
    }

    /// What a finished attempt does to the state. No answer at all (a network error) never gets
    /// here, so the next run tries again.
    fn record(
        &mut self,
        outcome: &Outcome,
        now: i64,
        events: checks::EventMarkerReads,
        compliance: BTreeMap<String, bool>,
    ) {
        match outcome {
            Outcome::NotSent(NotSent::OffVpn) => self.sent(false, now, events, compliance),
            outcome if outcome.delivered() => self.sent(true, now, events, compliance),
            _ => self.attempted(now, events, compliance),
        }
    }

    fn sent(
        &mut self,
        acknowledged: bool,
        now: i64,
        events: checks::EventMarkerReads,
        compliance: BTreeMap<String, bool>,
    ) {
        if acknowledged {
            self.acknowledged(now, events);
            self.last_compliance = Some(compliance);
            self.last_attempted_compliance = None;
            self.event_pending = false;
            self.change_pending = false;
        } else {
            self.observe(false);
        }
    }

    fn baseline(&self) -> EventBaseline {
        self.event_baseline.unwrap_or(EventBaseline {
            security_log_cleared: self.last_events.is_some(),
            antimalware_detection: self.last_events.is_some(),
        })
    }

    fn establish_baseline(&mut self, events: checks::EventMarkerReads) {
        let mut markers = self.last_events.unwrap_or_default();
        let mut baseline = self.baseline();
        if !baseline.security_log_cleared
            && let checks::EventMarkerRead::Read(timestamp) = events.security_log_cleared
        {
            markers.security_log_cleared = timestamp;
            baseline.security_log_cleared = true;
        }
        if !baseline.antimalware_detection
            && let checks::EventMarkerRead::Read(timestamp) = events.antimalware_detection
        {
            markers.antimalware_detection = timestamp;
            baseline.antimalware_detection = true;
        }
        if baseline.security_log_cleared || baseline.antimalware_detection {
            self.last_events = Some(markers);
            self.event_baseline = Some(baseline);
        }
    }

    fn merge_events(&mut self, events: checks::EventMarkerReads) {
        let mut markers = self.last_events.unwrap_or_default();
        let mut baseline = self.baseline();
        if let checks::EventMarkerRead::Read(timestamp) = events.security_log_cleared {
            markers.security_log_cleared = timestamp;
            baseline.security_log_cleared = true;
        }
        if let checks::EventMarkerRead::Read(timestamp) = events.antimalware_detection {
            markers.antimalware_detection = timestamp;
            baseline.antimalware_detection = true;
        }
        if baseline.security_log_cleared || baseline.antimalware_detection {
            self.last_events = Some(markers);
            self.event_baseline = Some(baseline);
        }
    }
}

fn newer(current: checks::EventMarkerRead, initialized: bool, previous: Option<i64>) -> bool {
    initialized
        && matches!(current, checks::EventMarkerRead::Read(Some(current))
            if previous.is_none_or(|previous| current > previous))
}

/// A connect claim comes at most this often (seconds). A VPN that flaps does not flood the gateway:
/// the claim that went out within this window already proves the device, and any change in a
/// result still sends at once.
pub const CONNECT_REUSE_SECS: i64 = 5 * 60;
/// A check falls due this long before its period ends, counted from the start of the last
/// checking wake, and never into the last wake period (a one-minute period has none). It covers the lateness or earliness of a wake
/// and the time the check and the send take, so a result that changes right after one check is
/// sent within the period (five minutes by default) plus one check, not a wake later.
const CHECK_MARGIN_SECS: i64 = 30;
/// How often a device that sends on any network, off the VPN, runs its checks.
const ELSEWHERE_CHECK_SECS: i64 = 5 * 60;
/// The shortest check period on Windows. It was set when one check started PowerShell. Lower it
/// only after `check --dry-run --timings` shows a median cost of the native reads that the fleet
/// accepts.
const WINDOWS_CHECK_FLOOR_SECS: i64 = 5 * 60;

fn check_floor_secs() -> i64 {
    if cfg!(windows) {
        WINDOWS_CHECK_FLOOR_SECS
    } else {
        0
    }
}

/// What one wake does, decided before any check runs.
#[derive(Debug, PartialEq, Eq)]
struct Plan {
    /// Run the checks now. A wake that runs none exits after its probe.
    check: bool,
    /// Send a claim after the checks, and why. A result that gets worse, or a failing control that
    /// passes again, during the checks adds an `Event` send; ask again after them.
    send: Option<Trigger>,
}

impl Plan {
    fn idle(&self) -> bool {
        !self.check && self.send.is_none()
    }
}

/// How far ahead `next_due` looks. A send interval is at most 24 hours.
const HORIZON_SECS: i64 = 3 * 24 * 60 * 60;

/// The first second at or after `now` where `due` holds, if it holds within the horizon. `due`
/// only turns from false to true as time passes.
fn first_time(now: i64, due: impl Fn(i64) -> bool) -> Option<i64> {
    if due(now) {
        return Some(now);
    }
    let end = now.saturating_add(HORIZON_SECS);
    if !due(end) {
        return None;
    }
    let (mut low, mut high) = (now, end);
    while high - low > 1 {
        let middle = low + (high - low) / 2;
        if due(middle) {
            high = middle;
        } else {
            low = middle;
        }
    }
    Some(high)
}

/// When the next check and the next claim fall due if the device stays where the last wake found
/// it. Derived from `plan`, so it says what the job will do.
#[derive(Debug, PartialEq, Eq)]
struct NextDue {
    check: Option<i64>,
    send: Option<i64>,
}

fn next_due(schedule: &Schedule, state: &State, now: i64) -> NextDue {
    let place = if state.vpn_up {
        Place::Vpn
    } else {
        Place::Elsewhere
    };
    let floor = check_floor_secs();
    NextDue {
        check: first_time(now, |at| plan(schedule, state, place, at, floor).check),
        send: first_time(now, |at| {
            plan(schedule, state, place, at, floor).send.is_some()
        }),
    }
}

fn time_text(time: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(time).map_or_else(
        |_| "an unknown time".to_owned(),
        open_pact_core::timestamp::rfc3339_secs,
    )
}

/// What `schedule status` and `accept` say about the job's next steps.
fn next_due_lines(schedule: &Schedule, state: &State, now: i64) -> Vec<String> {
    let next = next_due(schedule, state, now);
    let off_vpn = !state.vpn_up && !schedule.may_send(Place::Elsewhere);
    let line = |what: &str, due: Option<i64>| match due {
        Some(time) if time <= now => format!("Next {what} due: at the next wake, within a minute."),
        Some(time) => format!("Next {what} due: {}.", time_text(time)),
        None if off_vpn => format!(
            "Next {what} due: none while the VPN does not answer. The job only tests whether it does."
        ),
        None => format!("Next {what} due: none within three days."),
    };
    let mut lines = Vec::new();
    if let Some(last) = state.last_check {
        lines.push(format!("Last check: {}.", time_text(last)));
    }
    lines.push(line("check", next.check));
    lines.push(line("claim", next.send));
    lines
}

/// The home that holds the job's saved state: the client home for a user job, the protected
/// directory of the SYSTEM job on Windows.
fn job_state_home(home: &Home, run_as: RunAs, _executable: &Path) -> Result<Home> {
    let absolute = Home(schedule_home(&home.0, true)?);
    match run_as {
        RunAs::User => Ok(absolute),
        RunAs::System if crate::claim::current_os()? == open_pact_core::Os::Windows => Ok(Home(
            windows_protected_state_path(&absolute, &crate::machine::machine_path())?,
        )),
        RunAs::System => bail!("a SYSTEM job exists only on Windows"),
    }
}

/// `next_due_lines` from the saved state of the job that runs (`run_as`), or from a fresh state
/// when the job has not run yet. A state that cannot be read is said so: it is not a new job.
pub(crate) fn next_due_text(
    home: &Home,
    run_as: RunAs,
    schedule: &Schedule,
    executable: &Path,
) -> Vec<String> {
    due_text(job_state_home(home, run_as, executable), schedule)
}

fn due_text(state_home: Result<Home>, schedule: &Schedule) -> Vec<String> {
    match state_home.and_then(|state_home| state_home.read_json::<State>(STATE)) {
        Ok(state) => next_due_lines(
            schedule,
            &state.unwrap_or_default(),
            time::OffsetDateTime::now_utc().unix_timestamp(),
        ),
        Err(error) => vec![format!(
            "Next check and claim: unknown. The job's saved state cannot be read ({error:#})."
        )],
    }
}

/// The decision of one wake. Pure: the caller probes for `place`, reads `state` and the clock,
/// and then does only what the plan names.
///
/// - Checks: on the VPN every `check` of the schedule and on the first wake after a connect;
///   elsewhere only where the schedule sends from any network, every five minutes. A claim that is
///   due always runs fresh checks first. `check_floor` raises the VPN check period (Windows).
/// - Sends: where the schedule allows a claim at this place, at once when a result got worse or a
///   failing control passes again, at once on a connect (unless a claim was answered within the
///   last five minutes; the flat 0.7 form waits for its interval), and when the interval has passed.
fn plan(schedule: &Schedule, state: &State, place: Place, now: i64, check_floor: i64) -> Plan {
    let connect = place == Place::Vpn && state.reconnect_pending;
    let send = schedule.period(place).and_then(|period| {
        if state.claim_pending() {
            Some(Trigger::Event)
        } else if connect
            && schedule.on_connect() == Some(OnConnect::Send)
            && !state.answered_within(now, CONNECT_REUSE_SECS)
        {
            Some(Trigger::Connect)
        } else if state.interval_elapsed(now, period.as_secs()) {
            Some(if connect {
                Trigger::Connect
            } else {
                Trigger::Periodic
            })
        } else {
            None
        }
    });
    let check_period = match place {
        Place::Vpn => schedule
            .vpn_check_period()
            .map_or(CheckPeriod::DEFAULT.as_secs(), |period| period.as_secs())
            .max(check_floor),
        Place::Elsewhere => ELSEWHERE_CHECK_SECS.max(check_floor),
    };
    let checks_here = match place {
        Place::Vpn => true,
        Place::Elsewhere => schedule.may_send(place),
    };
    Plan {
        check: send.is_some() || (checks_here && state.check_older_than(now, check_period)),
        send,
    }
}

async fn probe_process(command: &mut tokio::process::Command, limit: Duration) -> bool {
    // The job program has no console: a console child would open a window at every wake.
    crate::child_window::hide_async(command)
        .kill_on_drop(true)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let Ok(mut child) = command.spawn() else {
        return false;
    };
    match tokio::time::timeout(limit, child.wait()).await {
        Ok(Ok(status)) => status.success(),
        _ => {
            let _ = child.kill().await;
            false
        }
    }
}

/// Whether the VPN answers at `probe`. With `name`, the answer must also be a TLS connection whose
/// certificate is valid for `name`.
pub(crate) async fn vpn_up(probe: &str, name: Option<&str>, executable: &Path) -> bool {
    let Some(name) = name else {
        return tcp_up(probe, executable).await;
    };
    if let Ok(address) = probe.parse::<std::net::SocketAddr>() {
        return named_up(address, name, Vec::new()).await;
    }
    // System DNS can block indefinitely. Only a separate process can be cancelled.
    probe_process(
        tokio::process::Command::new(executable).args([
            "schedule",
            "probe",
            "--address",
            probe,
            "--name",
            name,
        ]),
        NAMED_PROBE_LIMIT,
    )
    .await
}

/// Whether any of the probes answers. They all run at once and the first answer decides, so a
/// wake waits for the fastest answer, not for each probe in turn. No probe means no answer.
pub(crate) async fn any_vpn_up(probes: &[open_pact_core::Probe], executable: &Path) -> bool {
    let mut tasks = tokio::task::JoinSet::new();
    for probe in probes {
        let address = probe.address.as_str().to_owned();
        let name = probe.name.as_ref().map(|name| name.as_str().to_owned());
        let executable = executable.to_path_buf();
        tasks.spawn(async move { vpn_up(&address, name.as_deref(), &executable).await });
    }
    while let Some(answer) = tasks.join_next().await {
        if matches!(answer, Ok(true)) {
            return true;
        }
    }
    false
}

async fn tcp_up(probe: &str, executable: &Path) -> bool {
    if let Ok(address) = probe.parse::<std::net::SocketAddr>() {
        return matches!(
            tokio::time::timeout(
                Duration::from_secs(2),
                tokio::net::TcpStream::connect(address)
            )
            .await,
            Ok(Ok(_))
        );
    }
    // System DNS can block indefinitely. Only a separate process can be cancelled.
    probe_process(
        tokio::process::Command::new(executable).args(["schedule", "probe", "--address", probe]),
        Duration::from_secs(2),
    )
    .await
}

/// The whole named probe, DNS included, must finish within this limit.
const NAMED_PROBE_LIMIT: Duration = Duration::from_secs(5);

/// A TLS connection to `address` that completes with a certificate valid for `name`. The name is
/// never looked up in DNS. The connection goes to `address`, and `name` sets only the SNI and the
/// certificate check. Any HTTP status counts, because the handshake is what proves the host.
async fn named_up(
    address: std::net::SocketAddr,
    name: &str,
    roots: Vec<rustls::pki_types::CertificateDer<'static>>,
) -> bool {
    let Ok(builder) = crate::gateway::client_builder(&roots) else {
        return false;
    };
    let Ok(client) = builder
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(NAMED_PROBE_LIMIT)
        .resolve(name, address)
        .build()
    else {
        return false;
    };
    client
        .get(format!("https://{name}:{}/", address.port()))
        .send()
        .await
        .is_ok()
}

fn check_probe(address: &str) -> Result<()> {
    open_pact_core::ProbeAddress::try_from(address.to_owned()).map_err(anyhow::Error::msg)?;
    Ok(())
}

pub(crate) fn probe_blocking(address: &str) -> Result<()> {
    use std::net::{TcpStream, ToSocketAddrs};
    check_probe(address)?;
    for address in address.to_socket_addrs()? {
        if TcpStream::connect_timeout(&address, Duration::from_secs(2)).is_ok() {
            return Ok(());
        }
    }
    bail!("VPN probe failed")
}

/// The `schedule probe` command: exits with success only when the probe connects, and with `name`
/// only when the TLS check passes too.
pub(crate) async fn probe_command(address: &str, name: Option<&str>) -> Result<()> {
    let Some(name) = name else {
        return probe_blocking(address);
    };
    check_probe(address)?;
    for address in tokio::net::lookup_host(address).await? {
        if named_up(address, name, Vec::new()).await {
            return Ok(());
        }
    }
    bail!("VPN probe failed")
}

struct ScheduleLock(File);

impl Drop for ScheduleLock {
    fn drop(&mut self) {
        // A concurrent spawn can inherit the descriptor until exec closes it.
        let _ = self.0.unlock();
    }
}

fn lock_path(path: &Path) -> Result<ScheduleLock> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)?;
    match file.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => {
            bail!("another schedule command is running");
        }
        Err(std::fs::TryLockError::Error(error)) => return Err(error.into()),
    }
    Ok(ScheduleLock(file))
}

fn lock(home: &Home) -> Result<ScheduleLock> {
    let mut directory = std::fs::DirBuilder::new();
    directory.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        directory.mode(0o700);
    }
    directory.create(&home.0)?;
    lock_path(&home.file(LOCK))
}

fn lock_system_state(home: &Home) -> Result<ScheduleLock> {
    let parent = home.0.parent().context("SYSTEM state parent is missing")?;
    let mut directory = std::fs::DirBuilder::new();
    directory.recursive(true);
    directory.create(parent)?;
    let lock = home.0.with_extension("lock");
    match lock_path(&lock) {
        Ok(lock) => Ok(lock),
        Err(error)
            if error
                .to_string()
                .contains("another schedule command is running") =>
        {
            Err(error).context("SYSTEM job state is in use; retry this command")
        }
        Err(error) => Err(error).context(format!(
            "cannot lock SYSTEM job state at {}; run from an elevated prompt",
            home.0.display()
        )),
    }
}

/// How long a SYSTEM removal waits for a tick that still runs: first for the state lock, then for
/// the protected binary to be free.
const SYSTEM_WAIT: Duration = Duration::from_secs(30);
const SYSTEM_WAIT_STEP: Duration = Duration::from_millis(250);

fn is_state_in_use(error: &anyhow::Error) -> bool {
    format!("{error:#}").contains("SYSTEM job state is in use")
}

/// Runs `attempt` again after `step` while it fails with "SYSTEM job state is in use", for at
/// most `budget`. The last error stays unchanged when the budget runs out or the error differs.
fn retry_while_state_in_use<T>(
    budget: Duration,
    step: Duration,
    mut sleep: impl FnMut(Duration),
    mut attempt: impl FnMut() -> Result<T>,
) -> Result<T> {
    let mut waited = Duration::ZERO;
    loop {
        match attempt() {
            Err(error) if is_state_in_use(&error) && waited < budget => {
                let pause = step.min(budget - waited);
                sleep(pause);
                waited += pause;
            }
            other => return other,
        }
    }
}

fn save<T: Serialize>(home: &Home, name: &str, value: &T) -> Result<()> {
    let temp = home.file(&format!("{name}.tmp"));
    remove_if_exists(&temp)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mode = std::fs::metadata(home.file(name))
            .map(|metadata| metadata.permissions().mode() & 0o600)
            .unwrap_or(0o600);
        options.mode(mode);
    }
    let mut file = options.open(&temp)?;
    let result = (|| -> Result<()> {
        use std::io::Write;
        file.write_all(&serde_json::to_vec_pretty(value)?)?;
        file.sync_all()?;
        std::fs::rename(&temp, home.file(name))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result?;
    Ok(())
}

pub(crate) fn text(path: &Path) -> Result<&str> {
    let text = path.to_str().context("scheduler paths must be UTF-8")?;
    if text.chars().any(char::is_control) {
        bail!("scheduler path contains a control character");
    }
    Ok(text)
}

pub(crate) fn xml(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn systemd_arg(raw: &str) -> String {
    format!(
        "\"{}\"",
        raw.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('%', "%%")
            .replace('$', "$$")
    )
}

/// One argument of a command line, quoted only where Windows needs it, as Rust's own spawn does.
fn windows_command_line_arg(raw: &str) -> String {
    if !raw.is_empty() && !raw.contains([' ', '\t', '"']) {
        return raw.to_owned();
    }
    windows_arg(raw)
}

fn windows_arg(raw: &str) -> String {
    let mut out = String::from("\"");
    let mut slashes = 0;
    for c in raw.chars() {
        if c == '\\' {
            slashes += 1;
            continue;
        }
        out.push_str(&"\\".repeat(if c == '"' { slashes * 2 + 1 } else { slashes }));
        out.push(c);
        slashes = 0;
    }
    out.push_str(&"\\".repeat(slashes * 2));
    out.push('"');
    out
}

/// The console client of Windows and the program of its per-user task, which has no console.
const WINDOWS_CLIENT: &str = "open-pact-client.exe";
/// The name of the release file, which a Scoop install keeps as it is.
const WINDOWS_RELEASE_CLIENT: &str = "open-pact-client-x86_64-pc-windows-msvc.exe";
const WINDOWS_JOB_PROGRAM: &str = "open-pact-client-job.exe";

/// The program that the per-user Windows task runs for the client `executable`: the job program in
/// the same folder when `exists` finds it, else `executable`. Only the console client is
/// replaced, so a path that names anything else (a test, a renamed copy) stays as it is. The path
/// is read as a Windows path whatever the host is.
fn windows_user_program(executable: &Path, exists: impl Fn(&Path) -> bool) -> PathBuf {
    let path = executable.to_string_lossy();
    let split = path.rfind(['\\', '/']).map_or(0, |index| index + 1);
    let (folder, name) = path.split_at(split);
    if !name.eq_ignore_ascii_case(WINDOWS_CLIENT)
        && !name.eq_ignore_ascii_case(WINDOWS_RELEASE_CLIENT)
    {
        return executable.to_path_buf();
    }
    let program = PathBuf::from(format!("{folder}{WINDOWS_JOB_PROGRAM}"));
    if exists(&program) {
        program
    } else {
        executable.to_path_buf()
    }
}

#[derive(Clone)]
struct Job {
    id: String,
    argv: Vec<String>,
    /// Where the OS sends the job's output. Task Scheduler cannot, so the job also writes its own
    /// notes there.
    log: String,
    /// The bundle id of the app that holds the program, when it is inside one. macOS shows the
    /// job under that app's name in Login Items.
    bundle: Option<String>,
    /// The account that a SYSTEM job runs for. Only it may start the task from its own session.
    reader_sid: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TaskRunAs {
    CurrentUser,
    System,
}

#[derive(Clone, Copy)]
enum RegistrationAction {
    Install(TaskRunAs),
    Uninstall,
}

impl RegistrationAction {
    fn installs(self) -> bool {
        matches!(self, Self::Install(_))
    }
}

/// The bundle id of the enclosing `.app` of `program`, read from its `Contents/Info.plist`.
/// `None` when the program is not inside an app, or the app has no readable bundle id.
#[cfg(target_os = "macos")]
fn associated_bundle(program: &Path) -> Option<String> {
    let app = program
        .ancestors()
        .find(|dir| dir.extension().is_some_and(|ext| ext == "app"))?;
    let info = plist::Value::from_file(app.join("Contents").join("Info.plist")).ok()?;
    let value = info
        .as_dictionary()?
        .get("CFBundleIdentifier")?
        .as_string()?
        .trim();
    (!value.is_empty()).then(|| value.to_owned())
}

/// Only macOS shows a job under its app, so the other systems never read the bundle.
#[cfg(not(target_os = "macos"))]
fn associated_bundle(_program: &Path) -> Option<String> {
    None
}

/// The first 16 hex digits of the SHA-256 of the home path: what ties an OS registration to one
/// home. The job and the menu bar item of a home carry it in their ids.
pub(crate) fn home_hash(home: &Path) -> Result<String> {
    Ok(hex::encode(Sha256::digest(text(home)?.as_bytes()))[..16].to_owned())
}

/// The id of the OS job of `home`.
fn task_id(home: &Path) -> Result<String> {
    Ok(format!("org.open-pact.report.{}", home_hash(home)?))
}

impl Job {
    fn new(executable: &Path, home: &Path) -> Result<Self> {
        Ok(Self {
            id: task_id(home)?,
            argv: vec![
                text(executable)?.into(),
                "--home".into(),
                text(home)?.into(),
                "schedule".into(),
                "run".into(),
            ],
            log: text(&home.join(JOB_LOG))?.into(),
            bundle: associated_bundle(executable),
            reader_sid: None,
        })
    }

    /// The SYSTEM task lets this account, and no other non-administrator, start it.
    fn with_reader(mut self, sid: Option<String>) -> Self {
        self.reader_sid = sid.filter(|sid| crate::machine::is_account_sid(sid));
        self
    }

    /// The per-user task of Windows runs `open-pact-client-job.exe`, which has no console, when it
    /// sits beside the console client. Else the job keeps the console client. A SYSTEM job never
    /// calls this: it runs the machine client in session 0.
    fn with_windows_user_program(mut self, exists: impl Fn(&Path) -> bool) -> Self {
        let program = windows_user_program(Path::new(&self.argv[0]), exists);
        self.argv[0] = program.to_string_lossy().into_owned();
        self
    }

    /// `with_windows_user_program` on Windows, with `exists` for the files; the job of any other OS
    /// as it is. Every place that builds the per-user job calls this one, so the install, the
    /// observation and the refresh all name the same program.
    fn with_user_os(self, os: open_pact_core::Os, exists: impl Fn(&Path) -> bool) -> Self {
        if os == open_pact_core::Os::Windows {
            self.with_windows_user_program(exists)
        } else {
            self
        }
    }

    /// `with_user_os` with the real files.
    fn for_user_os(self, os: open_pact_core::Os) -> Self {
        self.with_user_os(os, Path::is_file)
    }

    /// The job runs as SYSTEM, so `~` paths come from `user_home`, not from the
    /// SYSTEM profile.
    fn for_system(mut self, user_home: &Path) -> Result<Self> {
        validate_windows_home(user_home)?;
        self.argv.extend([
            "--system".into(),
            "--user-home".into(),
            text(user_home)?.into(),
        ]);
        Ok(self)
    }

    fn plist(&self) -> String {
        let args = self
            .argv
            .iter()
            .map(|arg| format!("<string>{}</string>", xml(arg)))
            .collect::<Vec<_>>()
            .join("\n");
        let associated = self.bundle.as_ref().map_or_else(String::new, |bundle| {
            format!(
                "<key>AssociatedBundleIdentifiers</key><array><string>{}</string></array>\n",
                xml(bundle)
            )
        });
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>{}</string>
<key>ProgramArguments</key><array>{args}</array>
{associated}<key>StartInterval</key><integer>{WAKE_SECS}</integer>
<key>RunAtLoad</key><true/>
<key>StandardOutPath</key><string>{log}</string>
<key>StandardErrorPath</key><string>{log}</string>
</dict></plist>
"#,
            self.id,
            log = xml(&self.log)
        )
    }

    fn service(&self) -> String {
        let args = self
            .argv
            .iter()
            .enumerate()
            .map(|(index, arg)| {
                // Systemd expands environment variables in arguments, but not in the executable.
                if index == 0 {
                    systemd_arg(arg).replace("$$", "$")
                } else {
                    systemd_arg(arg)
                }
            })
            .collect::<Vec<_>>()
            .join(" ");
        let log = self.log.replace('%', "%%");
        format!(
            "[Unit]\nDescription=Open-pact scheduled claim\n[Service]\nType=oneshot\nStandardOutput=append:{log}\nStandardError=append:{log}\nExecStart={args}\n"
        )
    }

    fn timer(&self) -> String {
        format!(
            "[Unit]\nDescription=Wake open-pact every minute and send claims when the signed schedule says so\n[Timer]\nOnStartupSec=1min\nOnUnitActiveSec=1min\nAccuracySec=1s\nUnit={}.service\n[Install]\nWantedBy=timers.target\n",
            self.id
        )
    }

    /// The `schtasks` arguments that replace the action of the task and nothing else.
    fn schtasks_change(&self) -> Vec<String> {
        vec![
            "/Change".into(),
            "/TN".into(),
            self.id.clone(),
            "/TR".into(),
            self.argv
                .iter()
                .map(|arg| windows_arg(arg))
                .collect::<Vec<_>>()
                .join(" "),
        ]
    }

    fn schtasks_install(&self, run_as: TaskRunAs) -> Vec<String> {
        let mut args = vec![
            "/Create".into(),
            "/TN".into(),
            self.id.clone(),
            "/SC".into(),
            "MINUTE".into(),
            "/MO".into(),
            WAKE_MINUTES.to_string(),
            "/TR".into(),
            self.argv
                .iter()
                .map(|arg| windows_arg(arg))
                .collect::<Vec<_>>()
                .join(" "),
        ];
        match run_as {
            TaskRunAs::CurrentUser => args.extend(["/RL".into(), "LIMITED".into()]),
            TaskRunAs::System => args.extend([
                "/RU".into(),
                "SYSTEM".into(),
                "/RL".into(),
                "HIGHEST".into(),
            ]),
        }
        // A user's task is replaced in place. A SYSTEM task is created after the old task is
        // deleted, so it never keeps the security descriptor of a task that a user planted.
        if run_as == TaskRunAs::CurrentUser {
            args.push("/F".into());
        }
        args
    }
}

fn execute(program: &str, args: &[&str]) -> Result<()> {
    let output = crate::child_window::hide(&mut std::process::Command::new(program))
        .args(args)
        .output()
        .with_context(|| format!("start {program}"))?;
    command_result(program, output)
}

fn command_result(program: &str, output: std::process::Output) -> Result<()> {
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        if program.rsplit(['\\', '/']).next() == Some("schtasks.exe") {
            bail!(
                "schtasks.exe failed with code {:?}; run from an elevated prompt. {stderr} {stdout}",
                output.status.code()
            );
        }
        bail!("{program} failed: {}", stderr);
    }
    Ok(())
}

pub(crate) fn user_home() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .context("HOME is not set")
}

pub(crate) fn schedule_home(path: &Path, allow_missing: bool) -> Result<PathBuf> {
    match std::fs::canonicalize(path) {
        Ok(path) => Ok(path),
        Err(error) if allow_missing && error.kind() == std::io::ErrorKind::NotFound => {
            let absolute = if path.is_absolute() {
                path.to_path_buf()
            } else {
                std::env::current_dir()?.join(path)
            };
            let absolute = normalize_absolute_path(&absolute);
            let mut existing = absolute.clone();
            let mut missing = Vec::new();
            let canonical = loop {
                match std::fs::canonicalize(&existing) {
                    Ok(path) => break path,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        if let Some(name) = existing.file_name() {
                            missing.push(name.to_os_string());
                            existing.pop();
                        } else {
                            return Err(error).context("resolve schedule home");
                        }
                    }
                    Err(error) => return Err(error).context("resolve schedule home"),
                }
            };
            let mut normalized = canonical;
            for component in missing.iter().rev() {
                normalized.push(component);
            }
            Ok(normalized)
        }
        Err(error) => Err(error).context("resolve schedule home"),
    }
}

/// Fails closed when a link leads to the `--home` of a SYSTEM run. Install stored the resolved
/// path, so a home that resolves elsewhere now is a junction or symbolic link that a user planted
/// in the home or above it. Nothing may open the target, not even to create a lock.
pub(crate) fn require_home_without_link(given: &Path, resolved: &Path) -> Result<()> {
    if home_resolves_to_itself(given, resolved) {
        return Ok(());
    }
    bail!(
        "refuse the client home {}: a link leads to {}",
        given.display(),
        resolved.display()
    )
}

/// Whether `resolved`, from `std::fs::canonicalize`, names `given`. Windows paths ignore case, and
/// the `\\?\` prefix does not count, so the form that install stored passes. A short 8.3 name in
/// `given` is written in full first, as `canonicalize` wrote `resolved`: it is no link.
fn home_resolves_to_itself(given: &Path, resolved: &Path) -> bool {
    #[cfg(windows)]
    let given = crate::home_fs::with_long_names(given);
    #[cfg(windows)]
    let given = given.as_path();
    match (given.to_str(), resolved.to_str()) {
        (Some(given), Some(resolved)) => crate::home_fs::same_path(resolved, given),
        _ => false,
    }
}

fn normalize_absolute_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            component => normalized.push(component.as_os_str()),
        }
    }
    normalized
}

fn systemd_dir() -> Result<PathBuf> {
    Ok(match std::env::var_os("XDG_CONFIG_HOME") {
        Some(path) => PathBuf::from(path),
        None => user_home()?.join(".config"),
    }
    .join("systemd/user"))
}

fn systemd_status(timer: &str, query: &str) -> Result<bool> {
    systemd_status_with("systemctl", timer, query)
}

/// Asks `program` about `timer`. A host without the program has no systemd, so it has no
/// timer that is active or enabled: that is an answer, not a failure. Every other error stays
/// one, because then the state of the timer is unknown.
fn systemd_status_with(program: &str, timer: &str, query: &str) -> Result<bool> {
    match std::process::Command::new(program)
        .args(["--user", query, timer])
        .output()
    {
        Ok(output) => Ok(output.status.success()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn launch_domain() -> Result<String> {
    let output = std::process::Command::new("id").arg("-u").output()?;
    let uid = String::from_utf8(output.stdout)?
        .trim()
        .parse::<u32>()
        .context("read user id")?;
    if !output.status.success() {
        bail!("read user id failed");
    }
    Ok(format!("gui/{uid}"))
}

fn remove_if_exists(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("remove {}", path.display())),
    }
}

fn home_schedule_has_leftovers(home: &Home) -> bool {
    HOME_LEFTOVER_FILES.iter().any(|name| {
        if *name == JOB_WAKE {
            wake_file_is_ours(&home.file(name))
        } else {
            home.file(name).exists()
        }
    })
}

fn remove_home_schedule_files(home: &Home) -> Result<()> {
    for name in HOME_REMOVE_FILES {
        let path = home.file(name);
        if *name == JOB_WAKE && !wake_file_is_ours(&path) {
            continue;
        }
        match crate::home_fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).with_context(|| format!("remove {}", path.display())),
        }
    }
    Ok(())
}

/// Removes the home files of a SYSTEM job. The home is protected while they go, so a link at the
/// home or above it stops the removal before anything is deleted.
fn remove_protected_home_schedule_files(home: &Home) -> Result<()> {
    let _protection = crate::home_fs::protect(&home.0, &home.0)?;
    remove_home_schedule_files(home)
}

fn remove_system_state_directory(path: &Path) -> std::io::Result<()> {
    std::fs::remove_dir_all(path)
}

/// A test must never write a LaunchAgent into the real user's folder: macOS shows the owner a
/// background-item notification for each one. A test that reaches the job install points
/// `HOME` at a temporary folder, or sets `PRETEND_JOB_ON` and never gets here.
#[cfg(test)]
pub(crate) fn refuse_real_launch_agent(path: &Path) {
    let temp = std::env::temp_dir();
    let inside = |root: &Path| path.starts_with(root);
    let canonical = temp.canonicalize().unwrap_or_else(|_| temp.clone());
    assert!(
        inside(&temp) || inside(&canonical),
        "a test reached the real LaunchAgents folder: {}",
        path.display()
    );
}

#[cfg(not(test))]
pub(crate) fn refuse_real_launch_agent(_: &Path) {}

/// Whether launchd has the job loaded (`launchctl print`). A test never reads the real launchd:
/// the callers skip this read in a test, and it panics if one reaches it.
#[cfg_attr(test, allow(dead_code))]
fn launchctl_loaded(target: &str) -> Result<bool> {
    #[cfg(test)]
    {
        panic!("a test reached the real `launchctl print {target}`: use FakeJobs");
    }
    #[cfg(not(test))]
    Ok(std::process::Command::new("launchctl")
        .args(["print", target])
        .output()?
        .status
        .success())
}

fn register(job: &Job, action: RegistrationAction) -> Result<()> {
    match crate::claim::current_os()? {
        open_pact_core::Os::Macos => {
            let path = user_home()?
                .join("Library/LaunchAgents")
                .join(format!("{}.plist", job.id));
            refuse_real_launch_agent(&path);
            let domain = launch_domain()?;
            let target = format!("{domain}/{}", job.id);
            #[cfg(test)]
            let loaded = false;
            #[cfg(not(test))]
            let loaded = launchctl_loaded(&target)?;
            if loaded {
                execute("launchctl", &["bootout", &target])?;
            }
            if action.installs() {
                std::fs::create_dir_all(path.parent().context("LaunchAgents directory")?)?;
                std::fs::write(&path, job.plist())?;
                execute("launchctl", &["bootstrap", &domain, text(&path)?])?;
            } else {
                remove_if_exists(&path)?;
            }
        }
        open_pact_core::Os::Linux => {
            let dir = systemd_dir()?;
            let service = dir.join(format!("{}.service", job.id));
            let timer = dir.join(format!("{}.timer", job.id));
            let timer_name = format!("{}.timer", job.id);
            if action.installs() {
                std::fs::create_dir_all(&dir)?;
                std::fs::write(&service, job.service())?;
                std::fs::write(&timer, job.timer())?;
                execute("systemctl", &["--user", "daemon-reload"])?;
                execute("systemctl", &["--user", "enable", "--now", &timer_name])?;
                // `enable --now` leaves a running timer on its old period.
                execute("systemctl", &["--user", "restart", &timer_name])?;
            } else if timer.exists()
                || service.exists()
                || systemd_status(&timer_name, "is-active")?
                || systemd_status(&timer_name, "is-enabled")?
            {
                execute("systemctl", &["--user", "disable", "--now", &timer_name])?;
                execute(
                    "systemctl",
                    &["--user", "stop", &format!("{}.service", job.id)],
                )?;
                remove_if_exists(&timer)?;
                remove_if_exists(&service)?;
                execute("systemctl", &["--user", "daemon-reload"])?;
            }
        }
        open_pact_core::Os::Windows => match action {
            RegistrationAction::Install(run_as) => {
                let args = job.schtasks_install(run_as);
                match run_as {
                    TaskRunAs::System => {
                        let schtasks = crate::machine::system_schtasks();
                        replace_with_system_task(
                            || {
                                windows_powershell_write(&windows_clear_for_system_script(
                                    job,
                                    &crate::machine::machine_path(),
                                ))
                            },
                            || {
                                execute(
                                    &schtasks.to_string_lossy(),
                                    &args.iter().map(String::as_str).collect::<Vec<_>>(),
                                )?;
                                match job.reader_sid.as_deref() {
                                    Some(sid) => windows_powershell_write(
                                        &windows_task_security_script(job, sid)?,
                                    )
                                    .map(|_| ()),
                                    None => Ok(()),
                                }
                            },
                            |xml| {
                                windows_powershell_write(&windows_restore_task_script(job, xml))
                                    .map(|_| ())
                            },
                        )?;
                    }
                    // The check and the create run in one PowerShell call.
                    TaskRunAs::CurrentUser => {
                        windows_powershell_write(&windows_register_user_script(job, &args))?;
                    }
                }
            }
            RegistrationAction::Uninstall => {
                windows_uninstall(job, false, &crate::machine::machine_path())?;
            }
        },
    }
    Ok(())
}

fn validate_windows_home(home: &Path) -> Result<()> {
    // `%` expands in the task action, and `$(Arg0)` in it takes the arguments that a caller of
    // `Run` passes, which the account that may start the SYSTEM task now is.
    if text(home)?.contains(['%', '$']) {
        bail!("choose a home path without % or $");
    }
    Ok(())
}

/// A PowerShell string literal. It doubles the ASCII apostrophe and the four typographic single
/// quotes, which PowerShell reads as quote characters too. It is the one literal function of the
/// client.
pub(crate) fn powershell_literal(value: &str) -> String {
    let mut literal = String::from("'");
    for character in value.chars() {
        literal.push(character);
        if matches!(
            character,
            '\'' | '\u{2018}' | '\u{2019}' | '\u{201a}' | '\u{201b}'
        ) {
            literal.push(character);
        }
    }
    literal.push('\'');
    literal
}

/// Runs a PowerShell script that only reads or checks. A test may run it on Windows.
pub(crate) fn windows_powershell(script: &str) -> Result<String> {
    windows_powershell_real(script, None)
}

/// Runs a PowerShell script that registers, removes or changes a task or a state folder. A test
/// never changes the real machine: it uses `FakeJobs`, and it panics if it reaches this.
fn windows_powershell_write(script: &str) -> Result<String> {
    windows_powershell_write_refusing(script, None)
}

/// Runs `script` like `windows_powershell_write`. When the script exits with `refused_exit`, the run fails
/// with `SystemJobRefused`.
fn windows_powershell_write_refusing(script: &str, refused_exit: Option<i32>) -> Result<String> {
    #[cfg(test)]
    {
        let _ = refused_exit;
        panic!(
            "a test reached the real PowerShell that changes the OS: use FakeJobs ({script:.40})"
        );
    }
    #[cfg(not(test))]
    windows_powershell_real(script, refused_exit)
}

fn windows_powershell_real(script: &str, refused_exit: Option<i32>) -> Result<String> {
    let script =
        format!("[Console]::OutputEncoding = New-Object Text.UTF8Encoding($false);\n{script}");
    let mut command = std::process::Command::new(crate::machine::system_powershell());
    command.args([
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        &script,
    ]);
    // A GUI caller has no console: without this flag each probe flashes a PowerShell window.
    crate::child_window::hide(&mut command);
    let output = command.output().context("start Windows scheduler helper")?;
    if refused_exit.is_some() && output.status.code() == refused_exit {
        return Err(crate::SystemJobRefused.into());
    }
    if !output.status.success() {
        bail!(
            "Windows scheduler helper failed with code {:?}; run from an elevated prompt. {} {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stdout).trim(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

/// The check that a path is protected: owned by SYSTEM, the administrators or TrustedInstaller, and
/// writable by none of the others. The machine client, its folder and Program Files pass it by
/// inheritance: it skips inherit-only rules.
pub(crate) const ASSERT_PROTECTED: &str = r#"$ErrorActionPreference = 'Stop'
function AssertProtected($path) {
    $item = Get-Item -LiteralPath $path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Protected path is a reparse point' }
    $acl = if ($item.PSIsContainer) { [IO.Directory]::GetAccessControl($path) } else { [IO.File]::GetAccessControl($path) }
    $allowed = @('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($allowed -notcontains $owner) { throw 'Protected path has a non-admin owner' }
    foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq 'Allow' -and -not ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and ($rule.FileSystemRights -band 0xD0156) -and $allowed -notcontains $rule.IdentityReference.Value) {
            throw 'Protected path ACL grants write or modify to a non-admin principal'
        }
    }
}
"#;

/// The helpers that prepare the protected state folders. They call \`AssertProtected\`.
const PROTECTED_DIRECTORY: &str = r#"
function IsAdminOwner($owner) {
    if (@('S-1-5-18','S-1-5-32-544') -contains $owner) { return $true }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $identity.User.Value -eq $owner -and $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
function ProtectedDirectory($path) {
    if (-not [IO.Directory]::Exists($path)) {
        $acl = New-Object Security.AccessControl.DirectorySecurity
        $acl.SetAccessRuleProtection($true,$false)
        $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
        foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
            $identity = New-Object Security.Principal.SecurityIdentifier($sid)
            $rule = New-Object Security.AccessControl.FileSystemAccessRule($identity,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
            $acl.AddAccessRule($rule)
        }
        [void][IO.Directory]::CreateDirectory($path,$acl)
    }
    AssertProtected $path
}
# `$reader` is the SID of the one account the job runs for. It gets read and execute on the folder
# and its files, no write, so the app of that user can show what the job last did. No other user
# and no group gets a right.
function ResetSystemStateDirectory($path, $reader = $null) {
    if (-not [IO.Directory]::Exists($path)) {
        ProtectedDirectory $path
        if (-not $reader) { return }
    }
    $item = Get-Item -LiteralPath $path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Protected path is a reparse point' }
    $acl = [IO.Directory]::GetAccessControl($path)
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if (-not (IsAdminOwner $owner)) { throw 'Protected path has a non-admin owner' }
    $acl.SetAccessRuleProtection($true,$false)
    foreach ($rule in @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))) {
        [void]$acl.RemoveAccessRuleAll($rule)
    }
    foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
        $identity = New-Object Security.Principal.SecurityIdentifier($sid)
        $rule = New-Object Security.AccessControl.FileSystemAccessRule($identity,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
        [void]$acl.AddAccessRule($rule)
    }
    if ($reader) {
        $identity = New-Object Security.Principal.SecurityIdentifier($reader)
        $rule = New-Object Security.AccessControl.FileSystemAccessRule($identity,'ReadAndExecute','ContainerInherit,ObjectInherit','None','Allow')
        [void]$acl.AddAccessRule($rule)
    }
    $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
    [IO.Directory]::SetAccessControl($path,$acl)
    AssertProtected $path
}
"#;

/// The job log of the SYSTEM job of `home`, in its protected state folder. It is computed from
/// `ProgramData` and the home, so no process starts and no elevation is needed to name it.
pub(crate) fn system_job_log_path(home: &Home) -> Result<PathBuf> {
    let absolute = schedule_home(&home.0, true)?;
    let program_data = std::env::var_os("ProgramData").context("ProgramData is not set")?;
    system_job_log_in(Path::new(&program_data), &absolute)
}

fn system_job_log_in(program_data: &Path, absolute: &Path) -> Result<PathBuf> {
    let hash = hex::encode(Sha256::digest(text(absolute)?.as_bytes()));
    Ok(program_data
        .join("open-pact")
        .join("system")
        .join(hash)
        .join(JOB_LOG))
}

/// Checks Program Files, the folder and the file of the machine client, and prepares the protected
/// state folder of the SYSTEM job. Returns the state folder.
fn windows_protected_paths(home: &Home, machine: &Path, reader: Option<&str>) -> Result<PathBuf> {
    let absolute = &home.0;
    validate_windows_home(absolute)?;
    let hash = hex::encode(Sha256::digest(text(absolute)?.as_bytes()));
    let script = windows_protected_paths_script(&hash, &powershell_literal(text(machine)?), reader);
    let output = windows_powershell(&script)?;
    let mut lines = output.lines();
    let state = PathBuf::from(lines.next().context("protected state path missing")?);
    if lines.next().is_some() {
        bail!("unexpected protected path output");
    }
    Ok(state)
}

/// The protected state folder of the SYSTEM job, read only: `schedule status` asks for the next
/// due time and must not create a folder or change an ACL. Only the install prepares the folder.
fn windows_protected_state_path(home: &Home, machine: &Path) -> Result<PathBuf> {
    let absolute = &home.0;
    validate_windows_home(absolute)?;
    let hash = hex::encode(Sha256::digest(text(absolute)?.as_bytes()));
    let script = windows_protected_state_path_script(&hash, &powershell_literal(text(machine)?));
    let output = windows_powershell(&script)?;
    let mut lines = output.lines();
    let state = PathBuf::from(lines.next().context("protected state path missing")?);
    if lines.next().is_some() {
        bail!("unexpected protected path output");
    }
    Ok(state)
}

fn windows_protected_state_path_script(hash: &str, machine: &str) -> String {
    format!(
        r#"{ASSERT_PROTECTED}
$machine = {machine}
$folder = Split-Path -Parent $machine
AssertProtected (Split-Path -Parent $folder)
AssertProtected $folder
AssertProtected $machine
$data = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'open-pact'
Write-Output (Join-Path (Join-Path $data 'system') '{hash}')
"#
    )
}

/// `reader` is the SID of the account that the job runs for: it may read the job's state folder.
/// Only a SID of the shape of an account reaches the script.
fn windows_protected_paths_script(hash: &str, machine: &str, reader: Option<&str>) -> String {
    let reader = reader
        .filter(|sid| crate::machine::is_account_sid(sid))
        .map_or_else(|| "$null".to_owned(), powershell_literal);
    format!(
        r#"{ASSERT_PROTECTED}{PROTECTED_DIRECTORY}
$machine = {machine}
$folder = Split-Path -Parent $machine
AssertProtected (Split-Path -Parent $folder)
AssertProtected $folder
AssertProtected $machine
$data = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'open-pact'
ProtectedDirectory $data
$data = Join-Path $data 'system'
ProtectedDirectory $data
$data = Join-Path $data '{hash}'
ResetSystemStateDirectory $data {reader}
Write-Output $data
"#
    )
}

fn windows_task_query_script(job: &Job) -> String {
    format!(
        r#"$ErrorActionPreference = 'Stop'
function IsSystemTask($task) {{
    $user = [string]$task.Definition.Principal.UserId
    if (-not $user) {{ return $false }}
    return @('SYSTEM','NT AUTHORITY\SYSTEM','S-1-5-18') -contains $user.ToUpperInvariant()
}}
function NormalPath($value) {{
    $text = ([string]$value).Trim().Trim('"')
    if ($text.StartsWith('\\?\', [StringComparison]::OrdinalIgnoreCase)) {{ $text = $text.Substring(4) }}
    return $text
}}
function IsOurs($task, $machine) {{
    $actions = @($task.Definition.Actions)
    if ($actions.Count -ne 1 -or -not $machine) {{ return $false }}
    $path = [string]$actions[0].Path
    $arguments = [string]$actions[0].Arguments
    if ($path -match '[\x00-\x1f\x7f]' -or $arguments -match '[\x00-\x1f\x7f]') {{ return $false }}
    # One path rule for Rust and PowerShell (`same_windows_path`): a leading \\?\ and the case of
    # the letters do not tell two paths apart.
    return [string]::Equals((NormalPath $path), (NormalPath $machine), [System.StringComparison]::OrdinalIgnoreCase)
}}
# The SHA-256 of the whole task XML, so two reads tell any change of the definition apart.
function TaskXmlHash($task) {{
    $bytes = [Text.Encoding]::UTF8.GetBytes([string]$task.Xml)
    return ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($bytes))).Replace('-', '')
}}
$service = New-Object -ComObject 'Schedule.Service'
$service.Connect()
$folder = $service.GetFolder('\')
try {{ $task = $folder.GetTask({id}) }} catch {{
    $failure = $_.Exception
    while ($null -ne $failure.InnerException) {{ $failure = $failure.InnerException }}
    if (($failure.HResult -band 0xffff) -ne 2) {{ throw }}
    $task = $null
}}
"#,
        id = powershell_literal(&job.id)
    )
}

/// The security descriptor of the SYSTEM task: full control for SYSTEM and the administrators, and
/// read and execute (the right to start it) for the account that the job runs for. A standard user
/// can then ask for a run, but cannot change, disable or delete the task.
fn system_task_sddl(sid: &str) -> String {
    format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;{sid})")
}

/// The script that gives the task that descriptor, and writes only when the task has another one.
/// The descriptor is part of the definition of a current SYSTEM task, so every path that finds the
/// task (an install, an update, a refresh, a `schedule on --system` with no change) runs it through
/// `apply_task_security`. It runs after a create, so the task of a user that a plant left never
/// keeps its own descriptor.
fn windows_task_security_script(job: &Job, sid: &str) -> Result<String> {
    if !crate::machine::is_account_sid(sid) {
        bail!("the account SID is not the SID of an account");
    }
    let query = windows_task_query_script(job);
    Ok(format!(
        r#"{query}
if ($null -eq $task) {{ throw 'the SYSTEM task is not there to set its security' }}
if (-not (IsSystemTask $task)) {{ throw 'the task is not a SYSTEM task, so its security stays as it is' }}
# The decision found the task current, but this read is the one that writes: it must still run the machine client with the arguments of this home.
if (-not (IsOurs $task {machine})) {{ throw 'the task is not the SYSTEM task of the machine client, so its security stays as it is' }}
if (-not [string]::Equals((([string]@($task.Definition.Actions)[0].Arguments).Trim()), (([string]{arguments}).Trim()), [System.StringComparison]::OrdinalIgnoreCase)) {{ throw 'the task runs other arguments than the machine client of this home, so its security stays as it is' }}
$want = New-Object Security.AccessControl.RawSecurityDescriptor({sddl})
$have = New-Object Security.AccessControl.RawSecurityDescriptor($task.GetSecurityDescriptor(4))
if ($have.GetSddlForm('Access') -ne $want.GetSddlForm('Access')) {{ $task.SetSecurityDescriptor({sddl}, 0) }}
"#,
        sddl = powershell_literal(&system_task_sddl(sid)),
        machine = powershell_literal(job.argv.first().map_or("", String::as_str)),
        arguments = powershell_literal(&windows_task_arguments(job)),
    ))
}

/// The profile whose account gets the right to start the SYSTEM task, when `schedule on --system`
/// changes nothing else. An install or an update sets the right as it writes the task. An
/// unchanged task is the one of an older client, which never set it.
fn task_security_profile(
    change: Change,
    desired: Option<&Applied>,
    os: open_pact_core::Os,
    elevated: bool,
) -> Option<&Path> {
    let desired = desired.filter(|desired| desired.run_as == RunAs::System)?;
    (change == Change::None && os == open_pact_core::Os::Windows && elevated)
        .then_some(desired.user_home.as_deref())
        .flatten()
}

/// Gives the existing SYSTEM task the descriptor for the account that owns `profile`, when it has
/// another one. It is the one owner of that check. Without a single account for the profile, the
/// task keeps the descriptor it has. Both paths are checked as an install checks them: the
/// scheduler expands `%` and `$` in the action.
fn apply_task_security(home: &Home, machine: &Path, profile: &Path) -> Result<()> {
    validate_windows_home(&home.0)?;
    validate_windows_home(profile)?;
    let Some(sid) = crate::machine::profile_sid(profile) else {
        return Ok(());
    };
    let job = Job::new(machine, &home.0)?
        .for_system(profile)?
        .with_reader(Some(sid.clone()));
    windows_powershell_write(&windows_task_security_script(&job, &sid)?).map(drop)
}

fn windows_require_elevation_script() -> &'static str {
    r#"$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'run `schedule on` or `schedule off` from an elevated prompt'
}"#
}

fn windows_require_elevation() -> Result<()> {
    windows_powershell(windows_require_elevation_script())?;
    Ok(())
}

/// The script that registers the task of `job` for the current user, with the `schtasks` `args`
/// that `schtasks_install` made. It queries the task again in this same call and stops at a SYSTEM
/// task, ours or not, before it creates anything: a user job never replaces a SYSTEM task, and an
/// elevated switch to user mode has removed the machine client's own task before it comes here.
/// `/Create /F` has no compare-and-create, so a SYSTEM task that an administrator adds between this
/// check and the create is the one race that stays. A command that a standard user runs cannot
/// replace a SYSTEM task in any case.
fn windows_register_user_script(job: &Job, args: &[String]) -> String {
    let query = windows_task_query_script(job);
    let schtasks = windows_schtasks_script(args);
    format!(
        r#"{query}
if ($null -ne $task -and (IsSystemTask $task)) {{ throw 'a SYSTEM task for this home exists, so a user job does not replace it. Run `schedule off` from an elevated prompt first' }}
{schtasks}"#
    )
}

/// The PowerShell lines that run `schtasks.exe` with `args` and throw when it fails.
fn windows_schtasks_script(args: &[String]) -> String {
    let line = args
        .iter()
        .map(|arg| windows_command_line_arg(arg))
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        r#"$info = New-Object Diagnostics.ProcessStartInfo
$info.FileName = Join-Path ([Environment]::SystemDirectory) 'schtasks.exe'
$info.Arguments = {line}
$info.UseShellExecute = $false
$info.RedirectStandardOutput = $true
$info.RedirectStandardError = $true
$info.CreateNoWindow = $true
$process = [Diagnostics.Process]::Start($info)
$printed = $process.StandardOutput.ReadToEnd() + $process.StandardError.ReadToEnd()
$process.WaitForExit()
if ($process.ExitCode -ne 0) {{ throw ('schtasks.exe failed with code ' + $process.ExitCode + ': ' + $printed.Trim()) }}
"#,
        line = powershell_literal(&line)
    )
}

/// The script that rewrites the SYSTEM task of `job` in place, for `refresh_system_job`. It
/// queries the task in this same call and rewrites it only when it is the machine client's own
/// SYSTEM task and still has the definition that the decision read: enabled, the one trigger, the actions and
/// the hash of the whole task XML that `seen` names. A task that changed since then is left as it is. The write
/// is `RegisterTaskDefinition` with `TASK_UPDATE` on the definition that was just read: it fails
/// when the task is gone, so the refresh never creates a task, and it fails whole, so a failed
/// rewrite leaves the old definition. It never deletes: the planted-task reason for
/// delete-then-create (`windows_clear_for_system_script`) concerns a task that runs as a user; this
/// script touches only a task whose principal is SYSTEM, which a standard user cannot register.
fn windows_refresh_system_script(job: &Job, machine: &Path, seen: &WindowsTaskState) -> String {
    let query = windows_task_query_script(job);
    let mut changed = vec![
        format!("($seenNow.enabled -ne {})", ps_bool(seen.enabled)),
        format!("($seenNow.triggers -ne {})", seen.triggers),
        format!(
            "($seenNow.trigger_enabled -ne {})",
            ps_bool(seen.trigger_enabled)
        ),
        format!(
            "($seenNow.trigger_type -ne {})",
            seen.trigger_type
                .map_or("$null".to_owned(), |kind| kind.to_string())
        ),
        format!(
            "([string]$seenNow.repetition -cne {})",
            powershell_literal(seen.repetition.as_deref().unwrap_or(""))
        ),
        format!("($actions.Count -ne {})", seen.actions.len()),
        // Any other change of the definition, such as a task that an administrator replaced under
        // the same name or the start time of the trigger, changes the hash.
        format!(
            "([string]$seenNow.xml_hash -cne {})",
            powershell_literal(&seen.xml_hash)
        ),
    ];
    for (index, action) in seen.actions.iter().enumerate() {
        changed.push(format!(
            "([string]$actions.Item({}).Path -cne {})",
            index + 1,
            powershell_literal(&action.path)
        ));
        changed.push(format!(
            "([string]$actions.Item({}).Arguments -cne {})",
            index + 1,
            powershell_literal(&action.args)
        ));
    }
    // The same command that `schtasks /Create /TR` stores: the program with its quotes, then the
    // arguments.
    let program = windows_arg(job.argv.first().map_or("", String::as_str));
    let arguments = job
        .argv
        .iter()
        .skip(1)
        .map(|arg| windows_arg(arg))
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        r#"{query}
$machine = {machine}
if ($null -eq $task) {{ throw 'the SYSTEM task of this home is gone, so the refresh does not create it' }}
if (-not (IsSystemTask $task) -or -not (IsOurs $task $machine)) {{ throw 'the task of this home is not the SYSTEM task of the machine client, so the refresh does not change it' }}
# The decision read these fields. A task that changed since then, or that an administrator disabled, is left as it is.
$definition = $task.Definition
$triggers = $definition.Triggers
$trigger = if ($triggers.Count -eq 1) {{ $triggers.Item(1) }} else {{ $null }}
$actions = $definition.Actions
$seenNow = [ordered]@{{
    enabled = [bool]$task.Enabled
    triggers = $triggers.Count
    trigger_enabled = $(if ($trigger) {{ [bool]$trigger.Enabled }} else {{ $false }})
    trigger_type = $(if ($trigger) {{ [int]$trigger.Type }} else {{ $null }})
    repetition = $(if ($trigger) {{ [string]$trigger.Repetition.Interval }} else {{ $null }})
    xml_hash = TaskXmlHash $task
}}
if (@({changed}) -contains $true) {{ throw 'the SYSTEM task of this home changed after the check, so the refresh wrote nothing' }}
# The write updates the task that was just read. TASK_UPDATE (4) fails when the task is gone, so it never creates one.
# The verified principal goes in explicitly with the service-account logon type (5): a call that runs as SYSTEM with
# no user fails with 0x80070534.
$systemUser = [string]$definition.Principal.UserId
$action = $actions.Item(1)
$action.Path = {program}
$action.Arguments = {arguments}
# One new time trigger that starts now and repeats every minute.
$triggers.Clear()
$trigger = $triggers.Create(1)
$trigger.StartBoundary = [DateTime]::Now.ToString('yyyy-MM-ddTHH:mm:ss')
$trigger.Repetition.Interval = '{wake}'
$trigger.Enabled = $true
$definition.Principal.RunLevel = 1
$folder.RegisterTaskDefinition({id}, $definition, 4, $systemUser, $null, 5) | Out-Null"#,
        machine = powershell_literal(&machine.to_string_lossy()),
        program = powershell_literal(&program),
        arguments = powershell_literal(&arguments),
        wake = WAKE_ISO,
        id = powershell_literal(&job.id),
        changed = changed.join(
            ",
    "
        ),
    )
}

fn ps_bool(value: bool) -> &'static str {
    if value { "$true" } else { "$false" }
}

/// The exit code of the removal script when the SYSTEM task is not this client's own. The Rust side maps it
/// to `SystemJobRefused`, so the CLI exits with 3 and nothing is changed.
const SYSTEM_TASK_REFUSED_EXIT: i32 = 3;

/// The script that removes the task of `job`. It deletes a task only after it checked, in this same
/// call, that the task is a user's or the machine client's own: a SYSTEM task that does not run
/// `machine` alone is never deleted. Task Scheduler offers no compare-and-delete, so a task that an
/// administrator swaps between this check and `DeleteTask` is the one race that stays.
fn windows_uninstall_script(job: &Job, system: bool, machine: &Path) -> String {
    let query = windows_task_query_script(job);
    format!(
        r#"{query}
$machine = {machine}
# A SYSTEM task that does not run the machine client alone is left as it is, and the exit code tells the
# caller why. A user task passes: a plain `schedule off` removes the user task and the SYSTEM leftovers of
# the home in one run, and the scoped `--system` command already refused a user task before this call.
if ({system} -and $null -ne $task -and (IsSystemTask $task) -and -not (IsOurs $task $machine)) {{ exit {refused} }}
if ($null -ne $task -and (IsSystemTask $task)) {{
    if (-not {system}) {{ throw 'run `schedule on` or `schedule off` from an elevated prompt' }}
    if (-not (IsOurs $task $machine)) {{ throw 'a SYSTEM task for this home does not run the machine client alone, so open-pact does not change it' }}
}}
if ($null -ne $task -and -not (IsSystemTask $task)) {{
    # A user task: no new start, end the running one, and wait until it is over before anything goes.
    # Each step is confirmed by reading the task again. A step that fails ends the script here.
    try {{ $task.Enabled = $false }} catch {{ throw ('open-pact could not turn the job off, so it did not remove it: {name}. ' + $_.Exception.Message) }}
    $task = $folder.GetTask({id})
    if ($task.Enabled) {{ throw 'the job is still turned on, so open-pact did not remove it: {name}' }}
    try {{ $task.Stop(0) }} catch {{}}
    $deadline = (Get-Date).AddSeconds(15)
    do {{
        $task = $folder.GetTask({id})
        $running = [int]$task.GetInstances(0).Count
        if ($running -eq 0 -and [int]$task.State -ne 4) {{ break }}
        Start-Sleep -Milliseconds 250
    }} while ((Get-Date) -lt $deadline)
    if ($running -ne 0 -or [int]$task.State -eq 4) {{ throw 'the job still runs, so open-pact did not remove it: {name}' }}
}}
if ($null -ne $task) {{ $folder.DeleteTask({id},0) }}
try {{
    $task = $folder.GetTask({id})
}} catch {{
    $failure = $_.Exception
    while ($null -ne $failure.InnerException) {{ $failure = $failure.InnerException }}
    if (($failure.HResult -band 0xffff) -eq 2) {{ return }}
    throw
}}
throw 'scheduled task remains: {name}'
"#,
        system = if system { "$true" } else { "$false" },
        refused = SYSTEM_TASK_REFUSED_EXIT,
        id = powershell_literal(&job.id),
        name = job.id,
        machine = powershell_literal(&machine.to_string_lossy()),
    )
}

/// The line that the clearing script prints before it deletes a task: the task XML as Base64, so
/// that a failed create can put the task back.
const REMOVED_TASK_MARKER: &str = "open-pact-task-xml:";

/// The Base64 task XML that the clearing script printed, when it deleted a task.
fn removed_task(output: &str) -> Option<&str> {
    output
        .lines()
        .find_map(|line| line.trim().strip_prefix(REMOVED_TASK_MARKER))
        .filter(|xml| !xml.is_empty())
}

/// Puts a SYSTEM task in the place of the task of this id. `clear` deletes the task that is there
/// and prints it; `create` makes the SYSTEM task; `restore` registers the printed task again. A
/// failed `create` leaves the task that ran before, so a device on the per-user task does not end
/// with no task at all.
fn replace_with_system_task(
    clear: impl FnOnce() -> Result<String>,
    create: impl FnOnce() -> Result<()>,
    restore: impl FnOnce(&str) -> Result<()>,
) -> Result<()> {
    let output = clear()?;
    let removed = removed_task(&output);
    let Err(error) = create() else {
        return Ok(());
    };
    let Some(removed) = removed else {
        return Err(error);
    };
    match restore(removed) {
        Ok(()) => Err(anyhow::anyhow!(
            "{error:#}\nThe job that ran before is back in place."
        )),
        Err(restore) => Err(anyhow::anyhow!(
            "{error:#}\nThe job that ran before could not be put back ({restore:#}); a task with this name may exist now. Turn the job on again."
        )),
    }
}

/// The script that registers a task that the clearing script printed.
fn windows_restore_task_script(job: &Job, task_xml_base64: &str) -> String {
    format!(
        r#"$ErrorActionPreference = 'Stop'
$xml = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String({xml}))
[void](Register-ScheduledTask -TaskName {id} -Xml $xml)
"#,
        xml = powershell_literal(task_xml_base64),
        id = powershell_literal(&job.id),
    )
}

/// The script that makes room for a new SYSTEM task: it deletes the task with this id when it is a
/// user's (a planted one) or the machine client's own, and stops when it is another SYSTEM task. The
/// install then creates the task without `/F`, so a task that appears after this check fails the
/// create. A replace in place would keep the security descriptor of a user's task, and the user
/// could still disable or delete the SYSTEM job. The same Task Scheduler race as above remains.
fn windows_clear_for_system_script(job: &Job, machine: &Path) -> String {
    let query = windows_task_query_script(job);
    format!(
        r#"{query}
$machine = {machine}
if ($null -ne $task) {{
    if ((IsSystemTask $task) -and -not (IsOurs $task $machine)) {{ throw 'a SYSTEM task for this home does not run the machine client alone, so open-pact does not change it' }}
    Write-Output ('{marker}' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$task.Xml)))
    $folder.DeleteTask({id},0)
}}
"#,
        id = powershell_literal(&job.id),
        machine = powershell_literal(&machine.to_string_lossy()),
        marker = REMOVED_TASK_MARKER,
    )
}

/// Seconds that the end of the SYSTEM tick may take before the removal fails.
const SYSTEM_STOP_WAIT_SECS: u64 = 15;

fn windows_end_task_script(job: &Job, enabled: bool, machine: &Path) -> String {
    let query = windows_task_query_script(job);
    let body = if enabled {
        format!(
            "    try {{ $task.Enabled = $true }} catch {{ throw ('open-pact could not turn the SYSTEM job on again, so it may stay disabled: {name}. ' + $_.Exception.Message) }}",
            name = job.id,
        )
    } else {
        // A tick that the scheduler started before the disable runs on for a moment: it prepares
        // its state folder before it takes the lock. The script returns only when the task is off
        // and no instance is left, so the removal that follows reads the state of a task that no
        // longer writes. Each step is confirmed by reading the task again, and a step that cannot be
        // confirmed ends the script with an error after it enabled the task again, when the task
        // was enabled before. When that enable fails too, the error names both failures, and it
        // enables nothing that is no longer this machine's own. Only a task that is gone ends the
        // wait without an instance check.
        // The original state is printed last, so no error can come after it.
        format!(
            r#"    $wasEnabled = [bool]$task.Enabled
    try {{
        try {{ $task.Enabled = $false }} catch {{ throw ('open-pact could not turn the SYSTEM job off, so it did not remove it: {name}. ' + $_.Exception.Message) }}
        $task = $folder.GetTask({id})
        if ($task.Enabled) {{ throw 'the SYSTEM job is still turned on, so open-pact did not remove it: {name}' }}
        try {{ $task.Stop(0) }} catch {{}}
        $watch = [Diagnostics.Stopwatch]::StartNew()
        $gone = $false
        $running = 0
        do {{
            try {{ $task = $folder.GetTask({id}) }} catch {{
                $failure = $_.Exception
                while ($null -ne $failure.InnerException) {{ $failure = $failure.InnerException }}
                if (($failure.HResult -band 0xffff) -ne 2) {{ throw }}
                $gone = $true
                break
            }}
            $running = [int]$task.GetInstances(0).Count
            if ($running -eq 0 -and [int]$task.State -ne 4) {{ break }}
            Start-Sleep -Milliseconds 250
        }} while ($watch.Elapsed.TotalSeconds -lt {secs})
        if (-not $gone -and ($running -ne 0 -or [int]$task.State -eq 4)) {{ throw 'the SYSTEM job still runs, so open-pact did not remove it: {name}' }}
    }} catch {{
        $message = $_.Exception.Message
        if ($wasEnabled) {{
            try {{
                $restore = $folder.GetTask({id})
                if (-not ((IsSystemTask $restore) -and (IsOurs $restore $machine))) {{ throw 'the task is no longer owned by this machine client' }}
                $restore.Enabled = $true
            }} catch {{
                throw ('the stop of the SYSTEM job could not be confirmed: ' + $message + ' The SYSTEM job could not be turned on again, so it may stay disabled: {name}. ' + $_.Exception.Message)
            }}
        }}
        throw $message
    }}
    Write-Output $(if ($wasEnabled) {{ 'enabled' }} else {{ 'disabled' }})"#,
            id = powershell_literal(&job.id),
            name = job.id,
            secs = SYSTEM_STOP_WAIT_SECS,
        )
    };
    format!(
        r#"{query}
$machine = {machine}
if ($null -ne $task -and (IsSystemTask $task) -and (IsOurs $task $machine)) {{
{body}
}}
"#,
        machine = powershell_literal(&machine.to_string_lossy())
    )
}

/// Disables the SYSTEM task, so the scheduler starts no new tick, then ends a running tick so it
/// releases the state lock and the binary. The call fails when the task stays on, still has an
/// instance after the wait, or cannot be read. It then enables the task again when it was enabled
/// before; when that enable fails too, the error names both failures.
/// A task that is not the machine client's own is left alone, checked in the same call. Returns
/// whether the task was enabled before, so a failed removal later does not enable a task that the
/// owner had disabled. A task that does not exist gives false: there is nothing to enable again.
fn windows_end_task(job: &Job, machine: &Path) -> Result<bool> {
    let output = windows_powershell_write(&windows_end_task_script(job, false, machine))?;
    Ok(output.lines().any(|line| line.trim() == "enabled"))
}

/// Undoes `windows_end_task` when the removal did not finish and the task still exists. An error
/// means that the task may stay disabled, so the removal reports it with its own error.
fn windows_resume_task(job: &Job, machine: &Path) -> Result<()> {
    windows_powershell_write(&windows_end_task_script(job, true, machine))?;
    Ok(())
}

fn windows_uninstall(job: &Job, system: bool, machine: &Path) -> Result<()> {
    let script = windows_uninstall_script(job, system, machine);
    let refused = system.then_some(SYSTEM_TASK_REFUSED_EXIT);
    windows_powershell_write_refusing(&script, refused).map_err(|error| {
        if error.is::<crate::SystemJobRefused>() {
            error
        } else {
            error.context("run `schedule on` or `schedule off` from an elevated prompt")
        }
    })?;
    Ok(())
}

fn windows_existing_system_state(home: &Path) -> Result<Option<PathBuf>> {
    validate_windows_home(home)?;
    let hash = hex::encode(Sha256::digest(text(home)?.as_bytes()));
    let output = windows_powershell(&windows_existing_system_state_script(&hash))?;
    Ok(if output.is_empty() {
        None
    } else {
        Some(PathBuf::from(output))
    })
}

fn windows_existing_system_state_script(hash: &str) -> String {
    format!(
        r#"{ASSERT_PROTECTED}
$data = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'open-pact'
$system = Join-Path $data 'system'
$state = Join-Path $system '{hash}'
if (Test-Path -LiteralPath $state) {{
    AssertProtected $data
    AssertProtected $system
    AssertProtected $state
    Write-Output $state
}}
"#
    )
}

/// Set by the console handler while a `ConsoleInterruptHold` lives.
static CONSOLE_INTERRUPT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The console handler of a `ConsoleInterruptHold`: it records Ctrl-C and Ctrl-Break and returns
/// TRUE, so the system does not end the process for them. A console close, a logoff and a shutdown
/// still end the process, whatever the handler returns.
#[cfg(windows)]
unsafe extern "system" fn hold_console_interrupt(_event: u32) -> i32 {
    CONSOLE_INTERRUPT.store(true, std::sync::atomic::Ordering::SeqCst);
    1
}

/// Keeps a console Ctrl-C from ending the process while it lives, and remembers that it came.
/// The PowerShell children run with `CREATE_NO_WINDOW`, so they have their own console and never
/// see the user's Ctrl-C. It does nothing outside Windows.
struct ConsoleInterruptHold;

/// Adds or removes `hold_console_interrupt` in the console handler list of the process.
#[cfg(windows)]
fn set_console_handler(add: bool) {
    // SAFETY: the handler is a `'static` function that only stores to an atomic.
    unsafe {
        windows_sys::Win32::System::Console::SetConsoleCtrlHandler(
            Some(hold_console_interrupt),
            i32::from(add),
        );
    }
}

#[cfg(not(windows))]
fn set_console_handler(_add: bool) {}

impl ConsoleInterruptHold {
    fn new() -> Self {
        CONSOLE_INTERRUPT.store(false, std::sync::atomic::Ordering::SeqCst);
        set_console_handler(true);
        Self
    }

    fn interrupted(&self) -> bool {
        CONSOLE_INTERRUPT.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl Drop for ConsoleInterruptHold {
    fn drop(&mut self) {
        set_console_handler(false);
    }
}

/// A command that held off Ctrl-C ends as interrupted once it has restored the task state. The CLI
/// maps [`crate::Interrupted`] to exit code 130. The failure that the command had is printed first.
fn end_after_held_interrupt(interrupted: bool, result: Result<()>) -> Result<()> {
    if !interrupted {
        return result;
    }
    if let Err(error) = result {
        eprintln!("{error:#}");
    }
    Err(crate::Interrupted.into())
}

/// Runs the removal of a SYSTEM job under a held Ctrl-C. When the removal succeeds, the home files
/// go too, even after a Ctrl-C: the task is gone, so its leftovers must not stay. A failed removal
/// keeps the home files.
fn finish_system_removal(
    home: &Home,
    home_exists: bool,
    remove: impl FnOnce() -> Result<()>,
) -> Result<()> {
    // Held until the task is resumed or removed: a Ctrl-C in the wait must not leave it disabled.
    let hold = ConsoleInterruptHold::new();
    let result = remove().and_then(|()| {
        if home_exists {
            remove_protected_home_schedule_files(home).map_err(|error| {
                anyhow::anyhow!(
                    "the SYSTEM task is already removed, but the home files were not all removed: {error:#}. Run `open-pact-client schedule off` again, with the same --home, to remove them."
                )
            })?;
        }
        Ok(())
    });
    let interrupted = hold.interrupted();
    drop(hold);
    end_after_held_interrupt(interrupted, result)
}

/// The steps of a SYSTEM removal, so a test can run its order without a Windows machine.
trait SystemRemovalSteps {
    /// What holds the state folder lock until the removal ends.
    type Lock;
    /// Ends the task for sure. Whether it was enabled before; an error when the end is not confirmed.
    fn end_task(&self) -> Result<bool>;
    fn existing_state(&self) -> Result<Option<PathBuf>>;
    fn lock_state(&self, state: &Path) -> Result<Self::Lock>;
    fn remove_task(&self) -> Result<()>;
    fn remove_state(&self, state: &Path) -> std::io::Result<()>;
    /// Turns the task on again after a removal that stopped. An error means it may stay disabled.
    fn resume_task(&self) -> Result<()>;
    /// The task name for the failure message of the removal.
    fn task_label(&self) -> String;
}

struct WindowsSystemRemoval<'a> {
    job: &'a Job,
    home: &'a Path,
    machine: &'a Path,
}

impl SystemRemovalSteps for WindowsSystemRemoval<'_> {
    type Lock = Option<ScheduleLock>;

    fn end_task(&self) -> Result<bool> {
        windows_end_task(self.job, self.machine)
    }

    fn existing_state(&self) -> Result<Option<PathBuf>> {
        windows_existing_system_state(self.home)
    }

    fn lock_state(&self, state: &Path) -> Result<Self::Lock> {
        retry_while_state_in_use(SYSTEM_WAIT, SYSTEM_WAIT_STEP, std::thread::sleep, || {
            lock_system_state(&Home(state.to_path_buf()))
        })
        .map(Some)
    }

    fn remove_task(&self) -> Result<()> {
        windows_uninstall(self.job, true, self.machine)
    }

    fn remove_state(&self, state: &Path) -> std::io::Result<()> {
        remove_system_state_directory(state)
    }

    fn resume_task(&self) -> Result<()> {
        windows_resume_task(self.job, self.machine)
    }

    fn task_label(&self) -> String {
        self.job.id.clone()
    }
}

fn windows_system_uninstall_held(job: &Job, home: &Path, machine: &Path) -> Result<()> {
    run_system_removal(&WindowsSystemRemoval { job, home, machine })
}

/// The error of a removal that stopped, with the resume of the task it had disabled. When the owner
/// had the task enabled, a resume that fails too joins the error: the SYSTEM task may stay disabled.
fn with_resume<S: SystemRemovalSteps>(
    steps: &S,
    was_enabled: bool,
    error: anyhow::Error,
) -> anyhow::Error {
    if !was_enabled {
        return error;
    }
    match steps.resume_task() {
        Ok(()) => error,
        // `context` keeps the type of `error`: a `SystemJobRefused` still exits with 3.
        Err(resume) => error.context(format!(
            "The SYSTEM job could not be turned on again, so it may stay disabled: {resume:#}"
        )),
    }
}

fn run_system_removal<S: SystemRemovalSteps>(steps: &S) -> Result<()> {
    println!(
        "Waiting up to {SYSTEM_STOP_WAIT_SECS} s for the running SYSTEM tick to end, then up to {} s for its state. Ctrl-C waits until the task state is restored.",
        SYSTEM_WAIT.as_secs()
    );
    // The task end is confirmed first: an end that is not confirmed fails the removal here, and the
    // end step has already enabled the task again when it was enabled before.
    let was_enabled = steps
        .end_task()
        .context("SYSTEM uninstall stopped before task or binary cleanup")?;
    // The state folder is looked up only now: a tick that the scheduler started before the disable
    // can still have made it, and a folder that was not there before the task ended is a folder
    // that the removal would leave behind.
    let (state, _state_lock) = match steps
        .existing_state()
        .and_then(|state| {
            let lock = state
                .as_ref()
                .map(|path| steps.lock_state(path))
                .transpose()?;
            Ok((state, lock))
        })
        .context("SYSTEM uninstall stopped before task or binary cleanup")
    {
        Ok(found) => found,
        Err(error) => return Err(with_resume(steps, was_enabled, error)),
    };
    let mut failures = Vec::new();
    if let Err(error) = steps.remove_task() {
        // The SYSTEM task is not this client's own: nothing of it or of the home state goes, and the
        // refusal reaches the caller unchanged.
        if error.is::<crate::SystemJobRefused>() {
            return Err(with_resume(steps, was_enabled, error));
        }
        failures.push(format!("task {}: {error:#}", steps.task_label()));
    }
    if let Some(state) = state
        && let Err(error) = steps.remove_state(&state)
    {
        failures.push(format!(
            "SYSTEM job state remains at {}: {error}",
            state.display()
        ));
    }
    if !failures.is_empty() {
        let error = anyhow::anyhow!("SYSTEM cleanup incomplete:\n{}", failures.join("\n"));
        return Err(with_resume(steps, was_enabled, error));
    }
    Ok(())
}

fn validate_system_install(system: bool, os: open_pact_core::Os) -> Result<()> {
    if system && os != open_pact_core::Os::Windows {
        bail!("Running the job as SYSTEM is available only on Windows");
    }
    Ok(())
}

/// Where the device is now: on the VPN when one of the schedule's probes answers.
async fn place(schedule: &Schedule, executable: &Path) -> Place {
    if any_vpn_up(schedule.probes(), executable).await {
        Place::Vpn
    } else {
        Place::Elsewhere
    }
}

/// Whether the schedule lets the job send now. A schedule without a VPN part needs no probe.
async fn may_send(schedule: &Schedule, executable: &Path) -> bool {
    schedule.may_send(place(schedule, executable).await)
}

/// The schedule and the owner's agreement to use the signed manifest's schedule.
#[derive(Clone)]
pub(crate) struct ScheduleAuthorization {
    pub(crate) manifest_hash: ManifestHash,
    pub(crate) schedule: open_pact_core::Schedule,
    pub(crate) owner_consented: bool,
    /// Whether a failing control whose grace ended deletes the VPN certificate. The job always
    /// does; a test turns it off where the machine's real check results must not matter.
    pub(crate) self_removal: bool,
}

/// One scheduled run: note whether the policy lets the job send, collect the results, and send a
/// claim when a trigger is due and the policy still lets the job send.
pub(crate) async fn tick(
    home: &Home,
    state_home: &Home,
    authorization: &ScheduleAuthorization,
    executable: &Path,
    read_events: impl FnOnce() -> checks::EventMarkerReads,
) -> Result<()> {
    // The wake starts here, before the VPN probe: the check period counts from this instant.
    let woke = time::OffsetDateTime::now_utc().unix_timestamp();
    let schedule = &authorization.schedule;
    let mut state: State = state_home.read_json(STATE)?.unwrap_or_default();
    let before = state.clone();
    state.migrate();
    let place = place(schedule, executable).await;
    state.observe(place == Place::Vpn);
    if state != before || !state_home.file(STATE).exists() {
        save(state_home, STATE, &state)?;
    }
    // A wake with nothing due ends here: no check and no gateway request. A request of the user for
    // a check now makes the wake check once; the claim that follows still obeys the schedule.
    let requested = request_applies(home, state_home) && check_requested(home, woke);
    if plan(schedule, &state, place, woke, check_floor_secs()).idle() && !requested {
        return Ok(());
    }
    let Some(_claim_lock) = claim::try_lock(home)? else {
        return Ok(());
    };
    if requested {
        clear_check_request(home);
    }
    let config = DeviceConfig::load_or_migrate(home, false)?;
    let manifest = home.signed_manifest()?;
    if !authorization.owner_consented
        || authorization.owner_consented != config.auto_send
        || &authorization.manifest_hash != manifest.hash()
    {
        return Ok(());
    }
    state.begin_check(manifest.hash());
    let prepared = claim::prepare(home, false, false, device_config::Surface::Job).await?;
    let events = read_events();
    let compliance = prepared.compliance().clone();
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    state.last_check = Some(woke);
    state.last_results = Some(prepared.results().clone());
    state.last_causes = Some(prepared.causes().clone()).filter(|causes| !causes.is_empty());
    state.observe_compliance(&compliance);
    state.observe_failures(&compliance, prepared.results(), now);
    state.event_pending |= state.new_events(events);
    if authorization.self_removal {
        let lapsed = lapsed_controls(&manifest, &compliance, prepared.results(), &state, now);
        if lapsed.is_empty() {
            state.removal_failed = false;
        } else {
            retire_certificate(home, state_home, &mut state, &lapsed)?;
        }
    }
    let due = plan(schedule, &state, place, now, check_floor_secs()).send;
    if let Some(trigger) = due {
        save(state_home, STATE, &state)?;
        let outcome = prepared
            .send(
                home,
                || may_send(schedule, executable),
                |warnings, reasons| {
                    notify_outdated_client(
                        home,
                        state_home,
                        &mut state,
                        warnings,
                        reasons,
                        crate::notify::deliver,
                    );
                },
            )
            .await?;
        // The first send of a join that was approved is spent when a claim is accepted, whichever
        // command sent it. The claim lock of this run is held.
        if matches!(outcome, Outcome::Accepted { .. })
            && let Err(error) = crate::check::record_verified_send(home)
        {
            job_log(
                home,
                &format!(
                    "warning: could not clear the saved approval of the first send: {error:#}"
                ),
            );
        }
        note_outcome(home, &mut state, trigger, &outcome);
        state.record(
            &outcome,
            time::OffsetDateTime::now_utc().unix_timestamp(),
            events,
            compliance,
        );
    } else if !state.baseline().security_log_cleared || !state.baseline().antimalware_detection {
        state.establish_baseline(events);
    }
    save(state_home, STATE, &state)?;
    Ok(())
}

/// Tells the user that the company requires a newer client, when the answer to the claim that was
/// just received says so (see `notify`). A notice that was shown is saved at once: the run may still
/// fail after it, and the next claim must not tell again within the quiet time.
fn notify_outdated_client(
    home: &Home,
    state_home: &Home,
    state: &mut State,
    warnings: &[String],
    reasons: &[String],
    show: impl FnOnce(&str) -> crate::notify::Delivery,
) {
    let finding = crate::notify::find(warnings, reasons);
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let shown = crate::notify::after_claim(
        &mut state.version_notice,
        finding.as_ref(),
        now,
        crate::notify::language(),
        show,
    );
    if let Some(text) = shown {
        job_log(home, &format!("Told the user: {text}"));
        if let Err(error) = save(state_home, STATE, state) {
            job_log(
                home,
                &format!("warning: could not save the notice time: {error:#}"),
            );
        }
    }
}

/// The controls that fail now and whose grace has ended on this device, so the gateway would deny
/// them too. Grace counts from the first check that saw the failure; `0d` ends at once, and a result
/// that cannot be read counts against `unknown_grace`, unless a known failing value of the same
/// failure was seen: then it keeps the control's own grace from the first failure.
fn lapsed_controls(
    manifest: &Manifest,
    compliance: &BTreeMap<String, bool>,
    results: &BTreeMap<String, open_pact_core::ControlValue>,
    state: &State,
    now: i64,
) -> Vec<String> {
    let body = manifest.body();
    compliance
        .iter()
        .filter(|(_, compliant)| !**compliant)
        .filter_map(|(id, _)| {
            let control = body.control(id)?;
            let unknown = results.get(id).is_none_or(|value| value == "unknown");
            let span = if unknown && !state.value_seen.contains(id) {
                &body.unknown_grace
            } else {
                &control.grace
            };
            let since = state.first_failed.get(id).copied().unwrap_or(now);
            let ended = span.is_zero()
                || span.min_duration().is_some_and(|length| {
                    time::Duration::seconds(now.saturating_sub(since)) > length
                });
            ended.then(|| id.clone())
        })
        .collect()
}

/// A control failed and its grace ended: the device stops being a good VPN client by itself. It
/// deletes the installed VPN certificate, writes one line to the job log, and asks for a claim at
/// once. A claim that the gateway accepts later installs a new certificate as always.
///
/// The claim is owed from the moment the deletion starts, so the pending claim is saved before the
/// first file goes: a crash after the deletion still leaves it for the next run, which sends it.
/// The save is skipped inside a run of failed removals, whose one claim was forced already.
fn retire_certificate(
    home: &Home,
    state_home: &Home,
    state: &mut State,
    lapsed: &[String],
) -> Result<()> {
    if home.vpn_removal_owed() && !state.removal_failed {
        state.event_pending = true;
        save(state_home, STATE, state)?;
    }
    let removal = home.remove_vpn_pair();
    if removal.is_ok() {
        state.removal_failed = false;
    }
    match removal {
        Ok(false) => {}
        Ok(true) => {
            job_log(
                home,
                &format!(
                    "Removed the VPN certificate: {} failed and its grace ended. A claim goes out at once.",
                    lapsed.join(", ")
                ),
            );
            state.event_pending = true;
        }
        Err(error) => {
            // The certificate may still work, so the gateway must hear of the failure now. One
            // forced claim per run of failures: a later check does not repeat it.
            if !state.removal_failed {
                state.event_pending = true;
                state.removal_failed = true;
            }
            let key = format!("removal failed {error:#}");
            if state.last_note.as_deref() != Some(key.as_str()) {
                job_log(
                    home,
                    &format!(
                        "Could not remove the VPN certificate after {} failed: {error:#}",
                        lapsed.join(", ")
                    ),
                );
                state.last_note = Some(key);
            }
        }
    }
    Ok(())
}

/// Tells the owner what only the owner can fix: a changed manifest, a denial, an alarm. Each piece
/// of news is written once, when it changes, and not on every run.
fn note_outcome(home: &Home, state: &mut State, trigger: Trigger, outcome: &Outcome) {
    let command = crate::command::client_command(&home.0);
    let changed = |hash: &open_pact_core::ManifestHash| {
        crate::manifest::manifest_change_notice(hash, &command)
    };
    let (key, lines) = match outcome {
        Outcome::Accepted { changed: None } => {
            state.last_note = None;
            return;
        }
        Outcome::Accepted {
            changed: Some(hash),
        } => (format!("changed {hash}"), vec![changed(hash)]),
        Outcome::Denied {
            reasons,
            changed: hash,
        } => {
            let mut key = format!("denied {}", reasons.join("; "));
            let mut lines = vec![format!(
                "The gateway denied the {} claim: {}. Run `{command} check` to see what to fix.",
                trigger.name(),
                reasons.join("; ")
            )];
            if let Some(hash) = hash {
                key.push_str(&format!(" changed {hash}"));
                lines.push(changed(hash));
            }
            (key, lines)
        }
        Outcome::NotSent(NotSent::AcceptPending(hash)) => {
            (format!("changed {hash}"), vec![changed(hash)])
        }
        Outcome::NotSent(NotSent::Pending) => (
            "pending".to_owned(),
            vec!["This device waits for IT approval. No claim was sent.".to_owned()],
        ),
        Outcome::NotSent(NotSent::Revoked) => (
            "revoked".to_owned(),
            vec!["IT revoked this device. No claim was sent.".to_owned()],
        ),
        Outcome::NotSent(NotSent::OffVpn) => return,
        Outcome::Alarm(text) => (
            format!("alarm {text}"),
            vec![format!(
                "TRANSPARENCY LOG ALARM: {text}. Run `{command} check` and tell IT. No VPN certificate was installed."
            )],
        ),
    };
    if state.last_note.as_deref() == Some(key.as_str()) {
        return;
    }
    for line in lines {
        job_log(home, &line);
    }
    state.last_note = Some(key);
}

/// Appends a dated line to the job log. The log keeps the last two files of at most
/// `JOB_LOG_LIMIT` bytes each. A failed write is only reported: it must not stop the job.
/// A SYSTEM job writes it to its protected state folder, never to the home the user controls.
pub(crate) fn job_log(home: &Home, line: &str) {
    write_job_log(&Home(crate::home_fs::job_log_home(&home.0)), line);
}

/// `job_log` into the folder `log`.
fn write_job_log(log: &Home, line: &str) {
    if let Err(error) = append_job_log(log, line) {
        eprintln!(
            "warning: could not write {}: {error}",
            log.file(JOB_LOG).display()
        );
    }
}

/// Moves a job log of `JOB_LOG_LIMIT` bytes or more to `schedule.log.1`, which replaces the older
/// copy. The OS appends the job's output to the log too, and only the job can bound that.
fn rotate_job_log(home: &Home) -> std::io::Result<()> {
    let path = home.file(JOB_LOG);
    if std::fs::metadata(&path).is_ok_and(|metadata| metadata.len() >= JOB_LOG_LIMIT) {
        std::fs::rename(&path, home.file("schedule.log.1"))?;
    }
    Ok(())
}

fn append_job_log(home: &Home, line: &str) -> std::io::Result<()> {
    use std::io::Write;
    let path = home.file(JOB_LOG);
    rotate_job_log(home)?;
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    writeln!(
        options.open(&path)?,
        "{} {line}",
        open_pact_core::timestamp::rfc3339_secs(time::OffsetDateTime::now_utc())
    )
}

pub(crate) const APPLIED: &str = "schedule-applied.json";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Applied {
    run_as: RunAs,
    executable: PathBuf,
    /// The profile a SYSTEM job reads. Only a SYSTEM job has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    user_home: Option<PathBuf>,
}

impl Applied {
    /// Whether `other` asks for the same job. A SYSTEM job runs the machine client, so its action
    /// path comes from observation and the receipt compares only who runs it and whose profile it reads.
    fn same_intent(&self, other: &Self) -> bool {
        self.run_as == other.run_as
            && self.user_home == other.user_home
            && (self.run_as == RunAs::System || self.executable == other.executable)
    }
}

/// What `schedule-applied.json` records. A file an earlier client wrote has another shape and
/// reads as nothing, so `schedule on` replaces the job.
fn read_applied(home: &Home) -> Result<Option<Applied>> {
    let path = home.file(APPLIED);
    let Some(text) = read_text_if_exists(&path)? else {
        return Ok(None);
    };
    Ok(serde_json::from_str(&text).ok())
}

#[derive(Debug, Default)]
struct Observed {
    exists: bool,
    matches: bool,
    system: bool,
    leftovers: bool,
    protected_leftovers: bool,
    windows_task: Option<WindowsTaskState>,
}

/// What Task Scheduler says about a Windows task.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct WindowsTaskState {
    enabled: bool,
    triggers: usize,
    trigger_enabled: bool,
    trigger_type: Option<i32>,
    /// The repeat interval of the trigger, as Task Scheduler writes it (such as `PT1M`).
    repetition: Option<String>,
    /// The SHA-256 of the whole task XML (`TaskXmlHash`): the refresh writes only when it reads
    /// the same hash again just before the write.
    xml_hash: String,
    actions: Vec<ObservedAction>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ObservedAction {
    path: String,
    args: String,
}

impl WindowsTaskState {
    /// The task is enabled and wakes every minute: one enabled trigger of the right type and
    /// interval.
    fn shape_matches(&self) -> bool {
        self.starts() && self.repetition.as_deref() == Some(WAKE_ISO)
    }

    /// The task is enabled and starts on one enabled time trigger, whatever its repeat interval.
    fn starts(&self) -> bool {
        self.enabled && self.triggers == 1 && self.trigger_enabled && self.trigger_type == Some(1)
    }
}

/// What a SYSTEM-mode look at a task finds. Only a task whose principal is SYSTEM is ever `NotOurs`
/// or reads as ours: a task with the id that runs as a user is a user job.
#[derive(Clone, Debug, PartialEq, Eq)]
enum SystemTask {
    Missing,
    User,
    /// A SYSTEM task whose actions are not the machine client alone.
    NotOurs {
        action: String,
    },
    /// A SYSTEM task whose one action is the machine client. `profile` is the valid `--user-home` the
    /// task carries.
    Ours {
        profile: Option<PathBuf>,
        current: bool,
    },
}

impl Observed {
    /// Classifies the observed task against the machine client at `machine`. `fallback` is the
    /// profile to expect when the task carries no valid one.
    fn system_task(&self, machine: &Path, home: &Path, fallback: Option<&Path>) -> SystemTask {
        if !self.exists {
            return SystemTask::Missing;
        }
        if !self.system {
            return SystemTask::User;
        }
        let task = self.windows_task.as_ref();
        let actions = task.map_or(&[][..], |task| task.actions.as_slice());
        let [action] = actions else {
            return SystemTask::NotOurs {
                action: describe_actions(actions),
            };
        };
        // An empty machine path equals an empty action path, and a control character can hide
        // text from the one who reads it: neither is ever ours.
        if machine.as_os_str().is_empty()
            || action.path.chars().any(char::is_control)
            || action.args.chars().any(char::is_control)
            || !same_windows_path(Path::new(unquote(&action.path)), machine)
        {
            return SystemTask::NotOurs {
                action: describe_actions(actions),
            };
        }
        let profile = task_user_home(&action.args)
            .and_then(|value| crate::machine::validate_user_home(Path::new(&value)).ok());
        let expected = profile.as_deref().or(fallback);
        let current = task.is_some_and(WindowsTaskState::shape_matches)
            && expected
                .and_then(|profile| system_arguments(machine, home, profile).ok())
                .is_some_and(|expected| arguments_match(&action.args, &expected));
        SystemTask::Ours { profile, current }
    }
}

/// Whether the arguments of a task are the ones that `expected` names. The words compare exactly,
/// because the command line parser of the client is case sensitive (`schedule RUN` is an error).
/// Only a path, the word after `--home` or `--user-home`, ignores case, as a Windows path does.
fn arguments_match(actual: &str, expected: &str) -> bool {
    let actual = split_windows_args(actual);
    let expected = split_windows_args(expected);
    actual.len() == expected.len()
        && actual
            .iter()
            .zip(&expected)
            .enumerate()
            .all(|(at, (left, right))| {
                let is_path =
                    at > 0 && matches!(expected[at - 1].as_str(), "--home" | "--user-home");
                if is_path {
                    same_windows_path(Path::new(left), Path::new(right))
                } else {
                    left == right
                }
            })
}

fn unquote(path: &str) -> &str {
    let path = path.trim();
    path.strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .unwrap_or(path)
}

/// The programs of the actions, as a text for a person. A control character shows as `?`, so a task
/// cannot hide or fake a line of the text.
fn describe_actions(actions: &[ObservedAction]) -> String {
    if actions.is_empty() {
        return "no program".into();
    }
    actions
        .iter()
        .map(|action| unquote(&action.path))
        .collect::<Vec<_>>()
        .join(", ")
        .chars()
        .map(|character| {
            if character.is_control() {
                '?'
            } else {
                character
            }
        })
        .collect()
}

/// The arguments that `schtasks /TR` stores for the SYSTEM task of `home` that runs `machine`.
fn system_arguments(machine: &Path, home: &Path, profile: &Path) -> Result<String> {
    Ok(windows_task_arguments(
        &Job::new(machine, home)?.for_system(profile)?,
    ))
}

/// The command line after the program, as `schtasks /TR` stores it.
fn windows_task_arguments(job: &Job) -> String {
    job.argv
        .iter()
        .skip(1)
        .map(|arg| windows_arg(arg))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The words of a Windows command line, by the rules of `CommandLineToArgvW`.
fn split_windows_args(line: &str) -> Vec<String> {
    let chars: Vec<char> = line.chars().collect();
    let mut args = Vec::new();
    let mut at = 0;
    loop {
        while at < chars.len() && matches!(chars[at], ' ' | '\t') {
            at += 1;
        }
        if at >= chars.len() {
            return args;
        }
        let mut arg = String::new();
        let mut quoted = false;
        loop {
            let mut slashes = 0;
            while at < chars.len() && chars[at] == '\\' {
                slashes += 1;
                at += 1;
            }
            if at < chars.len() && chars[at] == '"' {
                arg.push_str(&"\\".repeat(slashes / 2));
                if slashes % 2 == 1 {
                    arg.push('"');
                } else {
                    quoted = !quoted;
                }
                at += 1;
            } else {
                arg.push_str(&"\\".repeat(slashes));
                if at >= chars.len() || (!quoted && matches!(chars[at], ' ' | '\t')) {
                    break;
                }
                arg.push(chars[at]);
                at += 1;
            }
        }
        args.push(arg);
    }
}

/// The value after `--user-home` in the arguments of a task.
fn task_user_home(args: &str) -> Option<String> {
    let words = split_windows_args(args);
    let at = words.iter().position(|word| word == "--user-home")?;
    words.get(at + 1).cloned()
}

/// What the observation script printed about one task: one JSON object. Every string of the task
/// is a JSON string, so no text of the task can pass for a field.
struct ParsedTask {
    exists: bool,
    system: bool,
    task: Option<WindowsTaskState>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskJson {
    exists: bool,
    principal: Option<String>,
    enabled: Option<bool>,
    triggers: Option<usize>,
    trigger_enabled: Option<bool>,
    trigger_type: Option<i32>,
    repetition: Option<String>,
    xml_hash: Option<String>,
    #[serde(default, deserialize_with = "one_or_many")]
    actions: Vec<ActionJson>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ActionJson {
    path: String,
    args: String,
}

/// PowerShell 5.1 writes an array of one as the item itself in some shapes, and nothing as `null`.
fn one_or_many<'de, D, T>(deserializer: D) -> std::result::Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Shape<T> {
        Many(Vec<T>),
        One(T),
    }
    Ok(match Option::<Shape<T>>::deserialize(deserializer)? {
        None => Vec::new(),
        Some(Shape::Many(items)) => items,
        Some(Shape::One(item)) => vec![item],
    })
}

/// Reads the observation. An answer that is not one complete object is an error, never a guess.
fn parse_windows_task(output: &str) -> Result<ParsedTask> {
    let json: TaskJson = serde_json::from_str(output.trim())
        .context("Task Scheduler gave an answer that is not one JSON object")?;
    if !json.exists {
        return Ok(ParsedTask {
            exists: false,
            system: false,
            task: None,
        });
    }
    let system = match json.principal.as_deref() {
        Some("system") => true,
        Some("user") => false,
        _ => bail!("Task Scheduler did not say who runs the task"),
    };
    let (Some(enabled), Some(triggers), Some(trigger_enabled)) =
        (json.enabled, json.triggers, json.trigger_enabled)
    else {
        bail!("Task Scheduler gave an incomplete answer about the task");
    };
    Ok(ParsedTask {
        exists: true,
        system,
        task: Some(WindowsTaskState {
            enabled,
            triggers,
            trigger_enabled,
            trigger_type: json.trigger_type,
            repetition: json.repetition,
            xml_hash: json.xml_hash.unwrap_or_default(),
            actions: json
                .actions
                .into_iter()
                .map(|action| ObservedAction {
                    path: action.path,
                    args: action.args,
                })
                .collect(),
        }),
    })
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Change {
    Install,
    Update,
    Remove,
    None,
}

fn reconcile(desired: Option<&Applied>, applied: Option<&Applied>, observed: &Observed) -> Change {
    match desired {
        Some(_) if !observed.exists => Change::Install,
        Some(desired)
            if applied.is_none_or(|applied| !desired.same_intent(applied))
                || !observed.matches
                || observed
                    .windows_task
                    .as_ref()
                    .is_some_and(|task| !task.shape_matches()) =>
        {
            Change::Update
        }
        Some(_) => Change::None,
        None if observed.exists || observed.leftovers || applied.is_some() => Change::Remove,
        None => Change::None,
    }
}

fn read_text_if_exists(path: &Path) -> Result<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("read {}", path.display())),
    }
}

fn windows_observation_script(job: &Job) -> String {
    let query = windows_task_query_script(job);
    format!(
        r#"{query}
if ($null -eq $task) {{ Write-Output '{{"exists":false}}'; return }}
$triggers = @($task.Definition.Triggers)
$trigger = if ($triggers.Count -eq 1) {{ $triggers[0] }} else {{ $null }}
$actions = @($task.Definition.Actions | ForEach-Object {{ [ordered]@{{ path = [string]$_.Path; args = [string]$_.Arguments }} }})
$observation = [ordered]@{{
    exists = $true
    principal = $(if (IsSystemTask $task) {{ 'system' }} else {{ 'user' }})
    enabled = [bool]$task.Enabled
    triggers = $triggers.Count
    trigger_enabled = $(if ($trigger) {{ [bool]$trigger.Enabled }} else {{ $false }})
    trigger_type = $(if ($trigger) {{ [int]$trigger.Type }} else {{ $null }})
    repetition = $(if ($trigger) {{ [string]$trigger.Repetition.Interval }} else {{ $null }})
    xml_hash = TaskXmlHash $task
    actions = $actions
}}
Write-Output ($observation | ConvertTo-Json -Compress -Depth 4)
"#
    )
}

/// The job that `observe` compares the OS task with. A per-user job on Windows names the job
/// program when `exists` finds it beside the console client; a SYSTEM job names the machine client.
fn observed_job(
    home: &Home,
    desired: Option<&Applied>,
    current_executable: &Path,
    os: open_pact_core::Os,
    exists: impl Fn(&Path) -> bool,
) -> Result<Job> {
    let executable = desired
        .map(|settings| settings.executable.clone())
        .unwrap_or_else(|| current_executable.to_path_buf());
    let job = Job::new(&executable, &home.0)?;
    if let Some(settings) = desired
        && settings.run_as == RunAs::System
        && let Some(user_home) = settings.user_home.as_deref()
    {
        return job.for_system(user_home);
    }
    if desired.is_some_and(|settings| settings.run_as == RunAs::System) {
        return Ok(job);
    }
    Ok(job.with_user_os(os, exists))
}

fn observe(
    home: &Home,
    desired: Option<&Applied>,
    inspect_protected: bool,
    current_executable: &Path,
) -> Result<Observed> {
    let job = observed_job(
        home,
        desired,
        current_executable,
        crate::claim::current_os()?,
        Path::is_file,
    )?;
    observe_with_job(home, desired, inspect_protected, &job)
}

/// `observe` for a job that the caller already selected. A caller that rewrites the job after the
/// look passes the same job to both, so a file that appears between two reads cannot change what
/// was compared.
fn observe_with_job(
    home: &Home,
    desired: Option<&Applied>,
    inspect_protected: bool,
    job: &Job,
) -> Result<Observed> {
    // The program the task should run: the machine client, the job program or the console client.
    let program = job.argv[0].clone();
    let leftovers = home_schedule_has_leftovers(home);
    Ok(match crate::claim::current_os()? {
        open_pact_core::Os::Macos => {
            let path = user_home()?
                .join("Library/LaunchAgents")
                .join(format!("{}.plist", job.id));
            let stored = read_text_if_exists(&path)?;
            let target = format!("{}/{}", launch_domain()?, job.id);
            // A test never reads the real launchd: no job is loaded, and the fake list of
            // `installed_jobs` is what a test says the OS holds.
            #[cfg(test)]
            let loaded = {
                let _ = &target;
                false
            };
            #[cfg(not(test))]
            let loaded = launchctl_loaded(&target)?;
            Observed {
                exists: stored.is_some() || loaded,
                matches: stored.as_deref() == Some(job.plist().as_str()) && loaded,
                leftovers,
                system: false,
                protected_leftovers: false,
                windows_task: None,
            }
        }
        open_pact_core::Os::Linux => {
            let dir = systemd_dir()?;
            let service = read_text_if_exists(&dir.join(format!("{}.service", job.id)))?;
            let timer = read_text_if_exists(&dir.join(format!("{}.timer", job.id)))?;
            let timer_name = format!("{}.timer", job.id);
            let active = systemd_status(&timer_name, "is-active")?;
            let enabled = systemd_status(&timer_name, "is-enabled")?;
            Observed {
                exists: service.is_some() || timer.is_some() || active || enabled,
                matches: service.as_deref() == Some(job.service().as_str())
                    && timer.as_deref() == Some(job.timer().as_str())
                    && active
                    && enabled,
                leftovers,
                system: false,
                protected_leftovers: false,
                windows_task: None,
            }
        }
        open_pact_core::Os::Windows => {
            let expected_args = windows_task_arguments(job);
            let output = windows_powershell(&windows_observation_script(job))?;
            let parsed = parse_windows_task(&output)?;
            let wants_system = desired.is_some_and(|settings| settings.run_as == RunAs::System);
            let runs_expected = parsed.task.as_ref().is_some_and(|task| {
                task.shape_matches()
                    && task.actions.len() == 1
                    && observed_action_matches(&task.actions[0], &program, &expected_args)
            });
            let matches = if wants_system {
                parsed.system
                    && desired.is_some_and(|settings| settings.user_home.is_some())
                    && runs_expected
            } else {
                runs_expected && !parsed.system
            };
            let protected_leftovers =
                inspect_protected && windows_existing_system_state(&home.0)?.is_some();
            Observed {
                exists: parsed.exists,
                matches,
                system: parsed.system,
                leftovers: leftovers || protected_leftovers,
                protected_leftovers,
                windows_task: parsed.task,
            }
        }
    })
}

/// Task Scheduler stores the command exactly as `schtasks /TR` got it, so the program comes back
/// with its quotes (`"C:\\client.exe"`). The paths of Windows ignore case.
fn observed_action_matches(action: &ObservedAction, executable: &str, expected_args: &str) -> bool {
    same_windows_path(Path::new(unquote(&action.path)), Path::new(executable))
        && arguments_match(&action.args, expected_args)
}

/// The exact command that makes `change` (such as `schedule off`) from an elevated prompt.
pub(crate) fn apply_command(home: &Path, change: &str, executable: &Path) -> String {
    #[cfg(windows)]
    {
        format!(
            "& {} --home {} {change}",
            powershell_literal(&executable.to_string_lossy()),
            powershell_literal(&home.to_string_lossy())
        )
    }
    #[cfg(not(windows))]
    {
        let _ = executable;
        format!(
            "open-pact-client --home '{}' {change}",
            home.to_string_lossy().replace('\'', "'\"'\"'")
        )
    }
}

fn needs_system_cleanup(requested_system: bool, removing: bool, observed: &Observed) -> bool {
    requested_system || observed.system || (removing && observed.protected_leftovers)
}

/// The refusal of a change of the computer-wide task without administrator rights: a sentence for
/// the owner that names the cause, and the command for IT. The cause is never empty, so an app that
/// shows only the cause says why the change stopped.
fn administrator_needed(wanted: Wanted, command: ItText) -> anyhow::Error {
    let cause = match wanted {
        Wanted::Off => "Turning off the computer-wide task needs administrator rights.",
        Wanted::On(_) => "Changing the computer-wide task needs administrator rights.",
    };
    let text = ItText::say(cause).then(
        "Run this exact command from an elevated PowerShell prompt:",
        command,
    );
    anyhow::Error::new(crate::it_text::AdministratorNeeded(
        crate::it_text::ItError(text),
    ))
}

/// What the owner wants the job to be.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Wanted {
    On(RunAs),
    Off,
}

impl Wanted {
    /// The command that repeats this change from an elevated prompt.
    fn command(self) -> &'static str {
        match self {
            Wanted::On(RunAs::System) => "schedule on --system",
            Wanted::On(RunAs::User) => "schedule on --user",
            Wanted::Off => "schedule off",
        }
    }
}

/// The profile that a SYSTEM job reads. The `--user-home` argument wins and must be valid. Else
/// the valid value of the machine client's own task for this home. Else the profile of the account
/// that owns this process (`own`, from its token SID), which must be valid too. The receipt is no
/// source: a user can write it, and so is `USERPROFILE`.
fn choose_profile(
    argument: Option<&Path>,
    task: Option<&Path>,
    own: Option<PathBuf>,
) -> Result<PathBuf> {
    if let Some(argument) = argument {
        return crate::machine::validate_user_home(argument).context("--user-home is not usable");
    }
    if let Some(task) = task {
        return Ok(task.to_path_buf());
    }
    let profile = own.context(
        "Windows lists no profile for this account; a SYSTEM job needs the profile for its `~` paths. Pass --user-home",
    )?;
    crate::machine::validate_user_home(&profile)
        .context("the profile of this account is not usable. Pass --user-home")
}

/// What the job should be when `wanted` is on: it runs `executable`, the installed client, and
/// never the program that asks for the change. For a SYSTEM job `executable` is the machine client
/// and `profile` the profile it reads. Nothing when `wanted` is off.
fn desired_job(
    wanted: Wanted,
    executable: &Path,
    profile: Option<PathBuf>,
) -> Result<Option<Applied>> {
    let Wanted::On(run_as) = wanted else {
        return Ok(None);
    };
    if executable.as_os_str().is_empty() {
        bail!("cannot find the path of this program, so the job cannot be installed");
    }
    Ok(Some(Applied {
        run_as,
        executable: executable.to_path_buf(),
        user_home: (run_as == RunAs::System).then_some(profile).flatten(),
    }))
}

/// What to run when a SYSTEM job needs an elevated prompt. For `schedule on --system` it is the
/// machine client's command, with the install block first when the machine client is not there.
/// For a SYSTEM task found during a removal or a user switch it is `schedule off` through the
/// machine client, or the removal block when the machine client is not usable.
///
/// The machine client appears in a line that an administrator runs only when the protection check
/// passed, or after an install block that puts a verified one in place. Else the text is the fix
/// for the package alone.
fn system_retry_text(
    home: &Path,
    wanted: Wanted,
    machine_client: &MachineClient,
    profile: Option<&Path>,
    ours: bool,
) -> ItText {
    let machine = crate::machine::machine_path();
    let running = crate::machine::running_version();
    let state = crate::machine::machine_state(machine_client, &running);
    match wanted {
        Wanted::On(RunAs::System) => {
            let command = ItText::script(
                "",
                crate::machine::machine_command(home, wanted.command(), &machine, profile),
            );
            match crate::machine::machine_fix(machine_client, state, &machine, &running) {
                _ if state.usable() => command,
                Some(fix) if state.usable_after_fix() => fix.then("Then run:", command),
                Some(fix) => fix,
                None => command,
            }
        }
        Wanted::On(RunAs::User) | Wanted::Off => {
            if state.usable() {
                ItText::script(
                    "",
                    crate::machine::machine_command(home, "schedule off", &machine, None),
                )
            } else if wanted == Wanted::Off && ours {
                // Only a removal of a task that inspection found to be the machine client's own
                // gets the block. Else the owner has no task to remove, or a task of another
                // kind, and a block that removes it would be the wrong advice.
                os_job_id(home).map_or_else(
                    |error| ItText::say(format!("{error:#}")),
                    |id| ItText::script("", crate::machine::removal_block(home, &id, None)),
                )
            } else {
                crate::machine::machine_fix(machine_client, state, &machine, &running)
                    .unwrap_or_else(|| ItText::say("The machine client cannot be used."))
            }
        }
    }
}

/// The refusal for a SYSTEM task that does not run the machine client alone. open-pact never
/// changes it: the owner removes it with Windows tools, and then installs the machine client's job.
///
/// `profile` is the `--user-home` that the owner gave and that passed validation: the retry keeps
/// it, so the job still scans the profile that was asked for.
fn not_ours_text(
    home: &Path,
    wanted: Wanted,
    action: &str,
    machine_client: &MachineClient,
    profile: Option<&Path>,
) -> ItText {
    let machine = crate::machine::machine_path();
    let running = crate::machine::running_version();
    let state = crate::machine::machine_state(machine_client, &running);
    let id = task_id(home).unwrap_or_default();
    let mut text = ItText::say(format!(
        "A SYSTEM task {id} for this home runs {action}, not the machine client at {}. open-pact does not change it.",
        machine.display()
    ))
    .then_script(
        "Remove it from an elevated PowerShell prompt:",
        crate::machine::removal_block(home, &id, state.usable().then_some(machine.as_path())),
    );
    if wanted == Wanted::On(RunAs::System) {
        if let Some(fix) = crate::machine::machine_fix(machine_client, state, &machine, &running)
            && !state.usable()
        {
            text = text.then("Then install or repair the machine client:", fix);
        }
        if state.usable_after_fix() {
            text = text.then(
                "Then run:",
                ItText::script(
                    "",
                    crate::machine::machine_command(home, wanted.command(), &machine, profile),
                ),
            );
        }
    }
    text
}

/// The dry run of `schedule on --system` over a SYSTEM task that the machine client does not own.
/// The real run refuses at that task before it reads the profile, so a dry run that refused too
/// could never say whether the profile is usable. This one checks the profile with the rule of the
/// real run, `choose_profile`, and then says that the task blocks the install. It changes nothing.
fn preview_blocked_install(user_home: Option<&Path>) -> Result<()> {
    let profile = choose_profile(user_home, None, crate::machine::default_user_home())?;
    println!("The job uses the profile {}.", profile.display());
    println!(
        "schedule: blocked. A SYSTEM task that is not the machine client's exists. Remove it first."
    );
    Ok(())
}

/// Refuses a change to a SYSTEM task that the machine client does not own.
fn refuse_not_ours(
    home: &Path,
    wanted: Wanted,
    task: &SystemTask,
    profile: Option<&Path>,
) -> Result<()> {
    if let SystemTask::NotOurs { action } = task {
        return Err(not_ours_text(
            home,
            wanted,
            action,
            &crate::machine::read_machine_client(),
            profile,
        )
        .into_error());
    }
    Ok(())
}

/// The id of the OS job of `home`, through the one canonical home that install hashes. A text that
/// names the job of a home as the owner spelled it would name another job where the spellings differ.
fn os_job_id(home: &Path) -> Result<String> {
    task_id(&schedule_home(home, true)?)
}

/// What to tell the owner when the OS job could not be queried: the query error and the platform's
/// own step to look at the job. The state of the job is unknown, so the text never says to stop or
/// remove it, never names the program that was started (a copy that a user can write), and never
/// shows a command of another platform. On Windows a SYSTEM install runs the machine client when
/// it passed its protection check, else the step is the package fix first. Any other change reads
/// the job through a read-only Task Scheduler query and needs no package.
fn inspect_failure_text(
    home: &Path,
    os: open_pact_core::Os,
    machine_client: &MachineClient,
    system_install: bool,
    error: &anyhow::Error,
) -> ItText {
    let id = os_job_id(home).unwrap_or_default();
    let step = match os {
        open_pact_core::Os::Windows if !system_install => ItText::script(
            "Look at the job from PowerShell:",
            format!("Get-ScheduledTask -TaskName '{id}' | Get-ScheduledTaskInfo"),
        ),
        open_pact_core::Os::Windows => {
            let machine = crate::machine::machine_path();
            let running = crate::machine::running_version();
            let state = crate::machine::machine_state(machine_client, &running);
            let line = crate::machine::machine_command(home, "schedule status", &machine, None);
            let command = ItText::script("", line.clone());
            match crate::machine::machine_fix(machine_client, state, &machine, &running) {
                _ if state.usable() => ItText::script(
                    "If access is denied, run this from an elevated PowerShell prompt to read the job:",
                    line,
                ),
                Some(fix) if state.usable_after_fix() => ItText::default()
                    .then("Install the machine client first:", fix)
                    .then(
                        "Then run this from an elevated PowerShell prompt to read the job:",
                        command,
                    ),
                Some(fix) => fix,
                None => command,
            }
        }
        open_pact_core::Os::Macos => ItText::say(format!(
            "Look at the job with:\nlaunchctl print gui/$(id -u)/{id}"
        )),
        open_pact_core::Os::Linux => ItText::say(format!(
            "Look at the job with:\nsystemctl --user status {id}.timer"
        )),
    };
    ItText::say(format!(
        "Cannot inspect the scheduled job: {error:#}\nThe state of the job is unknown, so open-pact changed nothing."
    ))
    .and(step)
}

/// The validated `--user-home`, and the validated profile that a printed command carries: that one
/// or else the profile of this account. Only a SYSTEM install needs either, and the profile list
/// costs a start of PowerShell on Windows, so every other change gets none and reads no list.
fn printable_profiles(
    requested_system: bool,
    user_home: Option<&Path>,
) -> (Option<PathBuf>, Option<PathBuf>) {
    if !requested_system {
        return (None, None);
    }
    let valid = |path: &Path| crate::machine::validate_user_home(path).ok();
    let explicit = user_home.and_then(valid);
    let caller = user_home
        .map(Path::to_path_buf)
        .or_else(crate::machine::default_user_home)
        .and_then(|path| valid(&path));
    (explicit, caller)
}

/// Installs, updates or removes the OS job so it matches `wanted`. A SYSTEM job runs the machine
/// client and nothing else: `schedule on --system` refuses when it is missing or unprotected, and
/// no change touches a SYSTEM task that is not the machine client's. `user_home` is the profile a
/// SYSTEM job reads, from `--user-home`.
pub(crate) async fn change_job(
    home: &Home,
    wanted: Wanted,
    dry_run: bool,
    executable: &Path,
    user_home: Option<&Path>,
) -> Result<()> {
    change_job_approved(
        home,
        wanted,
        dry_run,
        executable,
        user_home,
        None,
        OffScope::AnyJob,
    )
    .await?;
    Ok(())
}

/// Refuses to remove a job that is registered differently than the list the owner approved says.
/// It runs under the schedule lock, right before the removal. A job that is gone is no change.
fn verify_approved_stop(
    home: &Home,
    executable: &Path,
    approved: &device_config::StoppedJob,
) -> Result<()> {
    // A job without the registration that the owner approved is not one this client can tell
    // apart from another: nothing removes it.
    let Some(identity) = approved.identity.as_deref() else {
        return Err(crate::errors::JobChanged.into());
    };
    match job_identity(home, crate::claim::current_os()?, executable)? {
        Some(now) if now != identity => Err(crate::errors::JobChanged.into()),
        _ => Ok(()),
    }
}

/// `change_job`, and when `approved` names the job that the owner approved to stop, the removal
/// checks under the schedule lock that the job is registered the way the owner approved.
async fn change_job_approved(
    home: &Home,
    wanted: Wanted,
    dry_run: bool,
    executable: &Path,
    user_home: Option<&Path>,
    approved: Option<&device_config::StoppedJob>,
    scope: OffScope,
) -> Result<bool> {
    let home_exists = home.0.try_exists()?;
    let requested_system = wanted == Wanted::On(RunAs::System);
    if user_home.is_some() && !requested_system {
        bail!("--user-home needs --system");
    }
    let given = home.0.clone();
    let home = Home(schedule_home(&home.0, true)?);
    let machine = crate::machine::machine_path();
    // The package check needs no elevation, so it comes first.
    let machine_client = requested_system.then(crate::machine::read_machine_client);
    if let Some(machine_client) = &machine_client
        && !matches!(machine_client, MachineClient::Present { .. })
    {
        let running = crate::machine::running_version();
        let state = crate::machine::machine_state(machine_client, &running);
        return Err(
            crate::machine::machine_fix(machine_client, state, &machine, &running)
                .unwrap_or_else(|| ItText::say("The machine client cannot be used."))
                .into_error(),
        );
    }
    let elevated = crate::claim::current_os()? == open_pact_core::Os::Windows
        && crate::DeviceKey::process_is_elevated();
    if elevated {
        // Resolving the home replaced the path that was given with the link target, so the link
        // check runs here, before any file of the home is locked, read or written.
        require_home_without_link(&given, &home.0)?;
    }
    // Only a SYSTEM install needs a profile, and the profile list costs a start of PowerShell on
    // Windows, so every other command skips it. Only a validated profile reaches a printed command.
    let (explicit_profile, caller_profile) = printable_profiles(requested_system, user_home);
    if let Some(machine_client) = &machine_client
        && !elevated
    {
        return Err(administrator_needed(
            wanted,
            system_retry_text(
                &home.0,
                wanted,
                machine_client,
                caller_profile.as_deref(),
                false,
            ),
        ));
    }
    // The first look finds who owns the task and which profile it carries. Its expected
    // arguments use the profile that is known so far.
    let provisional = desired_job(
        wanted,
        if requested_system {
            &machine
        } else {
            executable
        },
        explicit_profile.clone().or_else(|| {
            requested_system
                .then(crate::machine::default_user_home)
                .flatten()
                .and_then(|path| crate::machine::validate_user_home(&path).ok())
        }),
    )?;
    let observed = observe(&home, provisional.as_ref(), elevated, executable).map_err(|error| {
        let Ok(os) = crate::claim::current_os() else {
            return error;
        };
        // Only a SYSTEM install reads the package, so a user job or a removal starts no probe.
        let machine_client = machine_client.clone().unwrap_or(MachineClient::Missing);
        inspect_failure_text(&home.0, os, &machine_client, requested_system, &error).into_error()
    })?;
    let task = observed.system_task(&machine, &home.0, None);
    if dry_run && requested_system && matches!(task, SystemTask::NotOurs { .. }) {
        return preview_blocked_install(user_home).map(|()| false);
    }
    if scoped_off(scope, &task)? {
        println!("no changes");
        return Ok(true);
    }
    refuse_not_ours(&home.0, wanted, &task, explicit_profile.as_deref())?;
    let system = needs_system_cleanup(requested_system, wanted == Wanted::Off, &observed);
    if system && !elevated {
        return Err(administrator_needed(
            wanted,
            system_retry_text(
                &home.0,
                wanted,
                &crate::machine::read_machine_client(),
                explicit_profile.as_deref(),
                matches!(task, SystemTask::Ours { .. }),
            ),
        ));
    }
    let profile = if requested_system {
        let from_task = match &task {
            SystemTask::Ours { profile, .. } => profile.as_deref(),
            _ => None,
        };
        Some(choose_profile(
            user_home,
            from_task,
            crate::machine::default_user_home(),
        )?)
    } else {
        None
    };
    let desired = desired_job(
        wanted,
        if requested_system {
            &machine
        } else {
            executable
        },
        profile,
    )?;
    if let Some(Applied {
        user_home: Some(profile),
        ..
    }) = &desired
    {
        println!("The job uses the profile {}.", profile.display());
    }
    let _lock = if dry_run || !home_exists {
        None
    } else {
        Some(lock(&home)?)
    };
    let observed = observe(&home, desired.as_ref(), elevated, executable)?;
    let task_now = observed.system_task(&machine, &home.0, None);
    // The check runs under the home lock, so no other process can change the task between the
    // check and the removal.
    if scoped_off(scope, &task_now)? {
        println!("no changes");
        return Ok(true);
    }
    refuse_not_ours(&home.0, wanted, &task_now, explicit_profile.as_deref())?;
    if !dry_run && let Some(approved) = approved {
        verify_approved_stop(&home, executable, approved)?;
    }
    let applied = read_applied(&home)?;
    let change = reconcile(desired.as_ref(), applied.as_ref(), &observed);
    match change {
        Change::None => println!("no changes"),
        Change::Install => println!("schedule: install"),
        Change::Update => println!("schedule: update"),
        Change::Remove => println!("schedule: remove"),
    }
    if dry_run {
        return Ok(false);
    }
    match change {
        Change::Install | Change::Update => {
            let desired = desired.as_ref().unwrap();
            if desired.run_as == RunAs::User {
                prepare_wake(&home);
            }
            if observed.system && desired.run_as == RunAs::User {
                operate(
                    &home,
                    Operation::Uninstall { system: true },
                    true,
                    executable,
                    &machine,
                )
                .await?;
            }
            operate(
                &home,
                Operation::Install {
                    system: desired.run_as == RunAs::System,
                    user_home: desired.user_home.clone(),
                    keep_state: change == Change::Update,
                },
                true,
                executable,
                &machine,
            )
            .await?;
            save(&home, APPLIED, desired)?;
        }
        Change::Remove => {
            operate(
                &home,
                Operation::Uninstall { system },
                true,
                executable,
                &machine,
            )
            .await?;
            remove_if_exists(&home.file(APPLIED))?;
        }
        // A receipt that differs from what the job is now (a stale path from an older client, or
        // a failed save after a rewrite) converges here.
        Change::None => {
            if let Some(desired) = desired.as_ref()
                && applied.as_ref() != Some(desired)
            {
                save(&home, APPLIED, desired)?;
            }
            // A task of an older client has the definition that this one writes, so it gets here
            // without an install. Its right to be started by the account of the job is set now.
            if let Some(profile) = task_security_profile(
                change,
                desired.as_ref(),
                crate::claim::current_os()?,
                elevated,
            ) {
                apply_task_security(&home, &machine, profile)?;
            }
        }
    }
    Ok(false)
}

/// `schedule on`: needs a manifest that defines automatic sending.
pub(crate) async fn turn_on(
    home: &Home,
    run_as: Option<RunAs>,
    dry_run: bool,
    executable: &Path,
    user_home: Option<&Path>,
) -> Result<()> {
    let manifest = home.signed_manifest()?;
    let Some(schedule) = &manifest.body().schedule else {
        bail!(
            "The company did not define automatic sending in the manifest you signed, so the job cannot be turned on. Run `{} check` to send a claim by hand.",
            crate::command::client_command(&home.0)
        );
    };
    let mut config = DeviceConfig::load_or_migrate(home, false)?;
    let run_as = run_as.unwrap_or(config.run_as);
    validate_system_install(run_as == RunAs::System, crate::claim::current_os()?)?;
    println!("{schedule}");
    change_job(home, Wanted::On(run_as), dry_run, executable, user_home).await?;
    if !dry_run {
        let _claim_lock = claim::lock(home).await?;
        config = DeviceConfig::load_or_migrate(home, true)?;
        config.auto_send = true;
        config.owner_chose_off = false;
        config.run_as = run_as;
        config.system_job_pending = false;
        config.save(home)?;
        println!("Your choice: automatic sending is on.");
    }
    Ok(())
}

/// `schedule off`: removes the job and remembers the owner's no.
pub(crate) async fn turn_off(
    home: &Home,
    dry_run: bool,
    executable: &Path,
    scope: OffScope,
) -> Result<()> {
    turn_off_checked(home, dry_run, executable, None, scope).await
}

/// `schedule off` for the job that a join approved to stop: it removes only a job that is
/// registered the way the owner approved (see `verify_approved_stop`).
pub(crate) async fn turn_off_approved(
    home: &Home,
    executable: &Path,
    approved: &device_config::StoppedJob,
) -> Result<()> {
    turn_off_checked(home, false, executable, Some(approved), OffScope::AnyJob).await
}

async fn turn_off_checked(
    home: &Home,
    dry_run: bool,
    executable: &Path,
    approved: Option<&device_config::StoppedJob>,
    scope: OffScope,
) -> Result<()> {
    if change_job_approved(
        home,
        Wanted::Off,
        dry_run,
        executable,
        None,
        approved,
        scope,
    )
    .await?
    {
        // A scoped `schedule off` with no SYSTEM job changed nothing, so it records nothing.
        return Ok(());
    }
    if !dry_run && home.0.is_dir() {
        let _claim_lock = claim::lock(home).await?;
        let mut config = DeviceConfig::load(home)?;
        // A `schedule off` is the owner's no. A join that stops a job records its own choice.
        let owner_no = approved.is_none();
        if config.auto_send || config.system_job_pending || (owner_no && !config.owner_chose_off) {
            config.auto_send = false;
            config.system_job_pending = false;
            config.owner_chose_off |= owner_no;
            config.save(home)?;
        }
    }
    Ok(())
}

/// The id of the OS job of `home` and where `run_as` has it on `os`, in words for the list that
/// the owner approves.
pub(crate) fn job_description(
    home: &Path,
    run_as: RunAs,
    os: open_pact_core::Os,
) -> Result<(String, String)> {
    let id = task_id(&schedule_home(home, true)?)?;
    let location = match os {
        open_pact_core::Os::Macos => format!(
            "LaunchAgent {}",
            user_home()?
                .join("Library/LaunchAgents")
                .join(format!("{id}.plist"))
                .display()
        ),
        open_pact_core::Os::Linux => format!(
            "systemd user timer {} and its service {id}.service",
            systemd_dir()?.join(format!("{id}.timer")).display()
        ),
        open_pact_core::Os::Windows if run_as == RunAs::System => format!(
            "Task Scheduler task {id}, which runs as SYSTEM with %ProgramFiles%\\open-pact-client\\open-pact-client.exe"
        ),
        open_pact_core::Os::Windows => format!("Task Scheduler task {id}, which runs as you"),
    };
    Ok((id, location))
}

#[cfg(test)]
thread_local! {
    /// What `installed_jobs` answers in a test that stands in for the OS registration: one answer
    /// per read, and the last one for every read after it.
    static FAKE_JOBS: std::cell::RefCell<std::collections::VecDeque<InstalledJobs>> =
        const { std::cell::RefCell::new(std::collections::VecDeque::new()) };
}

#[cfg(test)]
thread_local! {
    /// What `job_identity` answers in a test that stands in for the registration of the OS.
    static FAKE_IDENTITY: std::cell::RefCell<Option<Option<String>>> =
        const { std::cell::RefCell::new(None) };
}

/// Makes `job_identity` answer `identity` on this thread until the guard drops.
#[cfg(test)]
pub(crate) struct FakeIdentity;

#[cfg(test)]
impl FakeIdentity {
    pub(crate) fn now(identity: Option<&str>) -> Self {
        FAKE_IDENTITY.with(|fake| *fake.borrow_mut() = Some(identity.map(str::to_owned)));
        Self
    }
}

#[cfg(test)]
impl Drop for FakeIdentity {
    fn drop(&mut self) {
        FAKE_IDENTITY.with(|fake| *fake.borrow_mut() = None);
    }
}

/// Makes `installed_jobs` answer from a list on this thread until the guard drops.
#[cfg(test)]
pub(crate) struct FakeJobs;

#[cfg(test)]
impl FakeJobs {
    /// The registration that the OS has: the same answer for every read.
    pub(crate) fn always(jobs: InstalledJobs) -> Self {
        Self::reads(vec![jobs])
    }

    /// One answer per read, and the last one after that: another process changes the job between
    /// two reads.
    pub(crate) fn reads(jobs: Vec<InstalledJobs>) -> Self {
        FAKE_JOBS.with(|fake| *fake.borrow_mut() = jobs.into());
        Self
    }
}

#[cfg(test)]
impl Drop for FakeJobs {
    fn drop(&mut self) {
        FAKE_JOBS.with(|fake| fake.borrow_mut().clear());
    }
}

/// The user job that a fake registration holds.
#[cfg(test)]
pub(crate) fn fake_user_job(identity: Option<&str>) -> InstalledJobs {
    InstalledJobs {
        user: Some((
            "org.open-pact.report.0123456789abcdef".into(),
            "LaunchAgent /fictional/org.open-pact.report.0123456789abcdef.plist".into(),
        )),
        user_identity: identity.map(str::to_owned),
        system: None,
        system_registration: None,
    }
}

/// No job at all.
#[cfg(test)]
pub(crate) fn fake_no_job() -> InstalledJobs {
    InstalledJobs {
        user: None,
        user_identity: None,
        system: None,
        system_registration: None,
    }
}

/// The SYSTEM job that a fake registration holds: read by an elevated account, or unreadable.
#[cfg(test)]
pub(crate) fn fake_system_job(registration: SystemRegistration) -> InstalledJobs {
    InstalledJobs {
        user: None,
        user_identity: None,
        system: Some("A SYSTEM job runs for this device. It stays.".into()),
        system_registration: Some(registration),
    }
}

/// The OS jobs that exist now for `home`. Files that a job left in the home are not a job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InstalledJobs {
    /// The job that runs as the user: its id and where it is. Uninstall removes it.
    pub(crate) user: Option<(String, String)>,
    /// What registers the user job, read when the list is made: the run refuses a job that is
    /// registered differently now (see `job_identity`).
    pub(crate) user_identity: Option<String>,
    /// What an uninstall says about a SYSTEM job: it stays. Present when a SYSTEM task, its state
    /// or the config of one is seen, or when this account cannot read SYSTEM tasks.
    pub(crate) system: Option<String>,
    /// How this account sees the SYSTEM task of the home, from the registration and not from the
    /// device config: a join with sending off stops a SYSTEM task that is registered, whatever the
    /// flag `auto_send` says.
    pub(crate) system_registration: Option<SystemRegistration>,
}

/// How this account sees the SYSTEM task of the home.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SystemRegistration {
    /// The task is read, and this is how Task Scheduler registers it (the same text as the one
    /// of a user job: task XML hash, account, command). `None` when the registration gave no
    /// text: it cannot be checked either.
    Read(Option<String>),
    /// This account cannot read SYSTEM tasks. It cannot tell whether one runs for this device or
    /// how it is registered: IT verifies it from an elevated prompt.
    Unreadable,
}

/// What an uninstall does with the jobs of `home`: a user job is removed, a SYSTEM job is only
/// named, because an administrator owns it and only the package uninstall or IT removes it.
pub(crate) fn installed_jobs(home: &Home, executable: &Path) -> Result<InstalledJobs> {
    // A test never reads the real scheduler (`launchctl print`, the PowerShell Task Scheduler
    // listing): it gets its fake list, or no job.
    #[cfg(test)]
    {
        let _ = (home, executable);
        Ok(FAKE_JOBS
            .with(|fake| {
                let mut reads = fake.borrow_mut();
                if reads.len() > 1 {
                    reads.pop_front()
                } else {
                    reads.front().cloned()
                }
            })
            .unwrap_or_else(fake_no_job))
    }
    #[cfg(not(test))]
    installed_jobs_from_os(home, executable)
}

#[cfg(not(test))]
fn installed_jobs_from_os(home: &Home, executable: &Path) -> Result<InstalledJobs> {
    let home = Home(schedule_home(&home.0, true)?);
    let os = crate::claim::current_os()?;
    let elevated = os == open_pact_core::Os::Windows && crate::DeviceKey::process_is_elevated();
    let observed = observe(&home, None, elevated, executable);
    let configured_system = DeviceConfig::load(&home)
        .is_ok_and(|config| config.run_as == RunAs::System && config.auto_send);
    let seen = seen_job(observed, os, elevated, configured_system)?;
    let mut jobs = jobs_of(seen, &home.0, os)?;
    if jobs.user.is_some() {
        jobs.user_identity = job_identity(&home, os, executable)?;
    }
    jobs.system_registration = system_registration(seen, || job_identity(&home, os, executable))?;
    Ok(jobs)
}

/// How the account sees the SYSTEM task that `seen` found. `identity` reads the registration, and
/// runs only for a task that this account can read.
fn system_registration(
    seen: Seen,
    identity: impl FnOnce() -> Result<Option<String>>,
) -> Result<Option<SystemRegistration>> {
    Ok(match seen {
        Seen::System => Some(SystemRegistration::Read(identity()?)),
        Seen::Unconfirmed => Some(SystemRegistration::Unreadable),
        Seen::Nothing | Seen::User | Seen::StateOnly => None,
    })
}

/// The text between each `open` and the `close` after it.
fn between<'a>(text: &'a str, open: &str, close: &str) -> Vec<&'a str> {
    let mut found = Vec::new();
    let mut rest = text;
    while let Some((_, after)) = rest.split_once(open) {
        let Some((inside, next)) = after.split_once(close) else {
            break;
        };
        found.push(inside);
        rest = next;
    }
    found
}

fn hex_sha256(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

/// What the LaunchAgent file is: its hash, and the program it runs with its arguments.
fn plist_identity(plist: &str) -> String {
    let arguments = plist
        .split_once("<key>ProgramArguments</key>")
        .and_then(|(_, after)| after.split_once("</array>"))
        .map(|(array, _)| between(array, "<string>", "</string>").join(" "))
        .unwrap_or_default();
    format!(
        "LaunchAgent plist {}; ProgramArguments {arguments}",
        hex_sha256(plist)
    )
}

/// What the systemd user unit files are: their hashes, and the command the service runs.
fn unit_identity(service: Option<&str>, timer: Option<&str>) -> String {
    let command = service
        .and_then(|service| {
            service
                .lines()
                .find_map(|line| line.strip_prefix("ExecStart="))
        })
        .unwrap_or_default();
    format!(
        "systemd units service {} timer {}; ExecStart {command}",
        service.map(hex_sha256).unwrap_or_default(),
        timer.map(hex_sha256).unwrap_or_default()
    )
}

/// The script that prints how Task Scheduler registers the task of `job`: the hash of its XML,
/// the SID of the account that runs it, and the one command it runs. The SID, not only "a user":
/// another account that holds the same task name is another job.
fn windows_identity_script(job: &Job) -> String {
    let query = windows_task_query_script(job);
    format!(
        r#"{query}
if ($null -eq $task) {{ Write-Output '{{"exists":false}}'; return }}
$user = [string]$task.Definition.Principal.UserId
$sid = $user
try {{ $sid = (New-Object System.Security.Principal.NTAccount($user)).Translate([System.Security.Principal.SecurityIdentifier]).Value }} catch {{}}
$xml = ''
try {{ $xml = [string]$task.Xml }} catch {{}}
$sha = [System.Security.Cryptography.SHA256]::Create()
$hash = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($xml)))).Replace('-', '').ToLowerInvariant()
$actions = @($task.Definition.Actions | ForEach-Object {{ ([string]$_.Path) + ' ' + ([string]$_.Arguments) }})
$answer = [ordered]@{{ exists = $true; sid = $sid; xml_sha256 = $hash; command = ($actions -join ' | ') }}
Write-Output ($answer | ConvertTo-Json -Compress)
"#
    )
}

/// How the user job of the home is registered with the OS now, in one text: the same text for the
/// same registration. `None` when there is no job file or task to read. An uninstall list records
/// it, and the run refuses when the job was registered again since, for example with another
/// program or by another account.
fn job_identity(home: &Home, os: open_pact_core::Os, executable: &Path) -> Result<Option<String>> {
    #[cfg(test)]
    if let Some(fake) = FAKE_IDENTITY.with(|fake| fake.borrow().clone()) {
        return Ok(fake);
    }
    let job = Job::new(executable, &home.0)?;
    match os {
        open_pact_core::Os::Macos => {
            let path = user_home()?
                .join("Library/LaunchAgents")
                .join(format!("{}.plist", job.id));
            Ok(read_text_if_exists(&path)?.map(|plist| plist_identity(&plist)))
        }
        open_pact_core::Os::Linux => {
            let dir = systemd_dir()?;
            let service = read_text_if_exists(&dir.join(format!("{}.service", job.id)))?;
            let timer = read_text_if_exists(&dir.join(format!("{}.timer", job.id)))?;
            if service.is_none() && timer.is_none() {
                return Ok(None);
            }
            Ok(Some(unit_identity(service.as_deref(), timer.as_deref())))
        }
        open_pact_core::Os::Windows => {
            let output = windows_powershell(&windows_identity_script(&job))?;
            let answer: serde_json::Value = serde_json::from_str(output.trim())
                .context("Task Scheduler gave an answer that is not one JSON object")?;
            if answer["exists"] != serde_json::Value::Bool(true) {
                return Ok(None);
            }
            let field = |name: &str| answer[name].as_str().unwrap_or_default().to_owned();
            Ok(Some(format!(
                "Task Scheduler task XML {}; account {}; runs {}",
                field("xml_sha256"),
                field("sid"),
                field("command")
            )))
        }
    }
}

fn jobs_of(seen: Seen, home: &Path, os: open_pact_core::Os) -> Result<InstalledJobs> {
    let stays = "It stays. This client never removes it or its state. IT removes it before the MSI is uninstalled, because the MSI uninstall does not remove it: see docs/windows-machine-install.md, section Remove the package.";
    let (user, system) = match seen {
        Seen::Nothing => (None, None),
        Seen::User => (Some(job_description(home, RunAs::User, os)?), None),
        Seen::System => {
            let (id, _) = job_description(home, RunAs::System, os)?;
            (
                None,
                Some(format!("A SYSTEM job ({id}) runs for this device. {stays}")),
            )
        }
        Seen::Unconfirmed => {
            let (id, _) = job_description(home, RunAs::System, os)?;
            (
                None,
                Some(format!(
                    "This account cannot read SYSTEM jobs. If the SYSTEM job {id} runs for this device, {}",
                    stays.replacen("It stays", "it stays", 1)
                )),
            )
        }
        Seen::StateOnly => {
            let (id, _) = job_description(home, RunAs::System, os)?;
            (
                None,
                Some(format!(
                    "State of the SYSTEM job {id} is left under %ProgramData%\\open-pact\\system. {stays}"
                )),
            )
        }
    };
    Ok(InstalledJobs {
        user,
        user_identity: None,
        system,
        system_registration: None,
    })
}

/// Removes the user job that the owner approved, and nothing else. Under the schedule lock it reads
/// the job again: when the job is another one than `approved_id`, is registered differently than
/// `approved_identity` says, or a SYSTEM job now holds the task, it refuses and asks for a new
/// list. A job that is gone already is no change. Returns whether it removed one.
pub(crate) fn remove_user_job(
    home: &Home,
    approved_id: &str,
    approved_identity: Option<&str>,
    executable: &Path,
) -> Result<bool> {
    let absolute = Home(schedule_home(&home.0, true)?);
    let os = crate::claim::current_os()?;
    let elevated = os == open_pact_core::Os::Windows && crate::DeviceKey::process_is_elevated();
    let _lock = if absolute.0.try_exists()? {
        Some(lock(&absolute)?)
    } else {
        None
    };
    let configured_system = DeviceConfig::load(&absolute)
        .is_ok_and(|config| config.run_as == RunAs::System && config.auto_send);
    let seen = seen_job(
        observe(&absolute, None, elevated, executable),
        os,
        elevated,
        configured_system,
    )?;
    let job = Job::new(executable, &absolute.0)?;
    if !approved_removal(seen, &job.id, approved_id)? {
        return Ok(false);
    }
    require_registration(approved_identity)?;
    verify_job_identity(&absolute, os, executable, approved_identity)?;
    register(&job, RegistrationAction::Uninstall)?;
    Ok(true)
}

/// Refuses a job whose registration the list did not record: a job that is loaded without a file
/// cannot be told apart from another one, so the owner approved nothing that this client can check.
/// `schedule off` removes it.
pub(crate) fn require_registration(approved: Option<&str>) -> Result<()> {
    if approved.is_some() {
        return Ok(());
    }
    bail!(
        "The job is loaded but its file is missing, so this client cannot tell how it is registered and does not remove it. Nothing was removed. Run `schedule off` to remove it, then run uninstall again."
    )
}

/// Refuses a user job that is registered differently from the list the owner approved.
pub(crate) fn verify_job_identity(
    home: &Home,
    os: open_pact_core::Os,
    executable: &Path,
    approved: Option<&str>,
) -> Result<()> {
    let home = Home(schedule_home(&home.0, true)?);
    // A job that is gone already is fine: its step does nothing.
    match job_identity(&home, os, executable)? {
        Some(now) if Some(now.as_str()) != approved => bail!(
            "The job is registered differently than in the list you approved. Nothing was removed. Run uninstall again for a new list."
        ),
        _ => Ok(()),
    }
}

/// Whether the job that an uninstall list approved is to be removed now. A job that is gone is no
/// change (`false`). The user job of the approved id is removed (`true`). Anything else is not
/// the list the owner approved: a SYSTEM job holds the task, or the id differs.
fn approved_removal(seen: Seen, current_id: &str, approved_id: &str) -> Result<bool> {
    match seen {
        Seen::Nothing | Seen::StateOnly => Ok(false),
        Seen::User if current_id == approved_id => Ok(true),
        Seen::User => bail!(
            "The job is not the one in the list you approved. Nothing was removed. Run uninstall again for a new list."
        ),
        Seen::System | Seen::Unconfirmed => bail!(
            "A SYSTEM job holds the job of this device now. This client does not remove it. Nothing was removed. Run uninstall again for a new list."
        ),
    }
}

/// What a look at the OS found for the uninstall list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Seen {
    Nothing,
    User,
    System,
    /// A SYSTEM job that this process could not read. An elevated process checks it.
    Unconfirmed,
    /// No task, but the protected state of a SYSTEM job is still there.
    StateOnly,
}

/// Turns the observation into what the list shows. A standard user on Windows cannot read a
/// SYSTEM task: when the device config says it runs one, or Windows says access is denied, the
/// list shows the job as a step that needs elevation, never as an error and never as nothing.
fn seen_job(
    observed: Result<Observed>,
    os: open_pact_core::Os,
    elevated: bool,
    configured_system: bool,
) -> Result<Seen> {
    match observed {
        Ok(observed) if observed.exists && observed.system => Ok(Seen::System),
        Ok(observed) if observed.exists => Ok(Seen::User),
        Ok(observed) if observed.protected_leftovers => Ok(Seen::StateOnly),
        Ok(_) => Ok(Seen::Nothing),
        Err(error)
            if os == open_pact_core::Os::Windows
                && !elevated
                && (configured_system
                    || format!("{error:#}").to_ascii_lowercase().contains("denied")) =>
        {
            Ok(Seen::Unconfirmed)
        }
        Err(error) => Err(error),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Current,
    Missing,
    Outdated,
    Leftover,
    Absent,
    SystemUnconfirmed,
    /// A SYSTEM job that a process without administrator rights could not inspect, and whose own
    /// state folder it could read: the job checked recently. The task itself stays unconfirmed.
    SystemWorks,
    /// A SYSTEM task for this home that does not run the machine client alone. open-pact never
    /// changes it.
    NotOurs,
}

/// What a look at the OS job found. A SYSTEM job also carries what is known about the machine
/// client, which is a fact of its own: the package and the task each have their own fix.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct JobInspection {
    pub(crate) job: JobStatus,
    system: Option<SystemInspection>,
}

#[derive(Clone, Debug, PartialEq)]
struct SystemInspection {
    machine: MachineClient,
    machine_state: MachineState,
    /// The task, when an elevated process looked at it. A standard user cannot confirm it.
    task: Option<SystemTask>,
    /// The executable the receipt names. A user can write the receipt, so it is a hint only.
    receipt: Option<PathBuf>,
    task_id: String,
    /// Why an elevated process could not read the task, when it tried. The machine client is read
    /// first and stays in the report either way.
    query_error: Option<String>,
    /// When the job last checked, from its state folder, when this process could read it.
    last_check: Option<i64>,
    /// What the job measured at that check, from the same reading of its state folder.
    found: crate::checks::Found,
}

#[cfg(test)]
impl JobInspection {
    /// A SYSTEM job as an elevated process found it, for the status tests: `task` is `missing`,
    /// `not_ours`, `current` or anything else for a task that is ours and out of date.
    pub(crate) fn system_fixture(machine: MachineClient, task: &str) -> Self {
        let task = match task {
            "missing" => SystemTask::Missing,
            "not_ours" => SystemTask::NotOurs {
                action: "cmd.exe".into(),
            },
            "current" => SystemTask::Ours {
                profile: None,
                current: true,
            },
            _ => SystemTask::Ours {
                profile: None,
                current: false,
            },
        };
        let job = match &task {
            SystemTask::Missing => JobStatus::Missing,
            SystemTask::NotOurs { .. } => JobStatus::NotOurs,
            SystemTask::Ours { current: true, .. } => JobStatus::Current,
            _ => JobStatus::Outdated,
        };
        Self {
            job,
            system: Some(SystemInspection {
                machine_state: crate::machine::machine_state(
                    &machine,
                    &crate::machine::running_version(),
                ),
                machine,
                task: Some(task),
                receipt: None,
                task_id: "org.open-pact.report.0123456789abcdef".into(),
                query_error: None,
                last_check: None,
                found: Default::default(),
            }),
        }
    }
}

#[cfg(test)]
impl JobInspection {
    /// A SYSTEM job that a standard user cannot inspect but whose state shows a check at `last_check`.
    pub(crate) fn system_works_fixture(machine: MachineClient, last_check: i64) -> Self {
        let mut inspection = Self::system_fixture(machine, "missing");
        inspection.job = JobStatus::SystemWorks;
        if let Some(system) = inspection.system.as_mut() {
            system.task = None;
            system.last_check = Some(last_check);
        }
        inspection
    }
}

impl From<JobStatus> for JobInspection {
    fn from(job: JobStatus) -> Self {
        Self { job, system: None }
    }
}

impl JobInspection {
    /// When the SYSTEM job last checked, in Unix seconds, when this process could read its state.
    pub(crate) fn last_check(&self) -> Option<i64> {
        self.system.as_ref().and_then(|system| system.last_check)
    }

    /// What the SYSTEM job measured at the check that `last_check` names, empty when its state could
    /// not be read. It comes from the same reading of the state file as `last_check`.
    pub(crate) fn found(&self) -> crate::checks::Found {
        self.system
            .as_ref()
            .map(|system| system.found.clone())
            .unwrap_or_default()
    }

    /// Whether this is a SYSTEM job, which carries the machine client beside the task.
    pub(crate) fn is_system(&self) -> bool {
        self.system.is_some()
    }

    /// The state of the machine client, for a SYSTEM job.
    pub(crate) fn machine_state(&self) -> Option<MachineState> {
        self.system.as_ref().map(|system| system.machine_state)
    }

    /// The fix for the machine client, with the install block first. Nothing when it is current.
    pub(crate) fn machine_fix(&self) -> Option<ItText> {
        let system = self.system.as_ref()?;
        crate::machine::machine_fix(
            &system.machine,
            system.machine_state,
            &crate::machine::machine_path(),
            &crate::machine::running_version(),
        )
    }

    /// What the owner does to put the SYSTEM job that a pending choice waits for in place: the
    /// removal block when a task that is not ours is in the way, else the machine client's command
    /// with the install block first. `None` for a job that is not a SYSTEM inspection.
    pub(crate) fn pending_fix(&self, home: &Path) -> Option<ItText> {
        let system = self.system.as_ref()?;
        if matches!(system.task, Some(SystemTask::NotOurs { .. })) {
            self.job_fix(home)
        } else {
            Some(system_on_text_for(home, &system.machine))
        }
    }

    /// The fix for the task. For a SYSTEM job it is the machine client's command, or the removal
    /// block for a task that is not ours, or what a standard user cannot confirm. For a user job it
    /// is the line `check` prints for an outdated job.
    pub(crate) fn job_fix(&self, home: &Path) -> Option<ItText> {
        self.task_fix(home, true)
    }

    /// `job_fix` for a screen that shows `machine_fix` on its own: the removal block of a task
    /// that is not ours then leaves out the package fix it would repeat.
    pub(crate) fn task_fix(&self, home: &Path, with_package_fix: bool) -> Option<ItText> {
        let Some(system) = &self.system else {
            return (self.job == JobStatus::Outdated).then(|| {
                ItText::say(format!(
                    "The scheduled job is out of date. Run `{} schedule on`.",
                    crate::command::client_command(home)
                ))
            });
        };
        // A job that checked recently needs no fix. The status says when.
        if self.job == JobStatus::SystemWorks {
            return None;
        }
        let machine = crate::machine::machine_path();
        let usable = system.machine_state.usable();
        // A line that runs the machine client appears only after its protection check passed.
        // Else the owner installs or repairs the package first, and the package fix says how.
        let on = |profile: Option<&Path>| {
            if usable {
                ItText::script(
                    "",
                    crate::machine::machine_command(
                        home,
                        "schedule on --system",
                        &machine,
                        profile,
                    ),
                )
            } else {
                ItText::say(PACKAGE_FIRST)
            }
        };
        match &system.task {
            None => Some(ItText::say(match (&system.query_error, &system.receipt) {
                (Some(error), _) => format!(
                    "Task Scheduler could not be read ({error}). The job is unconfirmed. Ask IT to inspect the task from an elevated PowerShell prompt."
                ),
                (None, Some(receipt)) if !crate::machine::same_windows_path(receipt, &machine) => format!(
                    "The job record says the job runs {}, which is not the machine package. This is not confirmed: run status from an elevated prompt to check it.",
                    receipt.display()
                ),
                _ => "SYSTEM job installation is unconfirmed. Ask IT to inspect the task from an elevated PowerShell prompt.".into(),
            })),
            Some(SystemTask::Missing) => usable.then(|| on(None)),
            Some(SystemTask::User) => Some(on(None)),
            Some(SystemTask::Ours { current: true, .. }) => None,
            Some(SystemTask::Ours { profile, .. }) => Some(on(profile.as_deref())),
            Some(SystemTask::NotOurs { action }) => {
                let mut text = ItText::say(format!(
                    "A SYSTEM task {} for this home runs {action}, not the machine client at {}. open-pact does not change it.",
                    system.task_id,
                    machine.display()
                ))
                .then_script(
                    "Remove it from an elevated PowerShell prompt:",
                    crate::machine::removal_block(home, &system.task_id, usable.then_some(machine.as_path())),
                );
                if with_package_fix && let Some(fix) = self.machine_fix() {
                    text = text.then("Then:", fix);
                }
                if system.machine_state.usable_after_fix() {
                    text = text.then(
                        "Then run:",
                        ItText::script(
                            "",
                            crate::machine::machine_command(home, "schedule on --system", &machine, None),
                        ),
                    );
                }
                Some(text)
            }
        }
    }
}

/// What stands in the place of a line that runs the machine client while its protection check has
/// not passed.
const PACKAGE_FIRST: &str = "Install or repair the machine client first, as the machine client fix says. Then run its `schedule on --system` from an elevated PowerShell prompt.";

/// The executable that the recorded OS job runs. `None` when no job is recorded.
pub(crate) fn recorded_executable(home: &Home) -> Result<Option<PathBuf>> {
    let home = Home(schedule_home(&home.0, true)?);
    Ok(read_applied(&home)?.map(|applied| applied.executable))
}

pub(crate) fn inspect_job(
    home: &Home,
    config: &DeviceConfig,
    executable: &Path,
) -> Result<JobInspection> {
    if config.auto_send && config.run_as == RunAs::System {
        return inspect_system_job(home);
    }
    let desired = config.auto_send.then(|| Applied {
        run_as: config.run_as,
        executable: executable.to_path_buf(),
        user_home: None,
    });
    let home = Home(schedule_home(&home.0, true)?);
    let observed = observe(&home, desired.as_ref(), false, executable)?;
    let applied = read_applied(&home)?;
    Ok(status_of_change(
        reconcile(desired.as_ref(), applied.as_ref(), &observed),
        desired.is_some(),
        applied.as_ref(),
        executable,
        |path| path.is_file(),
        |recorded| observe(&home, Some(recorded), false, &recorded.executable),
    )
    .into())
}

/// The SYSTEM job: the machine client and the task, each on its own. A standard user cannot read
/// the task, so the answer stays unconfirmed; an elevated process reads it.
pub(crate) fn inspect_system_job(home: &Home) -> Result<JobInspection> {
    if crate::claim::current_os()? != open_pact_core::Os::Windows {
        return Ok(JobStatus::SystemUnconfirmed.into());
    }
    let machine_client = crate::machine::read_machine_client();
    let machine = crate::machine::machine_path();
    let home = Home(schedule_home(&home.0, true)?);
    let elevated = crate::DeviceKey::process_is_elevated();
    // The profile list costs a start of PowerShell, so a standard user, who cannot read the task,
    // does not read it.
    let fallback = elevated.then(crate::machine::default_user_home).flatten();
    // One reading of the state file gives the time and the values with their causes.
    let seen = read_system_job_state(&home);
    let mut inspection = system_job_from(
        &home,
        machine_client,
        elevated,
        &machine,
        fallback.as_deref(),
        StateReading {
            last_check: seen.as_ref().and_then(|seen| seen.last_check),
            now: time::OffsetDateTime::now_utc().unix_timestamp(),
        },
        |home| observe(home, None, false, &machine),
    )?;
    if let (Some(system), Some(seen)) = (inspection.system.as_mut(), seen) {
        system.found = seen.found();
    }
    Ok(inspection)
}

/// What the state folder of the SYSTEM job showed, and the time it was read.
#[derive(Clone, Copy)]
struct StateReading {
    last_check: Option<i64>,
    now: i64,
}

/// The SYSTEM job from the machine client that was read and, for an elevated process, the task. A
/// task query that fails leaves the task unconfirmed. It never hides what the package check found.
fn system_job_from(
    home: &Home,
    machine_client: MachineClient,
    elevated: bool,
    machine: &Path,
    fallback: Option<&Path>,
    reading: StateReading,
    observe_task: impl FnOnce(&Home) -> Result<Observed>,
) -> Result<JobInspection> {
    let machine_state =
        crate::machine::machine_state(&machine_client, &crate::machine::running_version());
    let StateReading { last_check, now } = reading;
    let task_id = task_id(&home.0)?;
    let mut query_error = None;
    let (job, task) = if elevated {
        match observe_task(home) {
            Ok(observed) => {
                let task = observed.system_task(machine, &home.0, fallback);
                // A task of ours that is enabled and still checked lately runs, only its wake or its
                // definition differs: the job measures, as it does for a standard user's reading.
                // It must still start on its trigger with the command of this home: a disabled
                // trigger or other arguments leave the old time standing for a while only.
                let runs = match (&task, observed.windows_task.as_ref()) {
                    (SystemTask::Ours { profile, .. }, Some(state)) => {
                        state.starts()
                            && profile
                                .as_deref()
                                .or(fallback)
                                .and_then(|profile| {
                                    system_arguments(machine, &home.0, profile).ok()
                                })
                                .zip(state.actions.first())
                                .is_some_and(|(expected, action)| {
                                    arguments_match(&action.args, &expected)
                                })
                    }
                    _ => false,
                } && last_check.is_some_and(|last| system_state_is_fresh(last, now));
                let job = match &task {
                    SystemTask::Missing => JobStatus::Missing,
                    SystemTask::Ours { current: false, .. } if runs => JobStatus::SystemWorks,
                    SystemTask::User | SystemTask::Ours { current: false, .. } => {
                        JobStatus::Outdated
                    }
                    SystemTask::NotOurs { .. } => JobStatus::NotOurs,
                    SystemTask::Ours { current: true, .. } => JobStatus::Current,
                };
                (job, Some(task))
            }
            Err(error) => {
                query_error = Some(format!("{error:#}"));
                (JobStatus::SystemUnconfirmed, None)
            }
        }
    } else if last_check.is_some_and(|last| system_state_is_fresh(last, now)) {
        // The job's own state folder lets its account read it. The task still cannot be read, but a
        // recent check shows that the job runs.
        (JobStatus::SystemWorks, None)
    } else {
        (JobStatus::SystemUnconfirmed, None)
    };
    let receipt = read_applied(home)
        .ok()
        .flatten()
        .map(|applied| applied.executable);
    Ok(JobInspection {
        job,
        system: Some(SystemInspection {
            machine: machine_client,
            machine_state,
            task,
            receipt,
            task_id,
            query_error,
            last_check,
            found: Default::default(),
        }),
    })
}

/// The file in the home of the user that asks the SYSTEM job to check at its next wake, whatever the
/// schedule says. It holds the Unix time of the request. It gives the job no data and no power but
/// that one early check, so it is safe in a folder that the user writes: a request that is old, or
/// from the future, counts for nothing, and the job deletes the request that it acted on. A request
/// that it did not act on stays, and counts for nothing once it is old.
pub(crate) const CHECK_REQUEST: &str = "check-now.request";

/// How long a request waits for the job. The job wakes every minute.
const CHECK_REQUEST_MAX_AGE_SECS: i64 = 10 * 60;

/// Whether the content of the request file asks for a check at `now`.
fn check_request_is_fresh(content: &[u8], now: i64) -> bool {
    std::str::from_utf8(content)
        .ok()
        .and_then(|text| text.trim().parse::<i64>().ok())
        .is_some_and(|at| {
            at <= now.saturating_add(CLOCK_SKEW_SECS)
                && now.saturating_sub(at) <= CHECK_REQUEST_MAX_AGE_SECS
        })
}

/// The longest request file that the job reads. A request is a Unix time, so a longer file is not one.
const CHECK_REQUEST_MAX_BYTES: u64 = 32;

/// Whether the user asked this job to check now. The file stays until `clear_check_request`. It is
/// read through a limit: the user writes the file and the job reads it as SYSTEM on every wake.
fn check_requested(home: &Home, now: i64) -> bool {
    crate::home_fs::read_limited(&home.file(CHECK_REQUEST), CHECK_REQUEST_MAX_BYTES + 1).is_ok_and(
        |content| {
            content.len() as u64 <= CHECK_REQUEST_MAX_BYTES && check_request_is_fresh(&content, now)
        },
    )
}

/// Only a SYSTEM job reads the request: it keeps its state apart from the home of the user. The job
/// of a user, on any system, never acts on a file that no app of that system writes.
fn request_applies(home: &Home, state_home: &Home) -> bool {
    state_home.0 != home.0
}

/// Deletes the request that the job acted on, so it does not check again for it.
fn clear_check_request(home: &Home) {
    let _ = crate::home_fs::remove_file(&home.file(CHECK_REQUEST));
}

/// Asks the SYSTEM job of `home` to check now: writes the request, then starts the task. It
/// returns the Unix second of the request and never checks or sends anything itself. The task starts
/// only after that second has ended, so the wake that the job stores is later than the returned
/// time. The account that the job runs for may start the task (see `system_task_sddl`), so no
/// administrator is needed.
pub(crate) fn request_system_run(home: &Home) -> Result<i64> {
    let at = time::OffsetDateTime::now_utc().unix_timestamp();
    request_system_run_with(home, crate::claim::current_os()?, at, |program, args| {
        wait_past_second(at);
        run_schtasks(program, args)
    })
}

/// Returns once the clock is past the Unix second `at`, which takes less than a second.
fn wait_past_second(at: i64) {
    while time::OffsetDateTime::now_utc().unix_timestamp() <= at {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// `request_system_run` with the clock and the start of `schtasks.exe` given. It returns `now`.
fn request_system_run_with(
    home: &Home,
    os: open_pact_core::Os,
    now: i64,
    run: impl FnOnce(&Path, &[String]) -> Result<()>,
) -> Result<i64> {
    if os != open_pact_core::Os::Windows {
        bail!("A SYSTEM job exists only on Windows");
    }
    let id = task_id(&schedule_home(&home.0, true)?)?;
    home.write(CHECK_REQUEST, now.to_string().as_bytes())?;
    let args = ["/Run".to_owned(), "/TN".to_owned(), id];
    run(&crate::machine::system_schtasks(), &args)?;
    Ok(now)
}

fn run_schtasks(program: &Path, args: &[String]) -> Result<()> {
    let output = crate::child_window::hide(&mut std::process::Command::new(program))
        .args(args)
        .output()
        .with_context(|| format!("start {}", program.display()))?;
    if !output.status.success() {
        bail!(
            "schtasks.exe could not start the background job (code {:?}). {} {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr).trim(),
            String::from_utf8_lossy(&output.stdout).trim()
        );
    }
    Ok(())
}

/// How old the last check of the SYSTEM job may be and still show that the job runs. The job checks
/// every few minutes to hours on the VPN and not at all off it when the schedule sends from the VPN
/// only, so the limit is generous. The status prints the time, so an old one is visible.
const SYSTEM_STATE_FRESH_SECS: i64 = 3 * 24 * 60 * 60;

/// A check at `last` counts as recent at `now`. A time in the future does not: a wrong clock shows
/// no news.
fn system_state_is_fresh(last: i64, now: i64) -> bool {
    last <= now.saturating_add(CLOCK_SKEW_SECS)
        && now.saturating_sub(last) <= SYSTEM_STATE_FRESH_SECS
}

const CLOCK_SKEW_SECS: i64 = 5 * 60;

/// When the SYSTEM job last checked, from the state folder of the job. The folder lets the account
/// that the job runs for read it. No process starts. `None` when the folder or the file cannot be
/// read, which is what any other account sees.
pub(crate) fn read_system_job_last_check(home: &Home) -> Option<i64> {
    read_system_job_state(home)?.last_check
}

/// The facts of the job state that the account of the job may read.
#[derive(Deserialize)]
struct SystemJobSeen {
    last_check: Option<i64>,
    #[serde(default)]
    last_results: Option<BTreeMap<String, open_pact_core::ControlValue>>,
    #[serde(default, deserialize_with = "crate::checks::lenient_causes")]
    last_causes: Option<BTreeMap<String, Vec<crate::checks::Cause>>>,
}

impl SystemJobSeen {
    /// What the job measured at its last check: the value of each control, and the causes behind
    /// the values that fail. A state of an older client has no causes.
    fn found(self) -> crate::checks::Found {
        crate::checks::Found {
            results: self.last_results.unwrap_or_default(),
            causes: self.last_causes.unwrap_or_default(),
        }
    }
}

fn read_system_job_state(home: &Home) -> Option<SystemJobSeen> {
    system_job_state_folder(home)?
        .read_json::<SystemJobSeen>(STATE)
        .ok()
        .flatten()
}

/// The protected state folder of the SYSTEM job of `home`.
fn system_job_state_folder(home: &Home) -> Option<Home> {
    let folder = system_job_log_path(home).ok()?;
    Some(Home(folder.parent()?.to_path_buf()))
}

/// The last wake of the job: the modification time of its `job-wake` file, in the state folder of
/// the job that `home` has (the home itself for a user job, the protected folder for a SYSTEM job).
/// A reader that cannot read the folder (a SYSTEM job seen by another account) sees no wake. It
/// starts no process and changes no file.
pub(crate) fn read_wake(home: &Home, run_as: RunAs) -> Option<i64> {
    let folder = match run_as {
        RunAs::User => home.clone(),
        RunAs::System => system_job_state_folder(home)?,
    };
    wake_time(&folder)
}

/// When the job was installed or last changed: the modification time of its installation record.
pub(crate) fn installed_at(home: &Home) -> Option<i64> {
    std::fs::metadata(home.file(APPLIED))
        .ok()
        .and_then(|metadata| modified_secs(&metadata))
}

/// The modification time of a file in Unix seconds.
fn modified_secs(metadata: &std::fs::Metadata) -> Option<i64> {
    let since = metadata
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    i64::try_from(since.as_secs()).ok()
}

/// A wake file is what the client writes: a regular file with no data. A link, or a file that holds
/// data, is somebody else's, and the client leaves it alone.
fn is_wake_file(metadata: &std::fs::Metadata) -> bool {
    metadata.is_file() && metadata.len() == 0
}

/// The `job-wake` at `path` is a file of the client. A name that is not there is not.
pub(crate) fn wake_file_is_ours(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|metadata| is_wake_file(&metadata))
}

/// The last wake of the job in `folder`; none when the file is missing or is not the client's.
fn wake_time(folder: &Home) -> Option<i64> {
    let metadata = std::fs::symlink_metadata(folder.file(JOB_WAKE)).ok()?;
    is_wake_file(&metadata).then(|| modified_secs(&metadata))?
}

/// Marks a wake of the job: sets the modification time of the empty `job-wake` file to now. It is
/// the cheapest write the OS has (no data block, no `fsync`, no rename), and it never touches the
/// state file that the claim logic owns. It comes first in a wake, before any lock, so a wake that
/// finds the home busy still leaves its mark.
///
/// The file is made only for a job that is installed (`home` holds its installation record, or
/// `prepare_wake` made the file), so a hand-run `schedule run` leaves nothing behind; `schedule off`
/// and `uninstall` remove it. A `job-wake` that is not the client's is left as it is. A failure
/// never stops a claim: the wake says so on stderr, which is the job log, and the job shows as not
/// responding, which is what the owner should see.
pub(crate) fn touch_wake(home: &Home, state_home: &Home) {
    mark_wake(&state_home.file(JOB_WAKE), home.file(APPLIED).exists());
}

/// Makes the empty `job-wake` of a job that runs as the user before the OS starts the job, so the
/// first start (macOS runs the job at load, before the installation record is saved) leaves its
/// mark too. A file that is already there is left as it is, its time too: an install or an update
/// is no wake, and a job the OS never started must not look woken.
fn prepare_wake(home: &Home) {
    let path = home.file(JOB_WAKE);
    if std::fs::symlink_metadata(&path).is_err() {
        mark_wake(&path, true);
    }
}

fn mark_wake(path: &Path, may_create: bool) {
    let create = match std::fs::symlink_metadata(path) {
        Ok(metadata) if is_wake_file(&metadata) => false,
        Ok(_) => return,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && may_create => true,
        Err(_) => return,
    };
    let mut options = OpenOptions::new();
    options.write(true).create(create).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    if let Err(error) = options
        .open(path)
        .and_then(|file| file.set_modified(std::time::SystemTime::now()))
    {
        eprintln!(
            "warning: could not mark the wake in {}: {error}",
            path.display()
        );
    }
}

/// The text that tells the owner how to stop a SYSTEM job: the removal block when the task is not
/// the machine client's, else the machine client's `schedule off` when it is usable, else the
/// removal block. Never the caller's own path.
pub(crate) fn system_stop_text(home: &Path) -> String {
    // The job is named by the canonical home that install hashes, whatever the spelling given.
    let home = match schedule_home(home, true) {
        Ok(home) => home,
        Err(error) => return format!("{error:#}"),
    };
    let home = home.as_path();
    let machine_client = crate::machine::read_machine_client();
    let state = crate::machine::machine_state(&machine_client, &crate::machine::running_version());
    let machine = crate::machine::machine_path();
    let not_ours = crate::DeviceKey::process_is_elevated()
        && schedule_home(home, true)
            .map(Home)
            .and_then(|home| observe(&home, None, false, &machine))
            .is_ok_and(|observed| {
                matches!(
                    observed.system_task(&machine, home, None),
                    SystemTask::NotOurs { .. }
                )
            });
    stop_text_for(home, state, not_ours)
}

/// The stop text for a report that probes nothing (local status): the removal block, which uses
/// Windows tools only and names no copy of the client. The package state is not known there.
pub(crate) fn system_stop_text_unprobed(home: &Path) -> String {
    // The same canonical home as install, or the block would name a job that does not exist.
    let home = match schedule_home(home, true) {
        Ok(home) => home,
        Err(error) => return format!("{error:#}"),
    };
    task_id(&home).map_or_else(
        |error| format!("{error:#}"),
        |id| crate::machine::removal_block(&home, &id, None),
    )
}

fn stop_text_for(home: &Path, state: MachineState, not_ours: bool) -> String {
    let machine = crate::machine::machine_path();
    let usable = state.usable();
    if usable && !not_ours {
        crate::machine::machine_command(home, "schedule off", &machine, None)
    } else {
        task_id(home).map_or_else(
            |error| format!("{error:#}"),
            |id| crate::machine::removal_block(home, &id, usable.then_some(machine.as_path())),
        )
    }
}

/// The text that tells the owner how to turn a SYSTEM job on: the machine client's command when
/// it is usable, else the install block and then that command.
pub(crate) fn system_on_text(home: &Path) -> ItText {
    system_on_text_for(home, &crate::machine::read_machine_client())
}

/// `system_on_text` for a machine client that was read already.
pub(crate) fn system_on_text_for(home: &Path, machine_client: &MachineClient) -> ItText {
    let profile = crate::machine::default_user_home()
        .and_then(|profile| crate::machine::validate_user_home(&profile).ok());
    on_text_for(home, machine_client, profile.as_deref())
}

fn on_text_for(home: &Path, machine_client: &MachineClient, profile: Option<&Path>) -> ItText {
    let running = crate::machine::running_version();
    let state = crate::machine::machine_state(machine_client, &running);
    let machine = crate::machine::machine_path();
    let command = ItText::script(
        "",
        crate::machine::machine_command(home, "schedule on --system", &machine, profile),
    );
    match crate::machine::machine_fix(machine_client, state, &machine, &running) {
        _ if state.usable() => command,
        Some(fix) if state.usable_after_fix() => fix.then("Then run:", command),
        // An unprotected or unreadable machine client stays unusable after a fix that only
        // describes it, so no line runs it.
        Some(fix) => fix,
        None => command,
    }
}

/// The status of a job that reconciles as outdated. The job is current when it is a user job that
/// another copy of the client keeps current (the desktop app's CLI copy and a Homebrew one, for
/// example): `schedule on` from this copy would only swap the path, and the other copy is the one
/// that keeps the job. `status` and `check` both read this answer.
fn status_of_change(
    change: Change,
    desired: bool,
    applied: Option<&Applied>,
    executable: &Path,
    exists: impl FnOnce(&Path) -> bool,
    observe_recorded: impl FnOnce(&Applied) -> Result<Observed>,
) -> JobStatus {
    match change {
        Change::None if desired => JobStatus::Current,
        Change::None => JobStatus::Absent,
        Change::Install => JobStatus::Missing,
        Change::Update => update_status(applied, executable, exists, observe_recorded),
        Change::Remove => JobStatus::Leftover,
    }
}

fn update_status(
    applied: Option<&Applied>,
    executable: &Path,
    exists: impl FnOnce(&Path) -> bool,
    observe_recorded: impl FnOnce(&Applied) -> Result<Observed>,
) -> JobStatus {
    match applied {
        Some(applied)
            if runs_another_current_copy(executable, applied, exists, observe_recorded) =>
        {
            JobStatus::Current
        }
        _ => JobStatus::Outdated,
    }
}

/// Whether the recorded copy is another copy whose file still exists and whose job reads current.
/// A missing file, or a broken symlink to it, means no copy runs the job.
fn runs_another_current_copy(
    executable: &Path,
    applied: &Applied,
    exists: impl FnOnce(&Path) -> bool,
    observe_recorded: impl FnOnce(&Applied) -> Result<Observed>,
) -> bool {
    applied.run_as == RunAs::User
        && applied.executable != executable
        && exists(&applied.executable)
        && observe_recorded(applied).is_ok_and(|observed| {
            reconcile(Some(applied), Some(applied), &observed) == Change::None
        })
}

/// The lines `check` prints when the job needs attention: the machine client when it is not
/// current, and the task when it is outdated or not ours. It says nothing while automatic sending
/// is off or when the OS cannot be inspected: `status` reports those.
pub(crate) fn outdated_job_notice(
    home: &Home,
    config: &DeviceConfig,
    executable: &Path,
) -> Option<String> {
    if !config.auto_send {
        return None;
    }
    let inspection = inspect_job(home, config, executable).ok()?;
    let task = matches!(inspection.job, JobStatus::Outdated | JobStatus::NotOurs)
        .then(|| inspection.task_fix(&home.0, false))
        .flatten();
    let lines: Vec<String> = inspection
        .machine_fix()
        .into_iter()
        .chain(task)
        .map(|fix| fix.to_string())
        .collect();
    (!lines.is_empty()).then(|| lines.join("\n"))
}

/// The saved choice of a SYSTEM job. It says what the job is meant to run, never that it runs: the
/// look at the task that follows says what is installed.
fn system_choice_line(machine: &Path) -> String {
    format!(
        "Your choice is a SYSTEM job, meant to run the machine client at {}. Run `schedule on --system` from an elevated prompt to change it.",
        machine.display()
    )
}

/// `schedule status`: the owner's choice, the company's policy and the state of the job.
async fn status(home: &Home, executable: &Path) -> Result<()> {
    let config = DeviceConfig::load_or_migrate(home, false)?;
    let signed = home.signed_manifest();
    let signed_schedule = signed
        .as_ref()
        .is_ok_and(|manifest| manifest.body().schedule.is_some());
    match signed {
        Ok(manifest) => match &manifest.body().schedule {
            Some(schedule) => println!("{schedule}"),
            None => {
                println!("The company did not define automatic sending in the manifest you signed.")
            }
        },
        Err(error) => println!("Manifest: {error:#}"),
    }
    println!(
        "Your choice: automatic sending is {}.",
        if config.auto_send { "on" } else { "off" }
    );
    let desired = config.auto_send.then(|| Applied {
        run_as: config.run_as,
        executable: executable.to_path_buf(),
        user_home: None,
    });
    let print_next_due = || {
        if desired.is_some()
            && let Ok(manifest) = home.signed_manifest()
            && let Some(schedule) = &manifest.body().schedule
        {
            for line in next_due_text(home, config.run_as, schedule, executable) {
                println!("{line}");
            }
        }
    };
    if config.system_job_pending {
        println!("Automatic sending waits for the SYSTEM job.");
    }
    if desired
        .as_ref()
        .is_some_and(|desired| desired.run_as == RunAs::System)
    {
        // The saved choice only. What runs comes from the look at the task below.
        println!("{}", system_choice_line(&crate::machine::machine_path()));
        match inspect_system_job(home) {
            Ok(inspection) => {
                if let Some(fix) = inspection.machine_fix() {
                    println!("{fix}");
                }
                match inspection.job {
                    JobStatus::Current => println!("The job is installed and current."),
                    JobStatus::Missing => println!("The job is not installed."),
                    JobStatus::Outdated => println!("The job is out of date."),
                    JobStatus::NotOurs => println!("The job is not the machine client's."),
                    JobStatus::SystemWorks => println!("The job runs as SYSTEM."),
                    _ => {}
                }
                if let Some(fix) = inspection.task_fix(&home.0, false) {
                    println!("{fix}");
                }
            }
            Err(error) => println!("The SYSTEM job could not be inspected: {error:#}"),
        }
        print_next_due();
        return Ok(());
    }
    let schedule_home = Home(schedule_home(&home.0, true)?);
    let observed = observe(&schedule_home, desired.as_ref(), false, executable)?;
    let applied = read_applied(&schedule_home)?;
    let command = crate::command::client_command(&home.0);
    println!(
        "{}",
        match reconcile(desired.as_ref(), applied.as_ref(), &observed) {
            Change::None if desired.is_some() => "The job is installed and current.".to_owned(),
            Change::None => "The job is not installed.".to_owned(),
            Change::Install => format!("The job is not installed. Run `{command} schedule on`."),
            Change::Update => match update_status(
                applied.as_ref(),
                executable,
                |path| path.is_file(),
                |recorded| observe(&schedule_home, Some(recorded), false, &recorded.executable),
            ) {
                JobStatus::Current => "The job is installed and current.".to_owned(),
                _ => format!("The job is out of date. Run `{command} schedule on`."),
            },
            Change::Remove if observed.exists && signed_schedule => format!(
                "The job is installed, but it sends nothing while automatic sending is off. Run `{command} schedule on` to agree to the signed schedule, or `{command} schedule off` to remove the job."
            ),
            Change::Remove => format!(
                "A job from an earlier setup remains. Run `{command} schedule off` to remove it."
            ),
        }
    );
    if let Some(state) = schedule_home.read_json::<State>(STATE)?
        && let Some(last) = state.last_success
        && let Some(time) = time::OffsetDateTime::from_unix_timestamp(last).ok()
    {
        println!(
            "Last claim the gateway answered: {}.",
            open_pact_core::timestamp::rfc3339_secs(time)
        );
    }
    print_next_due();
    Ok(())
}

pub(crate) async fn run(home: &Home, command: Command, executable: &Path) -> Result<()> {
    match command {
        Command::On {
            system,
            user,
            dry_run,
            user_home,
        } => {
            let run_as = if system {
                Some(RunAs::System)
            } else {
                user.then_some(RunAs::User)
            };
            turn_on(home, run_as, dry_run, executable, user_home.as_deref()).await
        }
        Command::Off { dry_run, system } => {
            turn_off(
                home,
                dry_run,
                executable,
                if system {
                    OffScope::SystemJob
                } else {
                    OffScope::AnyJob
                },
            )
            .await
        }
        Command::Status => status(home, executable).await,
        Command::Run { system, user_home } => {
            // The home lock of a user tick is held by the dispatch of `run`.
            operate(
                home,
                Operation::Run { system, user_home },
                false,
                executable,
                &crate::machine::machine_path(),
            )
            .await
        }
        Command::Probe { address, name } => probe_command(&address, name.as_deref()).await,
    }
}

/// One run of the job. The policy comes from the manifest the owner signed, never from a manifest
/// that waits for acceptance.
async fn run_tick(home: &Home, state_home: &Home, executable: &Path) -> Result<()> {
    let authorization = {
        let Some(_claim_lock) = claim::try_lock(home)? else {
            return Ok(());
        };
        let config = DeviceConfig::load_or_migrate(home, true)?;
        let command = crate::command::client_command(&home.0);
        if let Some(notice) =
            device_config::legacy_notice(home, device_config::Surface::Job, &command, &config)
        {
            job_log(home, &notice);
        }
        if !config.auto_send {
            return Ok(());
        }
        let manifest = home.signed_manifest()?;
        let Some(schedule) = manifest.body().schedule.clone() else {
            return Ok(());
        };
        ScheduleAuthorization {
            manifest_hash: manifest.hash().clone(),
            schedule,
            owner_consented: config.auto_send,
            self_removal: true,
        }
    };
    note_client_version(home, state_home)?;
    tick(
        home,
        state_home,
        &authorization,
        executable,
        checks::event_markers,
    )
    .await
}

/// Writes one job-log line when the client version that runs the job changes, so an upgrade of
/// the machine client shows in the log of the next wake.
///
/// A state file that does not read stops the run with its error. The file stays as it is: a default
/// state in its place would erase the history that decides what is due.
fn note_client_version(home: &Home, state_home: &Home) -> Result<()> {
    let version = env!("CARGO_PKG_VERSION");
    let mut state: State = state_home.read_json(STATE)?.unwrap_or_default();
    if state.client_version.as_deref() == Some(version) {
        return Ok(());
    }
    job_log(home, &format!("This job now runs client {version}."));
    state.client_version = Some(version.to_owned());
    if let Err(error) = save(state_home, STATE, &state) {
        job_log(home, &format!("error: {error:#}"));
    }
    Ok(())
}

/// A client update that moves the menu bar item leaves its agent on the old path. The wake run
/// follows the item beside the client (see `Launchd::refresh_beside`). `true` when it rewrote
/// the agent; `false` also off macOS.
fn refresh_tray(home: &Home, executable: &Path) -> Result<bool> {
    match crate::tray::Launchd::real()? {
        Some(launchd) => launchd.refresh_beside(home, executable),
        None => Ok(false),
    }
}

/// A client update leaves the OS job on the definition the old client wrote. The wake run
/// compares the job with the definition this client would install, as `schedule on` does, and
/// rewrites it when they differ. It only follows the owner's choice: nothing happens while
/// automatic sending is off, for a SYSTEM job, without a signed schedule, or when the job is gone. A
/// SYSTEM task is refreshed by its own wake, in `refresh_system_job`.
/// The check runs once for each client version and path, so a wake costs no extra process start.
/// `true` when it rewrote the job.
fn refresh_job(home: &Home, executable: &Path) -> Result<bool> {
    refresh_job_with(
        home,
        executable,
        crate::claim::current_os()?,
        Path::is_file,
        |desired, job| observe_with_job(home, Some(desired), false, job),
        rewrite_job,
    )
}

/// `refresh_job` with the OS and its files as arguments. The user job of Windows runs the job
/// program without a console, as `schedule on` installs it. The job is selected once: the look
/// at the task, the rewrite and the record all use it. Where the job program is missing (a swap
/// of the files is between its two renames, or the install has none), the wake does nothing: it
/// never picks the console client for a task that runs the job program. The record of the check
/// names the program and is written only after the action was seen to match or was rewritten. A
/// task that is missing, disabled or SYSTEM's, a look that fails and a rewrite that fails leave no
/// record, so the next wake tries again. The rewrite changes only the action of the task.
fn refresh_job_with(
    home: &Home,
    executable: &Path,
    os: open_pact_core::Os,
    exists: impl Fn(&Path) -> bool,
    observe_job: impl FnOnce(&Applied, &Job) -> Result<Observed>,
    rewrite: impl FnOnce(&Job) -> Result<()>,
) -> Result<bool> {
    let config = DeviceConfig::load(home)?;
    if !config.auto_send || config.run_as != RunAs::User {
        return Ok(false);
    }
    if !home
        .signed_manifest()
        .is_ok_and(|manifest| manifest.body().schedule.is_some())
    {
        return Ok(false);
    }
    let job = Job::new(executable, &home.0)?;
    let job = if os == open_pact_core::Os::Windows {
        // One look at the disk decides the program for the whole wake.
        let program = windows_user_program(executable, |_| true);
        if program != executable && !exists(&program) {
            return Ok(false);
        }
        job.with_user_os(os, |_| true)
    } else {
        job
    };
    let known = format!(
        "{} {} {}",
        env!("CARGO_PKG_VERSION"),
        executable.display(),
        job.argv[0]
    );
    if home
        .read_json::<String>(JOB_REFRESH)
        .ok()
        .flatten()
        .as_deref()
        == Some(known.as_str())
    {
        return Ok(false);
    }
    let desired = Applied {
        run_as: RunAs::User,
        executable: executable.to_path_buf(),
        user_home: None,
    };
    let observed = observe_job(&desired, &job)?;
    // A SYSTEM task is the machine client's to keep: a user job never rewrites it. A task an
    // administrator turned off stays off and a task that is gone is not made: neither one gets a
    // record, so the wake that finds the task in order again looks at it.
    let disabled = observed
        .windows_task
        .as_ref()
        .is_some_and(|task| !task.enabled);
    if !observed.exists || observed.system || disabled {
        return Ok(false);
    }
    let applied = read_applied(home)?;
    if reconcile(Some(&desired), applied.as_ref(), &observed) != Change::Update {
        // The action was seen to match.
        save(home, JOB_REFRESH, &known)?;
        return Ok(false);
    }
    // Only the trigger differs when the task already runs the action this job builds. `/Change /TR`
    // does not move the trigger, so a rewrite would change nothing and would repeat on every wake.
    let action_is_ours = observed.windows_task.as_ref().is_some_and(|task| {
        let [action] = task.actions.as_slice() else {
            return false;
        };
        observed_action_matches(action, &job.argv[0], &windows_task_arguments(&job))
    });
    if action_is_ours
        && applied
            .as_ref()
            .is_some_and(|applied| desired.same_intent(applied))
    {
        return Ok(false);
    }
    rewrite(&job)?;
    save(home, APPLIED, &desired)?;
    // `/Change /TR` fixes the action only. A trigger that is not the one this client installs
    // stays, so the wake that comes next looks at the task again.
    if observed
        .windows_task
        .as_ref()
        .is_none_or(WindowsTaskState::shape_matches)
    {
        save(home, JOB_REFRESH, &known)?;
    }
    Ok(true)
}

/// What `retarget_user_job` did to the per-user task of a home.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retarget {
    /// The task now runs the job program.
    Changed,
    NotWindows,
    NoTask,
    Disabled,
    SystemTask,
    /// The task runs something else than the console client (the job program, a test, a copy).
    NotConsoleClient,
    /// The job program is not beside the console client that the task runs.
    NoJobProgram,
}

/// Moves the per-user task of `home` from the console client to the job program beside it, and
/// does nothing else: it never creates or enables a task and never touches the state or the
/// consent. The app calls it at start, right after it put the client pair in place.
pub(crate) fn retarget_user_job(home: &Home) -> Result<Retarget> {
    retarget_user_job_with(
        home,
        crate::claim::current_os()?,
        Path::is_file,
        |job| observe_with_job(home, None, false, job),
        rewrite_job,
    )
}

/// `retarget_user_job` with the OS, the files and the two `schtasks` steps as arguments. The new
/// action is built from `home` by `Job`, as `schedule on` builds it, never from the old one.
fn retarget_user_job_with(
    home: &Home,
    os: open_pact_core::Os,
    exists: impl Fn(&Path) -> bool,
    observe_job: impl FnOnce(&Job) -> Result<Observed>,
    change: impl FnOnce(&Job) -> Result<()>,
) -> Result<Retarget> {
    if os != open_pact_core::Os::Windows {
        return Ok(Retarget::NotWindows);
    }
    // The look needs the id of the task only.
    let observed = observe_job(&Job::new(Path::new(WINDOWS_CLIENT), &home.0)?)?;
    let Some(task) = observed.windows_task.as_ref().filter(|_| observed.exists) else {
        return Ok(Retarget::NoTask);
    };
    if observed.system {
        return Ok(Retarget::SystemTask);
    }
    if !task.enabled {
        return Ok(Retarget::Disabled);
    }
    let [action] = task.actions.as_slice() else {
        return Ok(Retarget::NotConsoleClient);
    };
    let running = unquote(&action.path);
    let program = windows_user_program(Path::new(running), |_| true);
    if program.as_os_str() == running {
        return Ok(Retarget::NotConsoleClient);
    }
    if !exists(&program) {
        return Ok(Retarget::NoJobProgram);
    }
    change(&Job::new(&program, &home.0)?)?;
    Ok(Retarget::Changed)
}

/// A package upgrade replaces the machine client in place, so the SYSTEM task runs the new file
/// at its next wake but keeps the definition the old client wrote. The SYSTEM wake compares its
/// own task with the definition this client installs and rewrites it in place when they differ.
/// Only a task that is already ours, once per client version. A current task gets its security
/// descriptor checked too. `true` when it rewrote the task.
fn refresh_system_job(
    home: &Home,
    state_home: &Home,
    machine: &Path,
    profile: &Path,
) -> Result<bool> {
    refresh_system_job_with(
        home,
        state_home,
        machine,
        profile,
        // A rewrite and a task that is already current both end here: the descriptor is part of
        // the definition, and a task of an older client has none for the account of the job.
        || apply_task_security(home, machine, profile),
        |desired| observe(home, Some(desired), false, machine),
        |job, seen| {
            windows_powershell_write(&windows_refresh_system_script(job, machine, seen)).map(drop)
        },
    )
}

fn refresh_system_job_with(
    home: &Home,
    state_home: &Home,
    machine: &Path,
    profile: &Path,
    secure: impl FnOnce() -> Result<()>,
    observe_job: impl FnOnce(&Applied) -> Result<Observed>,
    rewrite: impl FnOnce(&Job, &WindowsTaskState) -> Result<()>,
) -> Result<bool> {
    let known = format!("{} {}", env!("CARGO_PKG_VERSION"), machine.display());
    if state_home
        .read_json::<String>(JOB_REFRESH)
        .ok()
        .flatten()
        .as_deref()
        == Some(known.as_str())
    {
        return Ok(false);
    }
    // Before any other work, so a failure is logged once for each client version, not every minute.
    save(state_home, JOB_REFRESH, &known)?;
    if DeviceConfig::load(home)?.run_as != RunAs::System {
        return Ok(false);
    }
    let profile = crate::machine::validate_user_home(profile)?;
    let desired = Applied {
        run_as: RunAs::System,
        executable: machine.to_path_buf(),
        user_home: Some(profile.clone()),
    };
    let observed = observe_job(&desired)?;
    match observed.system_task(machine, &home.0, Some(&profile)) {
        SystemTask::Ours { current: true, .. } => {
            secure()?;
            return Ok(false);
        }
        SystemTask::Ours { current: false, .. } => {}
        _ => return Ok(false),
    }
    // A task that an administrator turned off stays off: the rewrite would enable it again.
    let Some(seen) = observed.windows_task.as_ref().filter(|task| task.enabled) else {
        return Ok(false);
    };
    let mut job = Job::new(machine, &home.0)?.for_system(&profile)?;
    job.log = text(&state_home.file(JOB_LOG))?.into();
    rewrite(&job, seen)?;
    secure()?;
    Ok(true)
}

fn rewrite_job(job: &Job) -> Result<()> {
    if crate::claim::current_os()? == open_pact_core::Os::Windows {
        // `/Change /TR` replaces the action and nothing else: the triggers, the arguments of the
        // home and the enabled state stay as they are, which `/Create /F` would not keep.
        windows_powershell_write(&windows_register_user_script(job, &job.schtasks_change()))?;
        return Ok(());
    }
    if crate::claim::current_os()? != open_pact_core::Os::Macos {
        return register(job, RegistrationAction::Install(TaskRunAs::CurrentUser));
    }
    let path = user_home()?
        .join("Library/LaunchAgents")
        .join(format!("{}.plist", job.id));
    refuse_real_launch_agent(&path);
    let domain = launch_domain()?;
    macos_rewrite(job, &path, &domain, |args| {
        // A helper that an earlier failed rewrite left behind would make `submit` fail.
        let _ = std::process::Command::new("launchctl")
            .args(["remove", args[2]])
            .output();
        execute("launchctl", args)
    })
}

fn shell_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\"'\"'"))
}

/// launchd stops the running job when it boots the job out, and that would stop this process
/// before it boots the job in again. So a separate launchd job (`launchctl submit`, which a job
/// that exits does not take down) waits for this run to end, boots out the old definition and
/// boots in the new one. The file is written after the helper is queued: if the helper cannot
/// be queued, the job keeps its old file and the next version tries again.
fn macos_rewrite(
    job: &Job,
    path: &Path,
    domain: &str,
    submit: impl FnOnce(&[&str]) -> Result<()>,
) -> Result<()> {
    let target = format!("{domain}/{}", job.id);
    let helper = format!("{}.refresh", job.id);
    let plist = text(path)?;
    let script = format!(
        "sleep 2; launchctl bootout {target}; test -f {plist} && launchctl bootstrap {domain} {plist}; launchctl remove {helper}",
        target = shell_quote(&target),
        plist = shell_quote(plist),
        domain = shell_quote(domain),
        helper = shell_quote(&helper),
    );
    // The helper's own output goes to the job log, so a failed bootout or bootstrap is visible.
    submit(&[
        "submit", "-l", &helper, "-o", &job.log, "-e", &job.log, "--", "/bin/sh", "-c", &script,
    ])?;
    std::fs::write(path, job.plist()).with_context(|| format!("write {}", path.display()))
}

/// §machine§ is the machine client: the only image that a SYSTEM job runs and the only one that
/// a SYSTEM task may name.
async fn operate(
    home: &Home,
    command: Operation,
    home_locked: bool,
    executable: &Path,
    machine: &Path,
) -> Result<()> {
    let os = crate::claim::current_os()?;
    if let Operation::Install { system, .. } = &command
        && *system
    {
        validate_system_install(true, os)?;
    }
    let system_run = matches!(&command, Operation::Run { system: true, .. });
    if system_run {
        validate_system_install(true, os)?;
    }
    let uninstall = matches!(&command, Operation::Uninstall { .. });
    let absolute = schedule_home(&home.0, uninstall)?;
    if system_run {
        require_home_without_link(&home.0, &absolute)?;
        let image = std::env::current_exe().context("find the running image")?;
        if !same_windows_path(&image, machine) {
            let home = Home(absolute);
            job_log(
                &home,
                &format!(
                    "error: a SYSTEM job runs only the machine client at {}, not {}",
                    machine.display(),
                    image.display()
                ),
            );
            bail!(
                "a SYSTEM job runs only the machine client at {}, not {}",
                machine.display(),
                image.display()
            );
        }
    }
    let home = Home(absolute);
    let system_install = matches!(&command, Operation::Install { system: true, .. });
    if let Operation::Install {
        system: true,
        user_home,
        ..
    } = &command
    {
        home.enrolment()?;
        crate::DeviceKey::load(&home.0)?;
        validate_windows_home(&home.0)?;
        validate_windows_home(
            user_home
                .as_deref()
                .context("a SYSTEM install needs the user home")?,
        )?;
    }
    let system_uninstall = matches!(&command, Operation::Uninstall { system: true });
    if system_uninstall {
        validate_system_install(true, os)?;
        windows_require_elevation()?;
    }
    // The one account that the SYSTEM job runs for: its SID gets read access to the job's state.
    let reader_sid = match &command {
        Operation::Install {
            system: true,
            user_home,
            ..
        }
        | Operation::Run {
            system: true,
            user_home,
            ..
        } => user_home.as_deref().and_then(crate::machine::profile_sid),
        _ => None,
    };
    let protected_paths = if os == open_pact_core::Os::Windows && (system_run || system_install) {
        Some(windows_protected_paths(
            &home,
            machine,
            reader_sid.as_deref(),
        )?)
    } else {
        None
    };
    let state_home = protected_paths
        .as_ref()
        .map(|state| Home(state.clone()))
        .unwrap_or_else(|| Home(home.0.clone()));
    // A wake is a wake even when the run ends at once: no check due, a claim in progress, sending
    // off. The indicator reads this time, so it is written before any lock. A user job marked it in
    // `run` already, before the home lock.
    if system_run {
        touch_wake(&home, &state_home);
    }
    let home_exists = home.0.exists();
    let _home_lock = if system_install && !home_locked {
        Some(lock(&home)?)
    } else {
        None
    };
    let _lock = if system_run || system_install {
        Some(lock_system_state(&state_home)?)
    } else if (!uninstall || home_exists) && !home_locked {
        Some(lock(&state_home)?)
    } else {
        None
    };
    match command {
        Operation::Run { user_home, .. } => {
            // From here on, no link the user puts in the home can redirect what SYSTEM does there.
            let _protection = if system_run {
                match crate::home_fs::protect(&home.0, &state_home.0) {
                    Ok(protection) => Some(protection),
                    Err(error) => {
                        write_job_log(&state_home, &format!("error: {error:#}"));
                        return Err(error);
                    }
                }
            } else {
                None
            };
            // The checks of the job read the user's own files, where a link is as easy to plant.
            let _user_protection = match user_home.as_deref().filter(|_| system_run) {
                Some(user_home) => match crate::home_fs::protect(user_home, &state_home.0) {
                    Ok(protection) => Some(protection),
                    Err(error) => {
                        write_job_log(&state_home, &format!("error: {error:#}"));
                        return Err(error);
                    }
                },
                None => None,
            };
            let log = Home(crate::home_fs::job_log_home(&home.0));
            if let Err(error) = rotate_job_log(&log) {
                eprintln!(
                    "warning: could not rotate {}: {error}",
                    log.file(JOB_LOG).display()
                );
            }
            let result = run_tick(&home, &state_home, executable).await;
            if let Err(error) = &result {
                job_log(&home, &format!("error: {error:#}"));
            }
            if !system_run {
                // Before the job refresh: that one ends this process on macOS. The lock of the
                // home is held here already.
                match refresh_tray(&home, executable) {
                    Ok(true) => job_log(
                        &home,
                        "The menu bar item ran an older definition. This client rewrote it.",
                    ),
                    Ok(false) => {}
                    Err(error) => job_log(&home, &format!("error: menu bar refresh: {error:#}")),
                }
            }
            // Last, because the macOS reload ends this process.
            if !system_run {
                match refresh_job(&home, executable) {
                    Ok(true) => job_log(
                        &home,
                        "The job ran an older definition. This client rewrote it.",
                    ),
                    Ok(false) => {}
                    Err(error) => job_log(&home, &format!("error: job refresh: {error:#}")),
                }
            }
            if system_run && let Some(profile) = user_home.as_deref() {
                match refresh_system_job(&home, &state_home, machine, profile) {
                    Ok(true) => job_log(
                        &home,
                        "The SYSTEM job ran an older definition. This client rewrote it.",
                    ),
                    Ok(false) => {}
                    Err(error) => job_log(&home, &format!("error: SYSTEM job refresh: {error:#}")),
                }
            }
            result?;
        }
        Operation::Install {
            system,
            user_home,
            keep_state,
        } => {
            home.enrolment()?;
            crate::DeviceKey::load(&home.0)?;
            if os == open_pact_core::Os::Windows {
                validate_windows_home(&home.0)?;
            }
            let (executable, install_state) = if system {
                let state = protected_paths
                    .as_ref()
                    .context("SYSTEM install paths were not prepared")?;
                (machine.to_path_buf(), Home(state.clone()))
            } else {
                (executable.to_path_buf(), Home(home.0.clone()))
            };
            if os == open_pact_core::Os::Windows && text(&executable)?.contains('%') {
                bail!("choose an executable path without %");
            }
            let mut job = Job::new(&executable, &home.0)?;
            if system {
                job = job.for_system(
                    user_home
                        .as_deref()
                        .context("a SYSTEM install needs the user home")?,
                )?;
                job.log = text(&install_state.file(JOB_LOG))?.into();
                job = job.with_reader(reader_sid.clone());
            } else {
                job = job.for_user_os(os);
            }
            // A SYSTEM update keeps the state of the running job. A new install, or a state that
            // does not read, starts empty.
            let keep = keep_state
                && system
                && install_state
                    .read_json::<State>(STATE)
                    .is_ok_and(|state| state.is_some());
            if !keep {
                save(&install_state, STATE, &State::default())?;
            }
            let run_as = if system {
                TaskRunAs::System
            } else {
                TaskRunAs::CurrentUser
            };
            register(&job, RegistrationAction::Install(run_as))?;
            println!(
                "Installed {}. The OS runs it every minute and it does nothing until a check or a claim is due. It sends the same claim as `check`, as the signed manifest allows. It writes what needs your attention to {}.",
                job.id, job.log
            );
        }
        Operation::Uninstall { system } => {
            let job = Job::new(executable, &home.0)?;
            if os == open_pact_core::Os::Windows && system {
                finish_system_removal(&home, home_exists, || {
                    windows_system_uninstall_held(&job, &home.0, machine)
                })?;
            } else {
                if os == open_pact_core::Os::Windows {
                    windows_uninstall(&job, false, machine)?;
                    println!(
                        "SYSTEM leftovers, if any, are removed with `schedule off` from an elevated prompt."
                    );
                } else {
                    register(&job, RegistrationAction::Uninstall)?;
                }
                if home_exists {
                    remove_home_schedule_files(&home)?;
                }
            }
            if home_exists {
                println!("Removed {} and its schedule state and log.", job.id);
            } else {
                println!("Removed {}. The home directory does not exist.", job.id);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use open_pact_core::ProbeName;

    #[test]
    fn a_scoped_schedule_off_removes_only_our_system_job_and_refuses_any_other_task() {
        let ours = SystemTask::Ours {
            profile: None,
            current: true,
        };
        let not_ours = SystemTask::NotOurs {
            action: "cmd.exe".into(),
        };
        // No task at all: nothing to remove, and it is not a failure.
        assert!(scoped_off(OffScope::SystemJob, &SystemTask::Missing).unwrap());
        // A user task, or a SYSTEM task that is not ours: refused with the exit code 3.
        for task in [&SystemTask::User, &not_ours] {
            let error = scoped_off(OffScope::SystemJob, task).unwrap_err();
            assert!(error.is::<crate::SystemJobRefused>(), "{error:#}");
        }
        // Our SYSTEM job goes on with the removal.
        assert!(!scoped_off(OffScope::SystemJob, &ours).unwrap());
        // The unscoped command keeps its old behaviour for every task.
        for task in [&SystemTask::Missing, &SystemTask::User, &not_ours, &ours] {
            assert!(!scoped_off(OffScope::AnyJob, task).unwrap());
        }
    }

    /// The refusal of a change of the SYSTEM task without administrator rights names its cause, so
    /// an app that shows only the cause never shows an empty one.
    #[test]
    fn the_refusal_without_administrator_rights_names_its_cause() {
        for (wanted, cause) in [
            (
                Wanted::Off,
                "Turning off the computer-wide task needs administrator rights.",
            ),
            (
                Wanted::On(RunAs::System),
                "Changing the computer-wide task needs administrator rights.",
            ),
        ] {
            let error = administrator_needed(wanted, ItText::script("Run it:", "echo run"));
            let failure = crate::it_text::failure_of(&error);
            assert_eq!(failure.cause, cause);
            assert!(crate::it_text::is_administrator_needed(&error));
        }
        assert!(!crate::it_text::is_administrator_needed(&anyhow::anyhow!(
            "no"
        )));
    }

    #[test]
    fn a_host_without_systemctl_has_no_active_or_enabled_timer() {
        let missing = "open-pact-no-such-systemctl";
        for query in ["is-active", "is-enabled"] {
            assert!(!systemd_status_with(missing, "org.open-pact.report.x.timer", query).unwrap());
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_systemctl_that_answers_or_cannot_run_keeps_its_answer_and_its_error() {
        assert!(systemd_status_with("true", "x.timer", "is-active").unwrap());
        assert!(!systemd_status_with("false", "x.timer", "is-active").unwrap());
        // A name that no process can start is an error that is not "not found": the state of the
        // timer is unknown. The same on every account, root included.
        systemd_status_with("open-pact\0systemctl", "x.timer", "is-active")
            .expect_err("a program that cannot start is an unknown state");
    }

    fn powershell_functions(script: &str) -> Vec<String> {
        script
            .lines()
            .filter_map(|line| {
                let declaration = line.trim().strip_prefix("function ")?;
                let name = declaration
                    .split(|character: char| character.is_whitespace() || character == '(')
                    .next()?;
                Some(name.to_ascii_lowercase())
            })
            .collect()
    }

    fn calls_powershell_function(script: &str, name: &str) -> bool {
        script.lines().any(|line| {
            let trimmed = line.trim();
            if trimmed.starts_with("function ") {
                return false;
            }
            let lower = line.to_ascii_lowercase();
            let mut offset = 0;
            while let Some(found) = lower[offset..].find(name) {
                let start = offset + found;
                let end = start + name.len();
                let before = lower[..start].chars().next_back();
                let after = lower[end..].chars().next();
                let word_start = before
                    .is_none_or(|character| !character.is_ascii_alphanumeric() && character != '_');
                let word_end = after
                    .is_none_or(|character| !character.is_ascii_alphanumeric() && character != '_');
                let invocation = after
                    .is_some_and(|character| character.is_whitespace() || character == '(')
                    || (before == Some('(') && after == Some(')'));
                if word_start && word_end && invocation {
                    return true;
                }
                offset = end;
            }
            false
        })
    }

    #[test]
    fn every_built_powershell_script_defines_its_called_helpers() {
        let job = Job::new(Path::new("client.exe"), Path::new("fixture-home")).unwrap();
        let scripts = [
            windows_protected_paths_script("fixture-hash", "'machine.exe'", None),
            windows_protected_paths_script("fixture-hash", "'machine.exe'", Some(FICTIONAL_SID)),
            windows_task_security_script(&job, FICTIONAL_SID).unwrap(),
            windows_task_query_script(&job),
            windows_uninstall_script(&job, false, Path::new("machine.exe")),
            windows_clear_for_system_script(&job, Path::new("machine.exe")),
            windows_existing_system_state_script("fixture-hash"),
            windows_observation_script(&job),
            windows_require_elevation_script().to_owned(),
            crate::machine::machine_probe_script(Path::new("machine.exe")).unwrap(),
            crate::machine::install_block(&crate::machine::running_version()),
            crate::machine::removal_block(Path::new("fixture-home"), "task", None),
        ];
        let helpers = scripts
            .iter()
            .flat_map(|script| powershell_functions(script))
            .collect::<Vec<_>>();

        for script in &scripts {
            let definitions = powershell_functions(script);
            for helper in &helpers {
                if calls_powershell_function(script, helper) {
                    assert!(
                        definitions.iter().any(|defined| defined == helper),
                        "PowerShell helper {helper} is called but not defined in the same script:\n{script}"
                    );
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn limited_operations_leave_protected_cleanup_for_elevated_removal() {
        let protected = Observed {
            protected_leftovers: true,
            ..Observed::default()
        };
        assert!(!needs_system_cleanup(false, false, &protected));
        assert!(needs_system_cleanup(false, true, &protected));
        assert!(needs_system_cleanup(true, true, &Observed::default()));
        assert!(needs_system_cleanup(
            false,
            false,
            &Observed {
                system: true,
                ..Observed::default()
            }
        ));
        assert!(!needs_system_cleanup(false, true, &Observed::default()));
    }

    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "requires a built OPEN_PACT_CLIENT_BIN; all scheduler commands use a fixture mock"]
    fn declarative_cli_with_mock_scheduler() {
        use std::os::unix::fs::PermissionsExt;
        let binary = std::env::var_os("OPEN_PACT_CLIENT_BIN")
            .expect("build the client and set OPEN_PACT_CLIENT_BIN");
        let root = tempfile::Builder::new()
            .prefix("open-pact-example-")
            .tempdir()
            .unwrap();
        let user = root.path().join("home");
        let path = user.join(".config/open-pact");
        let mock = root.path().join("bin");
        std::fs::create_dir_all(&path).unwrap();
        std::fs::create_dir(&mock).unwrap();
        let home = enrolled_home(&path);
        let mut enrollment: crate::home::Enrolment = home.enrolment().unwrap();
        enrollment.gateway = "http://127.0.0.1:1".into();
        home.write("enrolment.json", &serde_json::to_vec(&enrollment).unwrap())
            .unwrap();
        let launchctl = mock.join("launchctl");
        std::fs::write(
            &launchctl,
            r#"#!/bin/sh
case "$1" in
  print) test -f "$OPEN_PACT_MOCK/loaded" ;;
  bootstrap) echo bootstrap >> "$OPEN_PACT_MOCK/changes"; touch "$OPEN_PACT_MOCK/loaded" ;;
  bootout) echo bootout >> "$OPEN_PACT_MOCK/changes"; rm -f "$OPEN_PACT_MOCK/loaded" ;;
  submit) echo submit >> "$OPEN_PACT_MOCK/changes" ;;
  remove) ;;
  *) exit 99 ;;
esac
"#,
        )
        .unwrap();
        std::fs::set_permissions(&launchctl, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut transcript = String::new();
        let mut run = |args: &[&str], success: bool, expected: &str| {
            let output = std::process::Command::new(&binary)
                .args(args)
                .env("HOME", &user)
                .env("OPEN_PACT_MOCK", root.path())
                .env(
                    "PATH",
                    format!("{}:{}", mock.display(), std::env::var("PATH").unwrap()),
                )
                .env_remove("HTTP_PROXY")
                .env_remove("HTTPS_PROXY")
                .env_remove("ALL_PROXY")
                .output()
                .unwrap();
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            transcript.push_str(&format!(
                "$ open-pact-client {}\n{text}exit: {:?}\n",
                args.join(" "),
                output.status.code()
            ));
            assert_eq!(output.status.success(), success, "{text}");
            assert!(text.contains(expected), "{text}");
            text
        };
        let before = std::fs::read_dir(&path).unwrap().count();
        run(&["schedule", "status"], true, "The job is not installed.");
        assert_eq!(std::fs::read_dir(&path).unwrap().count(), before);
        run(&["schedule", "on", "--dry-run"], true, "schedule: install");
        assert!(!root.path().join("changes").exists());
        assert!(!home.file(crate::device_config::FILE).exists());
        let on = run(&["schedule", "on"], true, "schedule: install");
        assert!(
            on.contains("Automatic claims: only while vpn.example.org answers at 10.0.0.1:443")
        );
        assert!(DeviceConfig::load(&home).unwrap().auto_send);
        let plist = std::fs::read_to_string(
            user.join("Library/LaunchAgents")
                .read_dir()
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .path(),
        )
        .unwrap();
        assert!(plist.contains(&format!(
            "<key>StandardOutPath</key><string>{}</string>",
            std::fs::canonicalize(&path).unwrap().join(JOB_LOG).display()
        )));
        let changes = std::fs::read(root.path().join("changes")).unwrap();
        run(&["schedule", "on"], true, "no changes");
        assert_eq!(std::fs::read(root.path().join("changes")).unwrap(), changes);
        run(
            &["schedule", "status"],
            true,
            "The job is installed and current.",
        );
        std::fs::remove_file(root.path().join("loaded")).unwrap();
        run(&["schedule", "on"], true, "schedule: update");
        run(&["schedule", "off", "--dry-run"], true, "schedule: remove");
        assert!(DeviceConfig::load(&home).unwrap().auto_send);
        run(&["schedule", "off"], true, "schedule: remove");
        assert!(!home.file(STATE).exists());
        assert!(!home.file(APPLIED).exists());
        assert!(!DeviceConfig::load(&home).unwrap().auto_send);
        run(&["schedule", "off"], true, "no changes");
        run(&["schedule", "on"], true, "schedule: install");
        std::fs::write(
            home.file(crate::device_config::LEGACY_FILE),
            "[schedule]\nenabled = true\nrun_as = 'user'\n",
        )
        .unwrap();
        run(&["check"], false, "open-pact.toml is ignored now");
        let second = run(&["check"], false, "control | manifest requirement");
        assert!(!second.contains("is ignored now"), "{second}");
        assert!(home.file(crate::device_config::LEGACY_FILE).exists());
        let changes = std::fs::read(root.path().join("changes")).unwrap();
        run(&["apply"], false, "unrecognized subcommand");
        run(&["finish"], false, "unrecognized subcommand");
        run(&["config", "example"], false, "unrecognized subcommand");
        assert_eq!(std::fs::read(root.path().join("changes")).unwrap(), changes);
        // The wake of a job that an older client wrote: five minutes, rewritten once.
        let plist_path = user
            .join("Library/LaunchAgents")
            .read_dir()
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let current = std::fs::read_to_string(&plist_path).unwrap();
        assert!(current.contains(NEW_WAKE));
        let old = current.replace(NEW_WAKE, OLD_WAKE);
        std::fs::write(&plist_path, &old).unwrap();
        let submits = |changes: &[u8]| String::from_utf8_lossy(changes).matches("submit").count();
        let before = std::fs::read(root.path().join("changes")).unwrap();
        run(&["schedule", "run"], true, "");
        assert_eq!(std::fs::read_to_string(&plist_path).unwrap(), current);
        let after = std::fs::read(root.path().join("changes")).unwrap();
        assert_eq!(submits(&after), submits(&before) + 1);
        run(&["schedule", "run"], true, "");
        assert_eq!(std::fs::read_to_string(&plist_path).unwrap(), current);
        assert_eq!(std::fs::read(root.path().join("changes")).unwrap(), after);
        // A job the owner turned off stays as it is.
        run(&["schedule", "off"], true, "schedule: remove");
        std::fs::write(&plist_path, &old).unwrap();
        run(&["schedule", "run"], true, "");
        assert_eq!(std::fs::read_to_string(&plist_path).unwrap(), old);
        assert!(!home.file(JOB_REFRESH).exists());
        std::fs::remove_dir_all(&path).unwrap();
        run(&["schedule", "off"], true, "schedule: remove");
        assert!(
            !path.exists(),
            "schedule off recreated the missing client home"
        );
        println!("{transcript}");
        if let Some(output) = std::env::var_os("OPEN_PACT_CLI_TRANSCRIPT") {
            std::fs::write(output, transcript).unwrap();
        }
    }

    /// `schedule status` and `status --online` run from another copy of the client: the job that
    /// copy A installed reads as current while A exists, and as out of date once A is deleted. Both
    /// copies are real files in the temporary folder, and the scheduler is the same launchctl stub
    /// as above. The gateway is closed and the update check is off, so no request leaves the test.
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "requires a built OPEN_PACT_CLIENT_BIN; all scheduler commands use a fixture mock"]
    fn schedule_status_from_another_copy_follows_the_copy_that_keeps_the_job() {
        use std::os::unix::fs::PermissionsExt;
        let binary = PathBuf::from(
            std::env::var_os("OPEN_PACT_CLIENT_BIN")
                .expect("build the client and set OPEN_PACT_CLIENT_BIN"),
        );
        let root = tempfile::Builder::new()
            .prefix("open-pact-example-")
            .tempdir()
            .unwrap();
        let user = root.path().join("home");
        let path = user.join(".config/open-pact");
        let mock = root.path().join("bin");
        let copy_a = root.path().join("copy-a").join("open-pact-client");
        std::fs::create_dir_all(&path).unwrap();
        std::fs::create_dir(&mock).unwrap();
        std::fs::create_dir(copy_a.parent().unwrap()).unwrap();
        std::fs::copy(&binary, &copy_a).unwrap();
        std::fs::set_permissions(&copy_a, std::fs::Permissions::from_mode(0o700)).unwrap();
        let home = enrolled_home(&path);
        let mut enrollment: crate::home::Enrolment = home.enrolment().unwrap();
        enrollment.gateway = "http://127.0.0.1:1".into();
        home.write("enrolment.json", &serde_json::to_vec(&enrollment).unwrap())
            .unwrap();
        let launchctl = mock.join("launchctl");
        std::fs::write(
            &launchctl,
            r#"#!/bin/sh
case "$1" in
  print) test -f "$OPEN_PACT_MOCK/loaded" ;;
  bootstrap) touch "$OPEN_PACT_MOCK/loaded" ;;
  bootout) rm -f "$OPEN_PACT_MOCK/loaded" ;;
  submit|remove) ;;
  *) exit 99 ;;
esac
"#,
        )
        .unwrap();
        std::fs::set_permissions(&launchctl, std::fs::Permissions::from_mode(0o700)).unwrap();
        let run = |exe: &Path, args: &[&str], expected: &str| -> String {
            let output = std::process::Command::new(exe)
                .args(args)
                .env("HOME", &user)
                .env("OPEN_PACT_NO_UPDATE_CHECK", "1")
                .env("OPEN_PACT_MOCK", root.path())
                .env(
                    "PATH",
                    format!("{}:{}", mock.display(), std::env::var("PATH").unwrap()),
                )
                .env_remove("HTTP_PROXY")
                .env_remove("HTTPS_PROXY")
                .env_remove("ALL_PROXY")
                .output()
                .unwrap();
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(text.contains(expected), "{text}");
            text
        };
        run(&copy_a, &["schedule", "on"], "schedule: install");
        let current = run(
            &binary,
            &["schedule", "status"],
            "The job is installed and current.",
        );
        assert!(!current.contains("schedule on"), "{current}");
        let online = run(
            &binary,
            &["status", "--online"],
            "Job: installed and current",
        );
        assert!(!online.contains("needs installation or update"), "{online}");
        assert!(!online.contains("schedule on"), "{online}");
        std::fs::remove_file(&copy_a).unwrap();
        let gone = run(&binary, &["schedule", "status"], "schedule on");
        assert!(!gone.contains("installed and current"), "{gone}");
        let online = run(&binary, &["status", "--online"], "Job: out of date");
        assert!(online.contains("schedule on"), "{online}");
    }

    const T: i64 = 1_000_000;

    /// Controls of the example manifest: `disk_encryption` has no grace, `firewall` one day,
    /// `unknown_grace` is seven days.
    fn lapsed(rows: &[(&str, &str, Option<i64>)]) -> Vec<String> {
        let manifest = Manifest::parse(include_bytes!("../../../examples/manifest.toml")).unwrap();
        let compliance = rows
            .iter()
            .map(|(id, value, _)| ((*id).to_owned(), *value == "full" || *value == "on"))
            .collect();
        let results = rows
            .iter()
            .map(|(id, value, _)| ((*id).to_owned(), (*value).into()))
            .collect();
        let state = State {
            first_failed: rows
                .iter()
                .filter_map(|(id, _, ago)| Some(((*id).to_owned(), T - (*ago)?)))
                .collect(),
            ..State::default()
        };
        lapsed_controls(&manifest, &compliance, &results, &state, T)
    }

    /// The answer of the claim in hand tells the user, and the time of the notice is saved at once.
    /// Without the finding, or with a notice told lately, nothing is shown.
    #[test]
    fn the_notice_runs_on_the_answer_in_hand_and_saves_its_time() {
        use crate::notify::Delivery;
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        let state_dir = tempfile::tempdir().unwrap();
        let state_home = Home(state_dir.path().to_path_buf());
        let mut state = State::default();
        let warning = "client_version = 0.10.2, 0.11.0 or newer required, access ends in 2d 5h";
        let mut shown = Vec::new();
        let mut run = |state: &mut State, warnings: &[String], reasons: &[String]| {
            notify_outdated_client(&home, &state_home, state, warnings, reasons, |text| {
                shown.push(text.to_owned());
                Delivery::Shown
            });
        };
        run(
            &mut state,
            &["firewall = off, access ends in 1d".to_owned()],
            &[],
        );
        assert!(state.version_notice.is_none());
        run(&mut state, &[warning.to_owned()], &[]);
        assert!(state.version_notice.is_some());
        let saved: State = state_home.read_json(STATE).unwrap().unwrap();
        assert_eq!(saved.version_notice, state.version_notice);
        // Told lately: quiet.
        run(&mut state, &[warning.to_owned()], &[]);
        assert_eq!(shown.len(), 1);
        assert!(shown[0].contains("2 days 5 hours") || shown[0].contains("2 dny 5 hodin"));
        assert!(
            std::fs::read_to_string(home.file(JOB_LOG))
                .unwrap()
                .contains("Told the user")
        );
        assert!(!home.file("claims.jsonl").exists());
    }

    /// A removal that fails at grace expiry still asks for the claim, once per run of failures.
    /// `ca.pem` is a non-empty directory, so deleting it fails on every OS.
    #[test]
    fn a_failed_removal_at_grace_expiry_still_forces_the_claim_once() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        home.install_vpn_pair(b"CA", b"certificate").unwrap();
        std::fs::remove_file(home.file("ca.pem")).unwrap();
        std::fs::create_dir(home.file("ca.pem")).unwrap();
        std::fs::write(home.file("ca.pem").join("held"), b"x").unwrap();
        let vpn = places(Some(("1h", "5m")), None);
        // A recent answered claim, a control that has failed since before: no event came from the
        // compliance change itself.
        let state_dir = tempfile::tempdir().unwrap();
        let state_home = Home(state_dir.path().to_path_buf());
        let mut state = State {
            last_observed_compliance: Some(BTreeMap::from([("firewall".to_owned(), false)])),
            ..state(false, Some(10 * MIN), Some(10 * MIN), false)
        };
        assert_eq!(plan(&vpn, &state, Place::Vpn, T, 0).send, None);
        retire_certificate(&home, &state_home, &mut state, &["firewall".to_owned()]).unwrap();
        assert!(state.event_pending);
        assert_eq!(
            plan(&vpn, &state, Place::Vpn, T, 0).send,
            Some(Trigger::Event)
        );
        let log = std::fs::read_to_string(home.file(JOB_LOG)).unwrap();
        assert!(log.contains("Could not remove the VPN certificate"));
        // The claim went out; the next check fails to remove it the same way: no second claim.
        state.event_pending = false;
        retire_certificate(&home, &state_home, &mut state, &["firewall".to_owned()]).unwrap();
        assert!(!state.event_pending);
        // The deletion works later and the failure run is over.
        std::fs::remove_dir_all(home.file("ca.pem")).unwrap();
        retire_certificate(&home, &state_home, &mut state, &["firewall".to_owned()]).unwrap();
        assert!(!state.removal_failed);
    }

    /// The forced claim is saved before the deletion starts. A crash at any step of the
    /// deletion leaves it pending for the next run, which plans a claim at once.
    #[test]
    fn a_crash_during_the_removal_leaves_the_forced_claim_pending() {
        let vpn = places(Some(("1h", "5m")), None);
        let mut completed = false;
        for step in 1..=32 {
            let dir = tempfile::tempdir().unwrap();
            let home = Home(dir.path().join("fictional-home"));
            home.install_vpn_pair(b"CA one", b"certificate one")
                .unwrap();
            let state_dir = tempfile::tempdir().unwrap();
            let state_home = Home(state_dir.path().to_path_buf());
            // A recent answered claim and a control that has failed since before: no event came
            // from the compliance change itself.
            let mut state = State {
                last_observed_compliance: Some(BTreeMap::from([("firewall".to_owned(), false)])),
                ..state(false, Some(10 * MIN), Some(10 * MIN), false)
            };
            crate::vpn::INTERRUPT_AFTER.with(|left| left.set(Some(step)));
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                retire_certificate(&home, &state_home, &mut state, &["firewall".to_owned()])
            }));
            crate::vpn::INTERRUPT_AFTER.with(|left| left.set(None));
            // Only the saved state survives the crash. Recovery then finishes the deletion.
            let saved: State = state_home
                .read_json(STATE)
                .unwrap()
                .unwrap_or_else(|| panic!("step {step}: no state was saved"));
            assert!(saved.event_pending, "step {step}: the claim is pending");
            home.recover_vpn().unwrap();
            assert!(
                !home.vpn_removal_owed(),
                "step {step}: nothing left to delete"
            );
            assert_eq!(
                plan(&vpn, &saved, Place::Vpn, T, 0).send,
                Some(Trigger::Event),
                "step {step}: the next run sends the claim"
            );
            if result.is_ok() {
                completed = true;
                break;
            }
        }
        assert!(completed, "the removal never finished");
    }

    #[test]
    fn a_control_lapses_when_its_grace_has_ended() {
        const DAY: i64 = 86_400;
        // No grace: at once, even on the first check that saw it.
        assert_eq!(
            lapsed(&[("disk_encryption", "none", None)]),
            ["disk_encryption"]
        );
        assert_eq!(
            lapsed(&[("disk_encryption", "none", Some(0))]),
            ["disk_encryption"]
        );
        // One day of grace ends after the day, not at it.
        assert!(lapsed(&[("firewall", "off", None)]).is_empty());
        assert!(lapsed(&[("firewall", "off", Some(DAY - 1))]).is_empty());
        assert!(lapsed(&[("firewall", "off", Some(DAY))]).is_empty());
        assert_eq!(lapsed(&[("firewall", "off", Some(DAY + 1))]), ["firewall"]);
        // A result that cannot be read counts against `unknown_grace`, also on a no-grace control.
        assert!(lapsed(&[("firewall", "unknown", Some(7 * DAY))]).is_empty());
        assert_eq!(
            lapsed(&[("firewall", "unknown", Some(7 * DAY + 1))]),
            ["firewall"]
        );
        assert!(lapsed(&[("disk_encryption", "unknown", Some(60))]).is_empty());
        // A control that passes never lapses, and a control the manifest lacks is ignored.
        assert!(lapsed(&[("firewall", "on", Some(30 * DAY))]).is_empty());
        assert!(lapsed(&[("not_in_the_manifest", "off", Some(30 * DAY))]).is_empty());
        assert_eq!(
            lapsed(&[
                ("firewall", "off", Some(2 * DAY)),
                ("disk_encryption", "none", None),
                ("os_supported", "no", Some(DAY)),
            ]),
            ["disk_encryption", "firewall"]
        );
    }

    #[test]
    fn the_local_grace_starts_at_the_first_failure_and_resets_when_the_control_passes() {
        let mut state = State::default();
        let failing = |firewall| {
            BTreeMap::from([
                ("firewall".to_owned(), firewall),
                ("os_supported".to_owned(), false),
            ])
        };
        state.observe_failures(&failing(false), &BTreeMap::new(), 100);
        state.observe_failures(&failing(false), &BTreeMap::new(), 500);
        assert_eq!(
            state.first_failed["firewall"], 100,
            "the first failure stands"
        );
        state.observe_failures(&failing(true), &BTreeMap::new(), 600);
        assert!(
            !state.first_failed.contains_key("firewall"),
            "a pass clears it"
        );
        state.observe_failures(&failing(false), &BTreeMap::new(), 700);
        assert_eq!(state.first_failed["firewall"], 700);
        state.observe_failures(
            &BTreeMap::from([("firewall".to_owned(), false)]),
            &BTreeMap::new(),
            800,
        );
        assert!(
            !state.first_failed.contains_key("os_supported"),
            "a control the manifest no longer requires is forgotten"
        );
    }

    #[test]
    fn an_unknown_after_a_known_failure_keeps_the_control_grace_locally() {
        const DAY: i64 = 86_400;
        let manifest = Manifest::parse(include_bytes!("../../../examples/manifest.toml")).unwrap();
        let failing = BTreeMap::from([("firewall".to_owned(), false)]);
        let value = |text: &str| BTreeMap::from([("firewall".to_owned(), text.into())]);
        let mut state = State::default();
        state.observe_failures(&failing, &value("off"), T - 2 * DAY);
        assert!(state.value_seen.contains("firewall"));
        // Two days on, the control reads unknown: its own one day has ended, not unknown_grace.
        state.observe_failures(&failing, &value("unknown"), T);
        assert_eq!(state.first_failed["firewall"], T - 2 * DAY);
        assert!(
            state.value_seen.contains("firewall"),
            "an unknown keeps the mark"
        );
        assert_eq!(
            lapsed_controls(&manifest, &failing, &value("unknown"), &state, T),
            ["firewall"]
        );

        // A pass clears the start and the mark: a later unknown gets unknown_grace again.
        state.observe_failures(
            &BTreeMap::from([("firewall".to_owned(), true)]),
            &value("on"),
            T,
        );
        assert!(state.value_seen.is_empty() && state.first_failed.is_empty());
        state.observe_failures(&failing, &value("unknown"), T + 1);
        assert!(
            state.value_seen.is_empty(),
            "a never-known failure has no mark"
        );
        assert!(
            lapsed_controls(&manifest, &failing, &value("unknown"), &state, T + 2 * DAY).is_empty()
        );

        // A state file from an earlier client has no mark: today's behaviour.
        let old: State =
            serde_json::from_str(r#"{"vpn_up":true,"first_failed":{"firewall":1}}"#).unwrap();
        assert!(old.value_seen.is_empty());
    }

    fn probe() -> open_pact_core::Probe {
        open_pact_core::Probe {
            address: open_pact_core::ProbeAddress::try_from("10.0.0.1:443".to_owned()).unwrap(),
            name: None,
        }
    }

    fn interval(text: &str) -> open_pact_core::Interval {
        open_pact_core::Interval::try_from(text.to_owned()).unwrap()
    }

    /// `[schedule.vpn]` with these periods, and `[schedule.always]` when given.
    fn places(vpn: Option<(&str, &str)>, always: Option<&str>) -> Schedule {
        let vpn = vpn.map(|(send, check)| {
            let mut slot = open_pact_core::VpnSlot::new(
                open_pact_core::VpnProbes::one(probe()),
                interval(send),
            );
            slot.check = CheckPeriod::try_from(check.to_owned()).unwrap();
            slot
        });
        Schedule::new(vpn, always.map(interval)).unwrap()
    }

    /// A state with the last answered attempt and the last check `ago` seconds before `T`.
    fn state(reconnect: bool, attempt: Option<i64>, check: Option<i64>, event: bool) -> State {
        State {
            vpn_up: true,
            reconnect_pending: reconnect,
            last_attempt: attempt.map(|ago| T - ago),
            last_check: check.map(|ago| T - ago),
            event_pending: event,
            ..State::default()
        }
    }

    const MIN: i64 = 60;

    /// A control that the last sent claim showed failing and that passes now sends at once, and so
    /// does a result that gets worse. A pass or a fail that stays the same sends nothing.
    #[test]
    fn a_failing_control_that_passes_again_sends_at_once() {
        let vpn = places(Some(("10m", "5m")), None);
        let claim = |firewall: bool, patch: bool| {
            BTreeMap::from([
                ("firewall".to_owned(), firewall),
                ("patch".to_owned(), patch),
            ])
        };
        // (sent in the last claim, compliance now, whether a claim goes out at once)
        let cases = [
            (
                "firewall passes again",
                claim(false, true),
                claim(true, true),
                true,
            ),
            (
                "firewall still fails",
                claim(false, true),
                claim(false, true),
                false,
            ),
            (
                "firewall gets worse",
                claim(true, true),
                claim(false, true),
                true,
            ),
            (
                "nothing changes",
                claim(true, true),
                claim(true, true),
                false,
            ),
            (
                "firewall passes, patch gets worse",
                claim(false, true),
                claim(true, false),
                true,
            ),
        ];
        for (name, sent, now, sends) in cases {
            let mut state = State {
                last_compliance: Some(sent),
                ..state(false, Some(MIN), Some(MIN), false)
            };
            state.observe_compliance(&now);
            assert_eq!(
                plan(&vpn, &state, Place::Vpn, T, 0).send.is_some(),
                sends,
                "{name}"
            );
        }
        // The claim goes out and records what it sent, so the same pass does not send again.
        let mut state = State {
            last_compliance: Some(claim(false, true)),
            ..state(false, Some(MIN), Some(MIN), false)
        };
        state.observe_compliance(&claim(true, true));
        assert!(state.change_pending);
        state.change_pending = false;
        state.last_compliance = Some(claim(true, true));
        state.observe_compliance(&claim(true, true));
        assert!(!state.change_pending);
    }

    /// The default schedule (a check every five minutes, a wake every minute): a result that
    /// changes right after a check, at any second of the period, is sent at the wake that comes
    /// five minutes after the start of that check, and the check and the send follow it at once.
    #[test]
    fn a_result_change_is_sent_within_five_minutes_of_the_last_check_start() {
        let vpn = places(Some(("10m", "5m")), None);
        let claim = |firewall: bool| BTreeMap::from([("firewall".to_owned(), firewall)]);
        // The check starts at W and ends two seconds later. The change comes right after it.
        let woke = T;
        let checked = woke + 2;
        let state_after_check = State {
            last_compliance: Some(claim(true)),
            last_observed_compliance: Some(claim(true)),
            ..state(false, Some(MIN), Some(0), false)
        };
        for lateness in [0, 1, 20, 30, 45, 59] {
            let mut state = state_after_check.clone();
            state.last_check = Some(woke);
            // The wakes after the check, each one `lateness` seconds late.
            let wake = (1..=6)
                .map(|n| woke + n * WAKE_SECS as i64 + lateness)
                .find(|at| plan(&vpn, &state, Place::Vpn, *at, 0).check)
                .expect("a wake checks within six minutes");
            assert!(
                wake <= woke + 5 * MIN + lateness,
                "the wake at {wake} came after five minutes and {lateness} s"
            );
            assert!(wake > checked, "the change must come before the next check");
            // That wake finds the worse result and the claim goes out in the same run.
            state.observe_compliance(&claim(false));
            assert_eq!(
                plan(&vpn, &state, Place::Vpn, wake, 0).send,
                Some(Trigger::Event)
            );
        }
        // One second short of the margin does not check, and a one-minute period has no margin.
        let mut state = state_after_check;
        state.last_check = Some(woke);
        assert!(
            !plan(
                &vpn,
                &state,
                Place::Vpn,
                woke + 5 * MIN - CHECK_MARGIN_SECS - 1,
                0
            )
            .check
        );
        assert!(
            plan(
                &vpn,
                &state,
                Place::Vpn,
                woke + 5 * MIN - CHECK_MARGIN_SECS,
                0
            )
            .check
        );
        assert!(state.check_older_than(woke + 60, 60));
        assert!(!state.check_older_than(woke + 59, 60));
        assert!(state.check_older_than(woke + 90, 120));
        assert!(!state.check_older_than(woke + 89, 120));
    }

    /// A control whose value changes while it keeps passing sends nothing: the trigger reads the
    /// pass or fail result that `control_compliance` derives, not the value.
    #[test]
    fn a_value_change_that_keeps_every_control_passing_sends_nothing() {
        let manifest =
            Manifest::parse(crate::fake_gateway::DEMO_MANIFEST.as_bytes()).expect("demo manifest");
        let compliance = |age: i32| {
            let results = BTreeMap::from([
                (
                    "firewall".to_owned(),
                    open_pact_core::ControlValue::from("on"),
                ),
                (
                    "os_patch_age_days".to_owned(),
                    open_pact_core::ControlValue::from(age),
                ),
            ]);
            open_pact_core::control_compliance(&manifest, open_pact_core::Os::Macos, &results)
        };
        let (young, older, late) = (compliance(3), compliance(25), compliance(31));
        assert!(young["os_patch_age_days"]);
        assert!(older["os_patch_age_days"]);
        assert!(!late["os_patch_age_days"]);
        let vpn = places(Some(("10m", "5m")), None);
        let mut state = State {
            last_compliance: Some(young.clone()),
            ..state(false, Some(MIN), Some(MIN), false)
        };
        state.observe_compliance(&older);
        assert!(!state.change_pending);
        assert_eq!(plan(&vpn, &state, Place::Vpn, T, 0).send, None);
        // The value that crosses the limit still sends.
        state.observe_compliance(&late);
        assert_eq!(
            plan(&vpn, &state, Place::Vpn, T, 0).send,
            Some(Trigger::Event)
        );
    }

    /// Each record has its own trigger. The sent result is what the gateway knows; the observed
    /// result is the last check. The tuple is (sent, observed, now, whether a claim is due at once).
    #[test]
    fn the_sent_and_the_observed_result_each_trigger_a_claim() {
        let map = |value| BTreeMap::from([("required_control".to_owned(), value)]);
        let cases = [
            // The last check passed and the last sent claim held a failure: one claim.
            (
                "sent failure, observed pass, pass now",
                Some(false),
                Some(true),
                true,
                true,
            ),
            // Worse than the last check, although the last sent claim passed too.
            (
                "sent pass, observed pass, fail now",
                Some(true),
                Some(true),
                false,
                true,
            ),
            // Worse than the last sent claim when no check was observed yet (an upgrade).
            (
                "sent pass, nothing observed, fail now",
                Some(true),
                None,
                false,
                true,
            ),
            // The last check already failed, and the sent claim passed: not worse than the check.
            (
                "sent pass, observed fail, fail now",
                Some(true),
                Some(false),
                false,
                false,
            ),
            // Failing in both records: nothing changes.
            (
                "sent failure, observed failure, fail now",
                Some(false),
                Some(false),
                false,
                false,
            ),
            // Passing in both records: nothing changes.
            (
                "sent pass, observed pass, pass now",
                Some(true),
                Some(true),
                true,
                false,
            ),
        ];
        for (name, sent, observed, now, due) in cases {
            let mut state = State {
                vpn_up: true,
                last_success: Some(100),
                last_compliance: sent.map(map),
                last_observed_compliance: observed.map(map),
                ..State::default()
            };
            state.observe_compliance(&map(now));
            assert_eq!(state.change_pending, due, "{name}");
            // The claim that goes out records both results, so the same news does not send twice.
            state.sent(true, 101, checks::EventMarkerReads::default(), map(now));
            state.observe_compliance(&map(now));
            assert!(!state.change_pending, "{name}: after the claim");
        }
    }

    /// An attempt that ends before `POST /v1/claim` (the device waits for approval, IT revoked it,
    /// the manifest awaits `accept`) tells the gateway nothing. It keeps the retry interval of
    /// the attempt and changes no sent result.
    #[test]
    fn an_attempt_without_a_verdict_changes_no_sent_result() {
        let interval = 55 * 60;
        let map = |value| BTreeMap::from([("required_control".to_owned(), value)]);
        let outcomes = || {
            [
                Outcome::NotSent(NotSent::Pending),
                Outcome::NotSent(NotSent::Revoked),
                Outcome::NotSent(NotSent::AcceptPending(open_pact_core::ManifestHash::of(
                    b"fictional",
                ))),
                Outcome::Alarm("fictional alarm".into()),
            ]
        };
        for outcome in outcomes() {
            // No claim was ever sent: a failing attempt must not become a sent failure that the
            // next passing check "recovers" from.
            let mut state = State {
                vpn_up: true,
                ..State::default()
            };
            state.observe_compliance(&map(false));
            state.record(
                &outcome,
                10_000,
                checks::EventMarkerReads::default(),
                map(false),
            );
            assert_eq!(state.last_compliance, None);
            state.observe_compliance(&map(true));
            assert!(!state.change_pending);
            assert_eq!(state.due(10_000 + 5 * 60, interval), None);
            assert_eq!(
                state.due(10_000 + interval, interval),
                Some(Trigger::Periodic)
            );

            // The last sent claim held a failure and an attempt that passes was not sent: the
            // sent failure stays, and the pass does not ask again before the interval.
            let mut state = State {
                vpn_up: true,
                last_success: Some(9_000),
                last_attempt: Some(9_000),
                last_compliance: Some(map(false)),
                ..State::default()
            };
            state.observe_compliance(&map(true));
            assert_eq!(state.due(9_001, interval), Some(Trigger::Event));
            state.record(
                &outcome,
                10_000,
                checks::EventMarkerReads::default(),
                map(true),
            );
            assert_eq!(state.last_compliance, Some(map(false)));
            state.observe_compliance(&map(true));
            assert!(!state.change_pending);
            assert_eq!(state.due(10_000 + 5 * 60, interval), None);
            assert_eq!(
                state.due(10_000 + interval, interval),
                Some(Trigger::Periodic)
            );
            // The next claim the gateway answers records the pass.
            state.record(
                &Outcome::Accepted { changed: None },
                10_000 + interval,
                checks::EventMarkerReads::default(),
                map(true),
            );
            assert_eq!(state.last_compliance, Some(map(true)));
        }
    }

    /// `accept` signs a new manifest while an attempt that carried a pass waits for the interval.
    /// The new manifest is a new attempt: the pass is claimed at the next check.
    #[test]
    fn an_accepted_manifest_ends_the_suppression_of_a_repeated_attempt() {
        let map = |value| BTreeMap::from([("required_control".to_owned(), value)]);
        let (old, new) = (
            open_pact_core::ManifestHash::of(b"fictional old"),
            open_pact_core::ManifestHash::of(b"fictional new"),
        );
        let mut state = State {
            vpn_up: true,
            last_success: Some(9_000),
            last_attempt: Some(9_000),
            last_compliance: Some(map(false)),
            format: STATE_FORMAT,
            ..State::default()
        };
        state.begin_check(&old);
        state.observe_compliance(&map(true));
        state.record(
            &Outcome::NotSent(NotSent::AcceptPending(new.clone())),
            9_500,
            checks::EventMarkerReads::default(),
            map(true),
        );
        // The same manifest: the attempt waits for its interval.
        state.begin_check(&old);
        state.observe_compliance(&map(true));
        assert!(!state.claim_pending());
        // The owner ran `accept`: the pending pass goes out at the next check.
        state.begin_check(&new);
        state.observe_compliance(&map(true));
        assert_eq!(state.due(10_100, 55 * 60), Some(Trigger::Event));
        assert_eq!(state.last_compliance, Some(map(false)));
    }

    /// A state file of the first client wrote an attempt without a verdict into `last_compliance`.
    /// Where the last attempt is newer than the last answered claim, no baseline stays.
    #[test]
    fn an_old_state_with_an_unanswered_attempt_keeps_no_baseline() {
        let map = |value| BTreeMap::from([("required_control".to_owned(), value)]);
        let manifest = open_pact_core::ManifestHash::of(b"fictional");
        let old = |attempt: i64| -> State {
            serde_json::from_value(serde_json::json!({
                "vpn_up": true,
                "last_success": 100,
                "last_attempt": attempt,
                "last_compliance": { "required_control": false },
            }))
            .unwrap()
        };
        // An attempt after the last answered claim stored its failure: the gateway never heard it.
        let mut state = old(200);
        state.migrate();
        assert_eq!(state.last_compliance, None);
        state.begin_check(&manifest);
        state.observe_compliance(&map(true));
        assert!(
            !state.claim_pending(),
            "no recovery claim without a baseline"
        );
        // The next claim the gateway answers sets the baseline again.
        state.record(
            &Outcome::Accepted { changed: None },
            400,
            checks::EventMarkerReads::default(),
            map(false),
        );
        state.begin_check(&manifest);
        state.observe_compliance(&map(true));
        assert!(state.change_pending);
        // The stored result may be one that no claim carried, whatever the timestamps say: an
        // answered claim as the last attempt, an attempt older than the last claim (the clock ran
        // back), or no attempt time at all.
        for attempt in [Some(100), Some(50), None] {
            let mut state = old(0);
            state.last_attempt = attempt;
            state.migrate();
            assert_eq!(state.last_compliance, None, "{attempt:?}");
        }
        // The migration runs once, and a baseline that the new client set stays.
        let mut state = old(100);
        state.migrate();
        state.last_compliance = Some(map(false));
        state.migrate();
        assert_eq!(state.last_compliance, Some(map(false)));
        state.last_compliance = None;
        state.migrate();
        assert_eq!(state.last_compliance, None);
        assert_eq!(state.format, STATE_FORMAT);
    }

    #[test]
    fn next_due_text_reads_the_state_of_the_job_that_runs() {
        let vpn = places(Some(("10m", "5m")), None);
        let dir = tempfile::tempdir().unwrap();
        let state_home = Home(dir.path().to_path_buf());
        // No saved state: a new job. It checks at the next wake.
        let fresh = due_text(Ok(Home(state_home.0.clone())), &vpn);
        assert!(fresh.iter().any(|line| line.starts_with("Next check due")));
        // A state the job saved, with a check a moment ago, is the one that counts.
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        save(
            &state_home,
            STATE,
            &State {
                vpn_up: true,
                last_check: Some(now - MIN),
                last_attempt: Some(now - MIN),
                ..State::default()
            },
        )
        .unwrap();
        let lines = due_text(Ok(Home(state_home.0.clone())), &vpn);
        assert!(lines.iter().any(|line| line.starts_with("Last check:")));
        assert_ne!(lines, fresh);
        // A state that cannot be read is said so; it is not a new job.
        std::fs::write(state_home.file(STATE), b"{ not json").unwrap();
        let unreadable = due_text(Ok(Home(state_home.0.clone())), &vpn);
        assert_eq!(unreadable.len(), 1);
        assert!(unreadable[0].contains("cannot be read"), "{unreadable:?}");
        let missing = due_text(Err(anyhow::anyhow!("access denied")), &vpn);
        assert!(missing[0].contains("cannot be read"), "{missing:?}");
        assert!(missing[0].contains("access denied"));
    }

    /// `schedule status` and `accept` ask for the job's own state: a user job keeps it in the
    /// client home, and a SYSTEM job in the protected directory of Windows. The Windows lookup
    /// itself runs PowerShell and has no unit test.
    #[test]
    fn the_job_state_home_follows_who_runs_the_job() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        assert_eq!(
            job_state_home(&home, RunAs::User, &std::env::current_exe().unwrap())
                .unwrap()
                .0,
            schedule_home(&home.0, true).unwrap()
        );
        if crate::claim::current_os().unwrap() != open_pact_core::Os::Windows {
            let vpn = places(Some(("10m", "5m")), None);
            let lines = next_due_text(
                &home,
                RunAs::System,
                &vpn,
                &std::env::current_exe().unwrap(),
            );
            assert_eq!(lines.len(), 1);
            assert!(lines[0].contains("only on Windows"), "{lines:?}");
        }
    }

    #[test]
    fn next_due_says_when_the_job_will_check_and_send() {
        let vpn = places(Some(("10m", "5m")), None);
        let on_vpn = State {
            vpn_up: true,
            ..state(false, Some(4 * MIN), Some(2 * MIN), false)
        };
        // Check at 5 minutes less the margin after the last one start (2.5 minutes from now); claim
        // 10 minutes after the answer.
        assert_eq!(
            next_due(&vpn, &on_vpn, T),
            NextDue {
                check: Some(T + 3 * MIN - CHECK_MARGIN_SECS),
                send: Some(T + 6 * MIN)
            }
        );
        // Nothing ran yet: both at the next wake.
        let fresh = State {
            vpn_up: true,
            ..State::default()
        };
        assert_eq!(
            next_due(&vpn, &fresh, T),
            NextDue {
                check: Some(T),
                send: Some(T)
            }
        );
        // Off the VPN with only a VPN slot: nothing falls due.
        let off = State::default();
        assert_eq!(
            next_due(&vpn, &off, T),
            NextDue {
                check: None,
                send: None
            }
        );
        let lines = next_due_lines(&vpn, &off, T);
        assert!(
            lines
                .iter()
                .all(|line| line.contains("none while the VPN does not answer")),
            "{lines:?}"
        );
        // A held event is due now.
        let event = state(false, Some(MIN), Some(MIN), true);
        assert_eq!(
            next_due(
                &vpn,
                &State {
                    vpn_up: true,
                    ..event
                },
                T
            )
            .send,
            Some(T)
        );
    }

    /// The job's times are written in UTC with whole seconds and a `Z`, as chrono wrote them.
    #[test]
    fn time_text_writes_whole_seconds_in_utc_and_names_an_unreadable_time() {
        assert_eq!(time_text(0), "1970-01-01T00:00:00Z");
        assert_eq!(time_text(1_794_906_000), "2026-11-17T09:00:00Z");
        assert_eq!(time_text(-1), "1969-12-31T23:59:59Z");
        assert_eq!(time_text(i64::MAX), "an unknown time");
    }

    #[test]
    fn the_next_due_lines_name_the_last_check_and_both_times() {
        let vpn = places(Some(("10m", "5m")), None);
        let on_vpn = State {
            vpn_up: true,
            ..state(false, Some(4 * MIN), Some(2 * MIN), false)
        };
        assert_eq!(
            next_due_lines(&vpn, &on_vpn, T),
            [
                format!("Last check: {}.", time_text(T - 2 * MIN)),
                format!(
                    "Next check due: {}.",
                    time_text(T + 3 * MIN - CHECK_MARGIN_SECS)
                ),
                format!("Next claim due: {}.", time_text(T + 6 * MIN)),
            ]
        );
        let due_now = State {
            vpn_up: true,
            ..State::default()
        };
        assert_eq!(
            next_due_lines(&vpn, &due_now, T),
            [
                "Next check due: at the next wake, within a minute.".to_owned(),
                "Next claim due: at the next wake, within a minute.".to_owned(),
            ]
        );
    }

    #[test]
    fn plan_decides_checks_and_sends_from_the_schedule_place_and_state() {
        use Place::{Elsewhere, Vpn};
        let vpn = places(Some(("10m", "5m")), None);
        let vpn_every_minute = places(Some(("10m", "1m")), None);
        let both = places(Some(("10m", "5m")), Some("4h"));
        let always = places(None, Some("4h"));
        let flat_vpn = Schedule::legacy_vpn(probe(), interval("55m"));
        let flat_always = Schedule::legacy_always(interval("55m"));
        let go = |check, send| Plan { check, send };
        let idle = go(false, None);
        let rows: Vec<(&str, &Schedule, Place, State, i64, Plan)> = vec![
            // Off the VPN with only a VPN slot: nothing runs, whatever the state says.
            (
                "off the VPN",
                &vpn,
                Elsewhere,
                state(false, None, None, false),
                0,
                idle,
            ),
            (
                "off the VPN, event held",
                &vpn,
                Elsewhere,
                state(false, None, None, true),
                0,
                go(false, None),
            ),
            (
                "off the VPN, reconnect held",
                &vpn,
                Elsewhere,
                state(true, Some(99 * MIN), None, false),
                0,
                go(false, None),
            ),
            // A connect: check at once and send at once.
            (
                "connect, never sent",
                &vpn,
                Vpn,
                state(true, None, None, false),
                0,
                go(true, Some(Trigger::Connect)),
            ),
            (
                "connect, last answer 6 minutes ago",
                &vpn,
                Vpn,
                state(true, Some(6 * MIN), Some(6 * MIN), false),
                0,
                go(true, Some(Trigger::Connect)),
            ),
            // The flapping guard: an answer within five minutes holds the connect claim back, but the
            // first wake after the connect still checks.
            (
                "connect, last answer 3 minutes ago",
                &vpn,
                Vpn,
                state(true, Some(3 * MIN), None, false),
                0,
                go(true, None),
            ),
            (
                "connect, last answer 4m59s ago",
                &vpn,
                Vpn,
                state(true, Some(5 * MIN - 1), None, false),
                0,
                go(true, None),
            ),
            (
                "connect, last answer 5m ago",
                &vpn,
                Vpn,
                state(true, Some(5 * MIN), None, false),
                0,
                go(true, Some(Trigger::Connect)),
            ),
            // Steady state on the VPN.
            (
                "steady, nothing due",
                &vpn,
                Vpn,
                state(false, Some(4 * MIN), Some(4 * MIN), false),
                0,
                go(false, None),
            ),
            (
                "steady, check due",
                &vpn,
                Vpn,
                state(false, Some(4 * MIN), Some(5 * MIN), false),
                0,
                go(true, None),
            ),
            (
                "steady, interval due",
                &vpn,
                Vpn,
                state(false, Some(10 * MIN), Some(MIN), false),
                0,
                go(true, Some(Trigger::Periodic)),
            ),
            (
                "steady, 9m59s since the answer",
                &vpn,
                Vpn,
                state(false, Some(10 * MIN - 1), Some(MIN), false),
                0,
                go(false, None),
            ),
            // A result that got worse sends at once, and its checks run again.
            (
                "event",
                &vpn,
                Vpn,
                state(false, Some(MIN), Some(MIN), true),
                0,
                go(true, Some(Trigger::Event)),
            ),
            (
                "event beats connect",
                &vpn,
                Vpn,
                state(true, None, None, true),
                0,
                go(true, Some(Trigger::Event)),
            ),
            // The check period comes from the manifest, and Windows raises it to five minutes.
            (
                "check every minute, 59 s",
                &vpn_every_minute,
                Vpn,
                state(false, Some(MIN), Some(MIN - 1), false),
                0,
                go(false, None),
            ),
            (
                "check every minute, 60 s",
                &vpn_every_minute,
                Vpn,
                state(false, Some(MIN), Some(MIN), false),
                0,
                go(true, None),
            ),
            (
                "check every minute, Windows floor",
                &vpn_every_minute,
                Vpn,
                state(false, Some(MIN), Some(4 * MIN), false),
                300,
                go(false, None),
            ),
            (
                "check every minute, Windows floor reached",
                &vpn_every_minute,
                Vpn,
                state(false, Some(MIN), Some(5 * MIN), false),
                300,
                go(true, None),
            ),
            (
                "a clock that ran back checks",
                &vpn,
                Vpn,
                state(false, Some(MIN), Some(-5 * MIN), false),
                0,
                go(true, None),
            ),
            // Both slots: elsewhere checks every five minutes and sends on the always interval.
            (
                "both, elsewhere, nothing due",
                &both,
                Elsewhere,
                state(false, Some(MIN), Some(4 * MIN), false),
                0,
                go(false, None),
            ),
            (
                "both, elsewhere, check due",
                &both,
                Elsewhere,
                state(false, Some(MIN), Some(5 * MIN), false),
                0,
                go(true, None),
            ),
            (
                "both, elsewhere, interval due",
                &both,
                Elsewhere,
                state(false, Some(4 * 60 * MIN), Some(MIN), false),
                0,
                go(true, Some(Trigger::Periodic)),
            ),
            (
                "both, elsewhere, event",
                &both,
                Elsewhere,
                state(false, Some(MIN), Some(MIN), true),
                0,
                go(true, Some(Trigger::Event)),
            ),
            (
                "both, on the VPN, VPN interval",
                &both,
                Vpn,
                state(false, Some(10 * MIN), Some(MIN), false),
                0,
                go(true, Some(Trigger::Periodic)),
            ),
            (
                "both, on the VPN, connect",
                &both,
                Vpn,
                state(true, Some(60 * MIN), None, false),
                0,
                go(true, Some(Trigger::Connect)),
            ),
            // Always only: no probe, the place is always elsewhere.
            (
                "always, never sent",
                &always,
                Elsewhere,
                state(false, None, None, false),
                0,
                go(true, Some(Trigger::Periodic)),
            ),
            (
                "always, nothing due",
                &always,
                Elsewhere,
                state(false, Some(MIN), Some(MIN), false),
                0,
                go(false, None),
            ),
            // The flat 0.7 forms keep their interval gating: the connect claim waits for it.
            (
                "flat vpn, connect inside the interval",
                &flat_vpn,
                Vpn,
                state(true, Some(10 * MIN), None, false),
                0,
                go(true, None),
            ),
            (
                "flat vpn, connect after the interval",
                &flat_vpn,
                Vpn,
                state(true, Some(55 * MIN), None, false),
                0,
                go(true, Some(Trigger::Connect)),
            ),
            (
                "flat vpn, steady check",
                &flat_vpn,
                Vpn,
                state(false, Some(10 * MIN), Some(5 * MIN), false),
                0,
                go(true, None),
            ),
            (
                "flat vpn, off the VPN",
                &flat_vpn,
                Elsewhere,
                state(false, None, None, false),
                0,
                go(false, None),
            ),
            (
                "flat always, first wake",
                &flat_always,
                Elsewhere,
                state(false, None, None, false),
                0,
                go(true, Some(Trigger::Periodic)),
            ),
            (
                "flat always, between",
                &flat_always,
                Elsewhere,
                state(false, Some(10 * MIN), Some(MIN), false),
                0,
                go(false, None),
            ),
            (
                "flat always, at the interval",
                &flat_always,
                Elsewhere,
                state(false, Some(55 * MIN), Some(MIN), false),
                0,
                go(true, Some(Trigger::Periodic)),
            ),
        ];
        for (name, schedule, place, state, floor, expected) in rows {
            assert_eq!(plan(schedule, &state, place, T, floor), expected, "{name}");
        }
    }

    #[test]
    fn a_wake_with_nothing_due_is_idle_and_a_due_claim_always_checks() {
        let vpn = places(Some(("10m", "5m")), None);
        let quiet = plan(
            &vpn,
            &state(false, Some(MIN), Some(MIN), false),
            Place::Vpn,
            T,
            0,
        );
        assert!(quiet.idle());
        for send_due in [
            state(false, Some(10 * MIN), Some(MIN), false),
            state(false, Some(MIN), Some(MIN), true),
            state(true, None, Some(MIN), false),
        ] {
            let due = plan(&vpn, &send_due, Place::Vpn, T, 0);
            assert!(due.send.is_some() && due.check && !due.idle());
        }
    }

    #[test]
    fn a_connect_clears_the_last_check_so_the_first_wake_checks() {
        let mut state = State {
            last_check: Some(T),
            ..State::default()
        };
        state.observe(false);
        assert_eq!(state.last_check, Some(T), "off the VPN changes nothing");
        state.observe(true);
        assert!(state.reconnect_pending);
        assert_eq!(state.last_check, None);
        state.last_check = Some(T);
        state.observe(true);
        assert_eq!(state.last_check, Some(T), "staying connected is no connect");
    }

    /// The decisions the flat 0.7 VPN form made before `plan`: the old tests still hold them.
    impl State {
        fn due(&self, now: i64, interval: i64) -> Option<Trigger> {
            let schedule = open_pact_core::Schedule::legacy_vpn(
                open_pact_core::Probe {
                    address: open_pact_core::ProbeAddress::try_from("10.0.0.1:443".to_owned())
                        .unwrap(),
                    name: None,
                },
                open_pact_core::Interval::try_from(format!("{}m", interval / 60)).unwrap(),
            );
            let place = if self.vpn_up {
                Place::Vpn
            } else {
                Place::Elsewhere
            };
            plan(&schedule, self, place, now, 0).send
        }

        fn should_send(&self, now: i64, interval: i64) -> bool {
            self.vpn_up && self.interval_elapsed(now, interval)
        }
    }

    fn every_55_minutes_on_the_vpn(probe: &str) -> open_pact_core::Schedule {
        open_pact_core::Schedule::legacy_vpn(
            open_pact_core::Probe {
                address: open_pact_core::ProbeAddress::try_from(probe.to_owned()).unwrap(),
                name: None,
            },
            open_pact_core::Interval::try_from("55m".to_owned()).unwrap(),
        )
    }

    #[test]
    fn schedule_reconcile_covers_install_update_remove_and_retry() {
        let settings = Applied {
            run_as: RunAs::User,
            executable: PathBuf::from("/opt/example/client"),
            user_home: None,
        };
        let missing = Observed::default();
        let matching = Observed {
            exists: true,
            matches: true,
            ..Observed::default()
        };
        assert_eq!(reconcile(Some(&settings), None, &missing), Change::Install);
        assert_eq!(
            reconcile(Some(&settings), Some(&settings), &matching),
            Change::None
        );
        assert_eq!(
            reconcile(Some(&settings), Some(&settings), &missing),
            Change::Install
        );
        assert_eq!(reconcile(None, Some(&settings), &matching), Change::Remove);
        assert_eq!(reconcile(None, None, &missing), Change::None);
        assert_eq!(
            reconcile(
                None,
                None,
                &Observed {
                    leftovers: true,
                    ..Observed::default()
                }
            ),
            Change::Remove
        );
        for changed in [
            Applied {
                executable: PathBuf::from("/opt/example/other-client"),
                ..settings.clone()
            },
            Applied {
                run_as: RunAs::System,
                ..settings.clone()
            },
        ] {
            assert_eq!(
                reconcile(Some(&changed), Some(&settings), &matching),
                Change::Update
            );
        }
        assert_eq!(
            reconcile(
                Some(&settings),
                Some(&settings),
                &Observed {
                    matches: false,
                    ..matching
                }
            ),
            Change::Update
        );
    }

    const MACHINE: &str = r"C:\Program Files\open-pact-client\open-pact-client.exe";

    /// The task state of a task that wakes every minute and runs `actions`.
    fn task_state(actions: &[(&str, &str)]) -> WindowsTaskState {
        WindowsTaskState {
            enabled: true,
            triggers: 1,
            trigger_enabled: true,
            trigger_type: Some(1),
            repetition: Some(WAKE_ISO.into()),
            xml_hash: "0A1B2C3D".into(),
            actions: actions
                .iter()
                .map(|(path, args)| ObservedAction {
                    path: (*path).into(),
                    args: (*args).into(),
                })
                .collect(),
        }
    }

    #[test]
    fn windows_reconcile_repairs_disabled_or_wrong_triggers() {
        let settings = Applied {
            run_as: RunAs::User,
            executable: PathBuf::from("C:\\Program Files\\open-pact\\open-pact-client.exe"),
            user_home: None,
        };
        let applied = Some(&settings);
        let observed = |task: WindowsTaskState| Observed {
            exists: true,
            matches: true,
            windows_task: Some(task),
            ..Observed::default()
        };
        let disabled = |change: fn(&mut WindowsTaskState)| {
            let mut task = task_state(&[]);
            change(&mut task);
            reconcile(Some(&settings), applied, &observed(task))
        };
        assert_eq!(
            disabled(|task| task.trigger_enabled = false),
            Change::Update
        );
        assert_eq!(disabled(|task| task.trigger_type = Some(7)), Change::Update);
        assert_eq!(disabled(|task| task.enabled = false), Change::Update);
        assert_eq!(disabled(|task| task.triggers = 2), Change::Update);
        assert_eq!(disabled(|_| {}), Change::None);
    }

    #[test]
    fn a_five_minute_job_is_rewritten_for_the_one_minute_wake() {
        let settings = Applied {
            run_as: RunAs::User,
            executable: PathBuf::from("C:\\Program Files\\open-pact\\open-pact-client.exe"),
            user_home: None,
        };
        let task = |repetition: Option<&str>| Observed {
            exists: true,
            matches: true,
            windows_task: Some(WindowsTaskState {
                repetition: repetition.map(str::to_owned),
                ..task_state(&[])
            }),
            ..Observed::default()
        };
        for stale in [Some("PT5M"), Some("PT10M"), None] {
            assert_eq!(
                reconcile(Some(&settings), Some(&settings), &task(stale)),
                Change::Update,
                "{stale:?}"
            );
        }
        assert_eq!(
            reconcile(Some(&settings), Some(&settings), &task(Some("PT1M"))),
            Change::None
        );
    }

    /// What the observation script prints for a task: one compressed JSON object.
    fn observation(principal: &str, task: &WindowsTaskState) -> String {
        serde_json::json!({
            "exists": true,
            "principal": principal,
            "enabled": task.enabled,
            "triggers": task.triggers,
            "trigger_enabled": task.trigger_enabled,
            "trigger_type": task.trigger_type,
            "repetition": task.repetition,
            "xml_hash": task.xml_hash,
            "actions": task
                .actions
                .iter()
                .map(|action| serde_json::json!({"path": action.path, "args": action.args}))
                .collect::<Vec<_>>(),
        })
        .to_string()
    }

    fn observed_task(principal: &str, task: &WindowsTaskState) -> Observed {
        let parsed = parse_windows_task(&observation(principal, task)).unwrap();
        Observed {
            exists: parsed.exists,
            system: parsed.system,
            windows_task: parsed.task,
            ..Observed::default()
        }
    }

    #[test]
    fn the_observation_output_reads_back_into_the_task_state() {
        let task = task_state(&[(MACHINE, "\"--home\" \"x\""), ("\"C:\\a b\\c.exe\"", "")]);
        let parsed = parse_windows_task(&observation("system", &task)).unwrap();
        assert!(parsed.exists && parsed.system);
        assert_eq!(parsed.task, Some(task));
        let user = parse_windows_task(
            r#"{"exists":true,"principal":"user","enabled":false,"triggers":0,"trigger_enabled":false,"trigger_type":null,"repetition":null,"actions":[]}"#,
        )
        .unwrap();
        assert!(user.exists && !user.system);
        assert_eq!(
            user.task.map(|task| (task.enabled, task.triggers)),
            Some((false, 0))
        );
        let missing = parse_windows_task(r#"{"exists":false}"#).unwrap();
        assert!(!missing.exists && missing.task.is_none());
        // Windows PowerShell 5.1 can write one action as the object itself.
        let one = parse_windows_task(
            r#"{"exists":true,"principal":"system","enabled":true,"triggers":1,"trigger_enabled":true,"trigger_type":1,"repetition":"PT1M","actions":{"path":"a.exe","args":"x"}}"#,
        )
        .unwrap();
        assert_eq!(one.task.unwrap().actions.len(), 1);
    }

    #[test]
    fn an_observation_that_is_not_one_complete_object_is_an_error() {
        for output in [
            "",
            "missing",
            "user\nmatches",
            r#"{"exists":true}"#,
            r#"{"exists":true,"principal":"nobody","enabled":true,"triggers":0,"trigger_enabled":false,"actions":[]}"#,
            r#"{"exists":true,"principal":"user","enabled":true,"triggers":0,"trigger_enabled":false,"actions":[]} {"exists":false}"#,
            r#"{"exists":false,"principal":"system","extra":1}"#,
        ] {
            assert!(parse_windows_task(output).is_err(), "{output}");
        }
    }

    #[test]
    fn a_task_cannot_write_its_own_principal_into_its_fields() {
        // A user's task whose arguments end in a line that says `system`: the old line format
        // read that line as the principal. Every text of the task is a JSON string now.
        let hostile = "--home h schedule run --system --user-home C:\\decoy\nsystem\nuser";
        let task = task_state(&[(MACHINE, hostile)]);
        let parsed = parse_windows_task(&observation("user", &task)).unwrap();
        assert!(!parsed.system);
        assert_eq!(parsed.task.unwrap().actions[0].args, hostile);
        let output = observation("user", &task_state(&[(MACHINE, hostile)]));
        assert_eq!(output.lines().count(), 1, "{output}");
    }

    #[test]
    fn a_task_with_a_control_character_or_no_machine_path_is_never_ours() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("profile");
        std::fs::create_dir(&profile).unwrap();
        let _listed = crate::machine::list_profiles(&[&profile]);
        let home = dir.path().join("pact");
        let args = machine_args(&home, &profile);
        let classify = |machine: &str, action: (&str, &str)| {
            observed_task("system", &task_state(&[action])).system_task(
                Path::new(machine),
                &home,
                Some(&profile),
            )
        };
        assert!(matches!(
            classify(MACHINE, (MACHINE, &args)),
            SystemTask::Ours { .. }
        ));
        let with_newline = format!("{args}\nsystem");
        assert!(matches!(
            classify(MACHINE, (MACHINE, &with_newline)),
            SystemTask::NotOurs { .. }
        ));
        let with_tab = format!("{MACHINE}\t");
        assert!(matches!(
            classify(MACHINE, (&with_tab, &args)),
            SystemTask::NotOurs { .. }
        ));
        // An empty path of the machine client equals an empty path of the action.
        assert!(matches!(
            classify("", ("", &args)),
            SystemTask::NotOurs { .. }
        ));
        // The text of the refusal shows a control character as `?`.
        let SystemTask::NotOurs { action } = classify(MACHINE, ("C:\\a\nb.exe", "")) else {
            panic!("not ours");
        };
        assert_eq!(action, "C:\\a?b.exe");
    }

    #[test]
    fn command_lines_split_like_command_line_to_argv() {
        for value in [
            "plain",
            "C:\\Users\\a b\\pact",
            "C:\\Users\\trailing\\",
            "quote\"inside",
            "back\\\\slash\\\"quote",
            "",
        ] {
            let line = [
                windows_arg("--home"),
                windows_arg(value),
                windows_arg("x y"),
            ]
            .join(" ");
            assert_eq!(
                split_windows_args(&line),
                ["--home", value, "x y"],
                "{value}"
            );
        }
        assert_eq!(split_windows_args("  a   b\tc "), ["a", "b", "c"]);
        assert_eq!(split_windows_args(""), Vec::<String>::new());
        assert_eq!(
            task_user_home(&format!(
                "{} {} {}",
                windows_arg("--system"),
                windows_arg("--user-home"),
                windows_arg("C:\\Users\\a b")
            )),
            Some("C:\\Users\\a b".to_owned())
        );
        assert_eq!(task_user_home("\"--system\""), None);
    }

    /// The arguments of the task that the machine client registers for `home` and `profile`.
    fn machine_args(home: &Path, profile: &Path) -> String {
        system_arguments(Path::new(MACHINE), home, profile).unwrap()
    }

    #[test]
    fn a_task_is_classified_by_its_principal_and_its_actions() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("profile");
        std::fs::create_dir(&profile).unwrap();
        let _listed = crate::machine::list_profiles(&[&profile]);
        let home = dir.path().join("pact");
        let args = machine_args(&home, &profile);
        let classify = |principal: &str, task: &WindowsTaskState| {
            observed_task(principal, task).system_task(Path::new(MACHINE), &home, Some(&profile))
        };
        let ours = task_state(&[(MACHINE, &args)]);

        assert_eq!(
            Observed::default().system_task(Path::new(MACHINE), &home, None),
            SystemTask::Missing
        );
        assert_eq!(
            classify("system", &ours),
            SystemTask::Ours {
                profile: Some(profile.clone()),
                current: true
            }
        );
        // The program comes back quoted, in any case, or with the extended-path prefix.
        for path in [
            format!("\"{MACHINE}\""),
            MACHINE.to_uppercase(),
            format!(r"\\?\{MACHINE}"),
        ] {
            assert!(
                matches!(
                    classify("system", &task_state(&[(&path, &args)])),
                    SystemTask::Ours { current: true, .. }
                ),
                "{path}"
            );
        }
        // No action, two actions and another program are not ours.
        for actions in [
            vec![],
            vec![(MACHINE, args.as_str()), (MACHINE, args.as_str())],
            vec![(r"C:\Windows\System32\cmd.exe", args.as_str())],
        ] {
            assert!(
                matches!(
                    classify("system", &task_state(&actions)),
                    SystemTask::NotOurs { .. }
                ),
                "{actions:?}"
            );
        }
        let SystemTask::NotOurs { action } = classify(
            "system",
            &task_state(&[(r"C:\Windows\System32\cmd.exe", "")]),
        ) else {
            panic!("not ours");
        };
        assert_eq!(action, r"C:\Windows\System32\cmd.exe");
        // Other arguments, a disabled task and a disabled trigger are ours and out of date.
        let other = machine_args(&home, &dir.path().join("elsewhere"));
        for task in [
            task_state(&[(MACHINE, &other)]),
            WindowsTaskState {
                enabled: false,
                ..ours.clone()
            },
            WindowsTaskState {
                trigger_enabled: false,
                ..ours.clone()
            },
            WindowsTaskState {
                repetition: Some("PT5M".into()),
                ..ours.clone()
            },
        ] {
            assert!(
                matches!(
                    classify("system", &task),
                    SystemTask::Ours { current: false, .. }
                ),
                "{task:?}"
            );
        }
        // A task that runs as a user is a user job, whatever it runs and carries: its profile is
        // never read.
        let decoy = task_state(&[(MACHINE, &machine_args(&home, Path::new(r"C:\decoy")))]);
        assert_eq!(classify("user", &decoy), SystemTask::User);
        assert_eq!(
            classify("user", &task_state(&[(r"C:\Windows\System32\cmd.exe", "")])),
            SystemTask::User
        );
    }

    #[test]
    fn only_a_valid_task_profile_counts() {
        let dir = tempfile::tempdir().unwrap();
        let _listed = crate::machine::list_profiles(&[dir.path()]);
        let home = dir.path().join("pact");
        let missing = dir.path().join("missing");
        let classify = |args: String| {
            observed_task("system", &task_state(&[(MACHINE, &args)])).system_task(
                Path::new(MACHINE),
                &home,
                None,
            )
        };
        assert_eq!(
            classify(machine_args(&home, &missing)),
            SystemTask::Ours {
                profile: None,
                current: false
            }
        );
        assert_eq!(
            classify(machine_args(&home, Path::new("relative"))),
            SystemTask::Ours {
                profile: None,
                current: false
            }
        );
        assert_eq!(
            classify(machine_args(&home, dir.path())),
            SystemTask::Ours {
                profile: Some(dir.path().to_path_buf()),
                current: true
            }
        );
    }

    #[test]
    fn only_a_system_install_reads_the_profile_list() {
        let dir = tempfile::tempdir().unwrap();
        let _listed = crate::machine::list_profiles(&[dir.path()]);
        let reads = || crate::machine::PROFILE_READS.with(std::cell::Cell::get);
        let before = reads();
        // Plain user-mode and removal commands start no PowerShell for a profile.
        assert_eq!(printable_profiles(false, None), (None, None));
        assert_eq!(printable_profiles(false, Some(dir.path())), (None, None));
        assert_eq!(reads(), before);
        let (explicit, caller) = printable_profiles(true, Some(dir.path()));
        assert_eq!(explicit.as_deref(), Some(dir.path()));
        assert_eq!(caller.as_deref(), Some(dir.path()));
        assert!(reads() > before);
        // Without `--user-home`, the profile of this account is the caller's, and `USERPROFILE`
        // is never read.
        assert_eq!(
            printable_profiles(true, None),
            (None, Some(dir.path().to_path_buf()))
        );
    }

    #[test]
    fn the_profile_comes_from_the_argument_then_the_task_then_userprofile() {
        let dir = tempfile::tempdir().unwrap();
        let (argument, task, own) = (
            dir.path().join("argument"),
            dir.path().join("task"),
            dir.path().join("own"),
        );
        for folder in [&argument, &task, &own] {
            std::fs::create_dir(folder).unwrap();
        }
        // Windows lists the three folders as profiles. A folder that it does not list is refused.
        let _listed = crate::machine::list_profiles(&[&own, &argument, &task]);
        let choose = |argument: Option<&Path>, task: Option<&Path>, own: Option<&Path>| {
            choose_profile(argument, task, own.map(Path::to_path_buf))
        };
        assert_eq!(
            choose(Some(&argument), Some(&task), Some(&own)).unwrap(),
            argument
        );
        assert_eq!(choose(None, Some(&task), Some(&own)).unwrap(), task);
        assert_eq!(choose(None, None, Some(&own)).unwrap(), own);
        // An invalid argument refuses, and so does an invalid or missing USERPROFILE.
        assert!(choose(Some(&dir.path().join("nope")), Some(&task), Some(&own)).is_err());
        assert!(choose(Some(Path::new("relative")), None, Some(&own)).is_err());
        assert!(choose(None, None, Some(&dir.path().join("nope"))).is_err());
        assert!(choose(None, None, None).is_err());
    }

    #[test]
    fn the_dry_run_over_a_task_that_is_not_ours_checks_the_profile_like_the_real_run() {
        let dir = tempfile::tempdir().unwrap();
        let listed = dir.path().join("listed");
        let unlisted = dir.path().join("unlisted");
        for folder in [&listed, &unlisted] {
            std::fs::create_dir(folder).unwrap();
        }
        let _listed = crate::machine::list_profiles(&[&listed]);
        preview_blocked_install(Some(&listed)).unwrap();
        let error = preview_blocked_install(Some(&unlisted)).unwrap_err();
        assert!(format!("{error:#}").contains("--user-home is not usable"));
        // Without the argument the profile of the process decides, as in the real run.
        preview_blocked_install(None).unwrap();
        let _none = crate::machine::list_profiles(&[]);
        assert!(preview_blocked_install(None).is_err());
    }

    #[test]
    fn a_receipt_that_names_an_old_path_is_the_same_intent_for_a_system_job() {
        let system = |executable: &str| Applied {
            run_as: RunAs::System,
            executable: PathBuf::from(executable),
            user_home: Some(PathBuf::from("/profile")),
        };
        assert!(system("old").same_intent(&system(MACHINE)));
        assert!(!system(MACHINE).same_intent(&Applied {
            user_home: Some(PathBuf::from("/other")),
            ..system(MACHINE)
        }));
        let user = |executable: &str| Applied {
            run_as: RunAs::User,
            executable: PathBuf::from(executable),
            user_home: None,
        };
        assert!(!user("a").same_intent(&user("b")));
        assert!(user("a").same_intent(&user("a")));
        assert!(!user("a").same_intent(&system("a")));
        // The observed task, not the receipt, decides what changes.
        let observed = Observed {
            exists: true,
            matches: true,
            system: true,
            windows_task: Some(task_state(&[])),
            ..Observed::default()
        };
        let desired = system(MACHINE);
        assert_eq!(
            reconcile(Some(&desired), Some(&system("old")), &observed),
            Change::None
        );
        assert_eq!(
            reconcile(
                Some(&desired),
                Some(&Applied {
                    user_home: None,
                    ..system(MACHINE)
                }),
                &observed
            ),
            Change::Update
        );
    }

    const OLD_WAKE: &str = "<integer>300</integer>";
    const NEW_WAKE: &str = "<integer>60</integer>";

    /// A home that agreed to the signed schedule and a LaunchAgent file in `dir` that still has
    /// the five-minute wake an older client wrote.
    fn stale_launch_agent(dir: &Path) -> (Home, PathBuf, Job) {
        let home = enrolled_home_with_schedule(dir, Some(&vpn_table("127.0.0.1:1")));
        agree(&home);
        let job = Job::new(Path::new("/opt/open-pact/open-pact-client"), &home.0).unwrap();
        let plist = dir.join("agent.plist");
        std::fs::write(&plist, job.plist().replace(NEW_WAKE, OLD_WAKE)).unwrap();
        (home, plist, job)
    }

    /// What `observe` reads from the file on macOS, without `launchctl`.
    fn observed_file(plist: &Path, job: &Job) -> Result<Observed> {
        let stored = read_text_if_exists(plist)?;
        Ok(Observed {
            exists: stored.is_some(),
            matches: stored.as_deref() == Some(job.plist().as_str()),
            ..Observed::default()
        })
    }

    fn wake(
        home: &Home,
        plist: &Path,
        job: &Job,
        submitted: &std::cell::RefCell<Vec<String>>,
    ) -> Result<bool> {
        refresh_job_with(
            home,
            Path::new("/opt/open-pact/open-pact-client"),
            open_pact_core::Os::Linux,
            Path::is_file,
            |_, _| observed_file(plist, job),
            |job| {
                macos_rewrite(job, plist, "gui/501", |args| {
                    submitted.borrow_mut().push(args.join(" "));
                    Ok(())
                })
            },
        )
    }

    #[test]
    fn a_wake_rewrites_a_five_minute_launch_agent_to_one_minute_and_twice_is_the_same_file() {
        let dir = tempfile::tempdir().unwrap();
        let (home, plist, job) = stale_launch_agent(dir.path());
        let submitted = std::cell::RefCell::new(Vec::new());
        assert!(wake(&home, &plist, &job, &submitted).unwrap());
        let rewritten = std::fs::read_to_string(&plist).unwrap();
        assert!(rewritten.contains(NEW_WAKE) && !rewritten.contains(OLD_WAKE));
        assert_eq!(rewritten, job.plist());
        assert_eq!(submitted.borrow().len(), 1);
        assert!(
            submitted.borrow()[0].contains(&format!("bootout 'gui/501/{}'", job.id)),
            "{:?}",
            submitted.borrow()
        );
        assert_eq!(read_applied(&home).unwrap().unwrap().run_as, RunAs::User);
        // The same version does not look again; a forgotten mark still finds nothing to change.
        assert!(!wake(&home, &plist, &job, &submitted).unwrap());
        remove_if_exists(&home.file(JOB_REFRESH)).unwrap();
        assert!(!wake(&home, &plist, &job, &submitted).unwrap());
        assert_eq!(std::fs::read_to_string(&plist).unwrap(), rewritten);
        assert_eq!(submitted.borrow().len(), 1);
    }

    #[test]
    fn a_wake_leaves_a_job_the_owner_turned_off_alone() {
        let dir = tempfile::tempdir().unwrap();
        let (home, plist, job) = stale_launch_agent(dir.path());
        let mut config = DeviceConfig::load(&home).unwrap();
        config.auto_send = false;
        config.save(&home).unwrap();
        let submitted = std::cell::RefCell::new(Vec::new());
        assert!(!wake(&home, &plist, &job, &submitted).unwrap());
        assert!(std::fs::read_to_string(&plist).unwrap().contains(OLD_WAKE));
        assert!(submitted.borrow().is_empty());
        assert!(!home.file(JOB_REFRESH).exists());
        assert!(!home.file(APPLIED).exists());
    }

    #[test]
    fn a_wake_does_not_widen_what_the_owner_agreed_to() {
        // No signed schedule, a SYSTEM choice and a vanished job all leave the file as it is.
        let submitted = std::cell::RefCell::new(Vec::new());
        let dir = tempfile::tempdir().unwrap();
        let (home, plist, job) = stale_launch_agent(dir.path());
        enrolled_home_with_schedule(dir.path(), Some(""));
        assert!(!wake(&home, &plist, &job, &submitted).unwrap());

        let dir = tempfile::tempdir().unwrap();
        let (home, plist, job) = stale_launch_agent(dir.path());
        let mut config = DeviceConfig::load(&home).unwrap();
        config.run_as = RunAs::System;
        config.save(&home).unwrap();
        assert!(!wake(&home, &plist, &job, &submitted).unwrap());

        let dir = tempfile::tempdir().unwrap();
        let (home, plist, job) = stale_launch_agent(dir.path());
        std::fs::remove_file(&plist).unwrap();
        assert!(!wake(&home, &plist, &job, &submitted).unwrap());
        assert!(!plist.exists(), "a missing job is not installed by a wake");

        assert!(submitted.borrow().is_empty());
    }

    #[test]
    fn a_launch_agent_keeps_its_old_file_when_the_reload_cannot_be_queued() {
        let dir = tempfile::tempdir().unwrap();
        let (home, plist, job) = stale_launch_agent(dir.path());
        let old = std::fs::read_to_string(&plist).unwrap();
        let failed = refresh_job_with(
            &home,
            Path::new("/opt/open-pact/open-pact-client"),
            open_pact_core::Os::Linux,
            Path::is_file,
            |_, _| observed_file(&plist, &job),
            |job| macos_rewrite(job, &plist, "gui/501", |_| bail!("launchd refused")),
        );
        assert!(failed.is_err());
        assert_eq!(std::fs::read_to_string(&plist).unwrap(), old);
        assert!(
            !home.file(JOB_REFRESH).exists(),
            "a rewrite that failed is no record"
        );
        let submitted = std::cell::RefCell::new(Vec::new());
        assert!(
            wake(&home, &plist, &job, &submitted).unwrap(),
            "the next wake tries again"
        );
    }

    #[test]
    fn a_failed_look_at_the_job_leaves_no_record_and_the_next_wake_looks_again() {
        let dir = tempfile::tempdir().unwrap();
        let (home, plist, job) = stale_launch_agent(dir.path());
        let executable = Path::new("/opt/open-pact/open-pact-client");
        let first = refresh_job_with(
            &home,
            executable,
            open_pact_core::Os::Linux,
            Path::is_file,
            |_, _| bail!("PowerShell is blocked"),
            |_| unreachable!("a job that was not read is not rewritten"),
        );
        assert!(first.is_err(), "the failure reaches the caller to log");
        assert!(!home.file(JOB_REFRESH).exists());
        let second = refresh_job_with(
            &home,
            executable,
            open_pact_core::Os::Linux,
            Path::is_file,
            |_, _| observed_file(&plist, &job),
            |_| Ok(()),
        );
        assert!(second.unwrap(), "the next wake looked and rewrote");
        assert!(home.file(JOB_REFRESH).exists());
    }

    /// The program is looked up once for the whole wake: a job program that goes away while the
    /// wake runs (a swap between two renames) cannot make the look and the rewrite disagree.
    #[test]
    fn the_look_the_rewrite_and_the_record_use_one_selected_job() {
        let dir = tempfile::tempdir().unwrap();
        let (home, _plist, _job) = stale_launch_agent(dir.path());
        let executable = Path::new("C:\\Pact\\open-pact-client.exe");
        let program = "C:\\Pact\\open-pact-client-job.exe";
        save(
            &home,
            APPLIED,
            &Applied {
                run_as: RunAs::User,
                executable: executable.to_path_buf(),
                user_home: None,
            },
        )
        .unwrap();
        let reads = std::cell::Cell::new(0);
        // The job program is there at the first read and gone at every later one.
        let exists = |_: &Path| {
            reads.set(reads.get() + 1);
            reads.get() == 1
        };
        let seen = std::cell::RefCell::new(Vec::new());
        let written = std::cell::RefCell::new(Vec::new());
        let rewritten = refresh_job_with(
            &home,
            executable,
            open_pact_core::Os::Windows,
            exists,
            |_, job| {
                seen.borrow_mut().push(job.argv[0].clone());
                // The task still runs the console client.
                Ok(Observed {
                    exists: true,
                    matches: false,
                    windows_task: Some(task_state(&[])),
                    ..Observed::default()
                })
            },
            |job| {
                written.borrow_mut().push(job.argv[0].clone());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(reads.get(), 1, "the program is looked up once");
        assert!(rewritten);
        assert_eq!(*seen.borrow(), [program]);
        assert_eq!(*written.borrow(), [program]);
        let record: String = home.read_json(JOB_REFRESH).unwrap().unwrap();
        assert!(record.ends_with(program), "{record}");
    }

    #[test]
    fn a_stale_task_is_rewritten_with_the_job_the_look_saw_and_recorded_after_it() {
        let dir = tempfile::tempdir().unwrap();
        let (home, _plist, _job) = stale_launch_agent(dir.path());
        let executable = Path::new("C:\\Pact\\open-pact-client.exe");
        let program = "C:\\Pact\\open-pact-client-job.exe";
        save(
            &home,
            APPLIED,
            &Applied {
                run_as: RunAs::User,
                executable: executable.to_path_buf(),
                user_home: None,
            },
        )
        .unwrap();
        let written = std::cell::RefCell::new(Vec::new());
        let rewritten = refresh_job_with(
            &home,
            executable,
            open_pact_core::Os::Windows,
            |_| true,
            |_, job| {
                assert_eq!(job.argv[0], program);
                // The task runs the console client, not the program the job names.
                Ok(Observed {
                    exists: true,
                    matches: false,
                    windows_task: Some(task_state(&[])),
                    ..Observed::default()
                })
            },
            |job| {
                assert!(
                    !home.file(JOB_REFRESH).exists(),
                    "no record before the rewrite"
                );
                written.borrow_mut().push(job.argv[0].clone());
                Ok(())
            },
        )
        .unwrap();
        assert!(rewritten);
        assert_eq!(*written.borrow(), [program]);
        let record: String = home.read_json(JOB_REFRESH).unwrap().unwrap();
        assert!(record.ends_with(program), "{record}");
    }

    #[test]
    fn a_task_with_our_action_and_another_trigger_is_not_rewritten() {
        let dir = tempfile::tempdir().unwrap();
        let (home, _plist, _job) = stale_launch_agent(dir.path());
        let executable = Path::new("C:\\Pact\\open-pact-client.exe");
        save(
            &home,
            APPLIED,
            &Applied {
                run_as: RunAs::User,
                executable: executable.to_path_buf(),
                user_home: None,
            },
        )
        .unwrap();
        // The task runs the job program with the arguments of this home, or another program.
        let run = |ours: bool| {
            let rewrites = std::cell::Cell::new(0);
            let changed = refresh_job_with(
                &home,
                executable,
                open_pact_core::Os::Windows,
                |_| true,
                |_, job| {
                    let path = if ours {
                        job.argv[0].clone()
                    } else {
                        "C:\\Old\\open-pact-client.exe".to_owned()
                    };
                    let args = windows_task_arguments(job);
                    let mut task = task_state(&[(path.as_str(), args.as_str())]);
                    task.repetition = Some("PT5M".into());
                    Ok(Observed {
                        exists: true,
                        matches: false,
                        windows_task: Some(task),
                        ..Observed::default()
                    })
                },
                |_| {
                    rewrites.set(rewrites.get() + 1);
                    Ok(())
                },
            )
            .unwrap();
            (changed, rewrites.get())
        };
        assert_eq!(
            run(true),
            (false, 0),
            "same action, other trigger: no /Change /TR"
        );
        assert!(
            !home.file(JOB_REFRESH).exists(),
            "no record for a skipped rewrite"
        );
        assert_eq!(run(false), (true, 1), "another action is still rewritten");
    }

    #[test]
    fn the_reload_helper_writes_its_output_to_the_job_log() {
        let job = Job::new(Path::new("/opt/o/client"), Path::new("/tmp/pact")).unwrap();
        let submitted = std::cell::RefCell::new(Vec::new());
        let dir = tempfile::tempdir().unwrap();
        let plist = dir.path().join("a.plist");
        macos_rewrite(&job, &plist, "gui/501", |args| {
            submitted
                .borrow_mut()
                .extend(args.iter().map(|a| a.to_string()));
            Ok(())
        })
        .unwrap();
        let args = submitted.borrow();
        for flag in ["-o", "-e"] {
            let at = args.iter().position(|arg| arg == flag).unwrap();
            assert_eq!(args[at + 1], job.log);
        }
    }

    #[test]
    fn check_stays_silent_when_the_job_is_current_in_another_copy_of_the_client() {
        let other = Applied {
            run_as: RunAs::User,
            executable: PathBuf::from("/opt/homebrew/bin/open-pact-client"),
            user_home: None,
        };
        let here = Path::new("/Applications/Open Pact.app/open-pact-client");
        let current = |_: &Applied| {
            Ok(Observed {
                exists: true,
                matches: true,
                ..Observed::default()
            })
        };
        assert!(runs_another_current_copy(here, &other, |_| true, current));
        // The other copy's own job is stale or unreadable: say nothing different from `status`.
        assert!(!runs_another_current_copy(
            here,
            &other,
            |_| true,
            |_| Ok(Observed {
                exists: true,
                matches: false,
                ..Observed::default()
            })
        ));
        assert!(!runs_another_current_copy(
            here,
            &other,
            |_| true,
            |_| bail!("no")
        ));
        // The recorded copy is this one: nothing is "another copy".
        assert!(!runs_another_current_copy(
            &other.executable,
            &other,
            |_| true,
            current
        ));
        // The other copy's file is gone: its job runs nothing, so the job is not current.
        assert!(!runs_another_current_copy(here, &other, |_| false, current));
    }

    #[cfg(unix)]
    #[test]
    fn a_broken_symlink_to_the_other_copy_is_not_a_running_copy() {
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("open-pact-client");
        std::os::unix::fs::symlink(dir.path().join("gone"), &link).unwrap();
        let other = Applied {
            run_as: RunAs::User,
            executable: link,
            user_home: None,
        };
        let current = |_: &Applied| {
            Ok(Observed {
                exists: true,
                matches: true,
                ..Observed::default()
            })
        };
        let here = Path::new("/Applications/Open Pact.app/open-pact-client");
        assert!(!runs_another_current_copy(
            here,
            &other,
            |path| path.is_file(),
            current
        ));
    }

    #[test]
    fn status_reports_a_job_that_another_current_copy_keeps_as_current() {
        let applied = Applied {
            run_as: RunAs::User,
            executable: PathBuf::from("/Users/fictional/.local/bin/open-pact-client"),
            user_home: None,
        };
        let here = Path::new("/Applications/Open Pact.app/Contents/Helpers/open-pact-client");
        let current = |_: &Applied| {
            Ok(Observed {
                exists: true,
                matches: true,
                ..Observed::default()
            })
        };
        assert_eq!(
            update_status(Some(&applied), here, |_| true, current),
            JobStatus::Current
        );
        // The other copy's file is gone: the job is outdated.
        assert_eq!(
            update_status(Some(&applied), here, |_| false, current),
            JobStatus::Outdated
        );
        // The other copy's job is out of date: it is outdated, as before.
        let stale = |_: &Applied| {
            Ok(Observed {
                exists: true,
                matches: false,
                ..Observed::default()
            })
        };
        assert_eq!(
            update_status(Some(&applied), here, |_| true, stale),
            JobStatus::Outdated
        );
        // The recorded copy itself, and no recorded job, stay outdated.
        assert_eq!(
            update_status(Some(&applied), &applied.executable, |_| true, current),
            JobStatus::Outdated
        );
        assert_eq!(
            update_status(None, here, |_| true, current),
            JobStatus::Outdated
        );
    }

    #[test]
    fn an_update_change_is_current_only_while_another_copy_keeps_the_job() {
        let applied = Applied {
            run_as: RunAs::User,
            executable: PathBuf::from("/Users/fictional/.local/bin/open-pact-client"),
            user_home: None,
        };
        let here = Path::new("/Applications/Open Pact.app/Contents/Helpers/open-pact-client");
        let current = |_: &Applied| {
            Ok(Observed {
                exists: true,
                matches: true,
                ..Observed::default()
            })
        };
        let stale = |_: &Applied| {
            Ok(Observed {
                exists: true,
                matches: false,
                ..Observed::default()
            })
        };
        assert_eq!(
            status_of_change(
                Change::Update,
                true,
                Some(&applied),
                here,
                |_| true,
                current
            ),
            JobStatus::Current
        );
        assert_eq!(
            status_of_change(
                Change::Update,
                true,
                Some(&applied),
                here,
                |_| false,
                current
            ),
            JobStatus::Outdated
        );
        assert_eq!(
            status_of_change(Change::Update, true, Some(&applied), here, |_| true, stale),
            JobStatus::Outdated
        );
        assert_eq!(
            status_of_change(Change::Update, true, None, here, |_| true, current),
            JobStatus::Outdated
        );
        assert_eq!(
            status_of_change(
                Change::Install,
                true,
                Some(&applied),
                here,
                |_| true,
                current
            ),
            JobStatus::Missing
        );
    }

    #[test]
    fn the_reload_script_quotes_paths_for_the_shell() {
        assert_eq!(shell_quote("a'b c"), "'a'\"'\"'b c'");
        let job = Job::new(Path::new("/opt/o p/client"), Path::new("/tmp/it's home")).unwrap();
        let submitted = std::cell::RefCell::new(Vec::new());
        let dir = tempfile::tempdir().unwrap();
        let plist = dir.path().join("it's.plist");
        macos_rewrite(&job, &plist, "gui/501", |args| {
            submitted
                .borrow_mut()
                .extend(args.iter().map(|a| a.to_string()));
            Ok(())
        })
        .unwrap();
        let args = submitted.borrow();
        assert_eq!(&args[..2], ["submit", "-l"]);
        let script = args.last().unwrap();
        assert!(script.contains("it'\"'\"'s.plist"), "{script}");
        assert!(script.ends_with(&format!("launchctl remove '{}.refresh'", job.id)));
    }

    #[test]
    fn check_names_the_command_that_fixes_an_outdated_user_job() {
        let home = Path::new("fixture-home");
        let outdated = JobInspection::from(JobStatus::Outdated);
        let line = outdated.job_fix(home).unwrap();
        assert!(
            line.starts_with("The scheduled job is out of date. Run `open-pact-client"),
            "{line}"
        );
        assert!(line.ends_with("schedule on`."), "{line}");
        for quiet in [
            JobStatus::Current,
            JobStatus::Missing,
            JobStatus::Absent,
            JobStatus::Leftover,
            JobStatus::SystemUnconfirmed,
        ] {
            assert_eq!(JobInspection::from(quiet).job_fix(home), None);
        }
    }

    fn system_inspection(
        job: JobStatus,
        machine: MachineClient,
        task: Option<SystemTask>,
        receipt: Option<&str>,
    ) -> JobInspection {
        let machine_state =
            crate::machine::machine_state(&machine, &crate::machine::running_version());
        JobInspection {
            job,
            system: Some(SystemInspection {
                machine,
                machine_state,
                task,
                receipt: receipt.map(PathBuf::from),
                task_id: "org.open-pact.report.0123456789abcdef".into(),
                query_error: None,
                last_check: None,
                found: Default::default(),
            }),
        }
    }

    fn present(version: &str) -> MachineClient {
        MachineClient::Present {
            version: semver::Version::parse(version).unwrap(),
        }
    }

    #[test]
    fn the_package_and_the_task_each_have_their_own_fix() {
        let home = Path::new("fixture-home");
        let current = env!("CARGO_PKG_VERSION");
        let ours = |current| {
            Some(SystemTask::Ours {
                profile: None,
                current,
            })
        };
        // A current machine client and a task that runs it need nothing.
        let fine = system_inspection(JobStatus::Current, present(current), ours(true), None);
        assert_eq!((fine.machine_fix(), fine.job_fix(home)), (None, None));
        // An outdated machine client gets the upgrade block and the restart sentence, and the task
        // still reports on its own.
        let outdated = system_inspection(JobStatus::Outdated, present("0.0.1"), ours(false), None);
        let machine = outdated.machine_fix().unwrap();
        assert!(machine.contains(
            "Upgrade it from an elevated Windows PowerShell 5.1 prompt (powershell.exe, not pwsh)"
        ));
        assert!(machine.contains("restart Windows"));
        assert!(
            outdated
                .job_fix(home)
                .unwrap()
                .contains("schedule on --system")
        );
        // A missing machine client gets the install block; a missing task then has no command of
        // its own, because the package line covers it.
        let missing = system_inspection(
            JobStatus::Missing,
            MachineClient::Missing,
            Some(SystemTask::Missing),
            None,
        );
        assert!(missing.machine_fix().unwrap().contains("msiexec.exe"));
        assert_eq!(missing.job_fix(home), None);
        let usable = system_inspection(
            JobStatus::Missing,
            present(current),
            Some(SystemTask::Missing),
            None,
        );
        assert!(
            usable
                .job_fix(home)
                .unwrap()
                .contains("schedule on --system")
        );
        // An unreadable machine client says so and gives no block.
        let unknown = system_inspection(
            JobStatus::Current,
            MachineClient::Unknown {
                reason: "probe failed".into(),
            },
            ours(true),
            None,
        );
        assert_eq!(
            unknown.machine_fix().unwrap(),
            ItText::say("Cannot read the machine client: probe failed.")
        );
        // An unprotected one never says to reinstall alone.
        let unprotected = system_inspection(
            JobStatus::Current,
            MachineClient::Unprotected {
                reason: "grants write".into(),
            },
            ours(true),
            None,
        );
        let text = unprotected.machine_fix().unwrap();
        assert!(text.contains("Ask IT, or uninstall the machine client and install it again"));
        // A task that is not ours gets the removal block, then the install block when needed, then
        // the machine client's command. The caller's own path never appears.
        let not_ours = system_inspection(
            JobStatus::NotOurs,
            MachineClient::Missing,
            Some(SystemTask::NotOurs {
                action: r"C:\Windows\System32\cmd.exe".into(),
            }),
            None,
        );
        let text = not_ours.job_fix(home).unwrap();
        let removal = text.find("schtasks.exe").unwrap();
        let install = text.find("Then:\n").unwrap();
        let command = text.find("Then run:").unwrap();
        assert!(removal < install && install < command, "{text}");
        assert!(text.contains("open-pact does not change it"));
        assert!(!text.contains("Remove-Item"));
        assert!(!text.contains(std::env::current_exe().unwrap().to_str().unwrap()));
    }

    /// The user task goes before the SYSTEM task comes. A SYSTEM task that cannot be created puts the
    /// task back, and a device that had none gets nothing back.
    #[test]
    fn a_failed_system_task_puts_the_task_of_the_user_back() {
        use std::cell::RefCell;
        let marker = format!("{REMOVED_TASK_MARKER}QUJD");
        assert_eq!(
            removed_task(&format!("noise\r\n{marker}\r\n")),
            Some("QUJD")
        );
        assert_eq!(removed_task("noise"), None);
        assert_eq!(removed_task(REMOVED_TASK_MARKER), None);

        // The create works: nothing is put back.
        let calls = RefCell::new(Vec::<String>::new());
        replace_with_system_task(
            || Ok(format!("{marker}\n")),
            || {
                calls.borrow_mut().push("create".into());
                Ok(())
            },
            |_| {
                calls.borrow_mut().push("restore".into());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(*calls.borrow(), ["create"]);

        // The create fails after the user task went: it comes back, and the error says so.
        let calls = RefCell::new(Vec::<String>::new());
        let error = replace_with_system_task(
            || Ok(format!("{marker}\n")),
            || {
                calls.borrow_mut().push("create".into());
                bail!("access is denied")
            },
            |xml| {
                calls.borrow_mut().push(format!("restore {xml}"));
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(*calls.borrow(), ["create", "restore QUJD"]);
        let text = format!("{error:#}");
        assert!(text.contains("access is denied"), "{text}");
        assert!(
            text.contains("The job that ran before is back in place."),
            "{text}"
        );

        // The task cannot be put back either: both failures are in the text.
        let error = replace_with_system_task(
            || Ok(marker.clone()),
            || bail!("access is denied"),
            |_| bail!("no rights"),
        )
        .unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains("access is denied"), "{text}");
        assert!(text.contains("could not be put back (no rights)"), "{text}");

        // No task was there: a failed create has nothing to restore.
        let restored = RefCell::new(false);
        let error = replace_with_system_task(
            || Ok(String::new()),
            || bail!("access is denied"),
            |_| {
                *restored.borrow_mut() = true;
                Ok(())
            },
        )
        .unwrap_err();
        assert!(!*restored.borrow());
        assert_eq!(format!("{error:#}"), "access is denied");

        // A clear that fails stops before any create.
        let created = RefCell::new(false);
        assert!(
            replace_with_system_task(
                || bail!("a SYSTEM task that is not ours"),
                || {
                    *created.borrow_mut() = true;
                    Ok(())
                },
                |_| Ok(()),
            )
            .is_err()
        );
        assert!(!*created.borrow());
    }

    #[test]
    fn the_clearing_script_prints_the_task_before_it_deletes_it_and_the_restore_registers_it() {
        let job = Job::new(Path::new("client.exe"), Path::new("fixture-home")).unwrap();
        let clear = windows_clear_for_system_script(&job, Path::new("machine.exe"));
        assert!(
            clear.find(REMOVED_TASK_MARKER).unwrap() < clear.find("DeleteTask").unwrap(),
            "{clear}"
        );
        let restore = windows_restore_task_script(&job, "QUJD");
        assert!(restore.contains("-Xml $xml"), "{restore}");
        // A task that appeared under this name meanwhile is never overwritten: the register fails.
        assert!(!restore.contains("-Force"), "{restore}");
        assert!(restore.contains("'QUJD'"), "{restore}");
        assert!(restore.contains(&powershell_literal(&job.id)), "{restore}");
    }

    #[test]
    fn a_standard_user_cannot_confirm_the_task_and_the_receipt_is_a_hint() {
        let home = Path::new("fixture-home");
        let machine = crate::machine::machine_path();
        let unconfirmed = |receipt: Option<&str>| {
            system_inspection(
                JobStatus::SystemUnconfirmed,
                present(env!("CARGO_PKG_VERSION")),
                None,
                receipt,
            )
            .job_fix(home)
            .unwrap()
        };
        let limitation = "SYSTEM job installation is unconfirmed. Ask IT to inspect the task from an elevated PowerShell prompt.";
        assert_eq!(&*unconfirmed(None), limitation);
        assert_eq!(&*unconfirmed(machine.to_str()), limitation);
        let other = unconfirmed(Some(r"C:\Program Files\open-pact\open-pact-client.exe"));
        assert!(other.contains("which is not the machine package"));
        assert!(other.contains("not confirmed"));
    }

    #[test]
    fn the_stop_text_never_names_the_caller_and_chooses_by_package_and_task() {
        let home = Path::new("fixture-home");
        let caller = std::env::current_exe().unwrap();
        let caller = caller.to_str().unwrap();
        for (state, not_ours) in [
            (MachineState::Current, false),
            (MachineState::Outdated, false),
            (MachineState::Missing, false),
            (MachineState::Unprotected, false),
            (MachineState::Unknown, false),
            (MachineState::Current, true),
        ] {
            let text = stop_text_for(home, state, not_ours);
            assert!(!text.contains(caller), "{state:?} {not_ours}: {text}");
            let command_only = !text.contains("schtasks.exe");
            assert_eq!(
                command_only,
                matches!(state, MachineState::Current | MachineState::Outdated) && !not_ours,
                "{state:?} {not_ours}: {text}"
            );
            assert!(command_only || !text.contains("Remove-Item"), "{text}");
        }
    }

    #[test]
    fn every_elevation_text_names_the_machine_client_or_the_install_block() {
        let home = Path::new("fixture-home");
        let caller = std::env::current_exe().unwrap();
        let caller = caller.to_str().unwrap();
        let machine = crate::machine::machine_path();
        let machine = machine.to_str().unwrap().to_owned();
        let current = present(env!("CARGO_PKG_VERSION"));
        for wanted in [
            Wanted::On(RunAs::System),
            Wanted::On(RunAs::User),
            Wanted::Off,
        ] {
            for client in [
                current.clone(),
                MachineClient::Missing,
                MachineClient::Unprotected { reason: "x".into() },
                MachineClient::Unknown { reason: "x".into() },
            ] {
                let text = system_retry_text(home, wanted, &client, None, true);
                assert!(!text.contains(caller), "{wanted:?} {client:?}: {text}");
                let usable = matches!(client, MachineClient::Present { .. });
                match (wanted, usable) {
                    (Wanted::On(RunAs::System), true) => {
                        assert!(text.contains("schedule on --system"), "{text}");
                    }
                    // Only an install block puts a verified machine client in place. A machine
                    // client that is unprotected or unreadable is never run by a line of the text.
                    (Wanted::On(RunAs::System), false) => {
                        let installs = matches!(client, MachineClient::Missing);
                        assert_eq!(text.contains("Then run:"), installs, "{client:?}: {text}");
                        assert!(
                            installs || !text.contains("schedule on --system"),
                            "{client:?}: {text}"
                        );
                        assert_eq!(
                            text.contains("msiexec.exe"),
                            !matches!(client, MachineClient::Unknown { .. }),
                            "{client:?}: {text}"
                        );
                    }
                    (_, true) => assert!(text.contains("schedule off"), "{text}"),
                    // Only the removal of a task that inspection found to be ours gets the
                    // block. A switch to user mode gets the package fix.
                    (Wanted::Off, false) => assert!(text.contains("schtasks.exe"), "{text}"),
                    (_, false) => assert!(!text.contains("schtasks.exe"), "{wanted:?}: {text}"),
                }
                // Without a task that inspection found, no request gets the removal block.
                let unfound = system_retry_text(home, wanted, &client, None, false);
                assert!(
                    usable
                        || wanted == Wanted::On(RunAs::System)
                        || !unfound.contains("schtasks.exe"),
                    "{wanted:?} {client:?}: {unfound}"
                );
                if usable {
                    assert!(text.contains(&machine) || machine.is_empty(), "{text}");
                }
            }
        }
        let with_profile = system_retry_text(
            home,
            Wanted::On(RunAs::System),
            &current,
            Some(Path::new("/owner's profile")),
            false,
        );
        assert!(
            with_profile.ends_with("--user-home '/owner''s profile'"),
            "{with_profile}"
        );
        let refusal = not_ours_text(home, Wanted::On(RunAs::System), "cmd.exe", &current, None);
        assert!(refusal.contains("runs cmd.exe, not the machine client"));
        assert!(refusal.contains("schtasks.exe") && refusal.contains("Then run:"));
        let off = not_ours_text(home, Wanted::Off, "cmd.exe", &current, None);
        assert!(off.contains("schtasks.exe") && !off.contains("Then run:"));
    }

    #[test]
    fn no_text_runs_the_machine_client_when_its_protection_check_did_not_pass() {
        let home = Path::new("fixture-home");
        let machine = crate::machine::machine_path();
        let machine = machine.to_str().unwrap().to_owned();
        let not_ours = || {
            Some(SystemTask::NotOurs {
                action: "cmd.exe".into(),
            })
        };
        let stale = || {
            Some(SystemTask::Ours {
                profile: None,
                current: false,
            })
        };
        for client in [
            MachineClient::Unprotected { reason: "x".into() },
            MachineClient::Unknown { reason: "x".into() },
        ] {
            for task in [
                Some(SystemTask::User),
                stale(),
                Some(SystemTask::Missing),
                not_ours(),
            ] {
                let inspection =
                    system_inspection(JobStatus::Outdated, client.clone(), task.clone(), None);
                // The task fix never invokes Q. An outdated task or a user's task says to repair the
                // package first.
                if let Some(fix) = inspection.job_fix(home) {
                    for change in ["schedule on --system", "schedule off"] {
                        let q = crate::machine::machine_command(
                            home,
                            change,
                            Path::new(&machine),
                            None,
                        );
                        assert!(!fix.contains(&q), "{client:?} {task:?}: {fix}");
                    }
                }
            }
            let user = system_inspection(
                JobStatus::Outdated,
                client.clone(),
                Some(SystemTask::User),
                None,
            );
            assert_eq!(user.job_fix(home).as_deref(), Some(PACKAGE_FIRST));
            let outdated = system_inspection(JobStatus::Outdated, client.clone(), stale(), None);
            assert_eq!(outdated.job_fix(home).as_deref(), Some(PACKAGE_FIRST));
            // A task that is not ours still gets its removal block, and no line after it runs Q.
            let text = system_inspection(JobStatus::NotOurs, client.clone(), not_ours(), None)
                .job_fix(home)
                .unwrap();
            assert!(
                text.contains("schtasks.exe") && !text.contains("Then run:"),
                "{client:?}: {text}"
            );
            // The text for turning the job on.
            let on = on_text_for(home, &client, None);
            assert!(
                !on.contains("Then run:") && !on.contains("schedule on --system"),
                "{client:?}: {on}"
            );
        }
        // A missing machine client gets an install block and then the command that runs it.
        let on = on_text_for(home, &MachineClient::Missing, None);
        assert!(
            on.contains("msiexec.exe")
                && on.contains("Then run:")
                && on.contains("schedule on --system")
        );
        // A usable one gets the command alone, outdated or current.
        for client in [present("0.0.1"), present(env!("CARGO_PKG_VERSION"))] {
            let on = on_text_for(home, &client, None);
            assert!(
                on.contains("schedule on --system") && !on.contains("Then run:"),
                "{on}"
            );
        }
        // The refusal for a task that is not ours offers the retry only after a usable or installed
        // machine client.
        for client in [
            MachineClient::Unprotected { reason: "x".into() },
            MachineClient::Unknown { reason: "x".into() },
        ] {
            let text = not_ours_text(home, Wanted::On(RunAs::System), "cmd.exe", &client, None);
            assert!(!text.contains("Then run:"), "{client:?}: {text}");
        }
    }

    #[test]
    fn the_retry_after_a_foreign_task_keeps_the_profile_the_owner_asked_for() {
        let home = Path::new("fixture-home");
        let profile = Path::new("/owner's profile");
        let text = not_ours_text(
            home,
            Wanted::On(RunAs::System),
            "cmd.exe",
            &present(env!("CARGO_PKG_VERSION")),
            Some(profile),
        );
        let retry = text.rsplit("Then run:\n").next().unwrap();
        assert!(retry.contains("schedule on --system"), "{retry}");
        assert!(
            retry.ends_with("--user-home '/owner''s profile'"),
            "{retry}"
        );
        let without = not_ours_text(
            home,
            Wanted::On(RunAs::System),
            "cmd.exe",
            &present(env!("CARGO_PKG_VERSION")),
            None,
        );
        assert!(!without.contains("--user-home"), "{without}");
    }

    #[test]
    fn local_revoked_status_and_install_name_the_same_job_for_any_spelling_of_the_home() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("pact");
        std::fs::create_dir(&home).unwrap();
        // The same folder, spelled with a detour. A system temp folder is often a link, so the
        // canonical spelling differs from the given one too.
        let detour = dir.path().join("elsewhere").join("..").join("pact");
        let installed = Job::new(
            Path::new("open-pact-client.exe"),
            &schedule_home(&detour, true).unwrap(),
        )
        .unwrap()
        .id;
        assert_eq!(os_job_id(&detour).unwrap(), installed);
        assert_eq!(os_job_id(&home).unwrap(), installed);
        // The raw spelling is a different hash: the bug that this guards.
        assert_ne!(task_id(&detour).unwrap(), installed);
        let quoted = format!("'{installed}'");
        for spelling in [&home, &detour] {
            let text = system_stop_text_unprobed(spelling);
            assert!(text.contains(&quoted), "{spelling:?}: {text}");
            assert_eq!(text, system_stop_text_unprobed(&home));
        }
    }

    #[test]
    fn a_failed_task_query_never_offers_the_caller_and_keeps_the_package_check() {
        let home = Path::new("fixture-home");
        let user_install = r"C:\Users\example\scoop\apps\open-pact\current\open-pact-client.exe";
        for client in [
            present(env!("CARGO_PKG_VERSION")),
            MachineClient::Missing,
            MachineClient::Unprotected { reason: "x".into() },
            MachineClient::Unknown { reason: "x".into() },
        ] {
            for (os, system_install) in [
                (open_pact_core::Os::Windows, true),
                (open_pact_core::Os::Windows, false),
                (open_pact_core::Os::Macos, true),
                (open_pact_core::Os::Linux, true),
            ] {
                let error = anyhow::anyhow!("access is denied");
                let text = inspect_failure_text(home, os, &client, system_install, &error);
                assert!(
                    text.starts_with("Cannot inspect the scheduled job: access is denied"),
                    "{text}"
                );
                assert!(!text.contains(user_install), "{text}");
                assert!(
                    !text.contains(std::env::current_exe().unwrap().to_str().unwrap()),
                    "{text}"
                );
                // The state is unknown: no text says to stop, turn off or remove the job, and no
                // text offers a command of another platform.
                assert!(
                    !text.contains("schedule off") && !text.contains("schedule on"),
                    "{os:?}: {text}"
                );
                assert!(!text.contains("schtasks.exe"), "{os:?}: {text}");
                let step = |needle: &str| text.contains(needle);
                match os {
                    open_pact_core::Os::Macos => {
                        assert!(step("launchctl print gui/$(id -u)/org.open-pact.report."));
                        assert!(!step("powershell") && !step("systemctl"), "{text}");
                    }
                    open_pact_core::Os::Linux => {
                        assert!(step("systemctl --user status org.open-pact.report."));
                        assert!(!step("PowerShell") && !step("launchctl"), "{text}");
                    }
                    open_pact_core::Os::Windows if !system_install => {
                        // A user job or a removal reads the task without the MSI, whatever the
                        // package state is.
                        assert!(step("Get-ScheduledTask -TaskName"), "{text}");
                        assert!(
                            !step("schedule status") && !step("msiexec") && !step("machine client"),
                            "{client:?}: {text}"
                        );
                    }
                    open_pact_core::Os::Windows => {
                        assert!(!step("launchctl") && !step("systemctl"), "{text}");
                        // The machine client reads the job only after its protection check passed.
                        assert_eq!(
                            step("schedule status"),
                            !matches!(
                                client,
                                MachineClient::Unprotected { .. } | MachineClient::Unknown { .. }
                            ),
                            "{client:?}: {text}"
                        );
                    }
                }
            }
        }
        // The task query failed after the package check: the report keeps the package state and
        // marks the task unconfirmed, with the reason.
        let dir = tempfile::tempdir().unwrap();
        let state_home = Home(dir.path().to_path_buf());
        let inspection = system_job_from(
            &state_home,
            MachineClient::Missing,
            true,
            Path::new(MACHINE),
            None,
            StateReading {
                last_check: None,
                now: 0,
            },
            |_| bail!("access is denied"),
        )
        .unwrap();
        assert_eq!(inspection.machine_state(), Some(MachineState::Missing));
        assert_eq!(inspection.job, JobStatus::SystemUnconfirmed);
        assert!(inspection.machine_fix().unwrap().contains("msiexec.exe"));
        let fix = inspection.job_fix(&state_home.0).unwrap();
        assert!(
            fix.contains("could not be read (access is denied)"),
            "{fix}"
        );
        // A standard user never queries the task at all.
        let user = system_job_from(
            &state_home,
            MachineClient::Missing,
            false,
            Path::new(MACHINE),
            None,
            StateReading {
                last_check: None,
                now: 0,
            },
            |_| panic!("a standard user cannot read the task"),
        )
        .unwrap();
        assert_eq!(user.job, JobStatus::SystemUnconfirmed);
    }

    #[test]
    fn a_damaged_state_file_stops_the_wake_and_is_never_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        std::fs::write(home.file(STATE), b"{not json").unwrap();
        let error = note_client_version(&home, &home).unwrap_err();
        assert!(!format!("{error:#}").is_empty());
        assert_eq!(std::fs::read(home.file(STATE)).unwrap(), b"{not json");
        // A missing file starts empty, and the version is saved once.
        std::fs::remove_file(home.file(STATE)).unwrap();
        note_client_version(&home, &home).unwrap();
        let state: State = home.read_json(STATE).unwrap().unwrap();
        assert_eq!(
            state.client_version.as_deref(),
            Some(env!("CARGO_PKG_VERSION"))
        );
    }

    #[test]
    fn schedule_status_describes_the_choice_before_it_looks_at_the_task() {
        let line = system_choice_line(Path::new(MACHINE));
        assert!(line.contains("meant to run the machine client"), "{line}");
        assert!(
            !line.contains("The job runs") && !line.contains("is installed"),
            "{line}"
        );
    }

    #[test]
    fn a_system_task_that_is_not_ours_stops_every_change() {
        let home = Path::new("fixture-home");
        let not_ours = SystemTask::NotOurs {
            action: "cmd.exe".into(),
        };
        for wanted in [
            Wanted::On(RunAs::System),
            Wanted::On(RunAs::User),
            Wanted::Off,
        ] {
            assert!(refuse_not_ours(home, wanted, &not_ours, None).is_err());
        }
        for task in [
            SystemTask::Missing,
            SystemTask::User,
            SystemTask::Ours {
                profile: None,
                current: false,
            },
        ] {
            assert!(refuse_not_ours(home, Wanted::Off, &task, None).is_ok());
        }
    }

    #[test]
    fn the_windows_observation_asks_for_the_one_minute_repeat() {
        let job = Job::new(Path::new("client.exe"), Path::new("fixture-home")).unwrap();
        let script = windows_observation_script(&job);
        // The script reads the interval; Rust compares it with the one-minute wake.
        assert!(script.contains("repetition = "), "{script}");
        assert!(script.contains("[string]$trigger.Repetition.Interval"));
        assert_eq!(WAKE_ISO, "PT1M");
        assert!(!script.contains("PT5M"));
        // Every action is listed, so a task with two or none reads as not ours.
        assert!(script.contains("$task.Definition.Actions | ForEach-Object"));
        // One JSON object, never lines of text.
        assert!(script.contains("ConvertTo-Json -Compress"));
        assert!(!script.contains("action_path=") && !script.contains("Write-Output 'system'"));
    }

    #[test]
    fn the_user_task_of_windows_runs_the_job_program_when_it_sits_beside_the_client() {
        let beside = |path: &Path| path == Path::new(r"C:\Example App\open-pact-client-job.exe");
        let client = Path::new(r"C:\Example App\open-pact-client.exe");
        assert_eq!(
            windows_user_program(client, beside),
            PathBuf::from(r"C:\Example App\open-pact-client-job.exe")
        );
        assert_eq!(
            windows_user_program(Path::new(r"C:\Example App\OPEN-PACT-CLIENT.EXE"), beside),
            PathBuf::from(r"C:\Example App\open-pact-client-job.exe"),
            "a Windows file name ignores case"
        );
        assert_eq!(
            windows_user_program(client, |_| false),
            client,
            "an old install without the job program keeps the console client"
        );
        let other = Path::new(r"C:\Example App\renamed.exe");
        assert_eq!(windows_user_program(other, |_| true), other);
        assert_eq!(
            windows_user_program(Path::new("open-pact-client.exe"), |_| true),
            PathBuf::from("open-pact-client-job.exe"),
            "a bare file name has no folder"
        );
    }

    #[test]
    fn only_the_user_job_changes_its_program_and_the_arguments_stay() {
        let home = Path::new(r"C:\Example User\pact");
        let client = Path::new(r"C:\Example App\open-pact-client.exe");
        let console = Job::new(client, home).unwrap();
        let user = console.clone().with_windows_user_program(|_| true);
        assert_eq!(user.argv[0], r"C:\Example App\open-pact-client-job.exe");
        assert_eq!(user.argv[1..], console.argv[1..]);
        assert_eq!(
            windows_task_arguments(&user),
            windows_task_arguments(&console)
        );
        let command = user.schtasks_install(TaskRunAs::CurrentUser);
        let at = command.iter().position(|arg| arg == "/TR").unwrap();
        assert_eq!(
            command[at + 1],
            r#""C:\Example App\open-pact-client-job.exe" "--home" "C:\Example User\pact" "schedule" "run""#
        );
        // The SYSTEM job is built without this step: it keeps the machine client.
        let system = Job::new(Path::new(MACHINE_CLIENT_FIXTURE), home)
            .unwrap()
            .for_system(Path::new(r"C:\Users\example user"))
            .unwrap();
        assert_eq!(system.argv[0], MACHINE_CLIENT_FIXTURE);
        // On another OS the job keeps its program.
        let kept = Job::new(
            Path::new("/opt/o/open-pact-client.exe"),
            Path::new("/tmp/h"),
        )
        .unwrap()
        .for_user_os(open_pact_core::Os::Linux);
        assert_eq!(kept.argv[0], "/opt/o/open-pact-client.exe");
    }

    const MACHINE_CLIENT_FIXTURE: &str = r"C:\Program Files\open-pact-client\open-pact-client.exe";

    #[test]
    fn a_wake_after_the_update_moves_a_console_task_to_the_job_program_once() {
        use std::cell::{Cell, RefCell};
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with_schedule(dir.path(), Some(&vpn_table("127.0.0.1:1")));
        agree(&home);
        let client = Path::new(r"C:\Example App\open-pact-client.exe");
        let job_program = r"C:\Example App\open-pact-client-job.exe";
        let program_there = Cell::new(false);
        let applied = Applied {
            run_as: RunAs::User,
            executable: client.to_path_buf(),
            user_home: None,
        };
        save(&home, APPLIED, &applied).unwrap();
        // The task that the old client wrote runs the console client.
        let looks = Cell::new(0);
        let task_runs_console = |_: &Applied, wanted: &Job| {
            looks.set(looks.get() + 1);
            Ok(Observed {
                exists: true,
                matches: wanted.argv[0] == client.to_string_lossy(),
                windows_task: Some(task_state(&[])),
                ..Observed::default()
            })
        };
        let rewritten = RefCell::new(Vec::new());
        let wake = || {
            refresh_job_with(
                &home,
                client,
                open_pact_core::Os::Windows,
                |_| program_there.get(),
                task_runs_console,
                |job| {
                    rewritten.borrow_mut().push(job.argv[0].clone());
                    Ok(())
                },
            )
            .unwrap()
        };
        // The wake that comes while the job program is not in place: no look, no rewrite and no
        // record, and the console client is never the program to move a task to.
        assert!(!wake(), "nothing to move: the job program is not there");
        assert!(!wake());
        assert_eq!(looks.get(), 0);
        assert!(!home.file(JOB_REFRESH).exists(), "no record without a look");
        // The job program arrives: the task is looked at and moved.
        program_there.set(true);
        assert!(wake(), "the console task moves to the job program");
        assert_eq!(*rewritten.borrow(), [job_program]);
        let known: String = home.read_json(JOB_REFRESH).unwrap().unwrap();
        assert!(known.ends_with(job_program), "{known}");
        assert!(!wake(), "and only once");
        assert_eq!(rewritten.borrow().len(), 1);
        assert_eq!(looks.get(), 1);
    }

    /// One look and, when it decides to, one `/Change` of `retarget_user_job_with`, with the task
    /// `observed` and whether the job program is there. The arguments of the change come back.
    fn retarget_of(
        home: &Home,
        observed: Observed,
        program_there: bool,
    ) -> (Retarget, Vec<Vec<String>>) {
        let changed = std::cell::RefCell::new(Vec::new());
        let done = retarget_user_job_with(
            home,
            open_pact_core::Os::Windows,
            |_| program_there,
            |_| Ok(observed),
            |job| {
                changed.borrow_mut().push(job.schtasks_change());
                Ok(())
            },
        )
        .unwrap();
        (done, changed.into_inner())
    }

    #[test]
    fn the_app_start_moves_only_an_enabled_console_task_to_the_job_program() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().join("pact"));
        let console = r#""C:\Example App\open-pact-client.exe""#;
        let seen = |task: WindowsTaskState, system: bool| Observed {
            exists: true,
            system,
            windows_task: Some(task),
            ..Observed::default()
        };
        // An enabled user task that runs the console client: one `/Change /TR`, built from the home.
        let (done, changed) =
            retarget_of(&home, seen(task_state(&[(console, "old")]), false), true);
        assert_eq!(done, Retarget::Changed);
        let id = task_id(&home.0).unwrap();
        assert_eq!(changed.len(), 1);
        let args = &changed[0];
        assert_eq!(
            args[..4],
            ["/Change".to_owned(), "/TN".into(), id, "/TR".into()]
        );
        assert_eq!(
            args[4],
            format!(
                r#""C:\Example App\open-pact-client-job.exe" "--home" "{}" "schedule" "run""#,
                home.0.display()
            ),
            "the old arguments (`old`) are never read"
        );
        assert_eq!(args.len(), 5, "no create, enable or trigger argument");
        let untouched = |observed, program_there, expected| {
            let (done, changed) = retarget_of(&home, observed, program_there);
            assert_eq!(done, expected);
            assert!(changed.is_empty(), "{expected:?} changed {changed:?}");
        };
        // Disabled.
        let disabled = WindowsTaskState {
            enabled: false,
            ..task_state(&[(console, "old")])
        };
        untouched(seen(disabled, false), true, Retarget::Disabled);
        // SYSTEM's.
        untouched(
            seen(task_state(&[(console, "old")]), true),
            true,
            Retarget::SystemTask,
        );
        // Already the job program.
        let job = r#""C:\Example App\open-pact-client-job.exe""#;
        untouched(
            seen(task_state(&[(job, "old")]), false),
            true,
            Retarget::NotConsoleClient,
        );
        // The job program is not beside the client.
        untouched(
            seen(task_state(&[(console, "old")]), false),
            false,
            Retarget::NoJobProgram,
        );
        // No task: it is never created.
        untouched(Observed::default(), true, Retarget::NoTask);
        // Not Windows: no look at all.
        let looked = std::cell::Cell::new(false);
        let done = retarget_user_job_with(
            &home,
            open_pact_core::Os::Linux,
            |_| true,
            |_| {
                looked.set(true);
                Ok(Observed::default())
            },
            |_| Ok(()),
        )
        .unwrap();
        assert_eq!(done, Retarget::NotWindows);
        assert!(!looked.get());
        // The call touches no file of the home: the state and the consent stay as they are.
        assert!(!home.0.exists());
    }

    #[test]
    fn a_wake_that_leaves_a_wrong_trigger_writes_no_record_after_the_change() {
        let rewritten = std::cell::Cell::new(0);
        let wrong_trigger = WindowsTaskState {
            repetition: Some("PT5M".into()),
            ..task_state(&[])
        };
        let dir = tempfile::tempdir().unwrap();
        let home = windows_home(dir.path());
        let observed = Observed {
            exists: true,
            matches: false,
            windows_task: Some(wrong_trigger),
            ..Observed::default()
        };
        assert!(windows_wake(&home, observed, &rewritten).unwrap());
        assert_eq!(rewritten.get(), 1);
        assert!(
            !home.file(JOB_REFRESH).exists(),
            "the trigger was not fixed, so the next wake looks again"
        );
    }

    /// One wake of Windows with the task `observed` says it is in, a job program beside the client.
    fn windows_wake(
        home: &Home,
        observed: Observed,
        rewritten: &std::cell::Cell<u32>,
    ) -> Result<bool> {
        refresh_job_with(
            home,
            Path::new(r"C:\Example App\open-pact-client.exe"),
            open_pact_core::Os::Windows,
            |_| true,
            |_, _| Ok(observed),
            |_| {
                rewritten.set(rewritten.get() + 1);
                Ok(())
            },
        )
    }

    fn windows_home(dir: &Path) -> Home {
        let home = enrolled_home_with_schedule(dir, Some(&vpn_table("127.0.0.1:1")));
        agree(&home);
        save(
            &home,
            APPLIED,
            &Applied {
                run_as: RunAs::User,
                executable: PathBuf::from(r"C:\Example App\open-pact-client.exe"),
                user_home: None,
            },
        )
        .unwrap();
        home
    }

    #[test]
    fn a_wake_leaves_no_record_for_a_task_that_is_disabled_missing_or_system() {
        let rewritten = std::cell::Cell::new(0);
        let cases = [
            // Disabled: it stays off, and a record would hide the console action from the wake
            // that comes after an administrator turns it on.
            Observed {
                exists: true,
                matches: false,
                windows_task: Some(WindowsTaskState {
                    enabled: false,
                    ..task_state(&[])
                }),
                ..Observed::default()
            },
            Observed::default(),
            Observed {
                exists: true,
                system: true,
                windows_task: Some(task_state(&[])),
                ..Observed::default()
            },
        ];
        for observed in cases {
            let dir = tempfile::tempdir().unwrap();
            let home = windows_home(dir.path());
            assert!(!windows_wake(&home, observed, &rewritten).unwrap());
            assert!(!home.file(JOB_REFRESH).exists());
        }
        assert_eq!(rewritten.get(), 0);
    }

    #[test]
    fn a_wake_records_only_a_matching_action_or_a_rewrite_that_worked() {
        let rewritten = std::cell::Cell::new(0);
        let seen = |matches| Observed {
            exists: true,
            matches,
            windows_task: Some(task_state(&[])),
            ..Observed::default()
        };
        let dir = tempfile::tempdir().unwrap();
        let home = windows_home(dir.path());
        assert!(!windows_wake(&home, seen(true), &rewritten).unwrap());
        assert!(
            home.file(JOB_REFRESH).exists(),
            "a matching action is recorded"
        );
        assert_eq!(rewritten.get(), 0);

        let dir = tempfile::tempdir().unwrap();
        let home = windows_home(dir.path());
        let failed = refresh_job_with(
            &home,
            Path::new(r"C:\Example App\open-pact-client.exe"),
            open_pact_core::Os::Windows,
            |_| true,
            |_, _| Ok(seen(false)),
            |_| bail!("access denied"),
        );
        assert!(failed.is_err());
        assert!(
            !home.file(JOB_REFRESH).exists(),
            "a failed rewrite is no record"
        );
        assert!(windows_wake(&home, seen(false), &rewritten).unwrap());
        assert!(home.file(JOB_REFRESH).exists());
        assert_eq!(rewritten.get(), 1);
    }

    #[test]
    fn a_wake_changes_only_the_action_of_the_task() {
        let job = Job::new(
            Path::new(r"C:\Example App\open-pact-client-job.exe"),
            Path::new(r"C:\Example User\pact"),
        )
        .unwrap();
        let args = job.schtasks_change();
        assert_eq!(args[0], "/Change");
        assert_eq!(args[1..3], ["/TN".to_owned(), job.id.clone()]);
        assert_eq!(args[3], "/TR");
        assert_eq!(
            args[4],
            r#""C:\Example App\open-pact-client-job.exe" "--home" "C:\Example User\pact" "schedule" "run""#
        );
        assert_eq!(
            args.len(),
            5,
            "no trigger, user or enable argument: {args:?}"
        );
        let script = windows_register_user_script(&job, &args);
        assert!(script.contains("/Change") && !script.contains("/Create"));
        assert!(
            script.contains("IsSystemTask"),
            "a SYSTEM task is never changed"
        );
    }

    #[test]
    fn the_observed_job_names_the_program_the_task_should_run() {
        let home = Path::new(r"C:\Example User\pact");
        let home = Home(home.to_path_buf());
        let client = Path::new(r"C:\Example App\open-pact-client.exe");
        let user = Applied {
            run_as: RunAs::User,
            executable: client.to_path_buf(),
            user_home: None,
        };
        let system = Applied {
            run_as: RunAs::System,
            executable: Path::new(MACHINE_CLIENT_FIXTURE).to_path_buf(),
            user_home: Some(PathBuf::from(r"C:\Users\example user")),
        };
        let observed = |desired: Option<&Applied>, os, there: bool| {
            observed_job(&home, desired, client, os, |_| there)
                .unwrap()
                .argv[0]
                .clone()
        };
        let windows = open_pact_core::Os::Windows;
        assert_eq!(
            observed(Some(&user), windows, true),
            r"C:\Example App\open-pact-client-job.exe"
        );
        assert_eq!(
            observed(None, windows, true),
            r"C:\Example App\open-pact-client-job.exe"
        );
        assert_eq!(
            observed(Some(&user), windows, false),
            client.to_string_lossy()
        );
        assert_eq!(
            observed(Some(&system), windows, true),
            MACHINE_CLIENT_FIXTURE
        );
        assert_eq!(
            observed(Some(&user), open_pact_core::Os::Linux, true),
            client.to_string_lossy()
        );
    }

    #[test]
    fn a_scoop_client_with_its_release_name_has_the_job_program_beside_it() {
        let scoop = Path::new(
            r"C:\Users\example\scoop\apps\open-pact\current\open-pact-client-x86_64-pc-windows-msvc.exe",
        );
        let beside = |path: &Path| {
            path == Path::new(
                r"C:\Users\example\scoop\apps\open-pact\current\open-pact-client-job.exe",
            )
        };
        assert_eq!(
            windows_user_program(scoop, beside),
            PathBuf::from(
                r"C:\Users\example\scoop\apps\open-pact\current\open-pact-client-job.exe"
            )
        );
    }

    #[test]
    fn a_task_that_schtasks_just_created_matches_its_own_definition() {
        // What Task Scheduler returns for `schtasks /Create /TR` with the quoted command that
        // `schtasks_install` sends: the program keeps its quotes.
        let job = Job::new(
            Path::new("C:\\work\\open-pact-client.exe"),
            Path::new("C:\\Users\\a b\\pact"),
        )
        .unwrap();
        let expected = job
            .argv
            .iter()
            .skip(1)
            .map(|arg| windows_arg(arg))
            .collect::<Vec<_>>()
            .join(" ");
        let action = |path: &str, args: &str| ObservedAction {
            path: path.into(),
            args: args.into(),
        };
        let exe = "C:\\work\\open-pact-client.exe";
        assert!(observed_action_matches(
            &action(&format!("\"{exe}\""), &expected),
            exe,
            &expected
        ));
        assert!(observed_action_matches(
            &action(exe, &expected),
            exe,
            &expected
        ));
        assert!(observed_action_matches(
            &action("\"c:\\WORK\\open-pact-client.exe\"", &expected),
            exe,
            &expected
        ));
        // The home path in the arguments ignores case, as a Windows path does.
        assert!(observed_action_matches(
            &action(exe, &expected.replace("Users\\a b", "USERS\\A B")),
            exe,
            &expected
        ));
        assert!(!observed_action_matches(
            &action(&format!("\"{exe}\""), &expected),
            "C:\\other\\client.exe",
            &expected
        ));
        assert!(!observed_action_matches(
            &action(exe, "\"--home\" \"x\""),
            exe,
            &expected
        ));
    }

    #[test]
    fn the_words_of_a_task_compare_exactly_and_only_its_paths_ignore_case() {
        let expected = r#"--home "C:\Users\a\pact" schedule run --system --user-home "C:\Users\a""#;
        assert!(arguments_match(expected, expected));
        assert!(arguments_match(
            &expected.replace("Users\\a\\pact", "USERS\\A\\PACT"),
            expected
        ));
        // Clap refuses `schedule RUN`, so such a task is not current.
        assert!(!arguments_match(&expected.replace("run", "RUN"), expected));
        assert!(!arguments_match(
            &expected.replace("schedule", "Schedule"),
            expected
        ));
        assert!(!arguments_match(
            &expected.replace("--system", "--SYSTEM"),
            expected
        ));
        assert!(!arguments_match(&format!("{expected} --extra"), expected));
        assert!(!arguments_match("", expected));
    }

    #[test]
    fn limited_report_history_is_removed_and_counts_as_leftover() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        std::fs::write(home.file("reports.jsonl"), b"history\n").unwrap();
        std::fs::write(home.file("reports.jsonl.tmp"), b"partial\n").unwrap();

        assert!(home_schedule_has_leftovers(&home));
        remove_home_schedule_files(&home).unwrap();

        assert!(!home.file("reports.jsonl").exists());
        assert!(!home.file("reports.jsonl.tmp").exists());
    }

    #[cfg(windows)]
    #[test]
    fn a_system_removal_does_not_delete_through_a_junction_at_the_home() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let root = PathBuf::from(root.to_str().unwrap().trim_start_matches(r"\\?\"));
        let outside = root.join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join(JOB_LOG), b"fictional log\n").unwrap();
        let home = root.join("home");
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&home)
            .arg(&outside)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J failed");

        let error = remove_protected_home_schedule_files(&Home(home)).unwrap_err();
        assert!(
            format!("{error:#}").contains("refuse the client home"),
            "{error:#}"
        );
        assert!(
            outside.join(JOB_LOG).exists(),
            "a file outside the home was deleted"
        );
    }

    #[test]
    fn system_state_removal_deletes_report_history() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("system-state");
        std::fs::create_dir(&state).unwrap();
        std::fs::write(state.join("reports.jsonl"), b"history\n").unwrap();
        std::fs::write(state.join("reports.jsonl.tmp"), b"partial\n").unwrap();

        remove_system_state_directory(&state).unwrap();

        assert!(!state.exists());
    }

    #[test]
    fn missing_home_keeps_the_install_task_identifier() {
        let dir = tempfile::tempdir().unwrap();
        let home_path = dir.path().join("fictional-home");
        std::fs::create_dir(&home_path).unwrap();
        let install_home = schedule_home(&home_path, false).unwrap();
        let install_job = Job::new(Path::new("client"), &install_home).unwrap();
        std::fs::remove_dir(&home_path).unwrap();
        let uninstall_home = schedule_home(&home_path, true).unwrap();
        let uninstall_job = Job::new(Path::new("client"), &uninstall_home).unwrap();
        assert_eq!(install_home, uninstall_home);
        assert_eq!(install_job.id, uninstall_job.id);
        assert!(!home_path.exists());
    }

    fn jobs_before_and_after_home_removal() -> (Job, Job) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fictional-home");
        std::fs::create_dir(&path).unwrap();
        let install = Job::new(Path::new("client"), &schedule_home(&path, false).unwrap()).unwrap();
        std::fs::remove_dir(&path).unwrap();
        let uninstall =
            Job::new(Path::new("client"), &schedule_home(&path, true).unwrap()).unwrap();
        assert!(!path.exists());
        assert_eq!(install.id, uninstall.id);
        (install, uninstall)
    }

    #[test]
    fn launchd_label_uses_the_install_task_identifier() {
        let (install, uninstall) = jobs_before_and_after_home_removal();
        assert!(
            uninstall
                .plist()
                .contains(&format!("<string>{}</string>", install.id))
        );
    }

    #[test]
    fn systemd_names_use_the_install_task_identifier() {
        let (install, uninstall) = jobs_before_and_after_home_removal();
        assert!(
            uninstall
                .timer()
                .contains(&format!("Unit={}.service", install.id))
        );
    }

    #[test]
    fn schtasks_name_uses_the_install_task_identifier() {
        let (install, uninstall) = jobs_before_and_after_home_removal();
        assert_eq!(
            uninstall.schtasks_install(TaskRunAs::CurrentUser)[2],
            install.id
        );
    }

    #[test]
    fn windows_home_keeps_literal_percent_out_of_task_actions() {
        let error = validate_windows_home(Path::new(r"C:\Example%USERNAME%\pact")).unwrap_err();
        assert!(error.to_string().contains("choose a home path without %"));
        validate_windows_home(Path::new(r"C:\Example user\pact")).unwrap();
        // `$(Arg0)` in the task action takes the arguments that a caller of `Run` passes.
        for home in [r"C:\Example\h$(Arg0)", r"C:\Users\a$(\pact"] {
            let error = validate_windows_home(Path::new(home)).unwrap_err();
            assert!(error.to_string().contains("without % or $"), "{home}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn localized_schtasks_failure_requires_elevation() {
        let output = std::process::Command::new("sh")
            .args(["-c", "echo 'CHYBA: Přístup byl odepřen.' >&2; exit 1"])
            .output()
            .unwrap();
        let error = command_result("schtasks.exe", output).unwrap_err();
        assert!(error.to_string().contains("run from an elevated prompt"));
    }

    #[cfg(windows)]
    #[test]
    fn uninstall_distinguishes_denied_missing_and_existing_tasks() {
        let job = Job::new(Path::new("client.exe"), Path::new("fixture-home")).unwrap();
        let action = windows_uninstall_script(&job, false, Path::new(MACHINE));
        let setup = r#"
$script:deleted = $false
$script:failure = 5
$script:userId = 'EXAMPLE\user'
$script:program = Join-Path $env:TEMP 'open-pact-fictional-program-files'
function ProgramFilesPath { return $script:program }
function AssertProtected($path) {}
function RemovePendingDeletes($path, $strict = $false) {}
function NewFakeTask($id, $userId) {
    if ($null -eq $script:taskEnabled) { $script:taskEnabled = $true }
    $task = [pscustomobject]@{ Name = $id; State = 3; Definition = [pscustomobject]@{ Principal = [pscustomobject]@{ UserId = $userId } } }
    $task | Add-Member ScriptProperty Enabled { $script:taskEnabled } { param($value) $script:taskEnabled = [bool]$value }
    $task | Add-Member ScriptMethod Stop { param($flags) }
    $task | Add-Member ScriptMethod GetInstances { param($flags) return ,@() }
    return $task
}
function New-Object {
    param([string]$ComObject)
    if ($ComObject -ne 'Schedule.Service') { throw 'unexpected COM creation' }
    $folder = [pscustomobject]@{}
    $folder | Add-Member ScriptMethod GetTask {
        param($id)
        if ($script:deleted) { throw [Runtime.InteropServices.COMException]::new('missing', -2147024894) }
        if ($script:failure -ne 0) { throw [Runtime.InteropServices.COMException]::new('Přístup byl odepřen', (0x80070000L + $script:failure - 0x100000000L)) }
        return NewFakeTask $id $script:userId
    }
    $folder | Add-Member ScriptMethod DeleteTask { param($id,$flags); $script:deleted = $true }
    $folder | Add-Member ScriptMethod GetTasks { param($flags); return ,([pscustomobject]@{ Name = 'org.open-pact.report.other'; Definition = [pscustomobject]@{ Principal = [pscustomobject]@{ UserId = 'EXAMPLE\\user' } } }) }
    $service = [pscustomobject]@{ Folder = $folder }
    $service | Add-Member ScriptMethod Connect {}
    $service | Add-Member ScriptMethod GetFolder { param($path); return $this.Folder }
    return $service
}

"#;
        let checks = r#"$script:failure = 0
$script:userId = 'SYSTEM'
$caught = $false
try { & $action | Out-Null } catch { $caught = $_.Exception.Message -like '*schedule*' }
if (-not $caught -or $script:deleted) { throw 'limited uninstall did not refuse SYSTEM task' }
$script:userId = 'EXAMPLE\user'
foreach ($code in @(5,2,0)) {
    $script:failure = $code
    $script:deleted = $false
    $caught = $false
    try { & $action | Out-Null } catch { $caught = $true; Write-Output $_.Exception.Message }
    if ($code -eq 5 -and (-not $caught -or $script:deleted)) { throw 'denied query returned success or deleted' }
    if ($code -eq 2 -and ($caught -or $script:deleted)) { throw 'missing task did not converge' }
    if ($code -eq 0 -and ($caught -or -not $script:deleted)) { throw 'existing task not deleted' }
    Write-Output "query_code=$code deleted=$script:deleted caught=$caught"
}
"#;
        let script = format!("{setup}\n$action = {{\n{action}\n}}\n{checks}");
        let output = windows_powershell(&script).unwrap();
        assert!(output.contains("query_code=5 deleted=False caught=True"));
        assert!(output.contains("query_code=2 deleted=False caught=False"));
        assert!(output.contains("query_code=0 deleted=True caught=False"));
    }

    #[cfg(windows)]
    #[test]
    fn current_user_uninstall_ignores_an_admin_only_program_directory() {
        let job = Job::new(Path::new("client.exe"), Path::new("fixture-home")).unwrap();
        let action = windows_uninstall_script(&job, false, Path::new(MACHINE));
        let setup = r#"
$script:deleted = $false
$script:program = Join-Path $env:TEMP ('open-pact-fictional-program-' + [Guid]::NewGuid().ToString('N'))
$install = Join-Path $script:program 'open-pact'
$acl = [Security.AccessControl.DirectorySecurity]::new()
$acl.SetAccessRuleProtection($true,$false)
$acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
    $identity = [Security.Principal.SecurityIdentifier]::new($sid)
    $rule = [Security.AccessControl.FileSystemAccessRule]::new($identity,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
    [void]$acl.AddAccessRule($rule)
}
[IO.Directory]::CreateDirectory($install,$acl) | Out-Null
function ProgramFilesPath { return $script:program }
function AssertProtected($path) { throw 'current-user uninstall checked an admin-only path' }
function NewFakeTask($id, $userId) {
    if ($null -eq $script:taskEnabled) { $script:taskEnabled = $true }
    $task = [pscustomobject]@{ Name = $id; State = 3; Definition = [pscustomobject]@{ Principal = [pscustomobject]@{ UserId = $userId } } }
    $task | Add-Member ScriptProperty Enabled { $script:taskEnabled } { param($value) $script:taskEnabled = [bool]$value }
    $task | Add-Member ScriptMethod Stop { param($flags) }
    $task | Add-Member ScriptMethod GetInstances { param($flags) return ,@() }
    return $task
}
function New-Object {
    param([string]$ComObject)
    if ($ComObject -ne 'Schedule.Service') { throw 'unexpected COM creation' }
    $folder = [pscustomobject]@{}
    $folder | Add-Member ScriptMethod GetTask { param($id); if ($script:deleted) { throw [Runtime.InteropServices.COMException]::new('missing', -2147024894) }; return NewFakeTask $id 'EXAMPLE\\user' }
    $folder | Add-Member ScriptMethod DeleteTask { param($id,$flags); $script:deleted = $true }
    $folder | Add-Member ScriptMethod GetTasks { param($flags); return ,@() }
    $service = [pscustomobject]@{ Folder = $folder }
    $service | Add-Member ScriptMethod Connect {}
    $service | Add-Member ScriptMethod GetFolder { param($path); return $this.Folder }
    return $service
}
"#;
        // The fixture folder is admin-only, so the test removes it in the same elevated run.
        let checks = r#"try { & $action | Out-Null } finally { Remove-Item -LiteralPath $script:program -Recurse -Force -ErrorAction SilentlyContinue }
if (-not $script:deleted) { throw 'current-user task was not removed' }
Write-Output 'limited_uninstall_removed_task_without_protected_access'
"#;
        let script = format!("{setup}\n$action = {{\n{action}\n}}\n{checks}");
        assert_eq!(
            windows_powershell(&script).unwrap(),
            "limited_uninstall_removed_task_without_protected_access"
        );
    }

    #[test]
    fn the_state_path_query_changes_nothing() {
        // `schedule status` reads the state path of the SYSTEM job. Its script has no write.
        let script = windows_protected_state_path_script("fixture-hash", "'machine.exe'");
        for write in [
            "CreateDirectory",
            "ProtectedDirectory",
            "ResetSystemStateDirectory",
            "SetAccessControl",
            "SetOwner",
            "New-Item",
            "Set-Acl",
        ] {
            assert!(
                !script.contains(write),
                "the read-only script contains {write}"
            );
        }
        assert!(script.contains("Write-Output"));
    }

    #[test]
    fn no_script_gives_standard_users_a_right_on_a_protected_folder() {
        let install = windows_protected_paths_script("fixture-hash", "'machine.exe'", None);
        // The machine client's folder inherits Program Files. Nothing here adds a rule for it.
        for script in [
            install.as_str(),
            ASSERT_PROTECTED,
            PROTECTED_DIRECTORY,
            windows_existing_system_state_script("fixture-hash").as_str(),
        ] {
            assert!(!script.contains("S-1-5-32-545"));
            assert!(!script.contains("AllowUsersRead"));
            assert!(!script.contains("Copy-Item"));
        }
        // The install checks Program Files, the folder and the file before the state folders.
        let program = install
            .find("AssertProtected (Split-Path -Parent $folder)")
            .unwrap();
        let file = install.find("AssertProtected $machine").unwrap();
        assert!(program < file && file < install.find("ProtectedDirectory $data").unwrap());
        assert!(install.contains("$machine = 'machine.exe'"));
    }

    const FICTIONAL_SID: &str = "S-1-5-21-1111111111-2222222222-3333333333-1001";

    #[test]
    fn the_state_folder_script_gives_read_to_the_one_account_and_no_write_to_anyone() {
        let script =
            windows_protected_paths_script("fixture-hash", "'machine.exe'", Some(FICTIONAL_SID));
        assert!(
            script.contains(&format!(
                "ResetSystemStateDirectory $data '{FICTIONAL_SID}'"
            )),
            "{script}"
        );
        // The rule is read and execute, inherited by the files, for the SID that the script is given.
        assert!(PROTECTED_DIRECTORY.contains(
            "FileSystemAccessRule($identity,'ReadAndExecute','ContainerInherit,ObjectInherit','None','Allow')"
        ));
        assert!(PROTECTED_DIRECTORY.contains("SecurityIdentifier($reader)"));
        // No group of users, and no right beyond reading.
        for forbidden in [
            "S-1-5-32-545",
            "S-1-1-0",
            "S-1-5-11",
            "BUILTIN\\Users",
            "Modify",
            "'Write",
        ] {
            assert!(!script.contains(forbidden), "{forbidden}");
        }
        // Without an account the script grants nothing, and a text that is no SID is no account.
        let without = windows_protected_paths_script("fixture-hash", "'machine.exe'", None);
        assert!(
            without.contains("ResetSystemStateDirectory $data $null"),
            "{without}"
        );
        let bad = windows_protected_paths_script(
            "fixture-hash",
            "'machine.exe'",
            Some("S-1-5-21-1'; calc; '"),
        );
        assert!(
            bad.contains("ResetSystemStateDirectory $data $null"),
            "{bad}"
        );
        // The rule is no write right, so the check of the folder still accepts it: it flags only
        // the write bits.
        const READ_AND_EXECUTE: u32 = 0x0012_00A9;
        const WRITE_BITS: u32 = 0x000D_0156;
        assert_eq!(READ_AND_EXECUTE & WRITE_BITS, 0);
        assert!(ASSERT_PROTECTED.contains("0xD0156"));
    }

    #[test]
    fn the_task_security_lets_the_account_start_the_task_and_nothing_else() {
        let job = Job::new(Path::new("client.exe"), Path::new("fixture-home")).unwrap();
        assert_eq!(
            system_task_sddl(FICTIONAL_SID),
            format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;{FICTIONAL_SID})")
        );
        let script = windows_task_security_script(&job, FICTIONAL_SID).unwrap();
        assert!(
            script.contains(&format!(
                "$task.SetSecurityDescriptor('D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;{FICTIONAL_SID})', 0)"
            )),
            "{script}"
        );
        // It stops at a task that is not a SYSTEM task, and at a missing one.
        assert!(script.contains("-not (IsSystemTask $task)"));
        assert!(script.contains("$null -eq $task"));
        // The descriptor is set on the task, never on its folder, and it grants no group.
        assert!(
            !script.contains("S-1-5-32-545")
                && !script.contains(";;;WD)")
                && !script.contains(";;;AU)")
        );
        assert!(windows_task_security_script(&job, "S-1-5-21-1'; calc; '").is_err());
        assert!(windows_task_security_script(&job, "S-1-5-18").is_err());
        // The owner's SID is the account of the job, and a SID that is no account is dropped.
        assert_eq!(
            job.clone()
                .with_reader(Some(FICTIONAL_SID.into()))
                .reader_sid
                .as_deref(),
            Some(FICTIONAL_SID)
        );
        assert_eq!(job.with_reader(Some("S-1-1-0".into())).reader_sid, None);
    }

    #[test]
    fn a_standard_user_sees_that_the_system_job_works_when_its_state_is_readable_and_fresh() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        let now = 1_800_000_000;
        let inspect = |last: Option<i64>| {
            system_job_from(
                &home,
                MachineClient::Missing,
                false,
                Path::new(MACHINE),
                None,
                StateReading {
                    last_check: last,
                    now,
                },
                |_| panic!("a standard user cannot read the task"),
            )
            .unwrap()
        };
        let fresh = inspect(Some(now - 60));
        assert_eq!(fresh.job, JobStatus::SystemWorks);
        assert_eq!(fresh.last_check(), Some(now - 60));
        // Unreadable, old and future state show nothing: the job stays unconfirmed.
        assert_eq!(inspect(None).job, JobStatus::SystemUnconfirmed);
        assert_eq!(
            inspect(Some(now - SYSTEM_STATE_FRESH_SECS - 1)).job,
            JobStatus::SystemUnconfirmed
        );
        assert_eq!(inspect(Some(now + 3_600)).job, JobStatus::SystemUnconfirmed);
        // An elevated process still reads the task, whatever the state says.
        let elevated = system_job_from(
            &home,
            MachineClient::Missing,
            true,
            Path::new(MACHINE),
            None,
            StateReading {
                last_check: Some(now),
                now,
            },
            |_| bail!("access is denied"),
        )
        .unwrap();
        assert_eq!(elevated.job, JobStatus::SystemUnconfirmed);
    }

    #[test]
    fn an_enabled_task_of_ours_with_another_wake_still_measures_while_it_checks() {
        let (_dir, home, _state, profile, _listed) = system_wake_home();
        let args = machine_args(&home.0, &profile);
        let now = 1_800_000_000;
        let inspect = |enabled: bool, last: Option<i64>| {
            let mut task = task_state(&[(MACHINE, &args)]);
            task.repetition = Some("PT5M".into());
            task.enabled = enabled;
            system_job_from(
                &home,
                MachineClient::Missing,
                true,
                Path::new(MACHINE),
                Some(&profile),
                StateReading {
                    last_check: last,
                    now,
                },
                |_| Ok(observed_task("system", &task)),
            )
            .unwrap()
            .job
        };
        // The task runs the machine client, so the job measures: the app asks it and sends nothing.
        assert_eq!(inspect(true, Some(now - 60)), JobStatus::SystemWorks);
        // A task that is off, or that has not checked lately, measures nothing.
        assert_eq!(inspect(false, Some(now - 60)), JobStatus::Outdated);
        // A task whose trigger is off, or whose arguments name another home, measures nothing
        // either, although its old time is fresh.
        for (name, change) in [
            (
                "trigger off",
                Box::new(|task: &mut WindowsTaskState| task.trigger_enabled = false)
                    as Box<dyn Fn(&mut WindowsTaskState)>,
            ),
            (
                "other arguments",
                Box::new(|task| task.actions[0].args.push_str(" --other")),
            ),
        ] {
            let mut task = task_state(&[(MACHINE, &args)]);
            task.repetition = Some("PT5M".into());
            change(&mut task);
            let job = system_job_from(
                &home,
                MachineClient::Missing,
                true,
                Path::new(MACHINE),
                Some(&profile),
                StateReading {
                    last_check: Some(now - 60),
                    now,
                },
                |_| Ok(observed_task("system", &task)),
            )
            .unwrap()
            .job;
            assert_eq!(job, JobStatus::Outdated, "{name}");
        }
        assert_eq!(inspect(true, None), JobStatus::Outdated);
        assert_eq!(
            inspect(true, Some(now - SYSTEM_STATE_FRESH_SECS - 1)),
            JobStatus::Outdated
        );
    }

    #[test]
    fn a_system_wake_checks_the_task_security_of_a_current_and_of_a_rewritten_task() {
        for (name, outdated) in [("current", false), ("outdated", true)] {
            let (_dir, home, state, profile, _listed) = system_wake_home();
            let args = machine_args(&home.0, &profile);
            let mut task = task_state(&[(MACHINE, &args)]);
            if outdated {
                task.repetition = Some("PT5M".into());
            }
            let secure_calls = std::cell::Cell::new(0);
            let rewrite_calls = std::cell::Cell::new(0);
            let result = refresh_system_job_with(
                &home,
                &state,
                Path::new(MACHINE),
                &profile,
                || {
                    secure_calls.set(secure_calls.get() + 1);
                    Ok(())
                },
                |_| Ok(observed_task("system", &task)),
                |_, _| {
                    rewrite_calls.set(rewrite_calls.get() + 1);
                    Ok(())
                },
            );
            assert_eq!(result.unwrap(), outdated, "{name}");
            assert_eq!(secure_calls.get(), 1, "{name}: security");
            assert_eq!(
                rewrite_calls.get(),
                usize::from(outdated),
                "{name}: rewrite"
            );
        }
        // A task that is not ours, a user task and a missing one keep the descriptor they have.
        for name in ["another program", "a user task", "missing"] {
            let (_dir, home, state, profile, _listed) = system_wake_home();
            let args = machine_args(&home.0, &profile);
            let observed = match name {
                "another program" => observed_task(
                    "system",
                    &task_state(&[(r"C:\other\open-pact-client.exe", &args)]),
                ),
                "a user task" => observed_task("user", &task_state(&[(MACHINE, &args)])),
                _ => Observed::default(),
            };
            refresh_system_job_with(
                &home,
                &state,
                Path::new(MACHINE),
                &profile,
                || unreachable!("{name}: no descriptor is set"),
                |_| Ok(observed),
                |_, _| unreachable!(),
            )
            .unwrap();
        }
    }

    #[test]
    fn a_home_with_a_scheduler_expansion_is_refused_before_the_task_security_is_written() {
        for bad in [r"C:\Example%USERNAME%\pact", r"C:\Example$(Arg0)\pact"] {
            let bad = Path::new(bad);
            let ok = Home(PathBuf::from(r"C:\Example user\pact"));
            // The profile of an old task, and the state folder: both are checked before any script.
            assert!(apply_task_security(&ok, Path::new(MACHINE), bad).is_err());
            assert!(
                apply_task_security(&Home(bad.to_path_buf()), Path::new(MACHINE), &ok.0).is_err()
            );
            assert!(
                Job::new(Path::new(MACHINE), &ok.0)
                    .unwrap()
                    .for_system(bad)
                    .is_err()
            );
        }
    }

    #[test]
    fn the_task_security_script_writes_only_when_the_descriptor_differs() {
        let job = Job::new(Path::new("client.exe"), Path::new("fixture-home")).unwrap();
        let script = windows_task_security_script(&job, FICTIONAL_SID).unwrap();
        let read = script.find("$task.GetSecurityDescriptor(4)").unwrap();
        let compare = script.find("GetSddlForm('Access') -ne").unwrap();
        let write = script.find("$task.SetSecurityDescriptor(").unwrap();
        assert!(read < compare && compare < write, "{script}");
    }

    #[test]
    fn arguments_that_differ_inside_a_quoted_word_do_not_match() {
        assert!(!arguments_match(
            r#"schedule run --home "fictional  folder""#,
            r#"schedule run --home "fictional folder""#
        ));
        assert!(arguments_match(
            r#"schedule run --home "fictional folder""#,
            r#"schedule run --home "fictional folder""#
        ));
    }

    #[test]
    fn the_task_security_script_writes_only_to_the_task_that_it_reads_as_ours() {
        let job = Job::new(Path::new("client.exe"), Path::new("fixture-home")).unwrap();
        let script = windows_task_security_script(&job, FICTIONAL_SID).unwrap();
        let query = script.find("$task = $folder.GetTask(").unwrap();
        let ours = script.find("-not (IsOurs $task 'client.exe')").unwrap();
        let arguments = script
            .find(&format!(
                "[string]::Equals((([string]@($task.Definition.Actions)[0].Arguments).Trim()), (([string]{}).Trim()), [System.StringComparison]::OrdinalIgnoreCase)",
                powershell_literal(&windows_task_arguments(&job))
            ))
            .unwrap();
        let write = script.find("$task.SetSecurityDescriptor(").unwrap();
        // The arguments compare as they are: spaces inside a quoted argument tell two paths apart.
        assert!(!script.contains("Squash"), "{script}");
        // No culture comparison of the paths or the arguments is left before the write.
        assert!(
            !script.contains(" -ine ") && !script.contains(" -ieq "),
            "{script}"
        );
        // The task that this script reads is the one it writes: it is ours, with our arguments.
        assert!(
            query < ours && ours < arguments && arguments < write,
            "{script}"
        );
    }

    #[test]
    fn the_last_check_is_read_from_the_state_of_the_job() {
        #[derive(Deserialize)]
        struct Seen {
            last_check: Option<i64>,
        }
        let state = State {
            last_check: Some(1_800_000_000),
            ..State::default()
        };
        let json = serde_json::to_string(&state).unwrap();
        assert_eq!(
            serde_json::from_str::<Seen>(&json).unwrap().last_check,
            Some(1_800_000_000)
        );
        // The state file of a job that never checked has none.
        let json = serde_json::to_string(&State::default()).unwrap();
        assert_eq!(
            serde_json::from_str::<Seen>(&json).unwrap().last_check,
            None
        );
    }

    #[test]
    fn a_request_for_a_check_is_fresh_for_ten_minutes_and_never_from_the_future() {
        let now = 1_800_000_000;
        let at = |time: i64| time.to_string().into_bytes();
        assert!(check_request_is_fresh(&at(now), now));
        assert!(check_request_is_fresh(
            &at(now - CHECK_REQUEST_MAX_AGE_SECS),
            now
        ));
        assert!(!check_request_is_fresh(
            &at(now - CHECK_REQUEST_MAX_AGE_SECS - 1),
            now
        ));
        assert!(!check_request_is_fresh(&at(now + CLOCK_SKEW_SECS + 1), now));
        for junk in [&b""[..], b"soon", b"-", b"\xff\xfe"] {
            assert!(!check_request_is_fresh(junk, now));
        }
    }

    #[test]
    fn the_request_for_a_system_run_writes_the_request_and_starts_the_task_without_a_check() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        let now = 1_800_000_000;
        // Another system has no SYSTEM job: nothing starts and nothing is written.
        let refused = request_system_run_with(&home, open_pact_core::Os::Macos, now, |_, _| {
            panic!("no task starts on another system")
        });
        assert!(refused.is_err());
        assert!(!home.file(CHECK_REQUEST).exists());
        let mut started = Vec::new();
        request_system_run_with(&home, open_pact_core::Os::Windows, now, |program, args| {
            started.push((program.to_path_buf(), args.to_vec()));
            Ok(())
        })
        .unwrap();
        let [(program, args)] = started.as_slice() else {
            panic!("the task starts once: {started:?}");
        };
        assert!(
            program
                .to_string_lossy()
                .to_ascii_lowercase()
                .ends_with("schtasks.exe")
        );
        let id = task_id(&schedule_home(&home.0, true).unwrap()).unwrap();
        assert_eq!(args, &["/Run".to_owned(), "/TN".to_owned(), id]);
        // The job finds the request, and clears it once it has read it.
        assert!(check_requested(&home, now + 30));
        assert!(!check_requested(
            &home,
            now + CHECK_REQUEST_MAX_AGE_SECS + 1
        ));
        clear_check_request(&home);
        assert!(!home.file(CHECK_REQUEST).exists());
        assert!(!check_requested(&home, now + 30));
        // A task that does not start is an error, and the request stays for the next wake.
        let failed = request_system_run_with(&home, open_pact_core::Os::Windows, now, |_, _| {
            bail!("access is denied")
        });
        assert!(failed.is_err());
    }

    #[test]
    fn the_task_starts_only_after_the_second_of_the_request_has_ended() {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        wait_past_second(now);
        assert!(time::OffsetDateTime::now_utc().unix_timestamp() > now);
        // A second that is over already costs nothing.
        wait_past_second(now - 5);
    }

    #[test]
    fn a_request_file_that_is_longer_than_a_time_counts_for_nothing_and_is_read_in_part() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        let now = 1_800_000_000;
        home.write(CHECK_REQUEST, now.to_string().as_bytes())
            .unwrap();
        assert!(check_requested(&home, now));
        // A fresh time, then padding: no request, and no more than the limit is read to know it.
        let mut padded = now.to_string().into_bytes();
        padded.resize(1_000_000, b' ');
        home.write(CHECK_REQUEST, &padded).unwrap();
        assert!(!check_requested(&home, now));
        let read = crate::home_fs::read_limited(&home.file(CHECK_REQUEST), 8).unwrap();
        assert_eq!(read.len(), 8);
    }

    #[test]
    fn only_a_system_job_acts_on_a_request_of_the_user() {
        let user = Home(PathBuf::from("user-home"));
        let state = Home(PathBuf::from("protected-state"));
        assert!(
            request_applies(&user, &state),
            "the SYSTEM job keeps its state apart"
        );
        assert!(
            !request_applies(&user, &user),
            "the job of a user shares the home"
        );
    }

    #[test]
    fn an_unchanged_system_task_gets_its_security_and_no_other_change_does() {
        let profile = PathBuf::from(r"C:\Users\fictional");
        let system = Applied {
            run_as: RunAs::System,
            executable: PathBuf::from(r"C:\Program Files\open-pact\machine.exe"),
            user_home: Some(profile.clone()),
        };
        let windows = open_pact_core::Os::Windows;
        // The task of an older client: nothing differs, so it never went through an install.
        assert_eq!(
            task_security_profile(Change::None, Some(&system), windows, true),
            Some(profile.as_path())
        );
        // An install and an update set it as they write the task; a removal has no task.
        for change in [Change::Install, Change::Update, Change::Remove] {
            assert_eq!(
                task_security_profile(change, Some(&system), windows, true),
                None
            );
        }
        // Not elevated, not Windows, and the job of a user: no SYSTEM task to change.
        assert_eq!(
            task_security_profile(Change::None, Some(&system), windows, false),
            None
        );
        assert_eq!(
            task_security_profile(Change::None, Some(&system), open_pact_core::Os::Macos, true),
            None
        );
        let user_job = Applied {
            run_as: RunAs::User,
            user_home: None,
            ..system.clone()
        };
        assert_eq!(
            task_security_profile(Change::None, Some(&user_job), windows, true),
            None
        );
        assert_eq!(
            task_security_profile(Change::None, None, windows, true),
            None
        );
    }

    #[test]
    fn the_job_state_keeps_what_the_check_found_for_the_account_that_reads_it() {
        let mut state = State {
            last_check: Some(1_800_000_000),
            ..State::default()
        };
        state.last_results = Some(BTreeMap::from([
            (
                "disk_encryption".to_owned(),
                open_pact_core::ControlValue::from("on"),
            ),
            (
                "password_min_length".to_owned(),
                open_pact_core::ControlValue::Integer(12),
            ),
        ]));
        let seen: SystemJobSeen =
            serde_json::from_str(&serde_json::to_string(&state).unwrap()).unwrap();
        assert_eq!(seen.last_check, Some(1_800_000_000));
        assert_eq!(seen.last_results, state.last_results);
        // A state of an older client has no results: the reader sees none, not a failure.
        let old: SystemJobSeen = serde_json::from_str(r#"{"last_check":5}"#).unwrap();
        assert_eq!(old.last_results, None);
        assert_eq!(old.last_causes, None);
    }

    #[test]
    fn the_time_the_values_and_the_causes_come_from_one_state_file() {
        let text = r#"{"last_check":7,"last_results":{"screen_lock":"none"},"last_causes":{"screen_lock":[{"kind":"saver_none"}]}}"#;
        let seen: SystemJobSeen = serde_json::from_str(text).unwrap();
        assert_eq!(seen.last_check, Some(7));
        let found = seen.found();
        assert_eq!(found.results.len(), 1);
        assert_eq!(
            found.causes["screen_lock"],
            vec![crate::checks::Cause::SaverNone]
        );
        // A state of an older client has values and no causes.
        let old: SystemJobSeen =
            serde_json::from_str(r#"{"last_check":5,"last_results":{"screen_lock":"none"}}"#)
                .unwrap();
        assert!(old.found().causes.is_empty());
    }

    #[test]
    fn the_job_state_keeps_the_causes_of_the_values_that_fail() {
        let mut state = State {
            last_check: Some(1_800_000_000),
            ..State::default()
        };
        // No cause: the key is not written at all, so the file of a client without causes and the
        // file of a client with nothing to explain are the same.
        assert!(
            !serde_json::to_string(&state)
                .unwrap()
                .contains("last_causes")
        );
        state.last_causes = Some(BTreeMap::from([(
            "screen_lock".to_owned(),
            vec![crate::checks::Cause::SaverNone],
        )]));
        let text = serde_json::to_string(&state).unwrap();
        let seen: SystemJobSeen = serde_json::from_str(&text).unwrap();
        assert_eq!(seen.last_causes, state.last_causes);
        let again: State = serde_json::from_str(&text).unwrap();
        assert_eq!(again.last_causes, state.last_causes);
        // A kind that a newer client wrote reads as `Other`; the state still reads.
        let newer =
            r#"{"last_check":5,"last_causes":{"screen_lock":[{"kind":"saver_on_the_moon"}]}}"#;
        let seen: SystemJobSeen = serde_json::from_str(newer).unwrap();
        assert_eq!(
            seen.last_causes.unwrap()["screen_lock"],
            vec![crate::checks::Cause::Other]
        );
    }

    /// The state of the first test build wrote the policy of a log as `false` and held a cause that
    /// the next build reads in another form. One such cause must not stop the scheduled run: the
    /// reader drops it and keeps the rest of the state.
    #[test]
    fn a_cause_that_does_not_parse_is_dropped_and_the_rest_of_the_state_stays() {
        let text = r#"{"last_check":1797446700,"last_results":{"log_oldest_record_days":1},"last_causes":{"log_oldest_record_days":[{"kind":"log_days","security":1,"system":31,"files":{"security":{"age_secs":86400,"used":20971520,"max":20971520,"policy":false},"system":{"age_secs":2678400,"used":20971520,"max":2952790016,"policy":false}}}]}}"#;
        let job: State =
            serde_json::from_str(&text.replacen('{', r#"{"vpn_up":false,"#, 1)).unwrap();
        assert_eq!(job.last_check, Some(1_797_446_700));
        assert_eq!(job.last_causes, None);
        assert_eq!(job.last_results.map(|results| results.len()), Some(1));
        let seen: SystemJobSeen = serde_json::from_str(text).unwrap();
        assert_eq!(seen.last_check, Some(1_797_446_700));
        let found = seen.found();
        assert!(found.causes.is_empty());
        assert_eq!(found.results.len(), 1);
        // The cause that parses stays beside the one that does not, and a control keeps its other
        // causes.
        let mixed = r#"{"last_check":5,"last_causes":{"log_oldest_record_days":[{"kind":"log_days","security":1,"system":2,"files":{"security":{"span_secs":"x"}}},{"kind":"log_cleared","at":"2026-12-01"}],"screen_lock":[{"kind":"saver_none"}]}}"#;
        let found = serde_json::from_str::<SystemJobSeen>(mixed)
            .unwrap()
            .found();
        assert_eq!(
            found.causes["log_oldest_record_days"],
            vec![crate::checks::Cause::LogCleared {
                at: "2026-12-01".to_owned()
            }]
        );
        assert_eq!(
            found.causes["screen_lock"],
            vec![crate::checks::Cause::SaverNone]
        );
    }

    /// The tests that set the console interrupt flag take this lock, so they never overlap.
    static CONSOLE_TEST: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// A home with every file that a removal deletes.
    fn home_with_removable_files() -> (tempfile::TempDir, Home) {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        for name in HOME_REMOVE_FILES {
            // The wake file holds no data.
            let content: &[u8] = if *name == JOB_WAKE {
                b""
            } else {
                b"fictional\n"
            };
            std::fs::write(home.file(name), content).unwrap();
        }
        (dir, home)
    }

    fn removable_files_remaining(home: &Home) -> Vec<&'static str> {
        HOME_REMOVE_FILES
            .iter()
            .copied()
            .filter(|name| home.file(name).exists())
            .collect()
    }

    #[test]
    fn a_ctrl_c_during_a_successful_system_removal_still_cleans_the_home() {
        let _console = CONSOLE_TEST
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let (_dir, home) = home_with_removable_files();
        let error = finish_system_removal(&home, true, || {
            CONSOLE_INTERRUPT.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        })
        .unwrap_err();
        assert!(error.is::<crate::Interrupted>());
        assert_eq!(removable_files_remaining(&home), Vec::<&str>::new());
    }

    #[test]
    fn a_failed_system_removal_keeps_the_home_files() {
        let _console = CONSOLE_TEST
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let (_dir, home) = home_with_removable_files();
        let error = finish_system_removal(&home, true, || {
            CONSOLE_INTERRUPT.store(true, std::sync::atomic::Ordering::SeqCst);
            Err(anyhow::anyhow!("fictional failure"))
        })
        .unwrap_err();
        assert!(error.is::<crate::Interrupted>());
        assert_eq!(
            removable_files_remaining(&home).len(),
            HOME_REMOVE_FILES.len()
        );

        let error =
            finish_system_removal(&home, true, || Err(anyhow::anyhow!("fictional failure")))
                .unwrap_err();
        assert_eq!(error.to_string(), "fictional failure");
        assert_eq!(
            removable_files_remaining(&home).len(),
            HOME_REMOVE_FILES.len()
        );
    }

    #[test]
    fn the_system_removal_script_checks_the_task_before_any_change() {
        let job = Job::new(Path::new("client.exe"), Path::new("fixture-home")).unwrap();
        let script = windows_uninstall_script(&job, true, Path::new("machine.exe"));
        let guard_line = script
            .lines()
            .find(|line| line.contains("exit 3"))
            .expect("the SYSTEM removal refuses a task that is not its own");
        assert!(
            guard_line.contains("IsSystemTask $task")
                && guard_line.contains("IsOurs $task $machine"),
            "{guard_line}"
        );
        let guard = script.find("exit 3").unwrap();
        assert!(guard < script.find("$task.Enabled = $false").unwrap());
        assert!(guard < script.find("DeleteTask(").unwrap());
    }

    #[test]
    fn a_system_removal_refused_for_a_task_that_is_not_ours_keeps_the_state() {
        struct RefusedRemoval {
            state_removed: std::cell::Cell<bool>,
            resumed: std::cell::Cell<bool>,
            resume_fails: bool,
        }
        impl SystemRemovalSteps for RefusedRemoval {
            type Lock = ();
            fn end_task(&self) -> Result<bool> {
                Ok(true)
            }
            fn existing_state(&self) -> Result<Option<PathBuf>> {
                Ok(Some(PathBuf::from("fictional-state")))
            }
            fn lock_state(&self, _state: &Path) -> Result<()> {
                Ok(())
            }
            fn remove_task(&self) -> Result<()> {
                Err(crate::SystemJobRefused.into())
            }
            fn remove_state(&self, _state: &Path) -> std::io::Result<()> {
                self.state_removed.set(true);
                Ok(())
            }
            fn resume_task(&self) -> Result<()> {
                self.resumed.set(true);
                if self.resume_fails {
                    return Err(anyhow::anyhow!("fixture resume failed"));
                }
                Ok(())
            }
            fn task_label(&self) -> String {
                "fictional-task".to_owned()
            }
        }
        // A resume that fails too must not turn the refusal (exit 3) into a plain failure (exit 1).
        for resume_fails in [false, true] {
            let steps = RefusedRemoval {
                state_removed: std::cell::Cell::new(false),
                resumed: std::cell::Cell::new(false),
                resume_fails,
            };
            let error = run_system_removal(&steps).unwrap_err();
            assert!(error.is::<crate::SystemJobRefused>(), "{error:#}");
            assert!(!steps.state_removed.get());
            assert!(steps.resumed.get());
            assert_eq!(
                format!("{error:#}").contains("fixture resume failed"),
                resume_fails,
                "{error:#}"
            );
        }
    }

    #[test]
    fn the_system_removal_script_still_removes_a_user_task_of_the_home() {
        let job = Job::new(Path::new("client.exe"), Path::new("fixture-home")).unwrap();
        let script = windows_uninstall_script(&job, true, Path::new("machine.exe"));
        let guard_line = script.lines().find(|line| line.contains("exit 3")).unwrap();
        // Only a SYSTEM task that is not ours is refused; a user task goes on to the removal.
        assert!(
            guard_line.contains("(IsSystemTask $task) -and -not (IsOurs $task $machine)"),
            "{guard_line}"
        );
        assert!(!guard_line.contains("-not ((IsSystemTask"), "{guard_line}");
    }

    #[test]
    fn a_home_refusal_after_the_system_task_is_gone_names_the_plain_schedule_off() {
        let _console = CONSOLE_TEST
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let (_dir, home) = home_with_removable_files();
        // A folder under a listed name fails its removal on every OS.
        let blocked = home.file(HOME_REMOVE_FILES[0]);
        std::fs::remove_file(&blocked).unwrap();
        std::fs::create_dir(&blocked).unwrap();
        let error = finish_system_removal(&home, true, || Ok(())).unwrap_err();
        let text = format!("{error:#}");
        assert!(
            text.contains("the SYSTEM task is already removed"),
            "{text}"
        );
        assert!(
            text.contains(
                "Run `open-pact-client schedule off` again, with the same --home, to remove them."
            ),
            "{text}"
        );
    }

    #[test]
    fn a_system_removal_without_ctrl_c_cleans_the_home_and_succeeds() {
        let _console = CONSOLE_TEST
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let (_dir, home) = home_with_removable_files();
        finish_system_removal(&home, true, || Ok(())).unwrap();
        assert_eq!(removable_files_remaining(&home), Vec::<&str>::new());

        let missing = Home(home.0.join("missing"));
        finish_system_removal(&missing, false, || Ok(())).unwrap();
        assert!(!missing.0.exists());
    }

    #[test]
    fn a_held_interrupt_ends_the_command_as_interrupted_and_nothing_else_does() {
        assert!(end_after_held_interrupt(false, Ok(())).is_ok());
        let failure = end_after_held_interrupt(false, Err(anyhow::anyhow!("fictional failure")));
        assert_eq!(failure.unwrap_err().to_string(), "fictional failure");
        for result in [Ok(()), Err(anyhow::anyhow!("fictional failure"))] {
            let error = end_after_held_interrupt(true, result).unwrap_err();
            assert!(error.is::<crate::Interrupted>());
        }
    }

    #[cfg(windows)]
    #[test]
    fn the_console_handler_records_the_event_and_keeps_the_process_alive() {
        let _console = CONSOLE_TEST
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let hold = ConsoleInterruptHold::new();
        assert!(!hold.interrupted());
        // SAFETY: the handler only stores to an atomic.
        assert_eq!(unsafe { hold_console_interrupt(0) }, 1);
        assert!(hold.interrupted());
        drop(hold);
        assert!(!ConsoleInterruptHold::new().interrupted());
    }

    #[cfg(windows)]
    #[test]
    fn system_state_acl_reset_removes_existing_read_access() {
        let dir = tempfile::tempdir().unwrap();
        let path = powershell_literal(dir.path().join("readable-state").to_str().unwrap());
        let script = format!(
            r#"{PROTECTED_DIRECTORY}
[IO.Directory]::CreateDirectory({path}) | Out-Null
$acl = [IO.Directory]::GetAccessControl({path})
$everyone = New-Object Security.Principal.SecurityIdentifier('S-1-1-0')
$rule = New-Object Security.AccessControl.FileSystemAccessRule($everyone,'ReadAndExecute','ContainerInherit,ObjectInherit','None','Allow')
[void]$acl.AddAccessRule($rule)
[IO.Directory]::SetAccessControl({path},$acl)
ResetSystemStateDirectory {path}
$acl = [IO.Directory]::GetAccessControl({path})
$sids = @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | ForEach-Object {{ $_.IdentityReference.Value }} | Sort-Object -Unique)
if (-not $acl.AreAccessRulesProtected) {{ throw 'state ACL inherits from its parent' }}
if (($sids -join ',') -ne 'S-1-5-18,S-1-5-32-544') {{ throw "unexpected state ACL principals: $($sids -join ',')" }}
Write-Output 'state_acl_reset_to_system_and_administrators'
"#
        );
        assert_eq!(
            windows_powershell(&script).unwrap(),
            "state_acl_reset_to_system_and_administrators"
        );
    }

    #[cfg(windows)]
    #[test]
    fn system_storage_refuses_non_admin_writers() {
        let dir = tempfile::tempdir().unwrap();
        let path = powershell_literal(dir.path().join("protected").to_str().unwrap());
        let script = format!(
            r#"{ASSERT_PROTECTED}{PROTECTED_DIRECTORY}
ProtectedDirectory {path}
AssertProtected {path}
$acl = [IO.Directory]::GetAccessControl({path})
$everyone = New-Object Security.Principal.SecurityIdentifier('S-1-1-0')
$acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($everyone,'Modify','Allow')))
[IO.Directory]::SetAccessControl({path},$acl)
try {{ AssertProtected {path}; throw 'unsafe ACL accepted' }} catch {{
    if ($_.Exception.Message -notlike '*non-admin principal*') {{ throw }}
}}
Write-Output 'refused'
"#
        );
        assert_eq!(windows_powershell(&script).unwrap(), "refused");
    }

    /// A probe that never answers, so native job runs in CI never send.
    #[cfg(any(target_os = "linux", windows))]
    const LOOPBACK_SCHEDULE: &str =
        "[schedule]\nmode = \"vpn\"\nvpn_probe = \"127.0.0.1:9\"\ninterval = \"55m\"";

    fn enrolled_home(dir: &Path) -> Home {
        enrolled_home_with_schedule(dir, None)
    }

    /// `schedule` replaces the demo manifest's `[schedule]` table; `Some("")` removes it.
    fn enrolled_home_with_schedule(dir: &Path, schedule: Option<&str>) -> Home {
        let home = Home(dir.to_path_buf());
        let key = crate::DeviceKey::load_or_create(dir, true).unwrap();
        let demo = include_str!("../../../examples/manifest.toml");
        let demo = match schedule {
            Some(table) => format!("{}\n{table}\n", &demo[..demo.find("\n[schedule]").unwrap()]),
            None => demo.to_owned(),
        };
        let manifest = demo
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
        home.write(
            "enrolment.json",
            &serde_json::to_vec(&crate::home::Enrolment {
                gateway: "https://gateway.example.org".into(),
                manifest: parsed.hash().clone(),
                device: open_pact_core::Pseudonym::of(&key.public_key()),
                salt: "fictional-review-fixture".into(),
                log_entries: None,
                last_status: None,
            })
            .unwrap(),
        )
        .unwrap();
        home
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "Docker prepares a fictional home for native systemd user timer verification"]
    fn prepare_linux_schedule_home() {
        let path = PathBuf::from(std::env::var_os("OPEN_PACT_SCHEDULE_FIXTURE").unwrap());
        std::fs::create_dir_all(&path).unwrap();
        enrolled_home_with_schedule(&path, Some(LOOPBACK_SCHEDULE));
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "Windows CI prepares fictional homes for native CLI verification"]
    fn prepare_windows_schedule_homes() {
        let root = PathBuf::from(std::env::var_os("OPEN_PACT_SCHEDULE_FIXTURE").unwrap());
        for name in ["limited", "system", "missing", "retry"] {
            let path = root.join(name);
            std::fs::create_dir_all(&path).unwrap();
            enrolled_home_with_schedule(&path, Some(LOOPBACK_SCHEDULE));
        }
    }

    #[cfg(unix)]
    #[test]
    fn apply_command_preserves_shell_metacharacters() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home with 'quotes' $cash `false` ; & end");
        let command = apply_command(&home, "schedule off", &std::env::current_exe().unwrap());
        let output = std::process::Command::new("sh")
            .args([
                "-c",
                &format!(
                    "set -- {command}; printf '%s\\n' \"$#\" \"$1\" \"$2\" \"$3\" \"$4\" \"$5\""
                ),
            ])
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(
            String::from_utf8(output.stdout)
                .unwrap()
                .lines()
                .collect::<Vec<_>>(),
            [
                "5",
                "open-pact-client",
                "--home",
                home.to_str().unwrap(),
                "schedule",
                "off"
            ]
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn probe_timeout_kills_and_reaps_the_child() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("pid");
        let mut command = tokio::process::Command::new("sh");
        command
            .args(["-c", "echo $$ > \"$PID_FILE\"; exec sleep 30"])
            .env("PID_FILE", &pid_file);
        let started = std::time::Instant::now();
        assert!(!probe_process(&mut command, Duration::from_millis(200)).await);
        assert!(started.elapsed() < Duration::from_secs(3));
        let pid: i32 = std::fs::read_to_string(pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH)
        );
    }

    #[cfg(unix)]
    #[test]
    fn new_schedule_home_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().join("new-home"));
        let _guard = lock(&home).unwrap();
        assert_eq!(
            std::fs::metadata(home.0).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    #[test]
    fn clock_rollback_recovers_within_an_hour() {
        let mut state = State::default();
        state.observe(true);
        state.acknowledged(100_000, checks::EventMarkerReads::default());
        assert!(state.should_send(100_000 - 86_400 + 2 * 3600, 55 * 60));
    }

    #[cfg(unix)]
    #[test]
    fn saves_keep_config_and_state_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        save(&home, APPLIED, &"fictional-token").unwrap();
        assert_eq!(
            std::fs::metadata(home.file(APPLIED))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        std::fs::set_permissions(home.file(APPLIED), std::fs::Permissions::from_mode(0o400))
            .unwrap();
        save(&home, APPLIED, &"fictional-token").unwrap();
        assert_eq!(
            std::fs::metadata(home.file(APPLIED))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o400
        );
        save(&home, STATE, &State::default()).unwrap();
        assert_eq!(
            std::fs::metadata(home.file(STATE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[test]
    fn job_log_keeps_the_last_two_files_of_bounded_size() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        job_log(&home, "first");
        assert!(
            std::fs::read_to_string(home.file(JOB_LOG))
                .unwrap()
                .ends_with(" first\n")
        );
        std::fs::write(home.file(JOB_LOG), vec![b'x'; JOB_LOG_LIMIT as usize]).unwrap();
        job_log(&home, "second");
        let current = std::fs::read_to_string(home.file(JOB_LOG)).unwrap();
        assert!(current.ends_with(" second\n") && current.lines().count() == 1);
        assert_eq!(
            std::fs::metadata(home.file("schedule.log.1"))
                .unwrap()
                .len(),
            JOB_LOG_LIMIT
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(home.file(JOB_LOG))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn systemd_executable_keeps_one_dollar_sign() {
        let job = Job::new(
            Path::new("/opt/client $cash %raw"),
            Path::new("/tmp/home $cash"),
        )
        .unwrap();
        assert!(
            job.service()
                .contains(r#"ExecStart="/opt/client $cash %%raw" "--home" "/tmp/home $$cash""#)
        );
    }

    #[test]
    fn send_decision_table_and_reconnect_retry() {
        let now = 100_000;
        for (up, pending, minutes, expected) in [
            (false, false, 55, false),
            (false, true, 55, false),
            (true, true, 1, false),
            (true, true, 55, true),
            (true, false, 54, false),
            (true, false, 55, true),
        ] {
            let state = State {
                vpn_up: up,
                reconnect_pending: pending,
                last_success: Some(now - minutes * 60),
                last_events: None,
                event_baseline: None,
                ..State::default()
            };
            assert_eq!(state.should_send(now, 55 * 60), expected);
        }
        let mut state = State::default();
        assert!(!state.should_send(now, 55 * 60));
        state.observe(true);
        assert!(state.should_send(now, 55 * 60));
        state.acknowledged(now, checks::EventMarkerReads::default());
        assert!(!state.should_send(now + 54 * 60, 55 * 60));
        assert!(state.should_send(now + 55 * 60, 55 * 60));
        state.observe(false);
        state.observe(true);
        assert!(
            !state.should_send(now + 60, 55 * 60),
            "a reconnect does not shorten the interval"
        );
        assert_eq!(state.due(now + 60, 55 * 60), None);
        assert_eq!(
            state.due(now + 55 * 60, 55 * 60),
            Some(Trigger::Connect),
            "the reconnect is sent once the interval has passed"
        );
        state.acknowledged(now + 120, checks::EventMarkerReads::default());
        assert!(!state.should_send(now + 121, 55 * 60));
        assert!(
            state.should_send(now - 1, 55 * 60),
            "clock rollback retries instead of suppressing reports"
        );
    }

    #[test]
    fn event_markers_send_only_for_new_events_while_vpn_is_up() {
        use checks::EventMarkerRead::{Read, Unknown};

        let reads = |security_log_cleared, antimalware_detection| checks::EventMarkerReads {
            security_log_cleared,
            antimalware_detection,
        };
        let previous = checks::EventMarkers {
            security_log_cleared: Some(100),
            antimalware_detection: Some(200),
        };
        let state = State {
            vpn_up: true,
            last_success: Some(500),
            last_events: Some(previous),
            ..State::default()
        };
        for (current, expected) in [
            (reads(Read(Some(101)), Read(Some(200))), true),
            (reads(Read(Some(100)), Read(Some(201))), true),
            (reads(Read(Some(100)), Read(Some(200))), false),
            (reads(Read(Some(99)), Read(Some(199))), false),
            (reads(Unknown, Unknown), false),
        ] {
            assert_eq!(state.new_events(current), expected);
        }

        let security_only = reads(Read(Some(101)), Unknown);
        assert!(state.new_events(security_only));
        let defender_only = reads(Unknown, Read(Some(201)));
        assert!(state.new_events(defender_only));

        let mut uninitialized = State {
            vpn_up: true,
            ..State::default()
        };
        let first_read = reads(Read(Some(100)), Unknown);
        assert!(!uninitialized.new_events(first_read));
        uninitialized.establish_baseline(first_read);
        assert_eq!(
            uninitialized.last_events.unwrap().security_log_cleared,
            Some(100)
        );
        assert_eq!(
            uninitialized.event_baseline,
            Some(EventBaseline {
                security_log_cleared: true,
                antimalware_detection: false,
            })
        );
        assert!(!uninitialized.new_events(reads(Unknown, Read(Some(200)))));
        uninitialized.establish_baseline(reads(Unknown, Read(Some(200))));
        assert!(!uninitialized.new_events(reads(Unknown, Read(Some(200)))));

        let offline = State {
            vpn_up: false,
            ..state
        };
        assert!(offline.new_events(reads(Read(Some(101)), Read(Some(200)))));
        assert_eq!(offline.due(600, 55 * 60), None);
        assert!(!offline.should_send(600, 55 * 60));
    }

    #[test]
    fn failed_send_keeps_event_markers_for_retry() {
        use checks::EventMarkerRead::{Read, Unknown};

        let previous = checks::EventMarkers {
            security_log_cleared: Some(100),
            antimalware_detection: Some(200),
        };
        let current = checks::EventMarkerReads {
            security_log_cleared: Read(Some(101)),
            antimalware_detection: Unknown,
        };
        let mut state = State {
            vpn_up: true,
            last_success: Some(500),
            last_events: Some(previous),
            ..State::default()
        };

        state.sent(false, 600, current, BTreeMap::new());

        assert_eq!(state.last_events, Some(previous));
        assert_eq!(state.last_success, Some(500));
        state.observe(true);
        assert!(state.new_events(current));
        state.acknowledged(700, current);
        assert_eq!(
            state.last_events,
            Some(checks::EventMarkers {
                security_log_cleared: Some(101),
                antimalware_detection: Some(200),
            }),
            "an unknown source keeps its acknowledged marker"
        );
        assert_eq!(state.last_success, Some(700));
    }

    #[test]
    fn trigger_decision_table() {
        for (up, reconnect, event, last, expected) in [
            (false, true, true, None, None),
            (true, true, true, Some(100), Some(Trigger::Event)),
            (true, false, true, Some(100), Some(Trigger::Event)),
            (true, true, false, Some(100), None),
            (true, true, false, Some(0), Some(Trigger::Connect)),
            (true, true, false, None, Some(Trigger::Connect)),
            (true, false, false, None, Some(Trigger::Periodic)),
            (true, false, false, Some(100), None),
            (true, false, false, Some(0), Some(Trigger::Periodic)),
        ] {
            let state = State {
                vpn_up: up,
                reconnect_pending: reconnect,
                event_pending: event,
                last_success: last,
                ..State::default()
            };
            assert_eq!(state.due(3300, 55 * 60), expected);
        }
    }

    #[test]
    fn compliance_trigger_decision_table_and_acknowledgment() {
        let map = |value| BTreeMap::from([("required_control".into(), value)]);
        for (previous, current, expected) in [
            (None, false, false),
            (Some(true), true, false),
            (Some(true), false, true),
            (Some(false), false, false),
            (Some(false), true, true),
        ] {
            let mut state = State {
                vpn_up: true,
                last_success: Some(100),
                last_compliance: previous.map(map),
                ..State::default()
            };
            state.observe_compliance(&map(current));
            assert_eq!(state.change_pending, expected);
            assert_eq!(state.due(101, 55 * 60), expected.then_some(Trigger::Event));
            state.sent(
                false,
                101,
                checks::EventMarkerReads::default(),
                map(current),
            );
            state.observe(true);
            assert_eq!(state.last_compliance, previous.map(map));
            assert_eq!(state.change_pending, expected);
            state.sent(true, 102, checks::EventMarkerReads::default(), map(current));
            assert_eq!(state.last_compliance, Some(map(current)));
            assert!(!state.change_pending);
        }
    }

    #[test]
    fn compliance_flip_after_acknowledged_failure_uses_recovery_observation() {
        let map = |value| BTreeMap::from([("required_control".into(), value)]);
        let mut state = State {
            vpn_up: true,
            last_success: Some(100),
            last_compliance: Some(map(true)),
            ..State::default()
        };

        state.observe_compliance(&map(false));
        assert_eq!(state.due(101, 55 * 60), Some(Trigger::Event));
        state.sent(true, 101, checks::EventMarkerReads::default(), map(false));
        assert!(!state.change_pending);

        // The sent claim showed the control failing, so its pass again is due at once. The sent
        // record holds the failure while the observed record holds the last check.
        assert_eq!(state.last_compliance, Some(map(false)));
        state.observe_compliance(&map(true));
        assert_eq!(state.last_compliance, Some(map(false)));
        assert_eq!(state.last_observed_compliance, Some(map(true)));
        assert_eq!(state.due(102, 55 * 60), Some(Trigger::Event));
        state.sent(true, 102, checks::EventMarkerReads::default(), map(true));
        assert!(!state.change_pending);
        assert_eq!(state.last_compliance, Some(map(true)));

        state = serde_json::from_slice(&serde_json::to_vec(&state).unwrap()).unwrap();
        state.observe_compliance(&map(false));
        assert_eq!(state.due(103, 55 * 60), Some(Trigger::Event));
    }

    #[test]
    fn first_observed_compliance_sample_seeds_upgrade_baseline() {
        let mut state: State =
            serde_json::from_str(r#"{"vpn_up":true,"reconnect_pending":false,"last_success":100}"#)
                .unwrap();
        let compliant = BTreeMap::from([("required_control".into(), true)]);
        let failing = BTreeMap::from([("required_control".into(), false)]);

        state.observe_compliance(&compliant);
        assert_eq!(state.due(101, 55 * 60), None);
        state.observe_compliance(&failing);
        assert_eq!(state.due(102, 55 * 60), Some(Trigger::Event));
    }

    #[test]
    fn offline_events_survive_recovery_and_state_reload_until_connect_ack() {
        let mut state = State {
            last_success: Some(100),
            last_compliance: Some(BTreeMap::from([("control".into(), true)])),
            ..State::default()
        };
        state.establish_baseline(checks::EventMarkerReads {
            security_log_cleared: checks::EventMarkerRead::Read(Some(10)),
            antimalware_detection: checks::EventMarkerRead::Read(Some(20)),
        });
        for events in [
            checks::EventMarkerReads {
                security_log_cleared: checks::EventMarkerRead::Read(Some(11)),
                antimalware_detection: checks::EventMarkerRead::Unknown,
            },
            checks::EventMarkerReads {
                security_log_cleared: checks::EventMarkerRead::Unknown,
                antimalware_detection: checks::EventMarkerRead::Read(Some(21)),
            },
        ] {
            let mut pending: State =
                serde_json::from_slice(&serde_json::to_vec(&state).unwrap()).unwrap();
            pending.event_pending |= pending.new_events(events);
            assert!(pending.event_pending);
            assert_eq!(pending.due(101, 55 * 60), None);
            pending.observe(true);
            assert_eq!(pending.due(102, 55 * 60), Some(Trigger::Event));
            pending.sent(false, 102, events, BTreeMap::new());
            assert!(pending.event_pending);
            assert_eq!(pending.last_events, state.last_events);
            pending.observe(true);
            pending.sent(true, 103, events, BTreeMap::new());
            assert!(!pending.event_pending);
        }
        state.observe_compliance(&BTreeMap::from([("control".into(), false)]));
        state.observe_compliance(&BTreeMap::from([("control".into(), true)]));
        assert!(state.change_pending);
        let mut restored: State =
            serde_json::from_slice(&serde_json::to_vec(&state).unwrap()).unwrap();
        assert_eq!(restored.due(101, 55 * 60), None);
        restored.observe(true);
        assert_eq!(restored.due(102, 55 * 60), Some(Trigger::Event));
    }

    #[test]
    fn old_state_without_event_markers_loads() {
        let state: State =
            serde_json::from_str(r#"{"vpn_up":true,"reconnect_pending":false,"last_success":123}"#)
                .unwrap();
        assert_eq!(state.last_success, Some(123));
        assert_eq!(state.last_events, None);
        assert_eq!(state.last_observed_compliance, None);
    }

    #[test]
    fn old_event_baseline_marks_both_sources_initialized() {
        let state: State = serde_json::from_str(
            r#"{"vpn_up":true,"last_events":{"security_log_cleared":100,"antimalware_detection":null}}"#,
        )
        .unwrap();
        assert_eq!(
            state.baseline(),
            EventBaseline {
                security_log_cleared: true,
                antimalware_detection: true,
            }
        );
    }

    fn job() -> Job {
        Job::new(
            Path::new("/opt/Example App/open-pact-client"),
            Path::new("/home/example/pact & data"),
        )
        .unwrap()
    }

    #[test]
    fn the_job_runs_the_executable_the_caller_names() {
        let executable = Path::new("/opt/example/open-pact-client");
        let desired = desired_job(Wanted::On(RunAs::User), executable, None)
            .unwrap()
            .unwrap();
        assert_eq!(desired.executable, executable);
        let job = Job::new(&desired.executable, Path::new("/home/example/pact")).unwrap();
        assert!(
            job.plist()
                .contains("<string>/opt/example/open-pact-client</string>")
        );
        assert!(
            job.service()
                .contains(r#"ExecStart="/opt/example/open-pact-client" "--home""#)
        );
        assert!(
            !job.plist()
                .contains(&*std::env::current_exe().unwrap().to_string_lossy())
        );
        assert!(
            desired_job(Wanted::Off, executable, None)
                .unwrap()
                .is_none()
        );
        assert!(desired_job(Wanted::On(RunAs::User), Path::new(""), None).is_err());
        // A SYSTEM job runs the machine client and reads the chosen profile.
        let system = desired_job(
            Wanted::On(RunAs::System),
            Path::new(MACHINE),
            Some(PathBuf::from("/profile")),
        )
        .unwrap()
        .unwrap();
        assert_eq!(system.executable, Path::new(MACHINE));
        assert_eq!(system.user_home, Some(PathBuf::from("/profile")));
        let user = desired_job(
            Wanted::On(RunAs::User),
            executable,
            Some(PathBuf::from("/profile")),
        )
        .unwrap()
        .unwrap();
        assert_eq!(user.user_home, None);
    }

    #[test]
    fn launchd_arguments_and_interval_are_encoded() {
        let log = Path::new("/home/example/pact & data").join(JOB_LOG);
        let plist = job().plist();
        assert!(plist.contains("<key>StartInterval</key><integer>60</integer>"));
        assert!(plist.contains("<string>/home/example/pact &amp; data</string>"));
        assert!(plist.contains("<string>schedule</string>\n<string>run</string>"));
        assert!(plist.contains("<key>RunAtLoad</key><true/>"));
        for key in ["StandardOutPath", "StandardErrorPath"] {
            assert!(plist.contains(&format!(
                "<key>{key}</key><string>{}</string>",
                xml(&log.to_string_lossy())
            )));
        }
        assert_eq!(xml("<>'\"&"), "&lt;&gt;&apos;&quot;&amp;");
    }

    /// A temp folder with `open-pact.app` whose Info.plist says `info`, and the program inside it.
    #[cfg(target_os = "macos")]
    fn app_program(info: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let app = dir.path().join("open-pact.app").join("Contents");
        std::fs::create_dir_all(app.join("Helpers")).unwrap();
        std::fs::write(app.join("Info.plist"), info).unwrap();
        let program = app.join("Helpers").join("open-pact-client");
        (dir, program)
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn launchd_names_the_app_that_holds_the_program() {
        let (_dir, program) = app_program(
            "<plist><dict><key>CFBundleIdentifier</key>\n<string>org.open-pact.open-pact</string></dict></plist>",
        );
        let plist = Job::new(&program, Path::new("/home/example/pact"))
            .unwrap()
            .plist();
        assert!(plist.contains(
            "<key>AssociatedBundleIdentifiers</key><array><string>org.open-pact.open-pact</string></array>"
        ));
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn launchd_names_the_app_from_a_binary_info_plist() {
        let (_dir, program) = app_program("");
        let info = program
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("Info.plist");
        let mut dict = plist::Dictionary::new();
        dict.insert(
            "CFBundleIdentifier".into(),
            "org.example.fictional-app".into(),
        );
        plist::to_file_binary(&info, &dict).unwrap();
        let plist = Job::new(&program, Path::new("/home/example/pact"))
            .unwrap()
            .plist();
        assert!(plist.contains(
            "<key>AssociatedBundleIdentifiers</key><array><string>org.example.fictional-app</string></array>"
        ));
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn launchd_ignores_a_nested_bundle_identifier_key() {
        let (_dir, program) = app_program(
            "<plist version=\"1.0\"><dict>\
             <key>Metadata</key><dict>\
             <key>CFBundleIdentifier</key><string>org.example.other</string>\
             </dict>\
             <key>CFBundleIdentifier</key><string>org.open-pact.open-pact</string>\
             </dict></plist>",
        );
        let plist = Job::new(&program, Path::new("/home/example/pact"))
            .unwrap()
            .plist();
        assert!(plist.contains(
            "<key>AssociatedBundleIdentifiers</key><array><string>org.open-pact.open-pact</string></array>"
        ));
        assert!(!plist.contains("org.example.other"));
    }

    #[test]
    fn launchd_names_no_app_for_a_program_outside_a_bundle() {
        assert!(!job().plist().contains("AssociatedBundleIdentifiers"));
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn launchd_names_no_app_when_the_bundle_has_no_identifier() {
        let (_dir, program) = app_program("not a plist");
        let plist = Job::new(&program, Path::new("/home/example/pact"))
            .unwrap()
            .plist();
        assert!(!plist.contains("AssociatedBundleIdentifiers"));
    }

    #[test]
    fn systemd_has_a_one_minute_timer_and_quotes_arguments() {
        assert!(job().timer().contains("OnUnitActiveSec=1min"));
        assert!(
            job()
                .timer()
                .contains(&format!("Unit={}.service", job().id))
        );
        assert!(job().service().contains(r#"ExecStart="/opt/Example App/open-pact-client" "--home" "/home/example/pact & data" "schedule" "run""#));
        let log = Path::new("/home/example/pact & data").join(JOB_LOG);
        for stream in ["StandardOutput", "StandardError"] {
            assert!(
                job()
                    .service()
                    .contains(&format!("{stream}=append:{}\n", log.to_string_lossy()))
            );
        }
        assert_eq!(systemd_arg("a%$\"\\b"), r#""a%%$$\"\\b""#);
    }

    #[test]
    fn windows_task_runs_every_minute_as_the_current_user() {
        let job = Job::new(
            Path::new(r"C:\Example App\open-pact-client.exe"),
            Path::new(r"C:\Example User\pact"),
        )
        .unwrap();
        assert_eq!(
            job.schtasks_install(TaskRunAs::CurrentUser),
            vec![
                "/Create",
                "/TN",
                job.id.as_str(),
                "/SC",
                "MINUTE",
                "/MO",
                "1",
                "/TR",
                r#""C:\Example App\open-pact-client.exe" "--home" "C:\Example User\pact" "schedule" "run""#,
                "/RL",
                "LIMITED",
                "/F",
            ]
        );
        assert_eq!(windows_arg("a\\"), "\"a\\\\\"");
        assert_eq!(windows_arg("a\"b"), "\"a\\\"b\"");
        assert!(Job::new(Path::new("/bin/client\nother"), Path::new("/home/example")).is_err());
    }

    #[test]
    fn windows_system_task_runs_every_minute_with_explicit_user_home() {
        let job = Job::new(
            Path::new(r"C:\Example App\open-pact-client.exe"),
            Path::new(r"C:\Example User\pact"),
        )
        .unwrap()
        .for_system(Path::new(r"C:\Users\example user"))
        .unwrap();
        assert_eq!(
            job.schtasks_install(TaskRunAs::System),
            vec![
                "/Create",
                "/TN",
                job.id.as_str(),
                "/SC",
                "MINUTE",
                "/MO",
                "1",
                "/TR",
                r#""C:\Example App\open-pact-client.exe" "--home" "C:\Example User\pact" "schedule" "run" "--system" "--user-home" "C:\Users\example user""#,
                "/RU",
                "SYSTEM",
                "/RL",
                "HIGHEST",
            ]
        );
    }

    #[test]
    fn system_task_install_is_refused_on_non_windows() {
        for os in [open_pact_core::Os::Macos, open_pact_core::Os::Linux] {
            let error = validate_system_install(true, os).unwrap_err();
            assert!(error.to_string().contains("available only on Windows"));
            validate_system_install(false, os).unwrap();
        }
        validate_system_install(true, open_pact_core::Os::Windows).unwrap();
    }

    #[tokio::test]
    async fn any_probe_that_answers_puts_the_device_on_the_vpn() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let open = listener.local_addr().unwrap();
        // A bound socket that never listens keeps its port reserved and refuses connections.
        let reserved = tokio::net::TcpSocket::new_v4().unwrap();
        reserved.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let refused = reserved.local_addr().unwrap();
        let probe = |address: std::net::SocketAddr| open_pact_core::Probe {
            address: open_pact_core::ProbeAddress::try_from(address.to_string()).unwrap(),
            name: None,
        };
        let exe = std::env::current_exe().unwrap();
        assert!(any_vpn_up(&[probe(refused), probe(open)], &exe).await);
        assert!(any_vpn_up(&[probe(open), probe(refused)], &exe).await);
        assert!(!any_vpn_up(&[probe(refused)], &exe).await);
        assert!(!any_vpn_up(&[], &exe).await);
    }

    #[tokio::test]
    async fn probes_run_at_once_not_one_after_another() {
        // This listener accepts the TCP connection and never answers the TLS handshake, so the
        // named probe waits for its whole limit.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let open = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let slow = open_pact_core::Probe {
            address: open_pact_core::ProbeAddress::try_from(
                silent.local_addr().unwrap().to_string(),
            )
            .unwrap(),
            name: Some(ProbeName::try_from("vpn.example.org".to_owned()).unwrap()),
        };
        let fast = open_pact_core::Probe {
            address: open_pact_core::ProbeAddress::try_from(open.local_addr().unwrap().to_string())
                .unwrap(),
            name: None,
        };
        // Both orders: a probe run from the end of the list alone passes only one of them.
        let exe = std::env::current_exe().unwrap();
        for probes in [[slow.clone(), fast.clone()], [fast.clone(), slow.clone()]] {
            let started = std::time::Instant::now();
            assert!(any_vpn_up(&probes, &exe).await);
            assert!(
                started.elapsed() < std::time::Duration::from_secs(4),
                "waited {:?} for the probes in the order {probes:?}",
                started.elapsed()
            );
        }
    }

    #[tokio::test]
    async fn vpn_probe_connects_to_a_listening_port() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        assert!(
            vpn_up(
                &address.to_string(),
                None,
                &std::env::current_exe().unwrap()
            )
            .await
        );
        drop(listener);

        // A closed ephemeral port can be rebound by a parallel test; a bound socket that never
        // listens keeps the port reserved and refuses connections.
        let reserved = tokio::net::TcpSocket::new_v4().unwrap();
        reserved.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let refused = reserved.local_addr().unwrap();
        assert!(
            !vpn_up(
                &refused.to_string(),
                None,
                &std::env::current_exe().unwrap()
            )
            .await
        );
    }

    /// A certificate for `name` issued by a fictional CA. Returns the CA as a root that only a test
    /// may trust, and the server config that presents the certificate.
    fn tls_identity(
        name: &str,
    ) -> (
        rustls::pki_types::CertificateDer<'static>,
        std::sync::Arc<rustls::ServerConfig>,
    ) {
        let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "fictional VPN CA");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let root = ca.der().clone();
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec![name.to_owned()])
            .unwrap()
            .signed_by(&leaf_key, &rcgen::Issuer::from_params(&ca_params, &ca_key))
            .unwrap();
        let config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(leaf_key.serialize_der()).into(),
        )
        .unwrap();
        (root, std::sync::Arc::new(config))
    }

    /// A TLS server that answers HTTP on every connection, with a certificate for `name`.
    fn serve_tls(
        name: &str,
    ) -> (
        std::net::SocketAddr,
        rustls::pki_types::CertificateDer<'static>,
    ) {
        use std::io::{Read, Write};
        let (root, config) = tls_identity(name);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut tcp) = stream else { continue };
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
                let Ok(mut conn) = rustls::ServerConnection::new(config.clone()) else {
                    continue;
                };
                let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let mut byte = [0_u8];
                    if tls.read(&mut byte).unwrap_or(0) == 0 {
                        break;
                    }
                    head.push(byte[0]);
                }
                if head.ends_with(b"\r\n\r\n") {
                    let _ = tls.write_all(
                        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    let _ = tls.flush();
                }
            }
        });
        (address, root)
    }

    #[tokio::test]
    async fn named_probe_needs_a_certificate_for_its_name() {
        let (address, root) = serve_tls("vpn.example.org");
        assert!(named_up(address, "vpn.example.org", vec![root.clone()]).await);
        assert!(!named_up(address, "other.example.org", vec![root]).await);
        assert!(
            !named_up(address, "vpn.example.org", Vec::new()).await,
            "the fictional CA is trusted only through the test hook"
        );
        assert!(
            !vpn_up(
                &address.to_string(),
                Some("vpn.example.org"),
                &std::env::current_exe().unwrap()
            )
            .await,
            "the production probe does not trust the fictional CA"
        );
    }

    /// The reqwest client must offer the hybrid X25519MLKEM768 key exchange, and a server that
    /// supports it must end up using it. The server thread reports the group it negotiated.
    #[tokio::test]
    async fn reqwest_client_negotiates_x25519_mlkem768() {
        let (root, config) = tls_identity("pq.example.org");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let server = std::thread::spawn(move || {
            // A client that fails before it connects must fail the test, not hang it.
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            let mut tcp = loop {
                match listener.accept() {
                    Ok((tcp, _)) => break tcp,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "the client never connected"
                        );
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(e) => panic!("accept failed: {e}"),
                }
            };
            tcp.set_nonblocking(false).unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let mut conn = rustls::ServerConnection::new(config).unwrap();
            while conn.is_handshaking() {
                conn.complete_io(&mut tcp).unwrap();
            }
            conn.negotiated_key_exchange_group().unwrap().name()
        });
        // The server closes after the handshake, so the request itself may fail.
        let _ = named_up(address, "pq.example.org", vec![root]).await;
        assert_eq!(server.join().unwrap(), rustls::NamedGroup::X25519MLKEM768);
    }

    /// The HTTPS clients offer the hybrid key exchange first and trust the Mozilla roots, never
    /// the system store (which a container image without CA certificates does not have).
    #[test]
    fn client_tls_config_prefers_x25519_mlkem768_and_trusts_the_webpki_roots() {
        let config = crate::gateway::tls_config(&[]).unwrap();
        assert_eq!(
            config.crypto_provider().kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
        assert!(!crate::gateway::root_store(&[]).unwrap().is_empty());
        let (root, _) = tls_identity("roots.example.org");
        let with_extra = crate::gateway::root_store(&[root]).unwrap();
        assert_eq!(
            with_extra.len(),
            crate::gateway::root_store(&[]).unwrap().len() + 1
        );
        crate::gateway::http_client().expect("the client builds");
    }

    #[tokio::test]
    async fn named_probe_fails_on_plain_tcp_without_tls() {
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for mut tcp in listener.incoming().flatten() {
                let _ = tcp.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        });
        let (root, _) = tls_identity("vpn.example.org");
        assert!(!named_up(address, "vpn.example.org", vec![root]).await);
    }

    /// The check period counts from the wake, not from the end of the VPN probe. The probe here
    /// answers after 2.5 seconds, so a `last_check` taken after it would be at least two seconds
    /// later than the wake.
    #[cfg(unix)]
    #[tokio::test]
    async fn last_check_is_the_wake_time_not_the_end_of_the_probe() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let home_path = dir.path().join("user-home");
        std::fs::create_dir_all(&home_path).unwrap();
        let home = enrolled_home(&home_path);
        let state_home = Home(
            dir.path()
                .join("ProgramData/open-pact/system/fictional-home"),
        );
        std::fs::create_dir_all(&state_home.0).unwrap();
        agree(&home);
        // A name makes the job run the probe as a separate process: this script answers late.
        let probe = dir.path().join("slow-probe");
        std::fs::write(&probe, "#!/bin/sh\nsleep 2.5\n").unwrap();
        std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o755)).unwrap();
        let schedule = open_pact_core::Schedule::legacy_vpn(
            open_pact_core::Probe {
                address: open_pact_core::ProbeAddress::try_from("localhost:9".to_owned()).unwrap(),
                name: Some(ProbeName::try_from("vpn.example.org".to_owned()).unwrap()),
            },
            open_pact_core::Interval::try_from("55m".to_owned()).unwrap(),
        );
        save(
            &state_home,
            STATE,
            &State {
                vpn_up: true,
                last_success: Some(time::OffsetDateTime::now_utc().unix_timestamp()),
                ..State::default()
            },
        )
        .unwrap();
        let authorization = ScheduleAuthorization {
            manifest_hash: home.enrolment().unwrap().manifest,
            schedule,
            owner_consented: true,
            self_removal: false,
        };
        let events = checks::EventMarkerReads {
            security_log_cleared: checks::EventMarkerRead::Read(Some(100)),
            antimalware_detection: checks::EventMarkerRead::Unknown,
        };
        let before = time::OffsetDateTime::now_utc().unix_timestamp();
        tick(&home, &state_home, &authorization, &probe, || events)
            .await
            .unwrap();
        let after = time::OffsetDateTime::now_utc().unix_timestamp();
        assert!(
            after >= before + 2,
            "the probe must take two seconds, it ended at {after}"
        );
        let saved: State = state_home.read_json(STATE).unwrap().unwrap();
        let woke = saved.last_check.expect("the check started");
        assert!(
            saved.last_results.is_some(),
            "the values of the check are saved with its time"
        );
        assert!(
            woke <= before + 1,
            "last_check {woke} is after the wake at {before}: it was taken after the probe"
        );
    }

    #[tokio::test]
    async fn event_trigger_uses_system_state_home() {
        let dir = tempfile::tempdir().unwrap();
        let home_path = dir.path().join("user-home");
        std::fs::create_dir_all(&home_path).unwrap();
        let home = enrolled_home(&home_path);
        let state_home = Home(
            dir.path()
                .join("ProgramData/open-pact/system/fictional-home"),
        );
        std::fs::create_dir_all(&home.0).unwrap();
        std::fs::create_dir_all(&state_home.0).unwrap();
        agree(&home);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let refused = tokio::net::TcpSocket::new_v4().unwrap();
        refused.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let mut enrolment: crate::home::Enrolment = home.enrolment().unwrap();
        enrolment.gateway = format!("http://{}", refused.local_addr().unwrap());
        home.write("enrolment.json", &serde_json::to_vec(&enrolment).unwrap())
            .unwrap();
        let policy = every_55_minutes_on_the_vpn(&listener.local_addr().unwrap().to_string());
        save(
            &state_home,
            STATE,
            &State {
                vpn_up: true,
                last_success: Some(time::OffsetDateTime::now_utc().unix_timestamp()),
                ..State::default()
            },
        )
        .unwrap();
        let events = |timestamp| checks::EventMarkerReads {
            security_log_cleared: checks::EventMarkerRead::Read(Some(timestamp)),
            antimalware_detection: checks::EventMarkerRead::Unknown,
        };
        let authorization = ScheduleAuthorization {
            manifest_hash: home.enrolment().unwrap().manifest,
            schedule: policy.clone(),
            owner_consented: true,
            self_removal: false,
        };
        tick(
            &home,
            &state_home,
            &authorization,
            &std::env::current_exe().unwrap(),
            || events(100),
        )
        .await
        .unwrap();
        let baseline: State = state_home.read_json(STATE).unwrap().unwrap();
        assert_eq!(
            baseline.last_events.unwrap().security_log_cleared,
            Some(100)
        );
        // The next check is not due yet, so a wake in between reads no markers at all.
        tick(
            &home,
            &state_home,
            &authorization,
            &std::env::current_exe().unwrap(),
            || events(101),
        )
        .await
        .unwrap();
        let unchanged: State = state_home.read_json(STATE).unwrap().unwrap();
        assert_eq!(unchanged.last_events, baseline.last_events);
        assert!(!unchanged.event_pending);
        save(
            &state_home,
            STATE,
            &State {
                last_check: Some(baseline.last_check.unwrap() - 10 * 60),
                ..baseline.clone()
            },
        )
        .unwrap();
        let error = tick(
            &home,
            &state_home,
            &authorization,
            &std::env::current_exe().unwrap(),
            || events(101),
        )
        .await
        .unwrap_err();
        assert!(format!("{error:#}").contains("/v1/manifest"), "{error:#}");
        let pending: State = state_home.read_json(STATE).unwrap().unwrap();
        assert_eq!(pending.last_events, baseline.last_events);
        assert_eq!(pending.last_compliance, baseline.last_compliance);
        assert!(pending.event_pending);
        assert!(pending.new_events(events(101)));
        assert!(home.read_json::<State>(STATE).unwrap().is_none());
    }

    fn vpn_table(probe: &str) -> String {
        format!("[schedule]\nmode = \"vpn\"\nvpn_probe = \"{probe}\"\ninterval = \"55m\"")
    }

    fn agree(home: &Home) {
        let mut config = DeviceConfig::load(home).unwrap();
        config.auto_send = true;
        config.save(home).unwrap();
    }

    /// Points the enrolment at a port that refuses connections while the socket lives.
    fn unreachable_gateway(home: &Home) -> tokio::net::TcpSocket {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let mut enrolment: crate::home::Enrolment = home.enrolment().unwrap();
        enrolment.gateway = format!("http://{}", socket.local_addr().unwrap());
        home.write("enrolment.json", &serde_json::to_vec(&enrolment).unwrap())
            .unwrap();
        socket
    }

    fn run_job() -> Command {
        Command::Run {
            system: false,
            user_home: None,
        }
    }

    #[tokio::test]
    async fn scheduled_run_persists_connectivity_and_keeps_failed_reconnect_due() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let probe = listener.local_addr().unwrap().to_string();
        enrolled_home_with_schedule(dir.path(), Some(&vpn_table(&probe)));
        let _gateway = unreachable_gateway(&home);
        agree(&home);
        save(
            &home,
            STATE,
            &State {
                vpn_up: false,
                reconnect_pending: false,
                last_success: Some(time::OffsetDateTime::now_utc().unix_timestamp() - 2 * 3600),
                last_events: None,
                event_baseline: None,
                ..State::default()
            },
        )
        .unwrap();
        assert!(
            run(&home, run_job(), &std::env::current_exe().unwrap())
                .await
                .is_err(),
            "the gateway is unreachable"
        );
        let connected: State = home.read_json(STATE).unwrap().unwrap();
        assert!(connected.vpn_up);
        assert!(connected.reconnect_pending);
        assert!(connected.should_send(time::OffsetDateTime::now_utc().unix_timestamp(), 55 * 60));
        drop(listener);
        let reserved = tokio::net::TcpSocket::new_v4().unwrap();
        reserved.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let refused = reserved.local_addr().unwrap().to_string();
        enrolled_home_with_schedule(dir.path(), Some(&vpn_table(&refused)));
        let _gateway = unreachable_gateway(&home);
        run(&home, run_job(), &std::env::current_exe().unwrap())
            .await
            .unwrap();
        let disconnected: State = home.read_json(STATE).unwrap().unwrap();
        assert!(!disconnected.vpn_up);
        assert_eq!(disconnected.last_success, connected.last_success);
    }

    #[tokio::test]
    async fn schedule_on_is_refused_when_the_manifest_defines_no_schedule() {
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with_schedule(dir.path(), Some(""));
        assert!(home.signed_manifest().unwrap().body().schedule.is_none());
        let error = turn_on(&home, None, false, &std::env::current_exe().unwrap(), None)
            .await
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("did not define automatic sending"),
            "{error:#}"
        );
        assert!(!home.file(device_config::FILE).exists());
        assert!(!home.file(APPLIED).exists());
    }

    #[tokio::test]
    async fn the_job_does_nothing_until_the_owner_agreed() {
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home(dir.path());
        let _gateway = unreachable_gateway(&home);
        run(&home, run_job(), &std::env::current_exe().unwrap())
            .await
            .unwrap();
        assert!(!home.file(STATE).exists(), "no probe, no claim");
        assert!(!home.file(JOB_LOG).exists());
    }

    /// Sets the modification time of `path` to `secs` Unix seconds, as an old wake would have.
    fn set_mtime(path: &Path, secs: i64) {
        let time = std::time::UNIX_EPOCH + Duration::from_secs(secs.unsigned_abs());
        std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(time)
            .unwrap();
    }

    fn mtime_secs(path: &Path) -> i64 {
        let since = std::fs::metadata(path)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        i64::try_from(since.as_secs()).unwrap()
    }

    fn now_secs() -> i64 {
        time::OffsetDateTime::now_utc().unix_timestamp()
    }

    /// A home whose job is installed: the installation record exists.
    fn installed_home(dir: &Path) -> Home {
        let home = Home(dir.to_path_buf());
        std::fs::write(home.file(APPLIED), b"{}").unwrap();
        home
    }

    /// The job as the OS starts it: through the entry of the library, which takes the home lock.
    async fn tick_through_the_entry(home: &Home) {
        let code = crate::run(
            crate::Invocation {
                home: Some(home.0.clone()),
                insecure_dev: false,
                command: crate::Command::Schedule { command: run_job() },
            },
            &std::env::current_exe().unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(code, std::process::ExitCode::SUCCESS);
    }

    #[test]
    fn a_wake_creates_the_empty_wake_file_and_the_next_wake_moves_its_time() {
        let dir = tempfile::tempdir().unwrap();
        let home = installed_home(dir.path());
        touch_wake(&home, &home);
        let path = home.file(JOB_WAKE);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0, "no data");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert!((mtime_secs(&path) - now_secs()).abs() <= 2);
        set_mtime(&path, now_secs() - 3600);
        touch_wake(&home, &home);
        assert!(
            (mtime_secs(&path) - now_secs()).abs() <= 2,
            "the new wake time"
        );
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
        assert_eq!(read_wake(&home, RunAs::User), Some(mtime_secs(&path)));
    }

    #[test]
    fn the_place_of_the_wake_is_made_before_the_first_start_of_the_job() {
        // macOS starts the job at load, before the installation record is saved: that first wake
        // must find its file and mark it.
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        prepare_wake(&home);
        assert!(wake_file_is_ours(&home.file(JOB_WAKE)));
        assert!(!home.file(APPLIED).exists());
        set_mtime(&home.file(JOB_WAKE), 1_000);
        touch_wake(&home, &home);
        assert!((mtime_secs(&home.file(JOB_WAKE)) - now_secs()).abs() <= 2);
        // A file of the owner stays as it is.
        std::fs::write(home.file(JOB_WAKE), b"my notes\n").unwrap();
        prepare_wake(&home);
        assert_eq!(std::fs::read(home.file(JOB_WAKE)).unwrap(), b"my notes\n");
    }

    #[test]
    fn preparing_the_wake_again_keeps_the_time_of_the_last_real_wake() {
        // A reinstall or an update runs `prepare_wake` on a file that is there: it is no wake.
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        prepare_wake(&home);
        set_mtime(&home.file(JOB_WAKE), 1_000);
        prepare_wake(&home);
        assert_eq!(mtime_secs(&home.file(JOB_WAKE)), 1_000);
        assert_eq!(read_wake(&home, RunAs::User), Some(1_000));
        // Missing, it is made: the first start finds its file.
        std::fs::remove_file(home.file(JOB_WAKE)).unwrap();
        prepare_wake(&home);
        assert!((mtime_secs(&home.file(JOB_WAKE)) - now_secs()).abs() <= 2);
    }

    #[test]
    fn a_wake_makes_no_file_for_a_job_that_is_not_installed() {
        // A hand-run `schedule run` in a home without an installation record leaves nothing.
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        touch_wake(&home, &home);
        assert!(!home.file(JOB_WAKE).exists());
    }

    #[test]
    fn a_wake_leaves_a_file_of_the_owner_with_the_same_name_alone() {
        let dir = tempfile::tempdir().unwrap();
        let home = installed_home(dir.path());
        std::fs::write(home.file(JOB_WAKE), b"my notes\n").unwrap();
        set_mtime(&home.file(JOB_WAKE), 1_000);
        touch_wake(&home, &home);
        assert_eq!(std::fs::read(home.file(JOB_WAKE)).unwrap(), b"my notes\n");
        assert_eq!(mtime_secs(&home.file(JOB_WAKE)), 1_000);
        assert_eq!(read_wake(&home, RunAs::User), None);
        // A link is not followed.
        #[cfg(unix)]
        {
            std::fs::remove_file(home.file(JOB_WAKE)).unwrap();
            let target = dir.path().join("target");
            std::fs::write(&target, b"").unwrap();
            set_mtime(&target, 1_000);
            std::os::unix::fs::symlink(&target, home.file(JOB_WAKE)).unwrap();
            touch_wake(&home, &home);
            assert_eq!(mtime_secs(&target), 1_000);
        }
    }

    #[test]
    fn a_wake_that_cannot_write_the_file_changes_nothing_and_does_not_panic() {
        let dir = tempfile::tempdir().unwrap();
        let home = installed_home(dir.path());
        touch_wake(&home, &Home(dir.path().join("missing folder")));
        assert!(!dir.path().join("missing folder").exists());
    }

    #[tokio::test]
    async fn every_wake_marks_the_wake_file_even_when_the_job_ends_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home(dir.path());
        let home = installed_home(&home.0);
        let _gateway = unreachable_gateway(&home);
        // Sending is off: the run ends before any check, and still it was a wake.
        tick_through_the_entry(&home).await;
        let wake = home.file(JOB_WAKE);
        assert_eq!(std::fs::metadata(&wake).unwrap().len(), 0);
        assert!(!home.file(STATE).exists(), "the wake file is no state");
        set_mtime(&wake, 1_000);
        tick_through_the_entry(&home).await;
        assert!(mtime_secs(&wake) > 1_000_000);
    }

    #[tokio::test]
    async fn a_wake_that_finds_the_home_busy_still_leaves_its_mark() {
        let dir = tempfile::tempdir().unwrap();
        let home = installed_home(dir.path());
        let writer = crate::home_lock::writer(&home.0).await.unwrap();
        // Another command holds the home: the tick does nothing, and it was a wake.
        tick_through_the_entry(&home).await;
        let wake = home.file(JOB_WAKE);
        assert!((mtime_secs(&wake) - now_secs()).abs() <= 5, "a wake");
        set_mtime(&wake, 1_000);
        tick_through_the_entry(&home).await;
        assert!(mtime_secs(&wake) > 1_000_000, "every busy wake moves it");
        assert!(!home.file(STATE).exists());
        drop(writer);
    }

    #[tokio::test]
    async fn an_idle_wake_writes_the_wake_file_and_leaves_the_saved_state_alone() {
        let dir = tempfile::tempdir().unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let probe = listener.local_addr().unwrap().to_string();
        let home = enrolled_home_with_schedule(dir.path(), Some(&vpn_table(&probe)));
        let home = installed_home(&home.0);
        let _gateway = unreachable_gateway(&home);
        agree(&home);
        let now = now_secs();
        save(
            &home,
            STATE,
            &State {
                vpn_up: true,
                last_success: Some(now - 60),
                last_attempt: Some(now - 60),
                last_check: Some(now - 30),
                client_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
                format: STATE_FORMAT,
                ..State::default()
            },
        )
        .unwrap();
        let before = std::fs::read(home.file(STATE)).unwrap();
        let before_time = std::fs::metadata(home.file(STATE))
            .unwrap()
            .modified()
            .unwrap();
        tick_through_the_entry(&home).await;
        assert!(
            (mtime_secs(&home.file(JOB_WAKE)) - now).abs() <= 5,
            "the wake time is now"
        );
        assert_eq!(std::fs::read(home.file(STATE)).unwrap(), before);
        assert_eq!(
            std::fs::metadata(home.file(STATE))
                .unwrap()
                .modified()
                .unwrap(),
            before_time,
            "an idle wake does not write the state"
        );
        drop(listener);
    }

    #[test]
    fn the_wake_file_goes_with_the_job_files() {
        let (_dir, home) = home_with_removable_files();
        assert!(home.file(JOB_WAKE).exists());
        remove_home_schedule_files(&home).unwrap();
        assert!(!home.file(JOB_WAKE).exists());
    }

    #[test]
    fn a_file_of_the_owner_named_like_the_wake_file_stays_and_is_no_leftover() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        std::fs::write(home.file(JOB_WAKE), b"my notes\n").unwrap();
        assert!(!home_schedule_has_leftovers(&home));
        remove_home_schedule_files(&home).unwrap();
        assert_eq!(std::fs::read(home.file(JOB_WAKE)).unwrap(), b"my notes\n");
        // The client's own, empty, is a leftover and goes.
        std::fs::write(home.file(JOB_WAKE), b"").unwrap();
        assert!(home_schedule_has_leftovers(&home));
        remove_home_schedule_files(&home).unwrap();
        assert!(!home.file(JOB_WAKE).exists());
    }

    #[tokio::test]
    async fn the_job_does_nothing_when_the_signed_manifest_has_no_schedule() {
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with_schedule(dir.path(), Some(""));
        let _gateway = unreachable_gateway(&home);
        agree(&home);
        run(&home, run_job(), &std::env::current_exe().unwrap())
            .await
            .unwrap();
        assert!(!home.file(STATE).exists());
    }

    #[tokio::test]
    async fn hostname_probe_without_home() {
        const ADDRESS: &str = "OPEN_PACT_TEST_PROBE_ADDRESS";
        if let Ok(address) = std::env::var(ADDRESS) {
            assert!(std::env::var_os("HOME").is_none());
            let cli = crate::Invocation {
                home: None,
                insecure_dev: false,
                command: crate::Command::Schedule {
                    command: Command::Probe {
                        address,
                        name: None,
                    },
                },
            };
            assert_eq!(
                crate::run(cli, &std::env::current_exe().unwrap())
                    .await
                    .unwrap(),
                std::process::ExitCode::SUCCESS
            );
            return;
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "schedule::tests::hostname_probe_without_home",
                "--nocapture",
            ])
            .env_remove("HOME")
            .env(
                ADDRESS,
                format!("localhost:{}", listener.local_addr().unwrap().port()),
            )
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn dropping_guard_unlocks_even_with_an_inherited_descriptor() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        let guard = lock(&home).unwrap();
        let inherited = guard.0.try_clone().unwrap();
        assert!(lock(&home).is_err());
        drop(guard);
        assert!(lock(&home).is_ok());
        drop(inherited);
    }

    #[test]
    fn system_state_lock_allows_removal_of_the_locked_state_directory() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state").join("fictional-hash");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::write(state.join(STATE), "{}").unwrap();
        let home = Home(state.clone());
        let guard = lock_system_state(&home).unwrap();
        let error = lock_system_state(&home).err().unwrap();
        assert!(error.to_string().contains("retry this command"));
        std::fs::remove_dir_all(&state).unwrap();
        drop(guard);
        assert!(!state.exists());
        assert!(dir.path().join("state/fictional-hash.lock").exists());
    }

    #[test]
    fn a_state_lock_held_by_a_tick_is_awaited_and_then_taken() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().join("state").join("fictional-hash"));
        let mut tick = Some(lock_system_state(&home).unwrap());
        let mut sleeps = Vec::new();
        let taken = retry_while_state_in_use(
            SYSTEM_WAIT,
            SYSTEM_WAIT_STEP,
            |pause| {
                sleeps.push(pause);
                if sleeps.len() == 3 {
                    tick = None;
                }
            },
            || lock_system_state(&home),
        );
        assert!(taken.is_ok());
        assert_eq!(sleeps, vec![SYSTEM_WAIT_STEP; 3]);
        assert!(tick.is_none());
    }

    #[test]
    fn the_state_lock_wait_ends_at_its_budget_with_the_same_error() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().join("state").join("fictional-hash"));
        let _tick = lock_system_state(&home).unwrap();
        let mut slept = Duration::ZERO;
        let error = retry_while_state_in_use(
            SYSTEM_WAIT,
            SYSTEM_WAIT_STEP,
            |pause| slept += pause,
            || lock_system_state(&home),
        )
        .err()
        .unwrap();
        assert_eq!(slept, SYSTEM_WAIT);
        assert!(
            error
                .to_string()
                .contains("SYSTEM job state is in use; retry this command")
        );
    }

    #[test]
    fn another_lock_error_is_not_retried() {
        let mut calls = 0;
        let error = retry_while_state_in_use(
            SYSTEM_WAIT,
            SYSTEM_WAIT_STEP,
            |_| panic!("no wait for another error"),
            || -> Result<()> {
                calls += 1;
                bail!("cannot lock SYSTEM job state")
            },
        )
        .err()
        .unwrap();
        assert_eq!(calls, 1);
        assert!(error.to_string().contains("cannot lock"));
    }

    #[test]
    fn the_system_removal_ends_the_task_before_it_waits_for_the_state_lock() {
        let job = Job::new(Path::new("client.exe"), Path::new("fixture-home")).unwrap();
        let machine = Path::new(MACHINE);
        let end = windows_end_task_script(&job, false, machine);
        assert!(end.contains("IsSystemTask $task"));
        assert!(end.find("$task.Enabled = $false").unwrap() < end.find("$task.Stop(0)").unwrap());
        assert!(!windows_end_task_script(&job, true, machine).contains("$task.Stop"));
        // The original state is printed only after the end of the task is confirmed.
        assert!(end.find("'disabled'").unwrap() > end.find("still runs").unwrap());
        assert!(!windows_end_task_script(&job, true, machine).contains("'disabled'"));
    }

    /// An end that is not confirmed fails the removal. Each case of the review: an instance or a
    /// running state after the wait, a failed read that is not "not found", and an enable flag that
    /// did not stick. The task is enabled again only when it was enabled before.
    #[test]
    fn the_system_task_end_fails_unless_it_is_confirmed() {
        let job = Job::new(Path::new("client.exe"), Path::new("fixture-home")).unwrap();
        let end = windows_end_task_script(&job, false, Path::new(MACHINE));
        // The flag is read again after it is set, and a flag that stays on is an error.
        let set = end.find("$task.Enabled = $false").unwrap();
        let confirm = end.find("the SYSTEM job is still turned on").unwrap();
        assert!(
            set < confirm && confirm < end.find("$task.Stop(0)").unwrap(),
            "{end}"
        );
        assert!(end.contains("open-pact could not turn the SYSTEM job off"));
        // The wait ends the removal with an error when an instance or the running state is left.
        let wait = end.find("Start-Sleep").unwrap();
        let still_runs = end.find("the SYSTEM job still runs").unwrap();
        assert!(wait < still_runs, "{end}");
        assert!(end.contains("$running -ne 0 -or [int]$task.State -eq 4"));
        // Only "not found" (HRESULT 2) ends the wait quietly; every other read error is rethrown.
        assert!(end.contains("($failure.HResult -band 0xffff) -ne 2) { throw }"));
        assert!(!end.contains("catch { break }"));
        // The wait uses a monotonic stopwatch, not the wall clock.
        assert!(end.contains("[Diagnostics.Stopwatch]::StartNew()"));
        assert!(end.contains("$watch.Elapsed.TotalSeconds -lt 15"));
        assert!(!end.contains("Get-Date"));
        // An error enables the task again, only when it was enabled before, then fails the call.
        let restore = end.find("if ($wasEnabled) {").unwrap();
        let rethrow = end.find("throw $message").unwrap();
        assert!(still_runs < restore && restore < rethrow, "{end}");
        // Nothing can fail after the original state is printed.
        assert!(end.find("Write-Output").unwrap() > rethrow);
        assert!(end.trim_end().ends_with("}"));
    }

    /// A restore that fails after the stop failed must not hide the restore error. The call names
    /// both failures, so the user learns that the task may stay disabled.
    #[test]
    fn a_failed_restore_is_reported_with_the_stop_failure() {
        let job = Job::new(Path::new("client.exe"), Path::new("fixture-home")).unwrap();
        let end = windows_end_task_script(&job, false, Path::new(MACHINE));
        let catch = end.find("$message = $_.Exception.Message").unwrap();
        let restore_error = end.find("could not be turned on again").unwrap();
        assert!(catch < restore_error, "{end}");
        assert!(end.contains("the stop of the SYSTEM job could not be confirmed: "));
        assert!(end.contains("+ $_.Exception.Message)"), "{end}");
        // The restore error is no longer swallowed by an empty catch.
        assert!(!end.contains("$restore.Enabled = $true } catch {}"));
        assert!(end.find("throw $message").unwrap() > restore_error);
    }

    /// The restore enables only the task that it has just loaded, when that task is still this
    /// machine's SYSTEM job. Any other task is left disabled, and the error says why.
    #[test]
    fn the_restore_enables_only_a_task_that_is_still_ours() {
        let job = Job::new(Path::new("client.exe"), Path::new("fixture-home")).unwrap();
        let end = windows_end_task_script(&job, false, Path::new(MACHINE));
        let load = end.find("$restore = $folder.GetTask(").unwrap();
        let owner = end
            .find("if (-not ((IsSystemTask $restore) -and (IsOurs $restore $machine)))")
            .unwrap();
        let enable = end.find("$restore.Enabled = $true").unwrap();
        assert!(load < owner && owner < enable, "{end}");
        assert!(end.contains("the task is no longer owned by this machine client"));
    }

    /// The scheduler can start a tick just before the disable. That tick prepares its state folder
    /// before it takes the lock, so a removal that returns while it still runs can leave the folder.
    #[test]
    fn the_system_removal_waits_until_no_tick_of_the_task_is_left() {
        let job = Job::new(Path::new("client.exe"), Path::new("fixture-home")).unwrap();
        let machine = Path::new(MACHINE);
        let end = windows_end_task_script(&job, false, machine);
        let stop = end.find("$task.Stop(0)").unwrap();
        let wait = end.find("GetInstances(0).Count").unwrap();
        let sleep = end.find("Start-Sleep -Milliseconds 250").unwrap();
        assert!(stop < wait && wait < sleep, "{end}");
        assert!(end.contains("[int]$task.State -ne 4"));
        // Only a task that is ours is waited for, and a resume does not wait.
        assert!(end.find("IsOurs $task $machine").unwrap() < wait);
        assert!(!windows_end_task_script(&job, true, machine).contains("GetInstances"));
    }

    /// Records the steps of a SYSTEM removal in the order that they run.
    struct RecordedRemoval {
        calls: std::cell::RefCell<Vec<&'static str>>,
        was_enabled: bool,
        end: Option<&'static str>,
        state: Option<PathBuf>,
        lock: Option<&'static str>,
        remove_task: Option<&'static str>,
        state_read: Option<&'static str>,
        resume: Option<&'static str>,
    }

    impl RecordedRemoval {
        fn new() -> Self {
            Self {
                calls: Default::default(),
                was_enabled: true,
                end: None,
                state: Some(PathBuf::from("state")),
                lock: None,
                remove_task: None,
                state_read: None,
                resume: None,
            }
        }

        fn note(&self, call: &'static str) {
            self.calls.borrow_mut().push(call);
        }

        fn calls(&self) -> Vec<&'static str> {
            self.calls.borrow().clone()
        }
    }

    impl SystemRemovalSteps for RecordedRemoval {
        type Lock = ();

        fn end_task(&self) -> Result<bool> {
            self.note("end");
            match self.end {
                Some(message) => bail!("{message}"),
                None => Ok(self.was_enabled),
            }
        }

        fn existing_state(&self) -> Result<Option<PathBuf>> {
            self.note("lookup");
            match self.state_read {
                Some(message) => bail!("{message}"),
                None => Ok(self.state.clone()),
            }
        }

        fn lock_state(&self, _state: &Path) -> Result<()> {
            self.note("lock");
            match self.lock {
                Some(message) => bail!("{message}"),
                None => Ok(()),
            }
        }

        fn remove_task(&self) -> Result<()> {
            self.note("remove task");
            match self.remove_task {
                Some(message) => bail!("{message}"),
                None => Ok(()),
            }
        }

        fn remove_state(&self, _state: &Path) -> std::io::Result<()> {
            self.note("remove state");
            Ok(())
        }

        fn resume_task(&self) -> Result<()> {
            self.note("resume");
            match self.resume {
                Some(message) => bail!("{message}"),
                None => Ok(()),
            }
        }

        fn task_label(&self) -> String {
            "fixture-task".to_owned()
        }
    }

    /// The state folder is looked up only after the task end is confirmed: a tick that is still
    /// running can create the folder after an earlier lookup.
    #[test]
    fn the_system_removal_looks_up_the_state_only_after_the_task_ended() {
        let steps = RecordedRemoval::new();
        run_system_removal(&steps).unwrap();
        assert_eq!(
            steps.calls(),
            ["end", "lookup", "lock", "remove task", "remove state"]
        );
    }

    /// An end that is not confirmed fails the removal before any lookup, lock or removal. The end
    /// step enabled the task again, so the removal does not resume it a second time.
    #[test]
    fn an_unconfirmed_task_end_stops_the_system_removal_at_once() {
        let mut steps = RecordedRemoval::new();
        steps.end = Some("the SYSTEM job still runs");
        let error = run_system_removal(&steps).unwrap_err();
        assert_eq!(steps.calls(), ["end"]);
        assert!(format!("{error:#}").contains("the SYSTEM job still runs"));
        assert!(format!("{error:#}").contains("stopped before task or binary cleanup"));
    }

    /// A task that the owner had disabled stays disabled when the removal fails later.
    #[test]
    fn a_failed_system_removal_resumes_only_a_task_that_was_enabled() {
        for (was_enabled, resumed) in [(true, true), (false, false)] {
            let mut steps = RecordedRemoval::new();
            steps.was_enabled = was_enabled;
            steps.lock = Some("another schedule command is running");
            run_system_removal(&steps).unwrap_err();
            assert_eq!(steps.calls().contains(&"resume"), resumed, "{was_enabled}");
            assert!(!steps.calls().contains(&"remove task"));

            let mut steps = RecordedRemoval::new();
            steps.was_enabled = was_enabled;
            steps.remove_task = Some("denied");
            let error = run_system_removal(&steps).unwrap_err();
            assert_eq!(steps.calls().contains(&"resume"), resumed, "{was_enabled}");
            assert!(format!("{error:#}").contains("SYSTEM cleanup incomplete"));
            assert!(format!("{error:#}").contains("task fixture-task: denied"));
        }
    }

    /// A failed resume after a failed state read reports both errors, so the user learns that the
    /// SYSTEM job may stay disabled.
    #[test]
    fn a_failed_resume_after_a_state_read_failure_reports_both_errors() {
        let mut steps = RecordedRemoval::new();
        steps.state_read = Some("the state folder is locked by another user");
        steps.resume = Some("the SYSTEM job could not be turned on");
        let error = format!("{:#}", run_system_removal(&steps).unwrap_err());
        assert_eq!(steps.calls(), ["end", "lookup", "resume"]);
        assert!(
            error.contains("the state folder is locked by another user"),
            "{error}"
        );
        assert!(
            error.contains("the SYSTEM job could not be turned on"),
            "{error}"
        );
        assert!(error.contains("may stay disabled"), "{error}");
    }

    /// A resume that works after a failed state read reports only the removal error.
    #[test]
    fn a_working_resume_after_a_state_read_failure_reports_only_the_removal_error() {
        let mut steps = RecordedRemoval::new();
        steps.state_read = Some("the state folder is locked by another user");
        let error = format!("{:#}", run_system_removal(&steps).unwrap_err());
        assert_eq!(steps.calls(), ["end", "lookup", "resume"]);
        assert!(
            error.contains("the state folder is locked by another user"),
            "{error}"
        );
        assert!(!error.contains("may stay disabled"), "{error}");
    }

    /// A failed resume after a failed task removal reports both errors too.
    #[test]
    fn a_failed_resume_after_an_unregister_failure_reports_both_errors() {
        let mut steps = RecordedRemoval::new();
        steps.remove_task = Some("denied");
        steps.resume = Some("the SYSTEM job could not be turned on");
        let error = format!("{:#}", run_system_removal(&steps).unwrap_err());
        assert!(error.contains("task fixture-task: denied"), "{error}");
        assert!(
            error.contains("the SYSTEM job could not be turned on"),
            "{error}"
        );
        assert!(error.contains("may stay disabled"), "{error}");
    }

    /// The resume turns the task on only after the ownership check, and a failure to turn it on
    /// is an error, not an empty catch.
    #[test]
    fn a_resume_script_checks_ownership_and_fails_when_the_enable_fails() {
        let job = Job::new(Path::new("client.exe"), Path::new("fixture-home")).unwrap();
        let resume = windows_end_task_script(&job, true, Path::new(MACHINE));
        assert!(!resume.contains("catch {}"), "{resume}");
        let owner = resume
            .find("(IsSystemTask $task) -and (IsOurs $task $machine)) {")
            .unwrap();
        let enable = resume.find("$task.Enabled = $true").unwrap();
        assert!(owner < enable, "{resume}");
        assert!(
            resume.contains("open-pact could not turn the SYSTEM job on again"),
            "{resume}"
        );
    }

    #[test]
    fn a_user_task_is_stopped_and_has_ended_before_it_is_deleted() {
        let job = Job::new(Path::new("client.exe"), Path::new("fixture-home")).unwrap();
        let script = windows_uninstall_script(&job, false, Path::new(MACHINE));
        let disable = script.find("$task.Enabled = $false").unwrap();
        let confirmed = script.find("the job is still turned on").unwrap();
        let stop = script.find("$task.Stop(0)").unwrap();
        let wait = script.find("GetInstances(0).Count").unwrap();
        let still_running = script.find("the job still runs").unwrap();
        let delete = script.find("$folder.DeleteTask").unwrap();
        assert!(
            disable < confirmed
                && confirmed < stop
                && stop < wait
                && wait < still_running
                && still_running < delete
        );
        // A turn-off that fails stops the script. Nothing swallows it.
        assert!(!script.contains("$task.Enabled = $false }} catch {{}}"));
        assert!(!script.contains("$task.Enabled = $false } catch {}"));
        assert!(script.contains("open-pact could not turn the job off"));
        // Only a user task is stopped here: a SYSTEM task has its own held removal.
        assert!(script.contains("-not (IsSystemTask $task)"));
    }

    fn observed_for_listing(exists: bool, system: bool, leftovers: bool) -> Observed {
        Observed {
            exists,
            matches: false,
            system,
            leftovers,
            protected_leftovers: leftovers,
            windows_task: None,
        }
    }

    #[test]
    fn the_list_shows_a_system_job_that_a_standard_user_cannot_read_instead_of_failing() {
        let windows = open_pact_core::Os::Windows;
        let denied = || Err(anyhow::anyhow!("Access is denied"));
        // A standard user whose config says SYSTEM, or whom Windows denies: unconfirmed.
        assert_eq!(
            seen_job(denied(), windows, false, true).unwrap(),
            Seen::Unconfirmed
        );
        assert_eq!(
            seen_job(denied(), windows, false, false).unwrap(),
            Seen::Unconfirmed
        );
        // An elevated process, or another failure, still fails: nothing is guessed.
        assert!(seen_job(denied(), windows, true, true).is_err());
        assert!(seen_job(Err(anyhow::anyhow!("no powershell")), windows, false, false).is_err());
        assert!(seen_job(denied(), open_pact_core::Os::Linux, false, true).is_err());
    }

    #[test]
    fn the_list_names_the_state_that_a_removed_system_task_left() {
        let linux = open_pact_core::Os::Linux;
        assert_eq!(
            seen_job(
                Ok(observed_for_listing(false, false, true)),
                linux,
                true,
                false
            )
            .unwrap(),
            Seen::StateOnly
        );
        assert_eq!(
            seen_job(
                Ok(observed_for_listing(true, true, false)),
                linux,
                true,
                false
            )
            .unwrap(),
            Seen::System
        );
        assert_eq!(
            seen_job(
                Ok(observed_for_listing(true, false, false)),
                linux,
                true,
                false
            )
            .unwrap(),
            Seen::User
        );
        assert_eq!(
            seen_job(
                Ok(observed_for_listing(false, false, false)),
                linux,
                true,
                false
            )
            .unwrap(),
            Seen::Nothing
        );
    }

    #[test]
    fn a_system_task_is_seen_through_its_registration_and_never_through_the_config() {
        let read = |seen| system_registration(seen, || Ok(Some("task-xml-a".into()))).unwrap();
        assert_eq!(
            read(Seen::System),
            Some(SystemRegistration::Read(Some("task-xml-a".into())))
        );
        // A standard account cannot read a SYSTEM task: it never calls the reader.
        let unreadable =
            system_registration(Seen::Unconfirmed, || panic!("nothing is read")).unwrap();
        assert_eq!(unreadable, Some(SystemRegistration::Unreadable));
        for seen in [Seen::Nothing, Seen::User, Seen::StateOnly] {
            assert_eq!(read(seen), None, "{seen:?}");
        }
        assert!(system_registration(Seen::System, || bail!("denied")).is_err());
    }

    #[test]
    fn the_removal_checks_the_registration_that_the_owner_approved() {
        let home = Home(PathBuf::from("/home/example/.config/open-pact"));
        let executable = Path::new("/fictional/open-pact-client");
        let approved = |identity: Option<&str>| device_config::StoppedJob {
            id: "org.open-pact.report.0123456789abcdef".into(),
            identity: identity.map(str::to_owned),
            system: false,
        };
        let _now = FakeIdentity::now(Some("registration-a"));
        verify_approved_stop(&home, executable, &approved(Some("registration-a"))).unwrap();
        // Registered another way now: another process replaced it since the owner approved.
        let error =
            verify_approved_stop(&home, executable, &approved(Some("registration-b"))).unwrap_err();
        assert!(error.is::<crate::errors::JobChanged>(), "{error:#}");
        // A job without a recorded registration cannot be checked: it is refused.
        let error = verify_approved_stop(&home, executable, &approved(None)).unwrap_err();
        assert!(error.is::<crate::errors::JobChanged>(), "{error:#}");
        // A job that is gone already is no change.
        drop(_now);
        let _gone = FakeIdentity::now(None);
        verify_approved_stop(&home, executable, &approved(Some("registration-a"))).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_join_that_stops_a_job_checks_its_registration_under_the_schedule_lock() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().join("client"));
        std::fs::create_dir_all(&home.0).unwrap();
        let executable = std::env::current_exe().unwrap();
        let approved = device_config::StoppedJob {
            id: "org.open-pact.report.0123456789abcdef".into(),
            identity: Some("registration-a".into()),
            system: false,
        };
        // Another process registered the job again between the list and the removal.
        let _now = FakeIdentity::now(Some("registration-b"));
        let error = turn_off_approved(&home, &executable, &approved)
            .await
            .unwrap_err();
        assert!(error.is::<crate::errors::JobChanged>(), "{error:#}");
        // The job that was approved is the one that is there: the step goes on.
        drop(_now);
        let _same = FakeIdentity::now(Some("registration-a"));
        turn_off_approved(&home, &executable, &approved)
            .await
            .unwrap();
    }

    #[test]
    fn an_uninstall_removes_the_user_job_and_only_names_a_system_job() {
        let home = Path::new("/home/example/.config/open-pact");
        let windows = open_pact_core::Os::Windows;
        let user = jobs_of(Seen::User, home, windows).unwrap();
        let (id, location) = user.user.clone().expect("the user job is listed");
        assert!(location.contains("runs as you"), "{location}");
        assert_eq!(user.system, None);
        for seen in [Seen::System, Seen::Unconfirmed, Seen::StateOnly] {
            let jobs = jobs_of(seen, home, windows).unwrap();
            assert_eq!(jobs.user, None, "{seen:?} is never removed");
            let note = jobs.system.expect("a SYSTEM job is named");
            assert!(note.contains(&id) && note.contains("stays"), "{note}");
            assert!(
                note.contains("MSI") || note.contains("package uninstall"),
                "{note}"
            );
        }
        assert_eq!(
            jobs_of(Seen::Nothing, home, windows).unwrap(),
            InstalledJobs {
                user: None,
                user_identity: None,
                system_registration: None,
                system: None
            }
        );
    }

    #[test]
    fn only_the_approved_user_job_is_removed_and_any_other_state_is_a_new_list() {
        assert!(approved_removal(Seen::User, "job-a", "job-a").unwrap());
        assert!(!approved_removal(Seen::Nothing, "job-a", "job-a").unwrap());
        assert!(!approved_removal(Seen::StateOnly, "job-a", "job-a").unwrap());
        for (seen, current) in [
            (Seen::User, "job-b"),
            (Seen::System, "job-a"),
            (Seen::Unconfirmed, "job-a"),
        ] {
            let error = approved_removal(seen, current, "job-a").unwrap_err();
            assert!(
                format!("{error:#}").contains("Run uninstall again for a new list"),
                "{seen:?}: {error:#}"
            );
        }
    }

    #[test]
    fn every_change_of_a_system_task_checks_who_runs_it_in_the_same_script() {
        let job = Job::new(Path::new("client.exe"), Path::new("fixture-home")).unwrap();
        let machine = Path::new(MACHINE);
        let literal = powershell_literal(MACHINE);
        // Stopping, removing and replacing each query the task again and check the principal and
        // the action before the first change. A SYSTEM task that is not ours is never changed.
        let end = windows_end_task_script(&job, false, machine);
        assert!(end.contains(&format!("$machine = {literal}")));
        assert!(end.contains("(IsSystemTask $task) -and (IsOurs $task $machine)"));
        assert!(end.find("IsOurs $task $machine").unwrap() < end.find("$task.Enabled").unwrap());
        let remove = windows_uninstall_script(&job, true, machine);
        assert!(remove.contains(&format!("$machine = {literal}")));
        assert!(
            remove.find("-not (IsOurs $task $machine)").unwrap()
                < remove.find("DeleteTask").unwrap()
        );
        let replace = windows_clear_for_system_script(&job, machine);
        assert!(replace.contains(&format!("$machine = {literal}")));
        assert!(
            replace.find("-not (IsOurs $task $machine)").unwrap()
                < replace.find("DeleteTask").unwrap()
        );
        // The limited removal still stops at a SYSTEM task before it changes anything.
        let limited = windows_uninstall_script(&job, false, machine);
        assert!(limited.find("if (-not $false)").unwrap() < limited.find("DeleteTask").unwrap());
        // A task with a group principal has no user id: it is not a SYSTEM task.
        let query = windows_task_query_script(&job);
        assert!(query.contains("[string]$task.Definition.Principal.UserId"));
        assert!(query.contains("if (-not $user) { return $false }"));
        // The same line of ownership holds the action: one action, the machine path, no control character.
        assert!(query.contains("$actions.Count -ne 1"));
        assert!(query.contains(r"[\x00-\x1f\x7f]"));
        // One path rule for both boundaries: the action and the machine path both lose a leading
        // \\?\ and compare without case, as `same_windows_path` does in Rust.
        assert!(query.contains(r"StartsWith('\\?\', [StringComparison]::OrdinalIgnoreCase)"));
        assert!(query.contains("[string]::Equals((NormalPath $path), (NormalPath $machine), [System.StringComparison]::OrdinalIgnoreCase)"));
        assert!(!query.contains("$path -eq $machine"));
    }

    #[test]
    fn the_extended_spelling_of_the_machine_path_reaches_every_system_mutation() {
        let job = Job::new(Path::new("client.exe"), Path::new("fixture-home")).unwrap();
        // A task that Task Scheduler returns with the extended prefix is the machine client's own
        // for the classifier (`a_task_is_classified_by_its_principal_and_its_actions`). Each
        // script that changes a SYSTEM task applies the same rule to the action and to Q, whichever
        // of the two carries the prefix.
        for machine in [MACHINE.to_owned(), format!(r"\\?\{MACHINE}")] {
            let machine = Path::new(&machine);
            let literal = powershell_literal(&machine.to_string_lossy());
            for script in [
                windows_uninstall_script(&job, true, machine),
                windows_clear_for_system_script(&job, machine),
                windows_end_task_script(&job, false, machine),
            ] {
                assert!(
                    script.contains(&format!("$machine = {literal}")),
                    "{script}"
                );
                assert!(script.contains("[string]::Equals((NormalPath $path), (NormalPath $machine), [System.StringComparison]::OrdinalIgnoreCase)"));
                assert!(script.contains("function NormalPath"));
                assert!(
                    script.find("function NormalPath").unwrap()
                        < script.find("function IsOurs").unwrap()
                );
            }
        }
        assert!(same_windows_path(
            Path::new(&format!(r"\\?\{MACHINE}")),
            Path::new(MACHINE)
        ));
    }

    #[test]
    fn a_user_job_is_registered_in_the_call_that_checks_for_a_system_task() {
        let job = Job::new(
            Path::new(r"C:\Users\a b\open-pact-client.exe"),
            Path::new(r"C:\Users\a b\pact"),
        )
        .unwrap();
        let args = job.schtasks_install(TaskRunAs::CurrentUser);
        let script = windows_register_user_script(&job, &args);
        // The query, the refusal and the create are one script: the refusal comes first.
        let query = script.find("$folder.GetTask(").unwrap();
        let refusal = script
            .find("if ($null -ne $task -and (IsSystemTask $task))")
            .unwrap();
        let create = script.find("[Diagnostics.Process]::Start($info)").unwrap();
        assert!(query < refusal && refusal < create);
        assert!(script.contains("a SYSTEM task for this home exists"));
        assert!(script.contains("schtasks.exe"));
        // The line that the script gives `schtasks` holds the same arguments, with the `/F` of a
        // user task, and parses back to them.
        let line = args
            .iter()
            .map(|arg| windows_command_line_arg(arg))
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(split_windows_args(&line), args);
        assert!(script.contains(&format!("$info.Arguments = {}", powershell_literal(&line))));
        assert!(args.contains(&"/F".to_owned()) && args.contains(&"LIMITED".to_owned()));
        assert!(!script.contains("/RU"), "no principal is set: {script}");
    }

    /// A SYSTEM job's home, the state folder of its wake and the profile it reads. The profile is
    /// listed as a user account, as `validate_user_home` needs.
    fn system_wake_home() -> (
        tempfile::TempDir,
        Home,
        Home,
        PathBuf,
        crate::machine::ProfileGuard,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("profile");
        std::fs::create_dir(&profile).unwrap();
        let listed = crate::machine::list_profiles(&[&profile]);
        let pact = dir.path().join("pact");
        std::fs::create_dir(&pact).unwrap();
        let home = enrolled_home(&pact);
        let mut config = DeviceConfig::load(&home).unwrap();
        config.run_as = RunAs::System;
        config.save(&home).unwrap();
        let state = dir.path().join("state");
        std::fs::create_dir(&state).unwrap();
        (dir, home, Home(state), profile, listed)
    }

    fn system_wake_marker() -> String {
        format!("{} {MACHINE}", env!("CARGO_PKG_VERSION"))
    }

    #[test]
    fn a_system_wake_rewrites_its_outdated_task_once_per_version() {
        let (_dir, home, state, profile, _listed) = system_wake_home();
        let args = machine_args(&home.0, &profile);
        let mut old = task_state(&[(MACHINE, &args)]);
        old.repetition = Some("PT5M".into());
        let observed_for = std::cell::RefCell::new(None);
        let rewritten = std::cell::RefCell::new(Vec::new());
        let first = refresh_system_job_with(
            &home,
            &state,
            Path::new(MACHINE),
            &profile,
            || Ok(()),
            |desired| {
                *observed_for.borrow_mut() = Some(desired.clone());
                Ok(observed_task("system", &old))
            },
            |job, _| {
                rewritten
                    .borrow_mut()
                    .push((job.argv.clone(), job.log.clone()));
                Ok(())
            },
        );
        assert!(first.unwrap());
        assert_eq!(
            observed_for.borrow().clone(),
            Some(Applied {
                run_as: RunAs::System,
                executable: PathBuf::from(MACHINE),
                user_home: Some(profile.clone()),
            })
        );
        let rewritten = rewritten.borrow();
        assert_eq!(rewritten.len(), 1);
        let expected: Vec<String> = [
            MACHINE,
            "--home",
            home.0.to_str().unwrap(),
            "schedule",
            "run",
            "--system",
            "--user-home",
            profile.to_str().unwrap(),
        ]
        .map(str::to_owned)
        .to_vec();
        assert_eq!(rewritten[0].0, expected);
        assert_eq!(rewritten[0].1, state.file(JOB_LOG).to_str().unwrap());
        assert_eq!(
            state.read_json::<String>(JOB_REFRESH).unwrap(),
            Some(system_wake_marker())
        );
        // The same version and path does not look again.
        let second = refresh_system_job_with(
            &home,
            &state,
            Path::new(MACHINE),
            &profile,
            || Ok(()),
            |_| unreachable!("one look for each client version"),
            |_, _| unreachable!("one rewrite for each client version"),
        );
        assert!(!second.unwrap());
    }

    #[test]
    fn a_system_wake_leaves_a_current_task_and_a_task_it_does_not_own() {
        for name in [
            "current",
            "another program",
            "a user task",
            "a missing task",
        ] {
            let (_dir, home, state, profile, _listed) = system_wake_home();
            let args = machine_args(&home.0, &profile);
            let observed = match name {
                "current" => observed_task("system", &task_state(&[(MACHINE, &args)])),
                "another program" => observed_task(
                    "system",
                    &task_state(&[(r"C:\other\open-pact-client.exe", &args)]),
                ),
                "a user task" => observed_task("user", &task_state(&[(MACHINE, &args)])),
                _ => Observed::default(),
            };
            let result = refresh_system_job_with(
                &home,
                &state,
                Path::new(MACHINE),
                &profile,
                || Ok(()),
                |_| Ok(observed),
                |_, _| unreachable!("{name}: nothing to rewrite"),
            );
            assert!(!result.unwrap(), "{name}");
            assert_eq!(
                state.read_json::<String>(JOB_REFRESH).unwrap(),
                Some(system_wake_marker()),
                "{name}"
            );
        }
    }

    #[test]
    fn a_system_wake_leaves_a_home_whose_owner_chose_a_user_job() {
        let (_dir, home, state, profile, _listed) = system_wake_home();
        let mut config = DeviceConfig::load(&home).unwrap();
        config.run_as = RunAs::User;
        config.save(&home).unwrap();
        let result = refresh_system_job_with(
            &home,
            &state,
            Path::new(MACHINE),
            &profile,
            || Ok(()),
            |_| unreachable!("a user job is not looked at"),
            |_, _| unreachable!("a user job is not rewritten"),
        );
        assert!(!result.unwrap());
    }

    #[test]
    fn a_failed_system_rewrite_waits_for_the_next_client_version() {
        let (_dir, home, state, profile, _listed) = system_wake_home();
        let args = machine_args(&home.0, &profile);
        let mut old = task_state(&[(MACHINE, &args)]);
        old.repetition = Some("PT5M".into());
        let failed = refresh_system_job_with(
            &home,
            &state,
            Path::new(MACHINE),
            &profile,
            || Ok(()),
            |_| Ok(observed_task("system", &old)),
            |_, _| bail!("the scheduler refused"),
        );
        assert!(
            failed.is_err(),
            "the first failure reaches the caller to log"
        );
        assert_eq!(
            state.read_json::<String>(JOB_REFRESH).unwrap(),
            Some(system_wake_marker())
        );
        let next = refresh_system_job_with(
            &home,
            &state,
            Path::new(MACHINE),
            &profile,
            || Ok(()),
            |_| unreachable!("one attempt for each client version"),
            |_, _| unreachable!(),
        );
        assert!(!next.unwrap());
        // A marker of another client version looks again.
        save(&state, JOB_REFRESH, &"0.0.0 other").unwrap();
        let looked = std::cell::Cell::new(false);
        let again = refresh_system_job_with(
            &home,
            &state,
            Path::new(MACHINE),
            &profile,
            || Ok(()),
            |_| {
                looked.set(true);
                Ok(Observed::default())
            },
            |_, _| unreachable!(),
        );
        assert!(!again.unwrap());
        assert!(looked.get());
    }

    #[test]
    fn the_system_refresh_rewrites_only_our_own_task_in_place() {
        let job = Job::new(Path::new(MACHINE), Path::new("fixture-home"))
            .unwrap()
            .for_system(Path::new("/profile"))
            .unwrap();
        let script =
            windows_refresh_system_script(&job, Path::new(MACHINE), &task_state(&[(MACHINE, "")]));
        // The query, the ownership checks and the create are one script, in this order.
        let query = script.find("$folder.GetTask(").unwrap();
        let gone = script.find("if ($null -eq $task)").unwrap();
        let ours = script
            .find("if (-not (IsSystemTask $task) -or -not (IsOurs $task $machine))")
            .unwrap();
        let changed = script.find("changed after the check").unwrap();
        let write = script.find("$folder.RegisterTaskDefinition(").unwrap();
        assert!(query < gone && gone < ours && ours < changed && changed < write);
        assert!(script.contains("does not create it"));
        // The write updates the task that was read: TASK_UPDATE (4), never create-or-update (6),
        // and no schtasks /Create /F, which creates a task that is gone.
        assert!(
            script.contains(&format!(
                "$folder.RegisterTaskDefinition({}, $definition, 4, $systemUser, $null, 5)",
                powershell_literal(&job.id)
            )),
            "{script}"
        );
        for word in ["schtasks", "/Create", "/F", "Process]::Start", ", 6,"] {
            assert!(!script.contains(word), "{word}: {script}");
        }
        assert!(!script.contains("DeleteTask"), "never a delete: {script}");
        // The new command is what schtasks /TR would store: the quoted program, then the arguments.
        let arguments = job
            .argv
            .iter()
            .skip(1)
            .map(|arg| windows_arg(arg))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(script.contains(&format!(
            "$action.Path = {}",
            powershell_literal(&windows_arg(MACHINE))
        )));
        assert!(script.contains(&format!(
            "$action.Arguments = {}",
            powershell_literal(&arguments)
        )));
        assert!(script.contains("$triggers.Clear()"));
        // The verified principal of the task goes in explicitly, with the service-account logon type,
        // so the call does not fail with 0x80070534 when it runs as SYSTEM.
        let user = script
            .find("$systemUser = [string]$definition.Principal.UserId")
            .unwrap();
        assert!(ours < user && user < write, "{script}");
        assert!(!script.contains("4, $null, $null"), "{script}");
        assert!(script.contains("$trigger.Repetition.Interval = 'PT1M'"));
        assert!(script.contains("$trigger.StartBoundary = [DateTime]::Now"));
        assert!(script.contains("$definition.Principal.RunLevel = 1"));
        // The user job script keeps its own check and the same schtasks block.
        let user =
            windows_register_user_script(&job, &job.schtasks_install(TaskRunAs::CurrentUser));
        assert!(user.contains("schtasks.exe"));
        assert!(user.contains("a SYSTEM task for this home exists"));
    }

    #[test]
    fn the_system_refresh_writes_only_the_definition_it_decided_on() {
        let job = Job::new(Path::new(MACHINE), Path::new("fixture-home"))
            .unwrap()
            .for_system(Path::new("/profile"))
            .unwrap();
        let args = "--home fixture-home schedule run --system";
        let mut seen = task_state(&[(MACHINE, args)]);
        seen.repetition = Some("PT5M".into());
        let script = windows_refresh_system_script(&job, Path::new(MACHINE), &seen);
        assert!(script.contains("$seenNow.enabled -ne $true"), "{script}");
        assert!(script.contains(&powershell_literal("PT5M")), "{script}");
        assert!(script.contains(&powershell_literal(args)), "{script}");
        // The whole task XML is compared, not only the fields above: the hash that the decision
        // read is the one that the script reads again just before the write.
        assert!(script.contains("function TaskXmlHash"), "{script}");
        assert!(script.contains("xml_hash = TaskXmlHash $task"), "{script}");
        assert!(
            script.contains("([string]$seenNow.xml_hash -cne '0A1B2C3D')"),
            "{script}"
        );
        let mut replaced = seen.clone();
        replaced.xml_hash = "FFFF".into();
        let other = windows_refresh_system_script(&job, Path::new(MACHINE), &replaced);
        assert!(
            other.contains("([string]$seenNow.xml_hash -cne 'FFFF')"),
            "{other}"
        );
        assert_ne!(script, other);
        let changed = script.find("changed after the check").unwrap();
        let write = script.find("$folder.RegisterTaskDefinition(").unwrap();
        assert!(changed < write, "the check comes before the write");
    }

    #[test]
    fn a_system_wake_leaves_a_task_an_administrator_turned_off() {
        let (_dir, home, state, profile, _listed) = system_wake_home();
        let args = machine_args(&home.0, &profile);
        let mut off = task_state(&[(MACHINE, &args)]);
        off.enabled = false;
        off.repetition = Some("PT5M".into());
        let result = refresh_system_job_with(
            &home,
            &state,
            Path::new(MACHINE),
            &profile,
            || Ok(()),
            |_| Ok(observed_task("system", &off)),
            |_, _| unreachable!("a disabled task is not rewritten, because the rewrite enables it"),
        );
        assert!(!result.unwrap());
        assert_eq!(
            state.read_json::<String>(JOB_REFRESH).unwrap(),
            Some(system_wake_marker())
        );
    }

    #[test]
    fn a_user_wake_leaves_a_task_an_administrator_turned_off() {
        for enabled in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let (home, _plist, _job) = stale_launch_agent(dir.path());
            let mut seen = task_state(&[("C:\\open-pact\\open-pact-client.exe", "schedule run")]);
            seen.enabled = enabled;
            let rewritten = std::cell::Cell::new(false);
            let result = refresh_job_with(
                &home,
                Path::new("/opt/open-pact/open-pact-client"),
                open_pact_core::Os::Linux,
                Path::is_file,
                |_, _| {
                    Ok(Observed {
                        exists: true,
                        matches: false,
                        windows_task: Some(seen.clone()),
                        ..Observed::default()
                    })
                },
                |_| {
                    rewritten.set(true);
                    Ok(())
                },
            );
            assert_eq!(result.unwrap(), enabled, "enabled {enabled}");
            assert_eq!(rewritten.get(), enabled, "enabled {enabled}");
        }
    }

    #[test]
    fn a_system_task_is_created_without_force_after_the_old_one_is_gone() {
        let job = Job::new(Path::new(MACHINE), Path::new("fixture-home"))
            .unwrap()
            .for_system(Path::new("/profile"))
            .unwrap();
        let system = job.schtasks_install(TaskRunAs::System);
        assert!(!system.contains(&"/F".to_owned()), "{system:?}");
        let user = job.schtasks_install(TaskRunAs::CurrentUser);
        assert!(user.contains(&"/F".to_owned()), "{user:?}");
    }

    #[test]
    fn limited_uninstall_never_includes_protected_path_operations() {
        let job = Job::new(Path::new("client.exe"), Path::new("fixture-home")).unwrap();
        let script = windows_uninstall_script(&job, false, Path::new(MACHINE));
        for forbidden in [
            "ProgramFiles",
            "CommonApplicationData",
            "AssertProtected",
            "ResetSystemStateDirectory",
        ] {
            assert!(!script.contains(forbidden), "{forbidden}");
        }
        assert!(script.contains("schedule"));
    }

    #[test]
    fn state_is_persisted_and_commands_exclude_each_other() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        let guard = lock(&home).unwrap();
        assert!(lock(&home).is_err());
        let mut state = State::default();
        state.observe(true);
        state.acknowledged(123, checks::EventMarkerReads::default());
        save(&home, STATE, &state).unwrap();
        let stored: State = home.read_json(STATE).unwrap().unwrap();
        assert!(stored.vpn_up);
        assert_eq!(stored.last_success, Some(123));
        assert!(!stored.reconnect_pending);
        drop(guard);
        assert!(lock(&home).is_ok());
    }

    #[tokio::test]
    async fn an_old_open_pact_toml_starts_nothing_and_is_noted_once_in_the_job_log() {
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home(dir.path());
        let _gateway = unreachable_gateway(&home);
        std::fs::write(
            home.file(device_config::LEGACY_FILE),
            "[schedule]\nenabled = true\nrun_as = 'user'\nmode = 'vpn'\nvpn_probe = '127.0.0.1:1'\n",
        )
        .unwrap();
        run(&home, run_job(), &std::env::current_exe().unwrap())
            .await
            .unwrap();
        run(&home, run_job(), &std::env::current_exe().unwrap())
            .await
            .unwrap();
        assert!(!home.file(STATE).exists(), "the old file starts no probe");
        let log = std::fs::read_to_string(home.file(JOB_LOG)).unwrap();
        assert_eq!(
            log.matches("open-pact.toml is ignored now").count(),
            1,
            "{log}"
        );
        assert!(log.contains("schedule on"), "{log}");
        assert!(home.file(device_config::LEGACY_FILE).exists());
    }

    #[test]
    fn the_interval_of_the_manifest_sets_the_periodic_claim() {
        let mut state = State::default();
        state.observe(true);
        state.acknowledged(1_000, checks::EventMarkerReads::default());
        assert!(!state.should_send(1_000 + 4 * 60, 5 * 60));
        assert!(state.should_send(1_000 + 5 * 60, 5 * 60));
        assert!(!state.should_send(1_000 + 5 * 60, 55 * 60));
        assert!(state.should_send(1_000 + 55 * 60, 55 * 60));
        assert_eq!(state.due(1_000 + 5 * 60, 5 * 60), Some(Trigger::Periodic));
        assert_eq!(state.due(1_000 + 5 * 60, 55 * 60), None);
    }

    #[test]
    fn alternating_probes_never_send_more_often_than_the_interval() {
        let interval = 55 * 60;
        let mut state = State::default();
        let mut now = 100_000;
        let mut sent = vec![];
        for round in 0..24 {
            state.observe(round % 2 == 0);
            if state.due(now, interval).is_some() {
                sent.push(now);
                state.sent(
                    true,
                    now,
                    checks::EventMarkerReads::default(),
                    BTreeMap::new(),
                );
            }
            now += 5 * 60;
        }
        assert!(sent.len() >= 2, "the periodic claim still goes: {sent:?}");
        for pair in sent.windows(2) {
            assert!(pair[1] - pair[0] >= interval, "{sent:?}");
        }
    }

    #[test]
    fn a_compliance_change_sends_at_once_even_after_a_reconnect() {
        let map = |value| BTreeMap::from([("required_control".into(), value)]);
        let mut state = State {
            vpn_up: true,
            last_success: Some(1_000),
            last_attempt: Some(1_000),
            last_compliance: Some(map(true)),
            ..State::default()
        };
        state.observe(false);
        state.observe(true);
        assert_eq!(state.due(1_060, 55 * 60), None);
        state.observe_compliance(&map(false));
        assert_eq!(state.due(1_120, 55 * 60), Some(Trigger::Event));
    }

    #[test]
    fn an_answer_without_a_verdict_counts_as_the_attempt() {
        let interval = 55 * 60;
        for outcome in [
            Outcome::NotSent(NotSent::Pending),
            Outcome::NotSent(NotSent::Revoked),
            Outcome::NotSent(NotSent::AcceptPending(open_pact_core::ManifestHash::of(
                b"fictional",
            ))),
            Outcome::Alarm("fictional alarm".into()),
        ] {
            let mut state = State {
                vpn_up: true,
                reconnect_pending: true,
                event_pending: true,
                ..State::default()
            };
            state.record(
                &outcome,
                10_000,
                checks::EventMarkerReads::default(),
                BTreeMap::new(),
            );
            assert_eq!(state.last_success, None, "nothing was accepted or denied");
            assert_eq!(state.due(10_000 + 5 * 60, interval), None);
            state.observe(false);
            state.observe(true);
            assert_eq!(
                state.due(10_000 + 10 * 60, interval),
                None,
                "a reconnect does not bring the next attempt closer"
            );
            assert_eq!(
                state.due(10_000 + interval, interval),
                Some(Trigger::Connect)
            );
        }
    }

    #[test]
    fn the_vpn_dropping_is_no_attempt() {
        let mut state = State {
            vpn_up: true,
            reconnect_pending: true,
            ..State::default()
        };
        state.record(
            &Outcome::NotSent(NotSent::OffVpn),
            10_000,
            checks::EventMarkerReads::default(),
            BTreeMap::new(),
        );
        assert!(!state.vpn_up && state.reconnect_pending);
        assert_eq!(state.last_attempt, None);
    }

    #[test]
    fn the_job_log_gets_one_line_per_state_change() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        let mut state = State::default();
        let lines = |home: &Home| {
            std::fs::read_to_string(home.file(JOB_LOG))
                .unwrap_or_default()
                .lines()
                .count()
        };
        for _ in 0..3 {
            note_outcome(
                &home,
                &mut state,
                Trigger::Periodic,
                &Outcome::NotSent(NotSent::Revoked),
            );
        }
        assert_eq!(lines(&home), 1, "a revoked device is reported once");
        note_outcome(
            &home,
            &mut state,
            Trigger::Periodic,
            &Outcome::NotSent(NotSent::Pending),
        );
        assert_eq!(lines(&home), 2, "a new state is a new line");
        let denied = Outcome::Denied {
            reasons: vec!["firewall must be on".into()],
            changed: None,
        };
        for trigger in [Trigger::Connect, Trigger::Periodic, Trigger::Event] {
            note_outcome(&home, &mut state, trigger, &denied);
        }
        assert_eq!(lines(&home), 3, "the same denial is not repeated");
        note_outcome(
            &home,
            &mut state,
            Trigger::Periodic,
            &Outcome::NotSent(NotSent::OffVpn),
        );
        assert_eq!(lines(&home), 3, "an off-VPN run says nothing");
        note_outcome(
            &home,
            &mut state,
            Trigger::Periodic,
            &Outcome::Accepted { changed: None },
        );
        note_outcome(&home, &mut state, Trigger::Periodic, &denied);
        assert_eq!(
            lines(&home),
            4,
            "a denial after an acceptance is news again"
        );
    }

    #[tokio::test]
    async fn the_job_rotates_a_log_over_the_limit_at_the_start_of_each_run() {
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home(dir.path());
        let _gateway = unreachable_gateway(&home);
        std::fs::write(home.file(JOB_LOG), vec![b'x'; JOB_LOG_LIMIT as usize + 1]).unwrap();
        run(&home, run_job(), &std::env::current_exe().unwrap())
            .await
            .unwrap();
        assert_eq!(
            std::fs::metadata(home.file("schedule.log.1"))
                .unwrap()
                .len(),
            JOB_LOG_LIMIT + 1
        );
        assert!(
            !home.file(JOB_LOG).exists(),
            "the next write starts a fresh log"
        );

        std::fs::write(home.file(JOB_LOG), b"short").unwrap();
        run(&home, run_job(), &std::env::current_exe().unwrap())
            .await
            .unwrap();
        assert_eq!(std::fs::read(home.file(JOB_LOG)).unwrap(), b"short");
        assert_eq!(
            std::fs::metadata(home.file("schedule.log.1"))
                .unwrap()
                .len(),
            JOB_LOG_LIMIT + 1,
            "a small log keeps the old copy as it is"
        );
    }

    #[test]
    fn a_system_run_accepts_only_a_home_that_resolves_to_itself() {
        let stored = Path::new(r"\\?\C:\Users\Example\pact");
        assert!(home_resolves_to_itself(stored, stored));
        assert!(home_resolves_to_itself(
            Path::new(r"C:\Users\Example\pact"),
            stored
        ));
        assert!(home_resolves_to_itself(
            stored,
            Path::new(r"\\?\c:\users\example\pact")
        ));
        for target in [
            r"\\?\C:\Windows\System32",
            r"\\?\C:\Users\Example\pact-other",
            r"\\?\C:\Users\Example\pact\inner",
        ] {
            assert!(
                !home_resolves_to_itself(stored, Path::new(target)),
                "{target}"
            );
            let error = require_home_without_link(stored, Path::new(target)).unwrap_err();
            assert!(error.to_string().contains("a link leads to"), "{error}");
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn a_system_run_in_a_home_that_is_a_junction_fails_before_any_lock_exists() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let target = root.join("target");
        let home = root.join("home");
        std::fs::create_dir(&target).unwrap();
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&home)
            .arg(&target)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J failed");
        let error = run(
            &Home(home.clone()),
            Command::Run {
                system: true,
                user_home: Some(root.join("user")),
            },
            Path::new("open-pact-client.exe"),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("a link leads to"), "{error:#}");
        assert_eq!(
            std::fs::read_dir(&target).unwrap().count(),
            0,
            "the run created a file in the junction target"
        );
        assert!(!home.join("claim.lock").exists());
    }

    #[cfg(windows)]
    #[test]
    fn a_short_8_3_spelling_of_a_home_below_a_junction_is_still_refused() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let target = root.join("target");
        let link = root.join("a-long-junction-name");
        std::fs::create_dir_all(target.join("home")).unwrap();
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J failed");
        let Some(short) = crate::home_fs::short_spelling(&link.join("home")) else {
            eprintln!("skipped: no 8.3 names on this volume");
            return;
        };
        let resolved = schedule_home(&short, true).unwrap();
        assert!(
            crate::home_fs::same_path(
                resolved.to_str().unwrap(),
                target.join("home").to_str().unwrap()
            ),
            "the short spelling must lead through the junction: {resolved:?}"
        );
        let error = require_home_without_link(&short, &resolved).unwrap_err();
        assert!(error.to_string().contains("a link leads to"), "{error:#}");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn an_elevated_schedule_off_in_a_home_that_is_a_junction_fails_before_any_lock_exists() {
        if windows_require_elevation().is_err() {
            // The link check of change_job runs only in an elevated process, the only one that
            // can reach SYSTEM state.
            eprintln!("skipped: change_job checks the home link only when elevated");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let target = root.join("target");
        let home = root.join("home");
        std::fs::create_dir(&target).unwrap();
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&home)
            .arg(&target)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J failed");
        let error = change_job(
            &Home(home.clone()),
            Wanted::Off,
            false,
            Path::new("open-pact-client.exe"),
            None,
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("a link leads to"), "{error:#}");
        assert_eq!(
            std::fs::read_dir(&target).unwrap().count(),
            0,
            "schedule off created a file in the junction target"
        );
        assert!(!home.join("claim.lock").exists());
    }

    #[tokio::test]
    async fn the_job_skips_the_gateway_part_while_the_claim_lock_is_held() {
        let dir = tempfile::tempdir().unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let probe = listener.local_addr().unwrap().to_string();
        let home = enrolled_home_with_schedule(dir.path(), Some(&vpn_table(&probe)));
        agree(&home);
        let _gateway = unreachable_gateway(&home);
        let schedule = home
            .signed_manifest()
            .unwrap()
            .body()
            .schedule
            .clone()
            .unwrap();
        let authorization = ScheduleAuthorization {
            manifest_hash: home.enrolment().unwrap().manifest,
            schedule,
            owner_consented: true,
            self_removal: false,
        };

        let held = claim::try_lock(&home).unwrap().unwrap();
        tick(
            &home,
            &home,
            &authorization,
            &std::env::current_exe().unwrap(),
            checks::EventMarkerReads::default,
        )
        .await
        .unwrap();
        let state: State = home.read_json(STATE).unwrap().unwrap();
        assert_eq!(
            state.last_attempt, None,
            "the gateway part waited for the lock"
        );
        drop(held);

        let error = tick(
            &home,
            &home,
            &authorization,
            &std::env::current_exe().unwrap(),
            checks::EventMarkerReads::default,
        )
        .await
        .unwrap_err();
        assert!(format!("{error:#}").contains("/v1/manifest"), "{error:#}");
        assert!(
            claim::try_lock(&home).unwrap().is_some(),
            "the job released the lock when its tick ended"
        );
    }

    #[test]
    fn the_launch_agent_identity_changes_with_the_file_and_names_its_program() {
        let plist = "<plist><dict><key>ProgramArguments</key><array><string>/opt/open-pact</string><string>check</string></array></dict></plist>";
        let same = plist_identity(plist);
        assert_eq!(same, plist_identity(plist));
        assert!(same.contains("/opt/open-pact check"), "{same}");
        let other = plist.replace("/opt/open-pact", "/tmp/evil");
        assert_ne!(same, plist_identity(&other));
        assert!(plist_identity(&other).contains("/tmp/evil check"));
    }

    #[test]
    fn the_systemd_identity_changes_with_either_unit_and_names_the_command() {
        let service = "[Service]\nExecStart=/opt/open-pact check\n";
        let timer = "[Timer]\nOnCalendar=hourly\n";
        let same = unit_identity(Some(service), Some(timer));
        assert_eq!(same, unit_identity(Some(service), Some(timer)));
        assert!(same.contains("ExecStart /opt/open-pact check"), "{same}");
        assert_ne!(
            same,
            unit_identity(Some("[Service]\nExecStart=/tmp/evil\n"), Some(timer))
        );
        assert_ne!(
            same,
            unit_identity(Some(service), Some("[Timer]\nOnCalendar=daily\n"))
        );
        assert_ne!(same, unit_identity(Some(service), None));
    }
}
