//! Plain-words wording for the typed reports of the client library. No UI code lives here.
#![cfg_attr(
    dylint_lib = "gmac_lints",
    allow(large_file, reason = "split pending; tracked by the 800-line cap")
)]

use crate::manifest::builtin;
use crate::rejection::{judge, name_on, this_os, time_left};
pub use crate::text::control_label;
use crate::text::{Headline, Tone, humanize, readable_local};
use crate::words::{Words, library_text, translate};
use crate::zone;
use open_pact_client::JobStatus;
use open_pact_client::machine::MachineState;
use open_pact_client::status::{ClaimEvidence, Issue, Report, ScheduleEvidence, Verdict};
use open_pact_client::{Cause, ClaimReport, ControlReport, Pane};
use open_pact_core::timestamp::{parse_rfc3339, seconds};
use open_pact_core::{Accepted, ControlValue, DeviceStatus, Manifest, Os};
use time::{Duration, OffsetDateTime};

pub fn headline(status: &Report, w: &Words) -> Headline {
    headline_fixed(status, w, 0)
}

/// How many items of the status wait only for the company check: the device already meets the
/// requirement that the item shows.
pub fn fixed_count(w: &Words, status: &Report, now: Option<&str>, device: &Device<'_>) -> usize {
    let sent_at = status
        .last_claim
        .as_ref()
        .and_then(|claim| claim.sent_at.as_deref());
    listed_issues(status)
        .into_iter()
        .filter(|issue| {
            issue_view_local(w, issue, sent_at, now, device)
                .rows
                .is_some_and(|rows| rows.fixed)
        })
        .count()
}

/// `headline`, where `fixed` of the items wait only for the company check and no longer ask the
/// user to fix anything.
pub fn headline_fixed(status: &Report, w: &Words, fixed: usize) -> Headline {
    let words = &w.issue;
    let last = status.last_claim.as_ref().map(|claim| {
        let at = readable_local(w, &claim.response_at);
        match claim.response.as_str() {
            "denied" => (words.last_denied)(&at),
            "accepted" => (words.last_accepted)(&at),
            other => (words.last_other)(&at, other),
        }
    });
    // The heading counts every row the screen lists under it. A failed VPN probe alone gets its own heading.
    let listed = listed_issues(status);
    let off_vpn = listed.iter().copied().any(is_vpn_probe);
    // New company rules wait for the owner. They are no item to fix: they have a consent of their own.
    let pending = status.issues.iter().any(is_waiting_manifest);
    let count = item_count(status, fixed);
    let waiting = fixed > 0 && count == 0;
    if consent_alone(status, fixed) {
        // A denial means access already ended: the consent is the way back, not a calm notice.
        let denied = status
            .last_claim
            .as_ref()
            .is_some_and(|claim| claim.response == "denied");
        let date = consent_deadline(status).and_then(|end| (w.time.date)(zone::to_local(end)));
        return if denied {
            Headline {
                tone: Tone::Warn,
                heading: words.pending_title.into(),
                detail: last.unwrap_or_else(|| words.pending_body.into()),
            }
        } else {
            Headline {
                tone: Tone::Info,
                heading: words.pending_title.into(),
                detail: match date {
                    Some(date) => (words.pending_body_dated)(&date),
                    None => words.pending_body.into(),
                },
            }
        };
    }
    let fixes = listed
        .iter()
        .filter(|issue| !is_vpn_probe(issue))
        .count()
        .saturating_sub(fixed);
    match status.verdict {
        Verdict::NoKnownProblem => Headline {
            tone: Tone::Good,
            heading: words.all_good.into(),
            detail: last.unwrap_or_else(|| words.no_result_yet.into()),
        },
        Verdict::ActionNeeded => Headline {
            tone: Tone::Warn,
            heading: match (count, off_vpn) {
                (n, _) if pending => (words.resolve_many)(i64::try_from(n).unwrap_or(i64::MAX)),
                (0, _) if waiting => words.fixes_wait.into(),
                (0, _) => words.action_needed.into(),
                (1, true) => words.not_on_vpn.into(),
                (1, false) => words.fix_one.into(),
                (n, _) => (words.fix_many)(i64::try_from(n).unwrap_or(i64::MAX)),
            },
            // What happened, what to do, then why the next check may not arrive.
            detail: [
                last,
                // The line speaks of the items that still need a fix, not of the fixed ones.
                (fixes > 0 || (!off_vpn && !waiting)).then(|| {
                    // A SYSTEM job checks and sends by itself: no "then press Check now".
                    let system = status.schedule.system_job;
                    let line = match (fixed > 0 && fixes > 0, fixes == 1, system) {
                        (true, _, false) => words.fix_below_unfixed,
                        (true, _, true) => words.fix_below_unfixed_system,
                        (false, true, false) => words.fix_below_one,
                        (false, true, true) => words.fix_below_one_system,
                        (false, false, false) => words.fix_below,
                        (false, false, true) => words.fix_below_system,
                    };
                    line.into()
                }),
                (waiting && !status.schedule.system_job).then(|| words.press_check_now.into()),
                off_vpn.then(|| words.connect_vpn.into()),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" "),
        },
        Verdict::Alarm => Headline {
            tone: Tone::Bad,
            heading: words.tell_it_now.into(),
            detail: status
                .issues
                .first()
                .and_then(|issue| issue.fix.as_deref())
                .map_or_else(|| words.keep_checkpoint.into(), |fix| library_text(w, fix)),
        },
        Verdict::Unknown => Headline {
            tone: Tone::Idle,
            heading: words.not_checked_yet.into(),
            detail: words.press_check_now.into(),
        },
    }
}

pub fn deadline_text(issue: &Issue) -> Option<String> {
    let lower = issue.deadline.to_lowercase();
    (!lower.is_empty() && !lower.contains("unavailable") && !lower.starts_with("unknown"))
        .then(|| issue.deadline.clone())
}

/// What an action item can do with a button. The CLI names the command of each item, so the
/// choice follows the end of `Issue::command`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IssueAction {
    /// `schedule on`
    InstallJob,
    /// `schedule off`
    TurnOffJob,
    /// `status --online`
    Retry,
    /// `check`: an item that the device fixed waits for the company check.
    CheckNow,
    /// `accept`: the manifest review.
    Review,
    /// A personal Mac: set the global minimum password length to this many characters.
    SetMinLength(i32),
}

impl IssueAction {
    pub fn label(self, w: &Words) -> String {
        match self {
            Self::InstallJob => w.issue.install_job.into(),
            Self::TurnOffJob => w.issue.turn_off_job.into(),
            Self::Retry => w.issue.retry.into(),
            Self::CheckNow => w.status.check_now.into(),
            Self::Review => w.issue.review_changes.into(),
            Self::SetMinLength(length) => (w.issue.set_min_length)(&length.to_string()),
        }
    }
}

/// The CLI gives a failed VPN probe the command `check`, which would send a claim. A probe is
/// retried with `status --online`. The status JSON has no stable kind field, so this is the one
/// item found by its message.
pub fn is_vpn_probe(issue: &Issue) -> bool {
    issue.message.starts_with("The signed VPN probe failed")
}

/// The status found the signed local manifest.toml unreadable. Its fix is also the command `accept`,
/// but it says nothing about a new version of the rules.
pub fn is_local_manifest_unavailable(issue: &Issue) -> bool {
    issue
        .message
        .starts_with("The signed local manifest is unavailable")
}

/// The status names a manifest the gateway enforces and this device has not signed. An unreadable
/// local manifest has the same fix command but says nothing about a new version.
pub fn is_waiting_manifest(issue: &Issue) -> bool {
    issue_action(issue) == Some(IssueAction::Review) && !is_local_manifest_unavailable(issue)
}

/// The start of the item that the saved note of the automatic check makes, with the fingerprint of
/// the manifest it found after it.
pub const JOB_CHANGED_PREFIX: &str = "The job last reported a changed manifest: ";

/// The fingerprint that the automatic check found in a changed manifest, when the item is that one.
pub fn job_changed_hash(issue: &Issue) -> Option<&str> {
    issue.message.strip_prefix(JOB_CHANGED_PREFIX)
}

/// The rest of a gateway answer that refuses or warns because a new manifest waits for the owner.
const NEW_RULES_WAIT: &str = " is required by a new manifest that waits for your acceptance";

/// The gateway answer "<id> is required by a new manifest that waits for your acceptance ...".
pub fn is_new_rules_answer(issue: &Issue) -> bool {
    split_answer(&issue.message).is_some_and(|answer| answer.body.contains(NEW_RULES_WAIT))
}

/// When access ends if the owner does not consent to the waiting rules, as the CLI took it from the
/// gateway's structured answer. Never read from the text of a claim answer. `None` when no rules
/// wait, and when the gateway named no time.
pub fn consent_deadline(status: &Report) -> Option<OffsetDateTime> {
    status
        .issues
        .iter()
        .any(is_waiting_manifest)
        .then_some(())?;
    status
        .manifest
        .as_ref()?
        .consent_deadline
        .as_deref()
        .and_then(parse_rfc3339)
}

/// The number the heading names: the listed items that are not fixed, and one more for the waiting
/// rules.
pub fn item_count(status: &Report, fixed: usize) -> usize {
    let others = listed_issues(status).len().saturating_sub(fixed);
    others + usize::from(status.issues.iter().any(is_waiting_manifest))
}

/// The waiting rules are the only open thing: no item to fix is left beside them.
pub fn consent_alone(status: &Report, fixed: usize) -> bool {
    status.issues.iter().any(is_waiting_manifest)
        && listed_issues(status).len().saturating_sub(fixed) == 0
        && status.verdict == Verdict::ActionNeeded
}

/// The items the screen lists as something to fix. New rules that wait for the owner are not one:
/// the screen asks for the consent apart, so neither the not-signed item nor the gateway answers
/// about it are listed. The item of the automatic check that names the manifest which waits says the
/// same, so it is left out too; a check that saw another manifest keeps its own item. The heading
/// counts these items, and so do the cards.
pub fn listed_issues(status: &Report) -> Vec<&Issue> {
    let pending = status.issues.iter().any(is_waiting_manifest);
    let waiting = pending
        .then(|| status.manifest.as_ref().and_then(|m| m.enforced.as_ref()))
        .flatten();
    status
        .issues
        .iter()
        .filter(|issue| {
            !is_waiting_manifest(issue)
                && !(pending && is_new_rules_answer(issue))
                && !job_changed_hash(issue)
                    .zip(waiting)
                    .is_some_and(|(found, waiting)| found == waiting.as_str())
        })
        .collect()
}

/// The first 12 hex characters of a manifest fingerprint after its `sha256:` mark.
pub fn short_hash(hash: &str) -> String {
    let (mark, hex) = hash.split_once(':').unwrap_or(("", hash));
    let short: String = hex.chars().take(12).collect();
    if mark.is_empty() {
        short
    } else {
        format!("{mark}:{short}")
    }
}

pub fn issue_action(issue: &Issue) -> Option<IssueAction> {
    if is_vpn_probe(issue) {
        return Some(IssueAction::Retry);
    }
    let command = issue.command.as_deref()?;
    let ends = |action: &str| command.ends_with(&format!(" {action}"));
    if ends("schedule on") {
        Some(IssueAction::InstallJob)
    } else if ends("schedule off") {
        Some(IssueAction::TurnOffJob)
    } else if ends("status --online") {
        Some(IssueAction::Retry)
    } else if ends("accept") {
        Some(IssueAction::Review)
    } else {
        None
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssueView {
    pub title: String,
    pub fix: Option<String>,
    pub note: Option<String>,
    pub action: Option<IssueAction>,
    /// The device and the company side by side. `None` when the client has no local value for the
    /// item, and the title and the note carry the gateway answer as before.
    pub rows: Option<DeviceRows>,
    /// What the app measured of the screen lock when the item has no local value to show on rows:
    /// "Your settings now: …".
    pub lock_now: Option<String>,
    /// The id of the control the item is about, when the gateway text names one.
    pub control: Option<String>,
    /// When access ends if the item stays unfixed: the earliest end that the text allows.
    pub deadline: Option<OffsetDateTime>,
    /// The grace period of the control in the manifest the app holds.
    pub grace: Option<Duration>,
    /// Why the control fails, from what the check read: one sentence per cause. Empty when the
    /// check found no cause, or the item has no local value.
    pub why: Vec<String>,
    /// The commands for an administrator terminal. The card shows their text and copies it. The
    /// Run button runs these same values, and only those whose `run()` says so.
    pub commands: Vec<open_pact_client::FixCommand>,
    /// A page of the system settings that the app can open for the owner.
    pub pane: Option<Pane>,
    /// The value is unknown because the run had no administrator right.
    pub needs_admin: bool,
}

/// Three short rows of one item, so that an old company verdict does not read as the state of the
/// device now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceRows {
    /// "Now on this computer: <value> (checked <time>)"
    pub now: String,
    /// "Required: <requirement>"
    pub required: String,
    /// The parts of the two rows above, for a layout that puts them in columns: the value on this
    /// computer, the time it was checked, and the requirement.
    pub now_value: String,
    pub now_checked: String,
    /// The small line under the value: "checked <time>", or "read now" for the app's own fresh
    /// reading of the policy.
    pub now_note: String,
    pub required_value: String,
    /// What the company said: "Company check: rejected <time>", or the grace that runs.
    pub company: Option<String>,
    /// How the time of the screen lock adds up, when the app measured its parts on a Mac. It is
    /// the breakdown of the value above it, or "Your settings now: …" when the measurement differs.
    pub lock_sum: Option<String>,
    /// The device passes and its check is newer than the company verdict.
    pub fixed: bool,
}

/// The newest result of one control that the client holds on this device.
#[derive(Clone, Debug, PartialEq)]
pub struct DeviceValue {
    pub value: ControlValue,
    /// When the client sent the claim that holds the value. No source has a time of the
    /// measurement itself, and the send time is never earlier than it.
    pub at: OffsetDateTime,
    /// The value is the app's own reading of the policy, not a result of a check.
    pub read_now: bool,
    /// What the check found behind the value. Only a check of this app and the SYSTEM job carry
    /// causes: a value of the claim log has none.
    pub causes: Vec<Cause>,
}

/// The local results the app holds: the last claim of the status report, and the last check the
/// app ran, and the manifest the app holds.
#[derive(Clone, Copy, Default)]
pub struct Device<'a> {
    pub last_claim: Option<&'a ClaimEvidence>,
    pub last_check: Option<&'a ClaimReport>,
    /// The manifest the app holds, read by the core. It is set only when the status reports that
    /// the signed and the enforced manifest agree. Without it the app judges no item.
    pub manifest: Option<&'a Manifest>,
    /// The minimum password length that this Mac enforces, read by the app itself just now: a
    /// number, or 0 for a policy with no length rule. `None` when the app has no fresh reading, or
    /// the policy is unreadable or in a shape that the app does not change.
    pub fresh_length: Option<i32>,
    /// The app's latest own reading of the password length and when it was made. It is the value of
    /// the device when it is newer than the last check result.
    pub read_now: Option<(i32, OffsetDateTime)>,
    /// The parts of the screen lock time, measured on a Mac when the screen was built.
    pub lock: Option<&'a LockBreakdown>,
    /// The manifest the app holds, whether or not the status confirms it. It tells the rule
    /// version for the breakdown only; it never judges an item.
    pub held: Option<&'a Manifest>,
    /// The status, when the SYSTEM job is the measurement that the screen lists. Its values, its
    /// time and its causes are then the device's values, whatever an older claim or check holds.
    pub job: Option<&'a ScheduleEvidence>,
    /// The Background task button of this app installs the computer-wide SYSTEM task: the SYSTEM
    /// route of `job_install_with`. Only then can a card ask for it.
    pub system_route: bool,
}

pub use crate::words::{LockFirst, LockFix, LockSource};

/// One way to a locked screen on a Mac, in seconds: the setting that starts first, its time, and
/// the password delay (zero when the password is required at once).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockWay {
    pub first: LockFirst,
    pub after_secs: u64,
    pub password_secs: u64,
}

impl LockWay {
    pub fn total_secs(&self) -> u64 {
        self.after_secs.saturating_add(self.password_secs)
    }

    /// The sentence of this way, with the power source when the two sources differ.
    fn sentence(&self, w: &Words, source: Option<LockSource>) -> String {
        let password = (self.password_secs > 0).then(|| lock_span(w, self.password_secs));
        (w.issue.lock_sum)(
            source,
            self.first,
            &lock_span(w, self.after_secs),
            password.as_deref(),
            &lock_span(w, self.total_secs()),
        )
    }
}

/// What one power source does on a Mac: it locks the screen by one way, or it never does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockOutcome {
    Locks(LockWay),
    Never,
}

impl LockOutcome {
    fn sentence(&self, w: &Words, source: Option<LockSource>) -> String {
        match self {
            Self::Locks(way) => way.sentence(w, source),
            Self::Never => (w.issue.lock_never)(source),
        }
    }
}

/// How the time to a locked screen adds up on a Mac, per power source. The entries run with the
/// sources that never lock first, then the longest way. Every power source keeps its entry, so the
/// fix can name each row; the text says one line when they all do the same. A Mac that reports no
/// sources has one entry without a source. The longest way is the claim value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockBreakdown {
    entries: Vec<(Option<LockSource>, LockOutcome)>,
    /// What the measurement read on the Mac, before it was added up. `None` for a breakdown made
    /// from a way alone.
    #[cfg(target_os = "macos")]
    reads: Option<LockReads>,
}

/// What the measurement read on a Mac: the screen saver time and whether no setting made it (the
/// macOS default), the display sleep time of each power source, and the password delay. It exists
/// only on macOS, like the measurement.
#[cfg(target_os = "macos")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockReads {
    saver: open_pact_client::Lock,
    saver_default: bool,
    displays: Vec<(Option<LockSource>, open_pact_client::Lock)>,
    password: open_pact_client::Lock,
}

/// Keeps the shortest target of each setting: one instruction per row of System Settings.
fn add_fix(want: &mut Vec<LockFix>, fix: LockFix) {
    for known in want.iter_mut() {
        match (known, &fix) {
            (LockFix::Saver(have), LockFix::Saver(new)) => {
                *have = (*have).min(*new);
                return;
            }
            (LockFix::Display(row, have), LockFix::Display(other, new)) if row == other => {
                *have = (*have).min(*new);
                return;
            }
            (LockFix::Password, LockFix::Password) => return,
            _ => {}
        }
    }
    want.push(fix);
}

impl LockBreakdown {
    /// One way that holds on every power source.
    pub fn single(way: LockWay) -> Self {
        Self::one(LockOutcome::Locks(way))
    }

    fn one(outcome: LockOutcome) -> Self {
        Self {
            entries: vec![(None, outcome)],
            #[cfg(target_os = "macos")]
            reads: None,
        }
    }

    #[cfg(target_os = "macos")]
    fn with_reads(mut self, reads: LockReads) -> Self {
        self.reads = Some(reads);
        self
    }

    /// The two ways of the two power sources.
    pub fn from_sources(adapter: LockWay, battery: LockWay) -> Self {
        Self::from_outcomes(&[
            (LockSource::Adapter, LockOutcome::Locks(adapter)),
            (LockSource::Battery, LockOutcome::Locks(battery)),
        ])
    }

    /// What each power source does, one entry each. A source that never locks comes first, then the
    /// longer way, and the battery, the adapter and the UPS decide a tie.
    pub fn from_outcomes(sources: &[(LockSource, LockOutcome)]) -> Self {
        if sources.is_empty() {
            return Self {
                entries: Vec::new(),
                #[cfg(target_os = "macos")]
                reads: None,
            };
        }
        let mut entries: Vec<_> = sources
            .iter()
            .map(|(source, outcome)| (Some(*source), *outcome))
            .collect();
        entries.sort_by_key(|(source, outcome)| {
            let rank = match source {
                Some(LockSource::Battery) => 0,
                Some(LockSource::Adapter) => 1,
                Some(LockSource::Ups) | None => 2,
            };
            match outcome {
                LockOutcome::Never => (0, 0, rank),
                LockOutcome::Locks(way) => (1, u64::MAX - way.total_secs(), rank),
            }
        });
        Self {
            entries,
            #[cfg(target_os = "macos")]
            reads: None,
        }
    }

    /// Whether a power source never locks the screen.
    pub fn never_locks(&self) -> bool {
        self.entries
            .iter()
            .any(|(_, outcome)| *outcome == LockOutcome::Never)
    }

    /// The longest time to a locked screen in seconds. `None` when a power source never locks.
    pub fn total_secs(&self) -> Option<u64> {
        let mut longest = 0;
        for (_, outcome) in &self.entries {
            let LockOutcome::Locks(way) = outcome else {
                return None;
            };
            longest = longest.max(way.total_secs());
        }
        Some(longest)
    }

    /// The parts of a measurement. `None` when a part is unknown, or the parts do not add up to
    /// the total of the measurement. A Mac that does not lock is a result: its sources say `Never`.
    #[cfg(target_os = "macos")]
    pub fn of(parts: &open_pact_client::ScreenLockParts) -> Option<Self> {
        use open_pact_client::{IdleTrigger, Lock, ScreenLockParts};
        let password_secs = match parts.password {
            Lock::Seconds(seconds) => Some(seconds),
            Lock::None => None,
            Lock::Unknown => return None,
        };
        let way = |display: Lock| {
            let each = ScreenLockParts::new(parts.saver, display, parts.password);
            let Some(password_secs) = password_secs else {
                return Some(LockOutcome::Never);
            };
            let (Some(trigger), Lock::Seconds(_)) = (each.first, each.total) else {
                // Nothing starts the lock, or a part cannot be read.
                return (parts.saver == Lock::None && display == Lock::None)
                    .then_some(LockOutcome::Never);
            };
            let (after, first) = match trigger {
                IdleTrigger::Display => (display, LockFirst::Display),
                IdleTrigger::ScreenSaver => (parts.saver, LockFirst::ScreenSaver),
            };
            let Lock::Seconds(after_secs) = after else {
                return None;
            };
            Some(LockOutcome::Locks(LockWay {
                first,
                after_secs,
                password_secs,
            }))
        };
        let displays = match parts.sources {
            None => vec![(None, parts.display)],
            Some(sources) => {
                let mut displays = vec![
                    (Some(LockSource::Adapter), sources.adapter),
                    (Some(LockSource::Battery), sources.battery),
                ];
                if let Some(ups) = sources.ups {
                    displays.push((Some(LockSource::Ups), ups));
                }
                displays
            }
        };
        let reads = LockReads {
            saver: parts.saver,
            saver_default: parts.saver_default,
            displays,
            password: parts.password,
        };
        let breakdown = match parts.sources {
            None => Self::one(way(parts.display)?),
            Some(sources) => {
                let mut each = vec![
                    (LockSource::Adapter, way(sources.adapter)?),
                    (LockSource::Battery, way(sources.battery)?),
                ];
                if let Some(ups) = sources.ups {
                    each.push((LockSource::Ups, way(ups)?));
                }
                Self::from_outcomes(&each)
            }
        };
        // The line explains the claim value, so it must say the same: no lock, or the same total.
        match (breakdown.total_secs(), parts.total) {
            (None, Lock::None) => Some(breakdown.with_reads(reads)),
            (Some(secs), Lock::Seconds(total)) if secs == total => {
                Some(breakdown.with_reads(reads))
            }
            _ => None,
        }
    }

    /// The lines of what the measurement read, one per setting: the screen saver, each display
    /// sleep time, and the password delay. `None` when the breakdown has no reads.
    #[cfg(target_os = "macos")]
    pub fn reads_text(&self, w: &Words) -> Option<String> {
        use open_pact_client::Lock;
        let reads = self.reads.as_ref()?;
        let mut lines = Vec::new();
        match reads.saver {
            Lock::Seconds(secs) => {
                lines.push((w.issue.lock_read_saver)(
                    &lock_span(w, secs),
                    reads.saver_default,
                ));
            }
            Lock::None => lines.push(w.issue.lock_read_saver_off.to_owned()),
            Lock::Unknown => {}
        }
        for (source, display) in &reads.displays {
            let value = match display {
                Lock::Seconds(secs) => lock_span(w, *secs),
                Lock::None => w.issue.lock_read_never.to_owned(),
                Lock::Unknown => continue,
            };
            lines.push((w.issue.lock_read_display)(*source, &value));
        }
        let password = match reads.password {
            Lock::Seconds(0) => w.issue.lock_read_immediate.to_owned(),
            Lock::Seconds(secs) => lock_span(w, secs),
            Lock::None => w.issue.lock_read_never.to_owned(),
            Lock::Unknown => String::new(),
        };
        if !password.is_empty() {
            lines.push((w.issue.lock_read_password)(&password));
        }
        Some(lines.join("\n"))
    }

    /// The settings to change so that no power source locks later than `limit_secs`, one per
    /// row of System Settings, each at its shortest target. Empty when every source is within it.
    pub fn fix_steps(&self, limit_secs: u64) -> Vec<LockFix> {
        let mut want: Vec<LockFix> = Vec::new();
        for (source, outcome) in &self.entries {
            match outcome {
                LockOutcome::Locks(way) if way.total_secs() > limit_secs => {
                    let trigger = |secs| match way.first {
                        LockFirst::ScreenSaver => LockFix::Saver(secs),
                        LockFirst::Display => LockFix::Display(*source, secs),
                    };
                    match limit_secs.checked_sub(way.password_secs) {
                        Some(target) if target > 0 => add_fix(&mut want, trigger(target)),
                        _ => {
                            add_fix(&mut want, trigger(limit_secs));
                            if way.password_secs > 0 {
                                add_fix(&mut want, LockFix::Password);
                            }
                        }
                    }
                }
                LockOutcome::Locks(_) => {}
                LockOutcome::Never => {
                    add_fix(&mut want, LockFix::Saver(limit_secs));
                    add_fix(&mut want, LockFix::Display(*source, limit_secs));
                    add_fix(&mut want, LockFix::Password);
                }
            }
        }
        want
    }

    /// The sentences of the breakdown, one line per entry. When every entry does the same, there
    /// is one line without a source.
    pub fn text(&self, w: &Words) -> String {
        if let [(_, first), rest @ ..] = self.entries.as_slice()
            && rest.iter().all(|(_, outcome)| outcome == first)
        {
            return first.sentence(w, None);
        }
        self.entries
            .iter()
            .map(|(source, outcome)| outcome.sentence(w, *source))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Whether the claim value is the total of this breakdown, in the whole minutes the claim
    /// rounds up to.
    pub fn matches(&self, value: &ControlValue) -> bool {
        let Some(total) = self.total_secs() else {
            return false;
        };
        matches!(value, ControlValue::Integer(minutes)
            if i64::from(*minutes) == i64::try_from(total.div_ceil(60)).unwrap_or(-1))
    }
}

/// The newest measurement of the screen lock that the window holds. Each measurement takes a
/// generation number when it starts, and a result older than the one applied last is dropped, so a
/// slow old measurement never overwrites a newer one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LockSlot {
    started: u64,
    applied: u64,
    pub value: Option<LockBreakdown>,
}

impl LockSlot {
    /// Starts a measurement and returns its generation.
    pub fn start(&mut self) -> u64 {
        self.started += 1;
        self.started
    }

    /// Takes the result of measurement `generation`. Returns whether the slot changed.
    pub fn apply(&mut self, generation: u64, measured: Option<LockBreakdown>) -> bool {
        if generation < self.applied {
            return false;
        }
        self.applied = generation;
        let changed = self.value != measured;
        self.value = measured;
        changed
    }

    /// The screen shows no screen lock item: no line, and every measurement under way is dropped.
    pub fn clear(&mut self) {
        let generation = self.start();
        self.apply(generation, None);
    }
}

/// Whether the window measures the screen lock after an operation: the operation succeeded and
/// the screen shows a screen lock item. A failed operation leaves the screen and its line as they
/// were.
pub fn measures_lock(operation_succeeded: bool, screen_shows_lock: bool) -> bool {
    operation_succeeded && screen_shows_lock
}

/// A time of the lock in the words of the label, exact: "5 min", "30 s", "5 min 5 s".
pub(crate) fn lock_span(w: &Words, secs: u64) -> String {
    let (minutes, rest) = (secs / 60, secs % 60);
    [(minutes, "m"), (rest, "s")]
        .into_iter()
        .filter(|(count, _)| *count > 0)
        .map(|(count, unit)| crate::text::duration_text(w, &format!("{count}{unit}")))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The fix text that the client library gives a personal Mac for a short password length. With a
/// button on the screen the app words it with the button; without one it names no button.
pub const MAC_PASSWORD_HINT: &str = "This is a rule of this computer, not your password. The open-pact app can raise it with an admin prompt, or ask whoever manages this computer.";

impl<'a> Device<'a> {
    /// The local results of the device that `status` describes. A status that reports a claim log
    /// of another device holds no local result of this one. `held` counts only when the status
    /// reports manifest agreement: the signed hash equals the enforced hash.
    pub fn of(
        status: &'a Report,
        last_check: Option<&'a ClaimReport>,
        held: Option<&'a Manifest>,
    ) -> Self {
        if status.issues.iter().any(is_foreign_claim) {
            return Self::default();
        }
        Self {
            last_claim: status.last_claim.as_ref(),
            last_check,
            manifest: held.filter(|held| holds_signed(status, held)),
            lock: None,
            held,
            fresh_length: None,
            read_now: None,
            job: None,
            system_route: false,
        }
    }

    /// The system of the results: the one that the last claim names, else this computer.
    fn os(&self) -> Option<Os> {
        self.last_claim.and_then(|claim| claim.os).or_else(this_os)
    }

    /// The steps, the page and the command that the causes of a failing value call for, when they
    /// call for any. The steps stay English until the caller words them.
    fn cause_fix(
        &self,
        id: &str,
        value: &ControlValue,
        causes: &[Cause],
    ) -> Option<open_pact_client::Fix> {
        let os = self.os()?;
        // A result of an older client or of a claim has no causes. The password length still gets its
        // steps, because the value names the cause (see `implied_causes`).
        if causes.is_empty() && !(id == "password_min_length" && os == Os::Windows) {
            return None;
        }
        // The rule version only picks the words, so the manifest that the app holds is enough. The
        // requirement that the steps and the command name is the one of the manifest that the status
        // confirms: without one, they name none.
        let rule = self
            .manifest
            .or(self.held)
            .and_then(|manifest| manifest.body().control(id))
            .map_or_else(
                || format!("builtin:{id}@1"),
                |control| control.check.clone(),
            );
        let required = self
            .manifest
            .and_then(|manifest| manifest.body().control(id))
            .and_then(|control| control.required.get(&os));
        open_pact_client::fix_for_rule(&rule, id, &value.to_string(), os, required, causes)
    }

    /// The line about the measured screen lock under the item of `id`. Only `screen_lock@2` has
    /// one: the breakdown when it adds up to `value`, else "Your settings now: …".
    fn lock_line(&self, w: &Words, id: &str, value: Option<&ControlValue>) -> Option<String> {
        let lock = self.lock.filter(|_| id == "screen_lock")?;
        // The rule version only picks the words, so the manifest the app holds is enough even when
        // the gateway answer cannot confirm it. Judging still needs the agreed manifest.
        let rule_is_v2 = match self
            .manifest
            .or(self.held)
            .and_then(|m| m.body().control(id))
        {
            Some(control) => control.check == "builtin:screen_lock@2",
            None => matches!(value, Some(ControlValue::Integer(_))),
        };
        if !rule_is_v2 {
            return None;
        }
        let sums = lock.text(w);
        #[cfg(target_os = "macos")]
        let text = match lock.reads_text(w) {
            Some(reads) => format!("{reads}\n{sums}"),
            None => sums,
        };
        #[cfg(not(target_os = "macos"))]
        let text = sums;
        Some(match value {
            _ if lock.never_locks() => (w.issue.lock_never_now)(&text),
            Some(shown) if lock.matches(shown) => match lock.total_secs() {
                // The claim rounds up to whole minutes: say so when the line shows more seconds.
                Some(total) if total % 60 != 0 => format!(
                    "{text} {}",
                    (w.issue.lock_counted)(&lock_span(w, total.div_ceil(60) * 60))
                ),
                _ => text,
            },
            _ => (w.issue.lock_now)(&text),
        })
    }

    /// What the held manifest requires of `id` on this computer, and whether the newest local value
    /// meets it, both by the core. `None` when the app holds no agreed manifest, or the manifest has
    /// no requirement for the control here.
    fn judged(&self, id: &str, value: &ControlValue) -> Option<(Accepted, bool)> {
        judge(self.manifest?, self.os()?, id, value)
    }

    /// The minimum to set on a personal Mac for a password length that fails: the signed manifest
    /// that the app holds requires an integer minimum that the step writes, and the app's own fresh
    /// reading of the policy is a number below it (0 when the policy has no length rule). A policy
    /// that the app cannot read, or that it does not change (`minChars`, an unknown shape), gets no
    /// button, and neither does a gateway message or an old result: only the fresh reading counts.
    fn length_to_raise(&self, id: &str) -> Option<i32> {
        let min = self.password_requirement(id)?;
        self.fresh_length.filter(|now| *now < min).map(|_| min)
    }

    /// The minimum that the held manifest requires of `id` on a personal Mac, when the step can
    /// write it: an integer minimum up to the longest that the client writes (a larger number is a
    /// typing error). The app reads and dry-runs the policy for this number.
    pub fn password_requirement(&self, id: &str) -> Option<i32> {
        if id != "password_min_length" || this_os() != Some(Os::Macos) {
            return None;
        }
        let Accepted::Min(limit) = self
            .manifest?
            .body()
            .control(id)?
            .required
            .get(&Os::Macos)?
        else {
            return None;
        };
        (1..=1000).contains(&limit.min).then_some(limit.min)
    }

    /// The fix of a screen lock on a Mac, from the measured parts and the limit of the held
    /// manifest. `None` when the parts or the limit are unknown, or nothing is over the limit.
    fn lock_fix_text(&self, w: &Words, id: &str) -> Option<String> {
        if id != "screen_lock" {
            return None;
        }
        let lock = self.lock?;
        let value = self.value(id)?;
        let (Accepted::Max(limit), _) = self.judged(id, &value.value)? else {
            return None;
        };
        let steps = lock.fix_steps(u64::try_from(limit.max).ok()?.saturating_mul(60));
        if steps.is_empty() {
            return None;
        }
        Some((w.issue.lock_fix)(w, &steps))
    }

    /// The fix text for an item, worded with the button of the screen. The text of a personal Mac
    /// that names a button is shown only with the button.
    fn fix_text(&self, w: &Words, id: &str, issue: &Issue, button: bool) -> Option<String> {
        // The button is only ever offered for the password length of a Mac, so the text that
        // names it goes with it whatever text the status carries: a result that is missing has the
        // generic text.
        if button {
            return Some(library_text(w, MAC_PASSWORD_HINT));
        }
        if let Some(text) = self.lock_fix_text(w, id) {
            return Some(text);
        }
        let fix = issue.fix.as_deref()?;
        // A missing result of the password length on a Mac, with no button: the generic text of the
        // gateway would send the owner to a button that is not there.
        let missing_on_mac = issue.message.contains("password_min_length missing")
            && issue.message.contains("on macos");
        if fix == MAC_PASSWORD_HINT || (missing_on_mac && fix.starts_with("Fix the reported item"))
        {
            return Some(w.issue.password_hint_no_button.to_owned());
        }
        Some(library_text(w, fix))
    }

    /// The newest local value of `id` across the sources. The SYSTEM job wins when the screen lists
    /// its measurement and it holds `id`. A check of the app wins a tie with the claim log. A source
    /// without the control leaves the other one.
    pub fn value(&self, id: &str) -> Option<DeviceValue> {
        // The measurement of the SYSTEM job that the screen lists: the value, its time and its
        // causes come from that one run, never from a claim or a check of another time.
        let from_job = self.job.and_then(|job| {
            Some(DeviceValue {
                value: job.system_job_results.get(id)?.clone(),
                at: parse_rfc3339(job.system_job_last_check.as_deref()?)?,
                read_now: false,
                causes: job.system_job_causes.get(id).cloned().unwrap_or_default(),
            })
        });
        let from_claim = self.last_claim.and_then(|claim| {
            Some(DeviceValue {
                value: claim.results.get(id)?.clone(),
                at: parse_rfc3339(claim.sent_at.as_deref()?)?,
                read_now: false,
                causes: Vec::new(),
            })
        });
        let from_check = self.last_check.and_then(|check| {
            let control = check.controls.iter().find(|control| control.id == id)?;
            Some(DeviceValue {
                value: control.value.clone(),
                at: parse_rfc3339(&check.sent_at)?,
                read_now: false,
                causes: control.causes.clone(),
            })
        });
        // A check of the app wins a tie with the claim, as it does in `shown_check`.
        let held = from_job.or_else(|| match (from_claim, from_check) {
            (Some(claim), Some(check)) => Some(if check.at >= claim.at { check } else { claim }),
            (claim, check) => claim.or(check),
        });
        // The app's own reading of the password length wins when it is newer than every result.
        let own = self
            .read_now
            .filter(|(_, at)| {
                id == "password_min_length" && held.as_ref().is_none_or(|h| *at > h.at)
            })
            .map(|(length, at)| DeviceValue {
                value: length.into(),
                at,
                read_now: true,
                causes: Vec::new(),
            });
        own.or(held)
    }
}

/// Whether the status reports that the manifest the owner signed is the one the gateway enforces.
/// The held manifest is the one the status reports as signed by this device, and the gateway
/// enforces the same one. A manifest file that changed after the status was made is no judge.
fn holds_signed(status: &Report, held: &Manifest) -> bool {
    status
        .manifest
        .as_ref()
        .is_some_and(|evidence| evidence.enforced.as_ref() == Some(&evidence.signed))
        && is_signed_by(status, held)
}

/// Whether the status reports `held` as the manifest this device signed. The gateway answer is not
/// needed: a status that could not reach the gateway still names the signed hash.
pub fn is_signed_by(status: &Report, held: &Manifest) -> bool {
    status
        .manifest
        .as_ref()
        .is_some_and(|evidence| evidence.signed == *held.hash())
}

/// The local manifest that groups the rules of other systems in the all-results list. It is the
/// held manifest when it is the one the owner signed, whether or not the gateway confirms it.
pub fn grouping_manifest<'a>(status: &Report, device: &Device<'a>) -> Option<&'a Manifest> {
    device.held.filter(|held| is_signed_by(status, held))
}

/// The item of a status whose claim log belongs to another device. The client reports it with
/// this text.
pub fn is_foreign_claim(issue: &Issue) -> bool {
    issue.message == "The saved claim belongs to another device."
}

/// A gateway answer such as `Gateway at <time>: <id> = <value>, <required> required, access ends in 19h`,
/// cut into its time, its body and the span of its grace tail. Every body gets the tail cut, so
/// a text that is not `id = value` still has its countdown.
struct Answer<'a> {
    at: &'a str,
    body: &'a str,
    span: Option<&'a str>,
}

fn split_answer(message: &str) -> Option<Answer<'_>> {
    let (at, text) = message.strip_prefix("Gateway at ")?.split_once(": ")?;
    Some(match text.rsplit_once(", access ends in ") {
        Some((body, span)) => Answer {
            at,
            body,
            span: Some(span),
        },
        None => Answer {
            at,
            body: text,
            span: None,
        },
    })
}

/// The body `<id> = <value>, <required> required` of a gateway answer.
struct Finding<'a> {
    id: &'a str,
    value: &'a str,
    required: &'a str,
}

/// A gateway answer that refuses the check for a reason that names no rule the app can map to a
/// control, such as "<id> is required by a new manifest ...". The time before the colon must be an
/// RFC 3339 instant, so a connection error of the app is not one.
pub fn is_unmapped_rejection(message: &str) -> bool {
    split_answer(message).is_some_and(|answer| {
        parse_rfc3339(answer.at).is_some()
            && parse_finding(answer.body).is_none()
            && parse_missing(answer.body).is_none()
    })
}

fn parse_finding(body: &str) -> Option<Finding<'_>> {
    let (id, rest) = body.split_once(" = ")?;
    if id.contains(' ') {
        return None;
    }
    let (value, rest) = rest.split_once(", ")?;
    let (required, _) = rest.split_once(" required")?;
    Some(Finding {
        id,
        value,
        required,
    })
}

/// The control that a gateway answer names, with its requirement when the text has one.
#[derive(Clone, Copy)]
struct Subject<'a> {
    id: &'a str,
    required: Option<&'a str>,
}

/// The control of an answer `<id> missing, required on <os>`. The answer names no requirement.
fn parse_missing(body: &str) -> Option<&str> {
    let (id, _) = body.split_once(" missing, required on ")?;
    (!id.contains(' ')).then_some(id)
}

/// "19h", "30m", "3d" or "2d 5h" as the gateway prints the time left.
pub(crate) fn span_delta(span: &str) -> Option<Duration> {
    let mut total = Duration::ZERO;
    let mut parts = 0;
    for part in span.split(' ') {
        let (number, unit) = part.split_at(part.len().checked_sub(1)?);
        let number: i64 = number.parse().ok()?;
        total += match unit {
            "m" => seconds(number.checked_mul(60)?)?,
            "h" => seconds(number.checked_mul(3600)?)?,
            "d" => seconds(number.checked_mul(86_400)?)?,
            _ => return None,
        };
        parts += 1;
    }
    (1..=2).contains(&parts).then_some(total)
}

/// The earliest instant of "access ends in <span>": `at + span`. The gateway rounds the time left
/// down, so the true end lies in `[at + span, at + span + one unit)`. The app shows the earliest
/// end, so it never promises the user more access than the gateway allows.
pub(crate) fn access_deadline(at: OffsetDateTime, span: &str) -> Option<OffsetDateTime> {
    at.checked_add(span_delta(span)?)
}

/// The name of the control of a finding: the catalog name of the language, or the id made readable.
fn finding_name(w: &Words, id: &str, os: Option<Os>) -> String {
    // A check that this system names differently takes the name of the check table.
    if builtin(id).is_some_and(|known| name_on(known, os) != known.name) {
        return control_label(w, id, os);
    }
    w.issue
        .control_names
        .iter()
        .find(|(known, _)| *known == id)
        .map_or_else(|| humanize(id), |(_, name)| (*name).to_owned())
}

fn finding_title(w: &Words, finding: &Finding) -> String {
    let words = &w.issue;
    if finding.id == "client_version"
        && let Some(minimum) = finding.required.strip_suffix(" or newer")
    {
        return (w.check.version_too_old)(finding.value, minimum);
    }
    let name = finding_name(w, finding.id, this_os());
    if finding.value == "unknown" {
        return (words.could_not_be_read)(&name);
    }
    let measure = words
        .measures
        .iter()
        .find(|(id, _)| *id == finding.id)
        .map(|(_, sentence)| sentence.replace("{}", finding.value));
    if let Some(sentence) = measure {
        if let Some(limit) = finding.required.strip_prefix(">= ") {
            return (words.at_least)(&sentence, limit);
        }
        if let Some(limit) = finding.required.strip_prefix("<= ") {
            return (words.at_most)(&sentence, limit);
        }
    }
    let required = match finding.required {
        "le_5min" => words.five_minutes_or_less.to_owned(),
        other if w.check.translated => {
            crate::rejection::requirement_label(w, finding.id, other).to_lowercase()
        }
        other => other.replace('_', " "),
    };
    let value = crate::rejection::result_value(w, finding.id, finding.value);
    (words.finding)(&name, &value, &required)
}

/// The words for one action item. The raw CLI text stays in the command log. The message names
/// the time the gateway answered; "access ends in <span>" counts from `sent_at`, the claim send
/// time, so the end is never later than the real end. Without `sent_at` it counts from the answer.
pub fn issue_view(
    w: &Words,
    issue: &Issue,
    sent_at: Option<OffsetDateTime>,
    now: OffsetDateTime,
    zone: impl Fn(OffsetDateTime) -> OffsetDateTime,
) -> IssueView {
    issue_view_on_device(w, issue, sent_at, now, zone, &Device::default())
}

/// `issue_view`, and for a gateway finding with a local value of its control: the device and the
/// company on rows of their own. A local value that passes and is newer than the company answer
/// makes the item "fixed, waiting for the company check".
pub fn issue_view_on_device(
    w: &Words,
    issue: &Issue,
    sent_at: Option<OffsetDateTime>,
    now: OffsetDateTime,
    zone: impl Fn(OffsetDateTime) -> OffsetDateTime,
    device: &Device<'_>,
) -> IssueView {
    let words = &w.issue;
    let action = issue_action(issue);
    // Access is denied already: an item with a grace is then no countdown to the end of access
    // but a second reason that would block on its own.
    let denied = device
        .last_claim
        .is_some_and(|claim| claim.response == "denied");
    // The date of new rules that wait for the owner comes from the gateway's structured answer, never
    // from the span in a stored claim answer: rules of a later manifest can change it. So the item
    // names no date here.
    let new_rules = is_new_rules_answer(issue);
    let fix = |button: bool, id: &str| device.fix_text(w, id, issue, button);
    let when = |time: OffsetDateTime| (w.time.short_date_time)(zone(time)).unwrap_or_default();
    let raw = || {
        let message = issue.message.as_str();
        let title = message
            .strip_prefix("Gateway at ")
            .and_then(|rest| rest.split_once(": "))
            .map_or(message, |(_, text)| text);
        // New rules name no date here: the span at the end of the stored answer is left out too.
        let title = split_answer(message)
            .filter(|_| new_rules)
            .map_or(title, |answer| answer.body);
        IssueView {
            title: library_text(w, title),
            fix: fix(false, ""),
            note: deadline_text(issue)
                .filter(|_| !new_rules)
                .map(|note| library_text(w, &note))
                .filter(|note| !note.is_empty()),
            action,
            rows: None,
            lock_now: None,
            control: None,
            deadline: None,
            grace: None,
            why: Vec::new(),
            commands: Vec::new(),
            pane: None,
            needs_admin: false,
        }
    };
    let Some(answer) = split_answer(&issue.message) else {
        return raw();
    };
    let at = parse_rfc3339(answer.at);
    let finding = parse_finding(answer.body);
    let deadline = answer
        .span
        .zip(sent_at.or(at))
        .filter(|_| !new_rules)
        .and_then(|(span, from)| access_deadline(from, span));
    // The control the answer names, and the requirement when the text carries one.
    let subject = match &finding {
        Some(finding) => Some(Subject {
            id: finding.id,
            required: Some(finding.required),
        }),
        None => parse_missing(answer.body).map(|id| Subject { id, required: None }),
    };
    let (title, note) = match (deadline, &finding) {
        (Some(deadline), _) => (
            finding.as_ref().map_or_else(
                || answer.body.to_owned(),
                |finding| finding_title(w, finding),
            ),
            Some(match time_left(w, deadline, now) {
                Some(left) if denied => (words.would_also_block)(&left, &when(deadline)),
                Some(left) => (words.access_ends)(&left, &when(deadline)),
                None if denied => (words.also_blocks_since)(&when(deadline)),
                None => (words.access_ended)(&when(deadline)),
            }),
        ),
        (None, Some(finding)) => (
            finding_title(w, finding),
            match (answer.span, at) {
                (None, Some(at)) => Some((words.refused_by_gateway)(&when(at))),
                _ => None,
            },
        ),
        (None, None) if subject.is_none() => return raw(),
        (None, None) => {
            let shown = raw();
            (shown.title, shown.note)
        }
    };
    let control = subject.map(|s| s.id.to_owned());
    // A value the gateway judged `unknown` runs on `unknown_grace`, as the gateway counts it.
    let unknown = finding
        .as_ref()
        .is_some_and(|finding| finding.value == "unknown");
    let grace = subject.and_then(|s| {
        let body = device.manifest?.body();
        let span = if unknown {
            &body.unknown_grace
        } else {
            &body.control(s.id)?.grace
        };
        span.min_duration()
    });
    let Some((subject, local)) = subject.and_then(|s| Some((s, device.value(s.id)?))) else {
        // No local value, but a fresh measurement: say what the settings are now.
        let lock_now = subject.and_then(|s| device.lock_line(w, s.id, None));
        // The app holds no result of the control. The gateway answer decides: it fails, or the result
        // is missing. A value that the gateway printed as unknown gets no button.
        let unknown = finding
            .as_ref()
            .is_some_and(|finding| finding.value == "unknown");
        let raise = subject
            .filter(|_| !unknown)
            .and_then(|subject| device.length_to_raise(subject.id));
        return IssueView {
            title,
            fix: fix(raise.is_some(), subject.map_or("", |s| s.id)),
            note,
            action: raise.map(IssueAction::SetMinLength).or(action),
            rows: None,
            lock_now,
            control,
            deadline,
            grace,
            why: Vec::new(),
            commands: Vec::new(),
            pane: None,
            needs_admin: false,
        };
    };
    // Fixed: the device value is newer than the answer and meets the requirement of the manifest the
    // app holds, judged by the core. The text of the gateway is never read for the requirement:
    // without an agreed manifest the item is not judged.
    let judged = device.judged(subject.id, &local.value);
    let fixed = at.is_some_and(|answered| local.at > answered)
        && judged.as_ref().is_some_and(|(_, met)| *met);
    let now_value = crate::rejection::measured_value(w, subject.id, &local.value);
    let now_checked = when(local.at);
    // A judged item shows the requirement of the manifest. Otherwise the requirement shows as the
    // gateway printed it.
    let required_value = match (&judged, subject.required) {
        (Some((required, _)), _) => crate::rejection::requirement_text(w, subject.id, required),
        (None, Some(printed)) => printed.to_owned(),
        (None, None) => crate::rejection::requirement_sentence(w, subject.id),
    };
    let company = at.map(|at| match answer.span {
        Some(_) => (words.company_answered)(&when(at)),
        None => (words.company_rejected)(&when(at)),
    });
    let raise = if fixed {
        None
    } else {
        device.length_to_raise(subject.id)
    };
    // What the check found behind the value. A fixed item has nothing left to explain.
    let causes: &[Cause] = if fixed { &[] } else { &local.causes };
    let needs_admin = causes.contains(&Cause::NeedsAdmin);
    // The button that installs the computer-wide task is the one action that gives a check the
    // administrator right. Where the SYSTEM route does not allow it, no button and no text names
    // it: the owner asks IT.
    let admin_on_windows = needs_admin && device.os() == Some(Os::Windows);
    let no_task_button = admin_on_windows && !device.system_route;
    // The text of the read that needs an administrator keeps the words of the Background task
    // button (see `name_task_button`).
    let task_text = needs_admin
        && !no_task_button
        && matches!(
            issue.fix.as_deref(),
            Some(SYSTEM_TASK_HINT | SYSTEM_TASK_HINT_MACHINE)
        );
    // A fixed item has nothing left to fix: no steps and no command.
    let cause_fix = if fixed || raise.is_some() || task_text {
        None
    } else if no_task_button {
        Some(open_pact_client::Fix::from(std::borrow::Cow::Borrowed(
            open_pact_client::NEEDS_ADMIN_ASK_IT_STEPS,
        )))
    } else {
        device.cause_fix(subject.id, &local.value, causes)
    };
    let why = causes
        .iter()
        .map(ToString::to_string)
        .filter(|sentence| !sentence.is_empty())
        .map(|sentence| library_text(w, &sentence))
        .collect();
    let task_action = (admin_on_windows && device.system_route).then_some(IssueAction::InstallJob);
    IssueView {
        // The name is the one of the system of the result, which a picture of a sample carries too.
        title: finding_name(w, subject.id, device.os()),
        fix: if fixed {
            None
        } else if let Some(cause_fix) = &cause_fix {
            Some(library_text(w, &cause_fix.steps))
        } else {
            fix(raise.is_some(), subject.id)
        },
        why,
        commands: cause_fix
            .as_ref()
            .map(|fix| fix.commands.clone())
            .unwrap_or_default(),
        // The Mac screen lock has no cause of its own, but its page opens from a failing item.
        pane: cause_fix.as_ref().and_then(|fix| fix.pane).or_else(|| {
            (!fixed && subject.id == "screen_lock" && device.os() == Some(Os::Macos))
                .then_some(Pane::MacLockScreen)
        }),
        needs_admin,
        // The access deadline of a warning stays under the rows. A fixed item no longer ends access
        // "unless fixed".
        note: deadline.filter(|_| !fixed).and(note),
        action: if fixed {
            Some(IssueAction::CheckNow)
        } else {
            raise
                .map(IssueAction::SetMinLength)
                .or(action)
                .or(task_action)
        },
        rows: Some(DeviceRows {
            now: if local.read_now {
                (words.now_read_here)(&now_value)
            } else {
                (words.now_on_device)(&now_value, &now_checked)
            },
            lock_sum: device.lock_line(w, subject.id, Some(&local.value)),
            required: (words.required_row)(&required_value),
            now_value,
            now_note: if local.read_now {
                words.read_now_note.to_owned()
            } else {
                (words.checked_at)(&now_checked)
            },
            now_checked,
            required_value,
            company,
            fixed,
        }),
        lock_now: None,
        control,
        deadline: deadline.filter(|_| !fixed),
        grace,
    }
}

/// `issue_view_on_device` in the time zone of this computer. `now` is an RFC 3339 time that a
/// fixture sets so that a picture does not change with the day; the app passes `None`.
pub fn issue_view_local(
    w: &Words,
    issue: &Issue,
    sent_at: Option<&str>,
    now: Option<&str>,
    device: &Device<'_>,
) -> IssueView {
    let now = now
        .and_then(parse_rfc3339)
        .unwrap_or_else(OffsetDateTime::now_utc);
    issue_view_on_device(
        w,
        issue,
        sent_at.and_then(parse_rfc3339),
        now,
        zone::to_local,
        device,
    )
}

/// The name of a changed rule: a control by its name, a term of the manifest by its text.
pub fn change_name(w: &Words, id: &str) -> String {
    match w.status.change_names.iter().find(|(known, _)| *known == id) {
        Some((_, name)) => (*name).to_owned(),
        None => control_label(w, id, this_os()),
    }
}

/// One side of a change in words. `state` is a control as the client library writes it,
/// "must be >= 12 on macos, windows, linux (grace 7d, reports value); check password_min_length",
/// or the value of a term of the manifest. A text that is none of them stays as it is.
pub fn change_value(w: &Words, id: &str, state: &str) -> String {
    if let Some(text) = control_state_text(w, id, state) {
        return text;
    }
    if id == "schedule" {
        return crate::words::policy_text(w, state);
    }
    if id == "disclosed_metadata" {
        return state
            .split(", ")
            .map(|name| library_text(w, name))
            .collect::<Vec<_>>()
            .join(", ");
    }
    crate::text::duration_text(w, state)
}

/// One field of a control state: the text the manifest wrote, its words, and the raw text in
/// quotes in the same place of the line, for a change that the words alone would hide.
struct Field {
    raw: String,
    text: String,
    quoted: String,
}

/// The requirement of a control, with its time to fix: "at least 12 characters needed, time to fix
/// 7 days". A control with another requirement on some systems names them: "on: on macOS; not
/// required on Windows".
fn control_state_text(w: &Words, id: &str, state: &str) -> Option<String> {
    let fields = control_fields(w, id, state)?;
    Some(
        fields
            .iter()
            .map(|field| field.text.as_str())
            .collect::<Vec<_>>()
            .join(", "),
    )
}

/// The four fields of a control state, in the order of the line: the requirement, the time to
/// fix, what it reports and the check.
fn control_fields(w: &Words, id: &str, state: &str) -> Option<[Field; 4]> {
    let (rule, check) = state.rsplit_once("; check ")?;
    let (clauses, tail) = rule.rsplit_once(" (grace ")?;
    let (grace, output) = tail.split_once(", reports ")?;
    let output = output.strip_suffix(')')?;
    let parts: Vec<(String, &str)> = clauses
        .split("; ")
        .map(|clause| {
            let (requirement, systems) = clause.rsplit_once(" on ")?;
            let text = match requirement.strip_prefix("must be ") {
                Some(required) => {
                    crate::rejection::requirement_label(w, id, required).to_lowercase()
                }
                None => w.check.not_required.to_owned(),
            };
            Some((text, systems))
        })
        .collect::<Option<_>>()?;
    let systems = |list: &str| {
        list.split(", ")
            .map(|system| match system {
                "macos" => "macOS".to_owned(),
                "windows" => "Windows".to_owned(),
                "linux" => "Linux".to_owned(),
                other => other.to_owned(),
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    let said = match parts.as_slice() {
        [(text, _)] => text.clone(),
        many => many
            .iter()
            .map(|(text, list)| format!("{text} {}", (w.check.on_systems)(&systems(list))))
            .collect::<Vec<_>>()
            .join("; "),
    };
    let quote = |raw: &str| format!("\"{raw}\"");
    Some([
        Field {
            raw: clauses.to_owned(),
            text: said,
            quoted: quote(clauses),
        },
        Field {
            raw: grace.to_owned(),
            text: (w.check.time_to_fix)(&crate::text::duration_text(w, grace)),
            quoted: (w.check.time_to_fix)(&quote(grace)),
        },
        Field {
            raw: output.to_owned(),
            text: (w.check.reports)(&output_text(w, id, output)),
            quoted: (w.check.reports)(&quote(output)),
        },
        Field {
            raw: check.to_owned(),
            text: check_text(w, id, check),
            quoted: quote(check),
        },
    ])
}

/// What a control reports: the list of values the manifest allows. A value that the catalog names
/// exactly reads in words: a number range, a time, "partial". Any other value stays as written.
fn output_text(w: &Words, id: &str, output: &str) -> String {
    let items: Vec<&str> = output.split(", ").collect();
    let lead = match output_kind(output) {
        OutputKind::Range(min, max) => Some((w.check.whole_number)(&min, &max)),
        OutputKind::Time => Some(w.check.utc_time.to_owned()),
        OutputKind::Values => None,
    };
    let rest = if lead.is_some() { 1 } else { 0 };
    lead.into_iter()
        .chain(items[rest..].iter().map(|item| output_item(w, id, item)))
        .collect::<Vec<_>>()
        .join(", ")
}

/// What the core says an output list is. The core writes a number output as
/// "integer 0..=3650, unknown" and a time output as "RFC 3339 UTC, unknown", and any other list is
/// a list of text values, which can hold a text that looks the same.
enum OutputKind {
    Range(String, String),
    Time,
    Values,
}

/// Reads the list as the core would write it: it builds the number or time output that the list
/// names and keeps it only when the core's own text of that output is the list again.
fn output_kind(output: &str) -> OutputKind {
    use open_pact_core::{IntegerOutput, IntegerRange, Output, TimestampOutput};
    let items: Vec<&str> = output.split(", ").collect();
    let words = |rest: &[&str]| {
        rest.iter()
            .map(|item| (*item).to_owned())
            .collect::<Vec<_>>()
    };
    let range = items[0]
        .strip_prefix("integer ")
        .and_then(|range| range.split_once("..="))
        .and_then(|(min, max)| Some((min.parse::<i32>().ok()?, max.parse::<i32>().ok()?)));
    if let (Some((min, max)), Some(["unknown", rest @ ..])) =
        (range, items.get(1..).map(<[_]>::as_ref))
    {
        let integer = Output::Integer(IntegerOutput {
            integer: IntegerRange { min, max },
            values: words(rest),
        });
        let allowed = rest
            .iter()
            .all(|value| matches!(*value, "n/a" | "none" | "since_install"));
        if min <= max && allowed && integer.to_string() == output {
            return OutputKind::Range(min.to_string(), max.to_string());
        }
    }
    if let Some(["RFC 3339 UTC", "unknown", rest @ ..]) = Some(items.as_slice()) {
        let (nullable, values) = match rest {
            ["null", values @ ..] => (true, values),
            values => (false, values),
        };
        let time = Output::Timestamp(TimestampOutput {
            timestamp: true,
            nullable,
            values: words(values),
        });
        if values.iter().all(|value| *value == "n/a") && time.to_string() == output {
            return OutputKind::Time;
        }
    }
    OutputKind::Values
}

/// One value of the list of a control, in words when it is exactly a value of the catalog.
fn output_item(w: &Words, id: &str, item: &str) -> String {
    if item.chars().any(char::is_uppercase) {
        return item.to_owned();
    }
    let named = crate::rejection::result_value(w, id, item);
    if named == item {
        item.to_owned()
    } else {
        named.to_lowercase()
    }
}

/// The notes under a list of changed rules. A wider schedule changes when the app checks or sends.
/// A changed schedule takes effect when the owner agrees: automatic checks that are on follow the new
/// manifest. Agreeing turns them on when the new manifest has a schedule and they are off, also after
/// a `schedule off`: the client library decides that (`signing_turns_sending_on`).
/// `turns_on` is the schedule in words when agreeing turns automatic checks on, none otherwise: the
/// screen shows that schedule whether or not it changed, because the consent is to it.
pub fn widened_notes(w: &Words, widened: bool, turns_on: Option<&str>) -> Vec<String> {
    let mut notes = Vec::new();
    if widened {
        notes.push(w.status.widened_note.to_owned());
    }
    if let Some(policy) = turns_on {
        notes.push(w.status.widened_on_note.to_owned());
        notes.push(crate::words::policy_text(w, policy));
    }
    notes
}

/// Both sides of a change in words, as (new, old). When a field of a control, or a whole other
/// value, reads the same in words on both sides but the manifest wrote it differently, each side
/// shows what the manifest wrote, in quotes, so a change is never hidden by the translation. The
/// other fields of the line keep their words.
pub fn change_values(w: &Words, id: &str, before: &str, after: &str) -> (String, String) {
    if let (Some(new), Some(old)) = (control_fields(w, id, after), control_fields(w, id, before)) {
        let line = |side: &[Field; 4], other: &[Field; 4]| {
            side.iter()
                .zip(other)
                .map(|(field, other)| {
                    if field.text == other.text && field.raw != other.raw {
                        field.quoted.as_str()
                    } else {
                        field.text.as_str()
                    }
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        return (line(&new, &old), line(&old, &new));
    }
    let (new, old) = (change_value(w, id, after), change_value(w, id, before));
    if new == old && before != after {
        (format!("\"{after}\""), format!("\"{before}\""))
    } else {
        (new, old)
    }
}

/// Both sides of a change as (new, old), like `change_values`, but a control shows only the fields
/// that differ: its requirement, its time to fix, what it reports, its check. The Company rules
/// history lists many changes, so each stays short.
pub fn change_differences(w: &Words, id: &str, before: &str, after: &str) -> (String, String) {
    if let (Some(new), Some(old)) = (control_fields(w, id, after), control_fields(w, id, before)) {
        let line = |side: &[Field; 4], other: &[Field; 4]| {
            side.iter()
                .zip(other)
                .filter(|(field, other)| field.raw != other.raw)
                .map(|(field, other)| {
                    if field.text == other.text {
                        field.quoted.as_str()
                    } else {
                        field.text.as_str()
                    }
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        let (now, was) = (line(&new, &old), line(&old, &new));
        if !now.is_empty() {
            return (now, was);
        }
    }
    change_values(w, id, before, after)
}

/// The check of a control, as "check builtin:firewall@2": its version, and its name when it is not
/// the built-in check of the control.
fn check_text(w: &Words, id: &str, check: &str) -> String {
    match check.rsplit_once('@') {
        Some((name, version)) if name.strip_prefix("builtin:") == Some(id) => {
            (w.check.check_version)(version)
        }
        Some((name, version)) => format!(
            "{}, {}",
            (w.check.check_name)(name),
            (w.check.check_version)(version)
        ),
        None => (w.check.check_name)(check),
    }
}

/// The title, value and verdict of one control of a claim. A control the manifest does not require
/// here has no verdict and reads as fine.
/// `os` is the system of the device the claim belongs to, so its check names match that device.
pub fn result_control(
    w: &Words,
    control: &ControlReport,
    os: Option<Os>,
) -> (String, String, bool) {
    (
        control_label(w, &control.id, os),
        result_shown(w, &control.id, &control.value),
        control.ok.unwrap_or(true),
    )
}

/// A value of "All results" in the words of the language. A number has its unit, the same as in
/// the cards of what to fix.
pub fn result_shown(w: &Words, id: &str, value: &ControlValue) -> String {
    match value {
        ControlValue::Null | ControlValue::Integer(_) => {
            crate::rejection::measured_value(w, id, value)
        }
        other => crate::rejection::result_value(w, id, &other.to_string()),
    }
}

/// The verdict of a status in the words of the language, for the operation log.
pub fn verdict_text(w: &Words, verdict: Verdict) -> String {
    translate(w.engine.verdicts, verdict_word(verdict))
}

/// The verdict of a status in a few words, in English.
pub fn verdict_word(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::NoKnownProblem => "no known problem",
        Verdict::ActionNeeded => "action needed",
        Verdict::Alarm => "alarm",
        Verdict::Unknown => "unknown",
    }
}

/// The words for an approval state.
pub fn approval_word(state: DeviceStatus) -> &'static str {
    match state {
        DeviceStatus::Pending => "pending",
        DeviceStatus::Approved => "approved",
        DeviceStatus::Revoked => "revoked",
    }
}

/// Whether the status reports a claim sent after `check_sent_at`, so the check the app kept is
/// old. A status claim with no sent time, or none at all, supersedes nothing, and an older status
/// claim does not supersede a newer check.
pub fn check_is_superseded(check_sent_at: &str, status_claim: Option<&ClaimEvidence>) -> bool {
    let Some(status_sent) = status_claim.and_then(|claim| claim.sent_at.as_deref()) else {
        return false;
    };
    match (parse_rfc3339(status_sent), parse_rfc3339(check_sent_at)) {
        (Some(status_at), Some(check_at)) => status_at > check_at,
        _ => status_sent != check_sent_at,
    }
}

/// The join resumes when IT approves a device while the app is closed. A saved "pending" or a
/// live "approved" with no claim yet means the wizard steps for the first claim are still open.
/// The owner approved those steps when they signed, so the resume carries no choice.
pub fn resume_join(status: &Report) -> Option<()> {
    let open = match status.approval.state {
        Some(DeviceStatus::Pending) => true,
        Some(DeviceStatus::Approved) => status.last_claim.is_none(),
        _ => false,
    };
    open.then_some(())
}

/// How the app turns on automatic sending, from the owner's choice that the report holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobInstall {
    /// The owner wants a user job. The library installs it.
    User,
    /// The owner wants a SYSTEM job, or chose it and it is not installed yet. Only the machine
    /// client installs it, through the administrator prompt.
    System,
    /// The owner chose a SYSTEM job and it cannot be installed from here now: the machine client is
    /// missing or unusable, or a task that is not ours is in the way. A user job must not
    /// take its place.
    Blocked,
}

/// What the app knows about the computer-wide helper program (the machine client) of this device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Machine {
    /// Windows: the SYSTEM task exists there.
    pub windows: bool,
    /// The app runs from the release MSI, so Windows Installer holds the helper program and the
    /// update button of the app updates it. Any other app (zip, Scoop) gets the helper program
    /// from the release MSI through the button of [`machine_msi_needed`].
    pub msi: bool,
    /// The open-pact MSI is installed for the whole computer: the HKLM record of its install
    /// folder says so (`ownership::msi_install_locations`), not the status of the device, which
    /// holds no state for the computer-wide client when a task of the user runs. A missing or an
    /// unknown state then asks for the SYSTEM task step, not for a second MSI install.
    pub msi_present: bool,
}

/// What `Schedule on` does for this report. A pending SYSTEM choice counts as the choice: the
/// wizard saved it, and a user job would drop it.
pub fn job_install(schedule: &ScheduleEvidence) -> JobInstall {
    job_install_with(schedule, Machine::default())
}

/// True when the app wants the computer-wide task, and the helper program of the computer is
/// missing or older than the app, and the app is no MSI app: the administrator button then
/// installs the release MSI, which holds the helper program. The wish for the computer-wide task
/// is a SYSTEM task that exists or waits, or a working task of the user that the button replaces.
pub fn machine_msi_needed(schedule: &ScheduleEvidence, machine: Machine) -> bool {
    machine.windows
        && !machine.msi
        && match schedule.machine_client {
            // An older helper program needs the newer MSI, whatever the record says.
            Some(MachineState::Outdated) => {
                schedule.system_job || schedule.system_job_pending || user_task_working(schedule)
            }
            Some(MachineState::Missing) => {
                !machine.msi_present
                    && (schedule.system_job
                        || schedule.system_job_pending
                        || user_task_working(schedule))
            }
            // A working task of the user is made without a look at the computer-wide client, so the
            // status holds no state for it. The registry says whether the MSI is installed: the
            // button installs it only when it is not.
            None => !machine.msi_present && user_task_working(schedule),
            Some(_) => false,
        }
}

/// A task of the user runs and is current, with no SYSTEM task or choice beside it: the one case in
/// which the app offers the computer-wide task. A task of the user that is out of date has no SYSTEM
/// choice to serve: `Schedule on` fixes it as before, with no administrator rights.
fn user_task_working(schedule: &ScheduleEvidence) -> bool {
    !schedule.system_job
        && !schedule.system_job_pending
        && matches!(schedule.job_status, Some(JobStatus::Current))
}

/// True when the device runs a working task of the user on Windows, and the app offers to replace it
/// with the computer-wide task through the administrator button.
pub fn user_task_switch(schedule: &ScheduleEvidence, machine: Machine) -> bool {
    machine.windows
        && user_task_working(schedule)
        // The helper program of the computer must be usable, or the release MSI must be able to
        // put it in place.
        && !matches!(
            schedule.machine_client,
            Some(MachineState::Unprotected | MachineState::Unknown)
        )
        && (schedule.machine_client != Some(MachineState::Missing) || !machine.msi)
}

/// `job_install`, where an app that is no MSI app counts a missing machine client as usable: the
/// button installs the release MSI. On Windows a device that runs a working task of the user takes
/// the SYSTEM route too: its button replaces the task.
pub fn job_install_with(schedule: &ScheduleEvidence, machine: Machine) -> JobInstall {
    let pending = schedule.system_job_pending;
    // Sending that is off with a saved SYSTEM choice turns on through the SYSTEM step as well.
    if !schedule.system_job && !pending && !schedule.system_job_off {
        return if user_task_switch(schedule, machine) {
            JobInstall::System
        } else {
            JobInstall::User
        };
    }
    let task = if pending {
        schedule.pending_job_status
    } else {
        schedule.job_status
    };
    let usable = matches!(
        schedule.machine_client,
        Some(MachineState::Current | MachineState::Outdated)
    ) || (machine.windows
        && !machine.msi
        && schedule.machine_client == Some(MachineState::Missing));
    if usable && task != Some(JobStatus::NotOurs) {
        JobInstall::System
    } else {
        JobInstall::Blocked
    }
}

/// True when the switch for automatic sending cannot turn it on from here: the pending SYSTEM
/// choice waits for an administrator step that the status screen names.
pub fn enable_blocked(schedule: &ScheduleEvidence) -> bool {
    enable_blocked_with(schedule, Machine::default())
}

/// `enable_blocked` for an app that may install the release MSI.
pub fn enable_blocked_with(schedule: &ScheduleEvidence, machine: Machine) -> bool {
    schedule.system_job_pending && job_install_with(schedule, machine) == JobInstall::Blocked
}

/// True when the "Install job" button shows. A SYSTEM job runs the machine client, so the button
/// needs a usable machine client (current or outdated) or an MSI that installs it, no task of
/// another owner, and either a pending choice, a job that is missing, out of date or not
/// confirmed, a machine client that the MSI replaces, or a task of the user that the button
/// replaces. A user job keeps the rule of its job text.
pub fn install_button_shown(schedule: &ScheduleEvidence, job_text: &str) -> bool {
    install_button_shown_with(schedule, job_text, Machine::default())
}

/// `install_button_shown` for an app that may install the release MSI.
pub fn install_button_shown_with(
    schedule: &ScheduleEvidence,
    job_text: &str,
    machine: Machine,
) -> bool {
    match job_install_with(schedule, machine) {
        JobInstall::User => crate::text::job_needs_install(job_text),
        JobInstall::Blocked => false,
        JobInstall::System => {
            schedule.system_job_pending
                || matches!(
                    schedule.job_status,
                    Some(JobStatus::Missing | JobStatus::Outdated | JobStatus::SystemUnconfirmed)
                )
                || machine_msi_needed(schedule, machine)
                || user_task_switch(schedule, machine)
        }
    }
}

/// The fix that stands in place of an install script when the button does its work: press the
/// administrator button. The library knows this sentence, so every language words it.
pub const PRESS_SET_UP: &str = "From an elevated prompt, install the job for the signed schedule.";

/// Takes every PowerShell script for IT out of the main screen. A script is for IT: an owner presses
/// a button, or reads a plain line. Every fix that holds a script becomes `replacement`, and the
/// rows of the machine client and of the task that hold one go. The library built each text from
/// its parts, so this takes the parts and cuts no text. The scripts come back, so the app can keep
/// them in the Details for IT (the Terminal strip).
pub fn move_scripts_aside(report: &mut Report, replacement: &str) -> Vec<String> {
    let mut scripts: Vec<String> = Vec::new();
    let mut keep = |found: Vec<String>| {
        for script in found {
            if !scripts.contains(&script) {
                scripts.push(script);
            }
        }
    };
    // A SYSTEM task that is not ours keeps the sentences that name it (what it runs, and that
    // open-pact does not change it), the one that is active and the one that waits as a choice: a
    // line that sends the owner to the installer would hide that the task is in the way, and an
    // update does not remove it. A machine client that is not protected keeps its reason and the
    // advice for IT for the same reason: an update does not make it safe. Only the scripts go aside.
    let not_ours = report.schedule.job_status == Some(JobStatus::NotOurs);
    let not_ours_pending = report.schedule.system_job_pending
        && report.schedule.pending_job_status == Some(JobStatus::NotOurs);
    let unprotected = report.schedule.machine_client == Some(MachineState::Unprotected);
    let task_fix = report.schedule.job_fix.clone();
    let machine_fix = report.schedule.machine_fix.clone();
    for issue in &mut report.issues {
        if let Some(fix) = issue.fix.clone().filter(|fix| fix.has_script()) {
            keep(fix.scripts());
            let advice = fix.advice();
            let is_machine = machine_fix.as_ref() == Some(&fix);
            // A pending SYSTEM choice puts the text of the check into its card and leaves
            // `machine_fix` empty: a script text that is no task fix is then the machine's.
            let is_machine_card = is_machine
                || (report.schedule.system_job_pending
                    && machine_fix.is_none()
                    && task_fix.as_ref() != Some(&fix));
            let kept = (not_ours && task_fix.as_ref() == Some(&fix))
                || (not_ours_pending && !is_machine)
                || (unprotected && is_machine_card);
            issue.fix = Some(if kept && !fix.cause().is_empty() {
                open_pact_client::ItText::say(advice)
            } else {
                replacement.into()
            });
        }
    }
    for fix in [
        &mut report.schedule.machine_fix,
        &mut report.schedule.job_fix,
    ] {
        if let Some(text) = fix.take_if(|text| text.has_script()) {
            keep(text.scripts());
        }
    }
    scripts
}

/// The hint of a Windows check that the task of the user cannot read (the client library writes it).
pub const SYSTEM_TASK_HINT: &str = "Run the client as a SYSTEM scheduled task or an administrator. Check that the Windows security provider and event logs are available.";

/// The same hint for a status whose Background task row shows the button that installs the MSI
/// for the whole computer (`machine_msi`): the library table words it with that button.
pub const SYSTEM_TASK_HINT_MACHINE: &str = "Run the client as a SYSTEM scheduled task or an administrator, by installing it for the whole computer. Check that the Windows security provider and event logs are available.";

/// Makes the hint of a check name the button that the Background task row really shows. With the
/// MSI button (`machine_msi`) the hint says so; any other state keeps the text of the library,
/// which names the Install button.
pub fn name_task_button(report: &mut Report, machine_msi: bool) {
    if !machine_msi {
        return;
    }
    for issue in &mut report.issues {
        if issue.fix.as_deref() == Some(SYSTEM_TASK_HINT) {
            issue.fix = Some(SYSTEM_TASK_HINT_MACHINE.into());
        }
    }
}

/// The button of an issue. While a SYSTEM choice is pending, the issue about the user job that
/// runs now keeps its text and loses its Install job button: the user install would drop the
/// choice. The pending issue and the Scheduled job row carry the SYSTEM action.
pub fn issue_action_shown(
    schedule: &ScheduleEvidence,
    action: Option<IssueAction>,
) -> Option<IssueAction> {
    action.filter(|action| !(schedule.system_job_pending && *action == IssueAction::InstallJob))
}

/// The fixes of the schedule that no issue shows already, as (label, text). The client puts the
/// same block in an issue and in the schedule, and the screen shows each block once.
pub fn schedule_fix_rows<'a>(
    w: &Words,
    schedule: &'a ScheduleEvidence,
    issues: &[Issue],
) -> Vec<(&'static str, &'a str)> {
    let shown = |text: &str| {
        issues
            .iter()
            .any(|issue| issue.fix.as_deref() == Some(text))
    };
    [
        (w.issue.job_check, schedule.job_fix.as_deref()),
        (w.issue.machine_client, schedule.machine_fix.as_deref()),
    ]
    .into_iter()
    .filter_map(|(label, text)| text.map(|text| (label, text)))
    .filter(|(_, text)| !shown(text))
    .collect()
}

#[cfg(test)]
mod tests {
    use crate::words::{CS, EN};
    use open_pact_client::ItText;

    #[test]
    fn a_changed_control_shows_only_the_fields_that_differ() {
        let before = "must be >= 8 on macos, windows, linux (grace 7d, reports value); check password_min_length";
        let after = "must be >= 10 on macos, windows, linux (grace 7d, reports value); check password_min_length";
        let (now, was) = change_differences(&EN, "password_min_length", before, after);
        assert!(now.contains("10") && was.contains('8'), "{now} / {was}");
        assert!(
            !now.contains("check") && !now.contains("time to fix") && !was.contains("time to fix"),
            "{now} / {was}"
        );
        // A change of the time to fix alone shows that field and no other.
        let later = "must be >= 8 on macos, windows, linux (grace 3d, reports value); check password_min_length";
        let (now, was) = change_differences(&EN, "password_min_length", before, later);
        assert!(
            now.contains("3 days") && was.contains("7 days"),
            "{now} / {was}"
        );
        assert!(!now.contains("characters"), "{now}");
        // A value that is no control falls back to the whole values.
        assert_eq!(
            change_differences(&EN, "claim_max_age", "24h", "12h"),
            change_values(&EN, "claim_max_age", "24h", "12h")
        );
    }

    #[test]
    fn the_czech_status_sample_shows_no_english_table_text() {
        use crate::words::wording_checks::{SAME_IN_BOTH, english_static_texts};
        let now = Some("2026-11-16T15:00:00Z");
        let reports = [
            crate::samples::report(Verdict::ActionNeeded, 2),
            crate::samples::report_needs_action(),
            crate::samples::report_good(),
            crate::samples::report_current_state(),
        ];
        let check = crate::samples::current_state_check();
        let manifest = crate::samples::manifest();
        let mut shown = vec![CS.issue.fixed_waiting.to_owned()];
        for report in &reports {
            let head = headline(report, &CS);
            shown.push(head.heading);
            shown.push(head.detail);
            let sent = report
                .last_claim
                .as_ref()
                .and_then(|claim| claim.sent_at.as_deref());
            for issue in &report.issues {
                let device = Device {
                    last_claim: report.last_claim.as_ref(),
                    last_check: Some(&check),
                    manifest: Some(&manifest),
                    lock: None,
                    held: None,
                    fresh_length: None,
                    read_now: None,
                    job: None,
                    system_route: false,
                };
                let view = issue_view_local(&CS, issue, sent, now, &device);
                if let Some(rows) = &view.rows {
                    shown.push(rows.now.clone());
                    shown.push(rows.required.clone());
                    shown.extend(rows.company.clone());
                }
                shown.push(view.title);
                shown.extend(view.fix);
                shown.extend(view.note);
                shown.extend(view.action.map(|action| action.label(&CS).to_owned()));
            }
            for (label, text) in schedule_fix_rows(&CS, &report.schedule, &report.issues) {
                shown.push(label.to_owned());
                shown.push(text.to_owned());
            }
        }
        // The text the CLI sends stays as it is: only the words that the app adds are checked.
        let sent_text: Vec<&str> = reports
            .iter()
            .flat_map(|report| &report.issues)
            .flat_map(|issue| {
                [
                    Some(issue.message.as_str()),
                    Some(issue.deadline.as_str()),
                    issue.fix.as_deref(),
                    issue.command.as_deref(),
                ]
            })
            .flatten()
            .collect();
        for english in english_static_texts() {
            if SAME_IN_BOTH.contains(&english) || english.chars().count() < 4 {
                continue;
            }
            for text in shown
                .iter()
                .filter(|text| !sent_text.contains(&text.as_str()))
            {
                assert!(
                    !text.contains(english),
                    "the Czech screen shows the English text {english:?} in {text:?}"
                );
            }
        }
    }

    fn headline_en(status: &Report) -> Headline {
        headline(status, &EN)
    }

    fn issue_view_en(
        issue: &Issue,
        sent_at: Option<OffsetDateTime>,
        now: OffsetDateTime,
        zone: impl Fn(OffsetDateTime) -> OffsetDateTime,
    ) -> IssueView {
        issue_view(&EN, issue, sent_at, now, zone)
    }

    fn schedule_fix_rows_en<'a>(
        schedule: &'a ScheduleEvidence,
        issues: &[Issue],
    ) -> Vec<(&'static str, &'a str)> {
        schedule_fix_rows(&EN, schedule, issues)
    }
    use super::*;
    use crate::samples::{self, report};
    use open_pact_client::status::Urgency;
    use time::UtcOffset;

    fn system_schedule(
        pending: bool,
        machine: Option<MachineState>,
        task: Option<JobStatus>,
    ) -> ScheduleEvidence {
        let mut schedule = crate::samples::report_good().schedule;
        schedule.system_job = !pending;
        schedule.system_job_pending = pending;
        schedule.machine_client = machine;
        if pending {
            schedule.pending_job_status = task;
            // The user job runs until the switch succeeds.
            schedule.job_status = Some(JobStatus::Current);
        } else {
            schedule.job_status = task;
        }
        schedule
    }

    #[test]
    fn a_pending_system_choice_installs_through_the_machine_client_not_a_user_job() {
        use JobInstall::*;
        use MachineState::*;
        for machine in [Current, Outdated] {
            let schedule = system_schedule(true, Some(machine), Some(JobStatus::Missing));
            assert_eq!(job_install(&schedule), System, "{machine:?}");
            assert!(install_button_shown(&schedule, "installed and current"));
            assert!(!enable_blocked(&schedule));
        }
        // With the machine client missing the status shows its fix and no Install, and the switch
        // does not fall back to a user job, which would drop the choice.
        for machine in [Some(Missing), Some(Unprotected), Some(Unknown), None] {
            let schedule = system_schedule(true, machine, Some(JobStatus::Missing));
            assert_eq!(job_install(&schedule), Blocked, "{machine:?}");
            assert!(!install_button_shown(&schedule, "missing; OS checked now"));
            assert!(enable_blocked(&schedule));
        }
        // A known task of another owner blocks the action, whatever the machine client is.
        let schedule = system_schedule(true, Some(Current), Some(JobStatus::NotOurs));
        assert_eq!(job_install(&schedule), Blocked);
        assert!(!install_button_shown(&schedule, ""));
        assert!(enable_blocked(&schedule));
    }

    #[test]
    fn sending_that_is_off_with_a_saved_system_choice_turns_on_through_the_system_step() {
        use JobInstall::*;
        use MachineState::*;
        let mut schedule = system_schedule(false, Some(Current), None);
        schedule.system_job = false;
        schedule.system_job_off = true;
        assert_eq!(job_install(&schedule), System);
        // Without the saved choice the same device would turn on a plain user job.
        schedule.system_job_off = false;
        assert_eq!(job_install(&schedule), User);
    }

    #[test]
    fn a_pending_system_choice_leaves_no_user_install_button_on_the_job_issue() {
        use MachineState::*;
        for machine in [Some(Current), Some(Missing)] {
            let schedule = system_schedule(true, machine, Some(JobStatus::Missing));
            assert_eq!(
                issue_action_shown(&schedule, Some(IssueAction::InstallJob)),
                None,
                "{machine:?}"
            );
            // The row keeps the one SYSTEM action, only with a usable machine client.
            assert_eq!(
                install_button_shown(&schedule, "missing; OS checked now"),
                machine == Some(Current)
            );
            assert_eq!(
                issue_action_shown(&schedule, Some(IssueAction::Retry)),
                Some(IssueAction::Retry)
            );
        }
        let user = system_schedule(false, None, None);
        assert_eq!(
            issue_action_shown(&user, Some(IssueAction::InstallJob)),
            Some(IssueAction::InstallJob)
        );
    }

    #[test]
    fn a_system_job_offers_install_only_with_a_usable_machine_client() {
        use MachineState::*;
        let shown = |machine, task| {
            install_button_shown(&system_schedule(false, Some(machine), Some(task)), "")
        };
        assert!(shown(Current, JobStatus::Missing));
        assert!(shown(Outdated, JobStatus::SystemUnconfirmed));
        assert!(shown(Current, JobStatus::Outdated));
        assert!(!shown(Current, JobStatus::NotOurs));
        assert!(!shown(Missing, JobStatus::Missing));
        assert!(!shown(Unprotected, JobStatus::Missing));
        assert!(!shown(Current, JobStatus::Current));
        // A job whose own state shows a recent check needs no administrator step.
        assert!(!shown(Current, JobStatus::SystemWorks));
        let mut user = system_schedule(false, None, None);
        user.system_job = false;
        assert_eq!(job_install(&user), JobInstall::User);
        assert!(install_button_shown(&user, "missing; OS checked now"));
        assert!(!install_button_shown(
            &user,
            "installed and current; OS checked now"
        ));
        assert!(!enable_blocked(&user));
    }

    const NO_MSI: Machine = Machine {
        windows: true,
        msi: false,
        msi_present: false,
    };
    const MSI: Machine = Machine {
        windows: true,
        msi: true,
        msi_present: false,
    };
    /// A zip or Scoop app on a computer where the registry holds the open-pact MSI.
    const NO_MSI_APP_MSI_PRESENT: Machine = Machine {
        windows: true,
        msi: false,
        msi_present: true,
    };

    /// An app that no MSI installed (a zip or Scoop install) offers the one button for a missing
    /// machine client: the release MSI holds it. An MSI app, which Windows Installer owns, keeps
    /// today's rule.
    #[test]
    fn an_app_that_no_msi_installed_offers_the_msi_for_a_missing_machine_client() {
        use JobInstall::*;
        use MachineState::*;
        let pending = system_schedule(true, Some(Missing), Some(JobStatus::Missing));
        assert_eq!(job_install_with(&pending, NO_MSI), System);
        assert!(install_button_shown_with(&pending, "", NO_MSI));
        assert!(!enable_blocked_with(&pending, NO_MSI));
        assert!(machine_msi_needed(&pending, NO_MSI));
        // The MSI install: the machine client is the package's, so the status stays blocked.
        assert_eq!(job_install_with(&pending, MSI), Blocked);
        assert!(!install_button_shown_with(&pending, "", MSI));
        assert!(enable_blocked_with(&pending, MSI));
        assert!(!machine_msi_needed(&pending, MSI));
        // Off Windows there is no MSI.
        assert!(!machine_msi_needed(&pending, Machine::default()));
        // An older machine client is replaced by the MSI too; a current one never is.
        let older = system_schedule(true, Some(Outdated), Some(JobStatus::Missing));
        assert!(machine_msi_needed(&older, NO_MSI));
        let current = system_schedule(true, Some(Current), Some(JobStatus::Missing));
        assert!(!machine_msi_needed(&current, NO_MSI));
        // A client that is unprotected or unreadable is never overwritten: IT looks at it.
        for machine in [Unprotected, Unknown] {
            let schedule = system_schedule(true, Some(machine), Some(JobStatus::Missing));
            assert!(!machine_msi_needed(&schedule, NO_MSI));
            assert_eq!(job_install_with(&schedule, NO_MSI), Blocked, "{machine:?}");
        }
        // Another owner's task still blocks, MSI or not.
        let other = system_schedule(true, Some(Missing), Some(JobStatus::NotOurs));
        assert_eq!(job_install_with(&other, NO_MSI), Blocked);
        // A user job needs no machine client.
        let user = system_schedule(false, None, None);
        assert!(!machine_msi_needed(&user, NO_MSI));
    }

    fn issue_with(fix: impl Into<ItText>) -> Issue {
        Issue {
            urgency: open_pact_client::status::Urgency::Action,
            message: "m".into(),
            fix: Some(fix.into()),
            command: None,
            stop_job_command: None,
            deadline: "d".into(),
        }
    }

    /// The hint of a Windows check names the button that the Background task row shows: the MSI
    /// button when the row offers the MSI, the Install button otherwise.
    #[test]
    fn the_hint_of_a_check_names_the_button_the_task_row_shows() {
        let mut report = crate::samples::report_good();
        report.issues = vec![issue_with(SYSTEM_TASK_HINT)];
        name_task_button(&mut report, false);
        let fix = report.issues[0].fix.as_deref().unwrap();
        assert_eq!(fix, SYSTEM_TASK_HINT);
        assert!(library_text(&EN, fix).contains(EN.status.install_job_administrator));
        name_task_button(&mut report, true);
        let fix = report.issues[0].fix.as_deref().unwrap();
        assert_eq!(fix, SYSTEM_TASK_HINT_MACHINE);
        for words in [&EN, &CS] {
            let text = library_text(words, fix);
            assert!(
                text.contains(words.status.install_for_computer_administrator),
                "{text}"
            );
            assert!(
                !text.contains(words.status.install_job_administrator),
                "{text}"
            );
        }
        // Another text stays as it is.
        report.issues = vec![issue_with("Turn it on.")];
        name_task_button(&mut report, true);
        assert_eq!(report.issues[0].fix.as_deref(), Some("Turn it on."));
    }

    /// A pending SYSTEM choice with a machine client that is not protected keeps the reason and
    /// the advice for IT in its card, as an active task does: the check puts its text into the card
    /// and leaves `machine_fix` empty (verify10 B-P3-1).
    #[test]
    fn a_pending_system_choice_keeps_the_cause_of_an_unprotected_machine_client() {
        let fix = ItText::say(
            "The machine client is not installed at C:\\Fictional\\open-pact-client.exe.",
        )
        .then_script_inline(
            "Install it from an elevated Windows PowerShell 5.1 prompt (powershell.exe, not pwsh):",
            "& {\n$ErrorActionPreference = 'Stop'\n}",
        );
        let mut report = crate::samples::report_good();
        report.schedule = system_schedule(true, Some(MachineState::Unprotected), None);
        report.schedule.machine_fix = None;
        report.issues = vec![issue_with(fix)];
        let scripts = move_scripts_aside(&mut report, PRESS_SET_UP);
        let shown = report.issues[0].fix.as_deref().unwrap_or_default();
        assert!(shown.contains("is not installed at"), "{shown}");
        assert!(
            shown.contains("elevated Windows PowerShell 5.1 prompt"),
            "{shown}"
        );
        assert!(!shown.contains("ErrorActionPreference"), "{shown}");
        assert_ne!(shown, PRESS_SET_UP);
        assert_eq!(scripts.len(), 1, "the script waits in the Details for IT");
    }

    #[test]
    fn the_install_script_leaves_the_main_screen_whatever_state_makes_it() {
        let fix = ItText::say(
            "The machine client is not installed at C:\\Fictional\\open-pact-client.exe.",
        )
        .then_script_inline(
            "Install it from an elevated Windows PowerShell 5.1 prompt (powershell.exe, not pwsh):",
            "& {\n$ErrorActionPreference = 'Stop'\n}",
        );
        let command = ItText::script("", "& 'C:\\x.exe' schedule on --system");
        for state in [
            MachineState::Missing,
            MachineState::Outdated,
            MachineState::Unprotected,
        ] {
            let mut report = crate::samples::report_good();
            report.schedule = system_schedule(true, Some(state), Some(JobStatus::Missing));
            report.schedule.machine_fix = Some(fix.clone());
            report.schedule.job_fix = Some(command.clone());
            report.issues = vec![issue_with(fix.clone()), issue_with("Task fix")];
            let scripts = move_scripts_aside(&mut report, PRESS_SET_UP);
            if state == MachineState::Unprotected {
                // The reason and the advice for IT stay, as on main; only the script goes aside
                // (verify9 B-P3-3).
                let shown = report.issues[0].fix.as_deref().unwrap_or_default();
                assert!(shown.contains("is not installed at"), "{shown}");
                assert!(
                    shown.contains("elevated Windows PowerShell 5.1 prompt"),
                    "{shown}"
                );
                assert!(!shown.contains("ErrorActionPreference"), "{shown}");
                assert_ne!(shown, PRESS_SET_UP);
            } else {
                assert_eq!(report.issues[0].fix.as_deref(), Some(PRESS_SET_UP));
            }
            assert_eq!(report.issues[1].fix.as_deref(), Some("Task fix"));
            assert_eq!(report.schedule.machine_fix, None);
            assert_eq!(report.schedule.job_fix, None);
            // The scripts stay for the Details for IT, each once, with its lead.
            assert_eq!(
                scripts,
                [
                    "Install it from an elevated Windows PowerShell 5.1 prompt (powershell.exe, not pwsh):\n& {\n$ErrorActionPreference = 'Stop'\n}".to_owned(),
                    "& 'C:\\x.exe' schedule on --system".to_owned(),
                ]
            );
        }
        // A SYSTEM task that is not ours keeps its review text, and only its script goes aside
        // (verify8 B-P3-2).
        let not_ours = ItText::say(
            "A SYSTEM task \\Example\\Task for this home runs C:\\Fictional\\other.exe, not the machine client. open-pact does not change it.",
        )
        .then_script(
            "Remove it from an elevated PowerShell prompt:",
            "& { schtasks.exe /Delete /TN '\\Example\\Task' /F }",
        );
        let mut report = crate::samples::report_good();
        report.schedule =
            system_schedule(false, Some(MachineState::Current), Some(JobStatus::NotOurs));
        report.schedule.system_job = true;
        report.schedule.job_fix = Some(not_ours.clone());
        report.issues = vec![issue_with(not_ours.clone())];
        let scripts = move_scripts_aside(&mut report, PRESS_SET_UP);
        let shown = report.issues[0]
            .fix
            .as_deref()
            .unwrap_or_default()
            .to_owned();
        assert!(
            shown.contains("not the machine client. open-pact does not change it."),
            "{shown}"
        );
        assert!(!shown.contains("schtasks"), "{shown}");
        assert_ne!(shown, PRESS_SET_UP);
        assert_eq!(scripts.len(), 1);
        // The SYSTEM choice that waits for a task that is not ours keeps the same review text; only
        // its script goes aside (verify9 B-P3-2).
        let mut report = crate::samples::report_good();
        report.schedule = system_schedule(false, Some(MachineState::Current), None);
        report.schedule.system_job = false;
        report.schedule.system_job_pending = true;
        report.schedule.pending_job_status = Some(JobStatus::NotOurs);
        report.issues = vec![issue_with(not_ours.clone())];
        let scripts = move_scripts_aside(&mut report, PRESS_SET_UP);
        let shown = report.issues[0]
            .fix
            .as_deref()
            .unwrap_or_default()
            .to_owned();
        assert!(
            shown.contains("not the machine client. open-pact does not change it."),
            "{shown}"
        );
        assert!(!shown.contains("schtasks"), "{shown}");
        assert_ne!(shown, PRESS_SET_UP);
        assert_eq!(scripts.len(), 1);
        // A fix without a script is left alone.
        let mut plain = crate::samples::report_good();
        plain.issues = vec![issue_with("Task fix")];
        plain.schedule.machine_fix = Some("Cannot read the machine client: x.".into());
        assert!(move_scripts_aside(&mut plain, PRESS_SET_UP).is_empty());
        assert_eq!(plain.issues[0].fix.as_deref(), Some("Task fix"));
        assert!(plain.schedule.machine_fix.is_some());
        // The button that installs for the whole computer can ask for an administrator twice, once
        // for the installer and once for the task: no text promises one prompt (verify9 B-P3-1).
        for (words, twice) in [(&EN, "twice"), (&CS, "dvakrát")] {
            let hint = library_text(words, SYSTEM_TASK_HINT_MACHINE);
            assert!(hint.contains(twice), "{hint}");
            assert!(words.status.press_install_for_computer.contains(twice));
        }
        // The button that sets up the task alone asks once.
        assert!(library_text(&EN, SYSTEM_TASK_HINT).contains("asks for an administrator once"));
        // The line that replaces a script reads as the button in both languages.
        assert_eq!(
            library_text(&EN, PRESS_SET_UP),
            "Press Install (needs administrator)."
        );
        assert_eq!(
            library_text(&CS, PRESS_SET_UP),
            "Stiskněte Nastavit (jako správce)."
        );
    }

    /// A task of the user that is out of date, with no SYSTEM task and no SYSTEM choice, is fixed by
    /// `Schedule on` as on main: the user route, no MSI, no administrator step (verify8 B-P2-1).
    #[test]
    fn an_outdated_user_task_is_fixed_by_the_schedule_call_as_on_main() {
        use MachineState::*;
        for machine_client in [None, Some(Missing), Some(Outdated), Some(Current)] {
            for machine in [NO_MSI, MSI, NO_MSI_APP_MSI_PRESENT] {
                let mut user = system_schedule(false, machine_client, Some(JobStatus::Outdated));
                user.system_job = false;
                user.system_job_pending = false;
                assert!(!user_task_switch(&user, machine), "{machine_client:?}");
                assert_eq!(job_install_with(&user, machine), JobInstall::User);
                assert!(!machine_msi_needed(&user, machine), "{machine_client:?}");
            }
        }
        // A SYSTEM choice that waits still takes the SYSTEM path, and an MSI is installed for it.
        let waiting = system_schedule(true, Some(Missing), Some(JobStatus::Outdated));
        assert_eq!(job_install_with(&waiting, NO_MSI), JobInstall::System);
        assert!(machine_msi_needed(&waiting, NO_MSI));
    }

    #[test]
    fn a_working_user_task_offers_the_computer_wide_task_on_windows() {
        use MachineState::*;
        {
            let task = JobStatus::Current;
            let mut user = system_schedule(false, None, Some(task));
            user.system_job = false;
            assert!(user_task_switch(&user, MSI));
            assert_eq!(job_install_with(&user, MSI), JobInstall::System);
            assert!(install_button_shown_with(
                &user,
                "installed and current",
                MSI
            ));
            assert!(!enable_blocked_with(&user, MSI));
            // Never off Windows, and never when a SYSTEM task runs or waits.
            assert!(!user_task_switch(&user, Machine::default()));
            assert_eq!(job_install(&user), JobInstall::User);
        }
        let mut user = system_schedule(false, None, Some(JobStatus::Current));
        user.system_job = false;
        // A machine client that nobody can use stops the switch; one that the MSI puts in place does not.
        user.machine_client = Some(Missing);
        assert!(!user_task_switch(&user, MSI));
        assert!(user_task_switch(&user, NO_MSI));
        assert!(machine_msi_needed(&user, NO_MSI));
        for state in [Unprotected, Unknown] {
            user.machine_client = Some(state);
            assert!(!user_task_switch(&user, NO_MSI), "{state:?}");
        }
        // A working task of the user holds no state of the computer-wide client (None): no MSI
        // client is installed there, so an app that no MSI installed offers the MSI install and not
        // the schedule against a client that is not there. An MSI app is the client.
        {
            let task = JobStatus::Current;
            let mut user = system_schedule(false, None, Some(task));
            user.system_job = false;
            assert_eq!(user.machine_client, None);
            assert!(machine_msi_needed(&user, NO_MSI), "{task:?}");
            assert!(install_button_shown_with(
                &user,
                "installed and current",
                NO_MSI
            ));
            assert_eq!(job_install_with(&user, NO_MSI), JobInstall::System);
            assert!(!machine_msi_needed(&user, MSI));
            assert!(!machine_msi_needed(&user, Machine::default()));
        }
        // A user task that no longer works gets no MSI offer from the missing state.
        let mut gone = system_schedule(false, None, Some(JobStatus::Missing));
        gone.system_job = false;
        assert!(!machine_msi_needed(&gone, NO_MSI));
        // A device with no task of its own has nothing to replace.
        let mut none = system_schedule(false, None, Some(JobStatus::Absent));
        none.system_job = false;
        assert!(!user_task_switch(&none, MSI));
    }

    /// After the second administrator prompt was cancelled, the MSI is in place and the status holds
    /// no state for the computer-wide client (a task of the user runs). The registry says the MSI is
    /// there, so the button does the SYSTEM task step and does not install the MSI again.
    #[test]
    fn a_registered_msi_is_not_installed_again_after_a_cancelled_second_prompt() {
        use MachineState::*;
        let mut user = system_schedule(false, None, Some(JobStatus::Current));
        user.system_job = false;
        assert_eq!(user.machine_client, None);
        assert!(machine_msi_needed(&user, NO_MSI));
        assert!(!machine_msi_needed(&user, NO_MSI_APP_MSI_PRESENT));
        assert_eq!(
            job_install_with(&user, NO_MSI_APP_MSI_PRESENT),
            JobInstall::System,
            "the task step stays on offer"
        );
        assert!(install_button_shown_with(
            &user,
            "installed and current",
            NO_MSI_APP_MSI_PRESENT
        ));
        // A missing state next to a registered MSI asks for no second install either; an older
        // helper program does.
        user.machine_client = Some(Missing);
        assert!(!machine_msi_needed(&user, NO_MSI_APP_MSI_PRESENT));
        user.machine_client = Some(Outdated);
        assert!(machine_msi_needed(&user, NO_MSI_APP_MSI_PRESENT));
    }

    /// After an update of the app, the task keeps running the old copy until the MSI replaces it,
    /// whatever the task itself says.
    #[test]
    fn an_older_machine_client_offers_the_msi_even_when_the_task_is_current() {
        let schedule = system_schedule(
            false,
            Some(MachineState::Outdated),
            Some(JobStatus::Current),
        );
        assert!(machine_msi_needed(&schedule, NO_MSI));
        assert!(install_button_shown_with(&schedule, "", NO_MSI));
        // An MSI app never offers it: its update button updates the helper program.
        assert!(!machine_msi_needed(&schedule, MSI));
        assert!(!install_button_shown_with(&schedule, "", MSI));
        // A current machine client and a current task: nothing to offer.
        let fine = system_schedule(false, Some(MachineState::Current), Some(JobStatus::Current));
        assert!(!install_button_shown_with(&fine, "", NO_MSI));
    }

    #[test]
    fn a_fix_that_an_issue_shows_is_not_shown_again_in_the_schedule() {
        let mut schedule = system_schedule(false, Some(MachineState::Missing), None);
        schedule.machine_fix = Some("Install block".into());
        schedule.job_fix = Some("Task fix".into());
        let issue = |fix: &str| Issue {
            urgency: open_pact_client::status::Urgency::Action,
            message: "m".into(),
            fix: Some(fix.into()),
            command: None,
            stop_job_command: None,
            deadline: "d".into(),
        };
        assert_eq!(
            schedule_fix_rows_en(&schedule, &[]),
            [
                ("Background task", "Task fix"),
                ("Computer-wide copy", "Install block")
            ]
        );
        assert_eq!(
            schedule_fix_rows_en(&schedule, &[issue("Install block")]),
            [("Background task", "Task fix")]
        );
        assert!(
            schedule_fix_rows_en(&schedule, &[issue("Install block"), issue("Task fix")])
                .is_empty()
        );
    }

    #[test]
    fn headlines_keep_uncertainty_in_plain_words() {
        let action = headline_en(&report(Verdict::ActionNeeded, 2));
        assert_eq!(action.heading, "Fix 2 things");
        assert_eq!(action.tone, Tone::Warn);
        assert!(action.detail.contains("then press Check now."));
        assert!(!action.detail.contains("VPN"));
        assert_eq!(
            headline_en(&report(Verdict::ActionNeeded, 1)).heading,
            "Fix 1 thing"
        );
        assert_eq!(
            headline_en(&report(Verdict::NoKnownProblem, 0)).heading,
            "All good"
        );
        assert_eq!(headline_en(&report(Verdict::Alarm, 0)).tone, Tone::Bad);
        assert_eq!(
            headline_en(&report(Verdict::Unknown, 0)).heading,
            "Not checked yet"
        );
    }

    #[test]
    fn an_approval_that_came_while_the_app_was_closed_resumes_the_join() {
        // The saved state is approved and a claim exists: nothing to resume.
        assert_eq!(resume_join(&report(Verdict::ActionNeeded, 2)), None);
        // IT approved while the app was closed: the live state is approved and there is no claim yet.
        let approved = samples::report_approved_without_claim();
        assert_eq!(approved.approval.state, Some(DeviceStatus::Approved));
        assert!(approved.approval.live && approved.last_claim.is_none());
        assert_eq!(resume_join(&approved), Some(()));
        // The owner approved the steps when they signed: a switch left off changes nothing.
        let mut switch_off = samples::report_approved_without_claim();
        switch_off.schedule.owner_consented = Some(false);
        assert_eq!(resume_join(&switch_off), Some(()));
        let mut pending = report(Verdict::ActionNeeded, 0);
        pending.approval.state = Some(DeviceStatus::Pending);
        assert_eq!(resume_join(&pending), Some(()));
        pending.approval.state = Some(DeviceStatus::Revoked);
        assert_eq!(resume_join(&pending), None);
    }

    #[test]
    fn an_issue_without_an_exact_deadline_has_no_deadline_note() {
        let mut shown = report(Verdict::ActionNeeded, 1);
        assert!(deadline_text(&shown.issues[0]).is_some());
        shown.issues[0].deadline = "Exact deadline unavailable.".into();
        assert_eq!(deadline_text(&shown.issues[0]), None);
    }

    /// The fresh check of a Windows device names its startup check by the BitLocker PIN, in both
    /// languages; a Mac device keeps the catalog name.
    #[test]
    fn a_windows_startup_check_result_takes_the_bitlocker_name() {
        let report = ControlReport {
            id: "preboot_auth".into(),
            value: ControlValue::Text("hardware_only".into()),
            ok: Some(false),
            causes: Vec::new(),
        };
        assert_eq!(
            result_control(&EN, &report, Some(Os::Windows)).0,
            "BitLocker startup PIN"
        );
        assert_eq!(
            result_control(&CS, &report, Some(Os::Windows)).0,
            "PIN BitLockeru při spuštění"
        );
        assert_eq!(
            result_control(&EN, &report, Some(Os::Macos)).0,
            "Password at startup"
        );
        assert_eq!(
            result_control(&CS, &report, Some(Os::Macos)).0,
            "Heslo při spuštění"
        );
    }

    #[test]
    fn control_results_read_plainly() {
        let check = samples::denied_check();
        let (title, value, ok) = result_control(&EN, &check.controls[0], this_os());
        assert_eq!(
            (title.as_str(), value.as_str(), ok),
            ("Minimum password length", "4 characters", false)
        );
        let unrequired = ControlReport {
            id: "disk_encryption".into(),
            value: ControlValue::Text("on".into()),
            ok: None,
            causes: Vec::new(),
        };
        assert_eq!(
            result_control(&EN, &unrequired, this_os()),
            ("Disk encryption".into(), "on".into(), true)
        );
    }

    #[test]
    fn a_czech_status_with_a_password_and_a_screen_lock_issue_reads_in_czech() {
        let report = samples::report_cli_issues();
        let sent = report
            .last_claim
            .as_ref()
            .and_then(|claim| claim.sent_at.as_deref());
        let views: Vec<_> = report
            .issues
            .iter()
            .map(|issue| {
                issue_view(
                    &CS,
                    issue,
                    sent.and_then(parse_rfc3339),
                    at("2026-11-16T15:00:00Z"),
                    prague(),
                )
            })
            .collect();
        // The finding of the gateway: the name, the measured value and the limit, and the time left.
        assert_eq!(
            views[0].title,
            "Minimální délka hesla je 4, potřeba alespoň 10"
        );
        assert_eq!(
            views[0].fix.as_deref(),
            Some(
                "Toto je pravidlo tohoto počítače, ne vaše heslo. Požádejte toho, kdo počítač spravuje, nebo ho nastavte v konfiguračním profilu."
            )
        );
        assert_eq!(
            views[0].note.as_deref(),
            Some("Opravte do 17. 11. 10:10 (za 18 h), jinak přestane fungovat VPN")
        );
        // The screen lock: the fix of the library in Czech, the rule in Czech.
        assert!(
            views[1].title.starts_with("Zámek obrazovky"),
            "{}",
            views[1].title
        );
        assert!(
            views[1].title.ends_with("musí být 5 minut nebo méně"),
            "{}",
            views[1].title
        );
        assert!(
            views[1]
                .fix
                .as_deref()
                .is_some_and(|fix| fix.starts_with("Zkraťte dobu do zamknutí obrazovky")),
            "{:?}",
            views[1].fix
        );
        // The fixed texts of the client: message, fix and deadline.
        assert_eq!(
            views[2].title,
            "Automatické kontroly jsou zapnuté, ale na tomto počítači nejsou nastavené."
        );
        assert_eq!(
            views[2].fix.as_deref(),
            Some("Nainstalujte úlohu na pozadí podle plánu firmy.")
        );
        assert_eq!(
            views[2].note.as_deref(),
            Some("Před další automatickou kontrolou.")
        );
        assert_eq!(
            views[3].title,
            "Odpověď mohla přijít, ale aplikace to nemohla potvrdit."
        );
        // The English words say the text of the library in plain words.
        let english = issue_view(
            &EN,
            &report.issues[2],
            sent.and_then(parse_rfc3339),
            at("2026-11-16T15:00:00Z"),
            prague(),
        );
        assert_eq!(
            english.title,
            "Automatic checks are on, but the background task is not installed on this computer."
        );
        assert_eq!(
            english.fix.as_deref(),
            Some("Install the background task for your company's schedule.")
        );
        assert_eq!(
            english.note.as_deref(),
            Some("Do this before the next automatic check.")
        );
    }

    #[test]
    fn the_czech_headline_of_an_alarm_words_the_fix_of_the_first_issue() {
        let mut report = samples::report(Verdict::Alarm, 1);
        report.issues[0].fix = Some("Keep the last checkpoint and tell IT.".into());
        assert_eq!(
            headline(&report, &CS).detail,
            "Nic nemažte ani nepřeinstalovávejte. Ihned informujte IT."
        );
        assert_eq!(
            headline(&report, &EN).detail,
            "Do not delete or reinstall anything. Tell IT now."
        );
    }

    #[test]
    fn czech_control_results_use_the_catalog_names_and_unknown_ids_stay_readable() {
        let check = samples::denied_check();
        let (title, value, ok) = result_control(&CS, &check.controls[0], this_os());
        assert_eq!(
            (title.as_str(), value.as_str(), ok),
            ("Minimální délka hesla", "4 znaky", false)
        );
        // A control that the catalog does not know keeps its readable id in both languages.
        let future = ControlReport {
            id: "future_rule".into(),
            value: ControlValue::Text("on".into()),
            ok: None,
            causes: Vec::new(),
        };
        assert_eq!(result_control(&CS, &future, this_os()).0, "Future rule");
        assert_eq!(result_control(&EN, &future, this_os()).0, "Future rule");
    }

    #[test]
    fn the_value_none_of_a_check_reads_as_a_czech_word_and_the_requirement_reads_in_czech() {
        use crate::rejection::{requirement_label, result_value};
        assert_eq!(result_value(&CS, "full_disk_encryption", "none"), "Žádné");
        assert_eq!(result_value(&EN, "full_disk_encryption", "none"), "none");
        assert_eq!(
            result_value(&CS, "screen_lock", "none"),
            "Nikdy se nezamyká"
        );
        let none = ControlReport {
            id: "full_disk_encryption".into(),
            value: ControlValue::Text("none".into()),
            ok: Some(false),
            causes: Vec::new(),
        };
        assert_eq!(result_control(&CS, &none, this_os()).1, "Žádné");
        assert_eq!(result_control(&EN, &none, this_os()).1, "none");
        assert_eq!(
            requirement_label(&CS, "full_disk_encryption", "on"),
            "Zapnuto"
        );
        assert_eq!(requirement_label(&EN, "full_disk_encryption", "on"), "On");
    }

    #[test]
    fn every_result_of_all_results_has_its_unit_like_the_cards_to_fix() {
        let number = |id: &str, value: i32| ControlReport {
            id: id.into(),
            value: ControlValue::Integer(value),
            ok: Some(true),
            causes: Vec::new(),
        };
        for (id, value, unit) in [
            ("os_patch_age_days", 48, "stáří 48 dní"),
            ("uptime_days", 3, "3 dny"),
            ("password_min_length", 10, "10 znaků"),
            ("screen_lock", 5, "5 minut"),
        ] {
            let shown = result_control(&CS, &number(id, value), this_os()).1;
            assert_eq!(shown, unit, "{id}");
            assert_eq!(
                shown,
                crate::rejection::measured_value(&CS, id, &ControlValue::Integer(value))
            );
        }
        // The list that reads a claim without a check holds the same words.
        assert_eq!(
            result_shown(&CS, "password_min_length", &ControlValue::Integer(10)),
            "10 znaků"
        );
    }

    #[test]
    fn a_stored_result_of_a_log_that_was_never_cleared_keeps_its_words() {
        assert_eq!(
            result_shown(&CS, "log_cleared", &ControlValue::Null),
            "Nikdy nevymazáno"
        );
        assert_eq!(
            result_shown(&EN, "log_cleared", &ControlValue::Null),
            "Never cleared"
        );
    }

    #[test]
    fn the_value_hardware_only_of_the_startup_rule_reads_in_czech() {
        use crate::rejection::measured_value;
        let text = |value: &str| ControlValue::Text(value.into());
        assert_eq!(
            measured_value(&CS, "preboot_auth", &text("hardware_only")),
            "Jen čip, bez hesla"
        );
        assert_ne!(
            measured_value(&CS, "preboot_auth", &text("user_secret")),
            "user secret"
        );
    }

    #[test]
    fn a_check_is_superseded_only_by_a_later_status_claim() {
        let claim = |sent: Option<&str>| {
            let mut claim = samples::report_good().last_claim.unwrap();
            claim.sent_at = sent.map(str::to_owned);
            claim
        };
        let kept = "2026-11-16T10:53:00Z";
        // The same instant written with another offset is the same claim.
        assert!(!check_is_superseded(kept, Some(&claim(Some(kept)))));
        assert!(!check_is_superseded(
            "2026-11-16T11:53:00+01:00",
            Some(&claim(Some(kept)))
        ));
        // A status claim from before the check does not supersede it.
        assert!(!check_is_superseded(
            "2026-11-16T11:48:00Z",
            Some(&claim(Some(kept)))
        ));
        // A later status claim supersedes the check.
        assert!(check_is_superseded(
            kept,
            Some(&claim(Some("2026-11-16T14:10:35Z")))
        ));
        // Without a status claim, or without its sent time, nothing is superseded.
        assert!(!check_is_superseded(kept, None));
        assert!(!check_is_superseded(kept, Some(&claim(None))));
    }

    fn issue(message: &str, command: Option<&str>) -> Issue {
        Issue {
            urgency: Urgency::Action,
            message: message.into(),
            fix: Some("Fix it.".into()),
            command: command.map(str::to_owned),
            stop_job_command: None,
            deadline: "Exact deadline unavailable.".into(),
        }
    }

    fn at(text: &str) -> OffsetDateTime {
        parse_rfc3339(text).unwrap()
    }

    fn prague() -> impl Fn(OffsetDateTime) -> OffsetDateTime {
        |time| time.to_offset(UtcOffset::from_hms(1, 0, 0).unwrap())
    }

    #[test]
    fn a_warning_shows_the_same_countdown_as_a_rejection() {
        let view = issue_view_en(
            &issue(
                "Gateway at 2026-11-16T14:10:35Z: firewall = off, on required, access ends in 2d 5h",
                None,
            ),
            None,
            at("2026-11-16T15:00:00Z"),
            prague(),
        );
        assert_eq!(
            view.note.as_deref(),
            Some("Fix by 18 Nov, 20:10 (in 2 days), or VPN access stops")
        );
    }

    #[test]
    fn a_warning_under_a_denial_says_it_would_also_block() {
        let mut status = samples::report_current_state();
        let claim = status.last_claim.as_mut().expect("a last claim");
        claim.response = "denied".into();
        let warning = issue(
            "Gateway at 2026-11-16T14:10:35Z: firewall = off, on required, access ends in 2d 5h",
            None,
        );
        let device = Device {
            last_claim: status.last_claim.as_ref(),
            ..Device::default()
        };
        let view = issue_view_on_device(
            &EN,
            &warning,
            None,
            at("2026-11-16T15:00:00Z"),
            prague(),
            &device,
        );
        assert_eq!(
            view.note.as_deref(),
            Some("Would also block VPN on 18 Nov, 20:10 (in 2 days)")
        );
    }

    fn denied_warning_note(message: &str, now: &str) -> Option<String> {
        let mut status = samples::report_current_state();
        let claim = status.last_claim.as_mut().expect("a last claim");
        claim.response = "denied".into();
        let device = Device {
            last_claim: status.last_claim.as_ref(),
            ..Device::default()
        };
        issue_view_on_device(&EN, &issue(message, None), None, at(now), prague(), &device).note
    }

    #[test]
    fn a_warning_under_a_denial_never_says_access_stopped_after_its_deadline() {
        let note = denied_warning_note(
            "Gateway at 2026-11-16T14:10:35Z: firewall = off, on required, access ends in 2d 5h",
            "2026-11-18T19:11:00Z",
        )
        .expect("a note");
        assert_eq!(note, "Would also have blocked VPN since 18 Nov, 20:10");
        assert!(!note.contains("stopped"));
    }

    #[test]
    fn a_warning_with_a_zero_grace_under_a_denial_never_says_access_stopped() {
        let note = denied_warning_note(
            "Gateway at 2026-11-16T14:10:35Z: firewall = off, on required, access ends in 0m",
            "2026-11-16T15:00:00Z",
        )
        .expect("a note");
        assert!(note.starts_with("Would also"), "{note}");
        assert!(!note.contains("stopped"));
    }

    #[test]
    fn a_new_manifest_warning_names_no_date_from_its_stored_span() {
        let message = "Gateway at 2026-11-16T10:00:00Z: password_min_length is required by a new manifest that waits for your acceptance; run `open-pact-client accept`, access ends in 24h";
        let view = issue_view_en(
            &issue(message, None),
            None,
            at("2026-11-16T11:00:00Z"),
            prague(),
        );
        assert_eq!(view.note, None, "no date from a stored answer");
        assert_eq!(
            view.title,
            "password_min_length is required by a new manifest that waits for your acceptance; run `open-pact-client accept`"
        );
    }

    #[test]
    fn a_response_that_arrives_late_does_not_move_the_end() {
        // The message names the time the response arrived; the end counts from the claim time.
        let view = issue_view_en(
            &issue(
                "Gateway at 2026-11-17T10:00:10Z: firewall = off, on required, access ends in 1m",
                None,
            ),
            Some(at("2026-11-17T10:00:00Z")),
            at("2026-11-17T10:01:05Z"),
            prague(),
        );
        assert_eq!(
            view.note.as_deref(),
            Some("VPN access stopped 17 Nov, 11:01")
        );
    }

    #[test]
    fn a_denied_answer_names_the_response_time() {
        let view = issue_view_en(
            &issue(
                "Gateway at 2026-11-16T09:51:00Z: firewall = off, on required",
                None,
            ),
            Some(at("2026-11-16T09:50:00Z")),
            at("2026-11-16T10:00:00Z"),
            prague(),
        );
        assert_eq!(
            view.note.as_deref(),
            Some("Your company refused this on 16 Nov, 10:51")
        );
    }

    #[test]
    fn a_rounded_zero_minutes_warning_ends_at_the_earliest_instant() {
        let view = issue_view_en(
            &issue(
                "Gateway at 2026-11-17T10:00:00Z: firewall = off, on required, access ends in 0m",
                None,
            ),
            None,
            at("2026-11-17T10:00:05Z"),
            prague(),
        );
        assert_eq!(
            view.note.as_deref(),
            Some("VPN access stopped 17 Nov, 11:00")
        );
    }

    #[test]
    fn gateway_findings_read_in_plain_words_with_local_dates() {
        let now = at("2026-11-16T15:00:00Z");
        let view = issue_view_en(
            &issue(
                "Gateway at 2026-11-16T14:10:35Z: password_min_length = 4, >= 10 required, access ends in 19h",
                Some("open-pact-client check"),
            ),
            None,
            now,
            prague(),
        );
        assert_eq!(
            view.title,
            "Passwords can be as short as 4 characters, at least 10 needed"
        );
        assert_eq!(
            view.note.as_deref(),
            Some("Fix by 17 Nov, 10:10 (in 18 h), or VPN access stops")
        );
        assert_eq!(view.action, None);
        let view = issue_view_en(
            &issue(
                "Gateway at 2026-11-16T14:10:35Z: antimalware_signature_age_days = 4, <= 3 required, access ends in 19h",
                None,
            ),
            None,
            now,
            prague(),
        );
        assert_eq!(
            view.title,
            "Antivirus updates are 4 days old, at most 3 allowed"
        );
        let view = issue_view_en(
            &issue(
                "Gateway at 2026-11-16T09:00:00Z: firewall = off, on required, access ends in 2h",
                None,
            ),
            None,
            now,
            prague(),
        );
        assert_eq!(view.title, "Firewall is off, it must be on");
        assert_eq!(
            view.note.as_deref(),
            Some("VPN access stopped 16 Nov, 12:00")
        );
        let view = issue_view_en(
            &issue(
                "Gateway at 2026-11-16T09:00:00Z: disk_encryption = unknown, full required",
                None,
            ),
            None,
            now,
            prague(),
        );
        assert_eq!(view.title, "The app could not check Disk encryption");
        assert_eq!(
            view.note.as_deref(),
            Some("Your company refused this on 16 Nov, 10:00")
        );
    }

    #[test]
    fn other_items_keep_their_message_and_get_a_button_by_command() {
        let now = at("2026-11-16T15:00:00Z");
        let job = issue(
            "Automatic sending is on, but its job needs installation or update.",
            Some("open-pact-client schedule on"),
        );
        let view = issue_view_en(&job, None, now, prague());
        assert_eq!(
            view.title,
            "Automatic checks are on, but the background task is not installed on this computer."
        );
        assert_eq!(view.action, Some(IssueAction::InstallJob));
        assert_eq!(
            issue_action(&issue(
                "x",
                Some("'/a b/open-pact-client' --home /h accept")
            )),
            Some(IssueAction::Review)
        );
        assert_eq!(
            issue_action(&issue("x", Some("open-pact-client status --online"))),
            Some(IssueAction::Retry)
        );
        assert_eq!(
            issue_action(&issue("x", Some("open-pact-client check"))),
            None
        );
        assert_eq!(
            issue_action(&issue("x", Some("open-pact-client status"))),
            None
        );
        let probe = issue(
            "The signed VPN probe failed.",
            Some("open-pact-client check"),
        );
        assert_eq!(issue_action(&probe), Some(IssueAction::Retry));
    }

    #[test]
    fn the_heading_counts_every_listed_item_the_vpn_probe_too() {
        let mut shown = report(Verdict::ActionNeeded, 2);
        shown.issues.push(issue(
            "The signed VPN probe failed.",
            Some("open-pact-client check"),
        ));
        let both = headline_en(&shown);
        assert_eq!(both.heading, "Fix 3 things");
        assert!(both.detail.contains("then press Check now."));
        assert!(
            both.detail
                .ends_with("so that the next check reaches your company.")
        );
        shown.issues.truncate(1);
        shown.issues.remove(0);
        shown.issues.push(issue(
            "The signed VPN probe failed.",
            Some("open-pact-client check"),
        ));
        let vpn = headline_en(&shown);
        assert_eq!(vpn.heading, "Not connected to the company VPN");
        assert!(!vpn.detail.contains("Check now"));
        let sample = samples::report_needs_action();
        assert_eq!(
            headline_en(&sample).heading,
            format!("Fix {} things", sample.issues.len())
        );
    }

    fn refused(id_value: &str) -> Issue {
        issue(
            &format!("Gateway at 2026-11-16T10:00:00Z: {id_value}"),
            Some("open-pact-client check"),
        )
    }

    fn check_of(sent_at: &str, value: i32, ok: bool) -> ClaimReport {
        ClaimReport {
            sent_at: sent_at.into(),
            accepted: true,
            warnings: Vec::new(),
            reasons: Vec::new(),
            controls: vec![ControlReport {
                id: "password_min_length".into(),
                value: ControlValue::Integer(value),
                ok: Some(ok),
                causes: Vec::new(),
            }],
        }
    }

    fn view_on(words: &Words, issue: &Issue, device: &Device<'_>) -> IssueView {
        issue_view_on_device(
            words,
            issue,
            None,
            at("2026-11-16T15:00:00Z"),
            prague(),
            device,
        )
    }

    fn way(first: LockFirst, after_secs: u64, password_secs: u64) -> LockWay {
        LockWay {
            first,
            after_secs,
            password_secs,
        }
    }

    fn line(w: &Words, way: LockWay) -> String {
        LockBreakdown::single(way).text(w)
    }

    #[test]
    fn the_screen_lock_line_says_how_the_two_times_add_up_in_both_languages() {
        use LockFirst::{Display, ScreenSaver};
        assert_eq!(
            line(&EN, way(Display, 300, 300)),
            "The display turns off first, 5 min + password 5 min = 10 min."
        );
        assert_eq!(
            line(&CS, way(Display, 300, 300)),
            "Dřív nastane monitor 5 min + heslo 5 min = 10 min."
        );
        assert_eq!(
            line(&EN, way(ScreenSaver, 120, 60)),
            "The screen saver comes first, 2 min + password 1 min = 3 min."
        );
        assert_eq!(
            line(&CS, way(ScreenSaver, 300, 0)),
            "Dřív nastane spořič 5 min + heslo 0 = 5 min."
        );
        assert_eq!(
            line(&EN, way(Display, 300, 0)),
            "The display turns off first, 5 min + password 0 = 5 min."
        );
    }

    #[test]
    fn the_sum_is_exact_in_seconds_and_never_rounded_up() {
        let seconds = way(LockFirst::Display, 300, 5);
        assert_eq!(
            line(&EN, seconds),
            "The display turns off first, 5 min + password 5 s = 5 min 5 s."
        );
        assert_eq!(
            line(&CS, seconds),
            "Dřív nastane monitor 5 min + heslo 5 s = 5 min 5 s."
        );
        // The claim value still rounds up to whole minutes.
        let breakdown = LockBreakdown::single(seconds);
        assert!(breakdown.matches(&ControlValue::Integer(6)));
        assert!(!breakdown.matches(&ControlValue::Integer(5)));
        assert!(!breakdown.matches(&ControlValue::Text("le_15min".into())));
    }

    #[test]
    fn two_power_sources_that_differ_name_the_worst_case_and_the_other() {
        use LockFirst::Display;
        let adapter = way(Display, 300, 300);
        let battery = way(Display, 900, 300);
        let breakdown = LockBreakdown::from_sources(adapter, battery);
        assert_eq!(breakdown.total_secs(), Some(1200));
        assert_eq!(
            breakdown.text(&EN),
            "On battery: the display turns off first, 15 min + password 5 min = 20 min.\nOn power adapter: the display turns off first, 5 min + password 5 min = 10 min."
        );
        assert_eq!(
            breakdown.text(&CS),
            "Na baterii: dřív nastane monitor 15 min + heslo 5 min = 20 min.\nNa adaptéru: dřív nastane monitor 5 min + heslo 5 min = 10 min."
        );
        // The adapter is the worst case when its time is longer.
        let flipped = LockBreakdown::from_sources(battery, adapter);
        assert!(
            flipped
                .text(&EN)
                .starts_with("On power adapter: the display turns off first, 15 min"),
            "{}",
            flipped.text(&EN)
        );
        // Equal sources make one line without a source.
        let equal = LockBreakdown::from_sources(adapter, adapter);
        assert_eq!(equal.text(&EN), LockBreakdown::single(adapter).text(&EN));
        assert_eq!(equal.total_secs(), Some(600));
        assert_eq!(
            equal.text(&EN),
            "The display turns off first, 5 min + password 5 min = 10 min."
        );
    }

    fn manifest_with_lock(version: u8) -> open_pact_core::Manifest {
        let (output, required) = if version == 2 {
            ("{ integer = { min = 0, max = 1440 } }", "{ max = 5 }")
        } else {
            (
                r#"["le_5min", "le_15min", "gt_15min", "none", "unknown"]"#,
                r#"["le_5min"]"#,
            )
        };
        let control = samples::manifest_control("screen_lock", output, required)
            .replace("screen_lock@1", &format!("screen_lock@{version}"));
        open_pact_core::Manifest::parse(samples::manifest_text(&control).as_bytes())
            .expect("a fictional manifest")
    }

    fn screen_lock_report(value: ControlValue) -> Report {
        let mut status = samples::report_screen_lock();
        if let Some(claim) = status.last_claim.as_mut() {
            claim.results.insert("screen_lock".into(), value);
        }
        status
    }

    fn lock_rows(
        w: &Words,
        status: &Report,
        manifest: Option<&open_pact_core::Manifest>,
        lock: Option<&LockBreakdown>,
    ) -> IssueView {
        let device = Device {
            last_claim: status.last_claim.as_ref(),
            last_check: None,
            manifest,
            lock,
            held: None,
            fresh_length: None,
            read_now: None,
            job: None,
            system_route: false,
        };
        view_on(w, &status.issues[0], &device)
    }

    #[test]
    fn the_line_shows_only_when_it_adds_up_to_the_value_and_says_so_otherwise() {
        let manifest = manifest_with_lock(2);
        let status = screen_lock_report(ControlValue::Integer(10));
        let same = LockBreakdown::single(way(LockFirst::Display, 300, 300));
        let rows = lock_rows(&EN, &status, Some(&manifest), Some(&same))
            .rows
            .expect("rows");
        assert_eq!(
            rows.lock_sum.as_deref(),
            Some("The display turns off first, 5 min + password 5 min = 10 min.")
        );
        // The settings changed since the last check: the line says it is not the value above.
        let changed = LockBreakdown::single(way(LockFirst::Display, 300, 0));
        let rows = lock_rows(&EN, &status, Some(&manifest), Some(&changed))
            .rows
            .expect("rows");
        assert_eq!(
            rows.lock_sum.as_deref(),
            Some(
                "Your settings now: The display turns off first, 5 min + password 0 = 5 min. Press Check now to send it."
            )
        );
        let rows = lock_rows(&CS, &status, Some(&manifest), Some(&changed))
            .rows
            .expect("rows");
        assert!(
            rows.lock_sum
                .as_deref()
                .is_some_and(|text| text.starts_with("Vaše nastavení teď: ")),
            "{:?}",
            rows.lock_sum
        );
        // No measurement, no line.
        let rows = lock_rows(&EN, &status, Some(&manifest), None)
            .rows
            .expect("rows");
        assert_eq!(rows.lock_sum, None);
        // Without a held manifest the integer value tells the rule is screen_lock@2.
        let rows = lock_rows(&EN, &status, None, Some(&same))
            .rows
            .expect("rows");
        assert!(rows.lock_sum.is_some());
    }

    #[test]
    fn screen_lock_at_1_shows_no_line() {
        let manifest = manifest_with_lock(1);
        let status = screen_lock_report(ControlValue::Text("le_15min".into()));
        let lock = LockBreakdown::single(way(LockFirst::Display, 300, 900));
        let rows = lock_rows(&EN, &status, Some(&manifest), Some(&lock))
            .rows
            .expect("rows");
        assert_eq!(rows.lock_sum, None);
        let rows = lock_rows(&EN, &status, None, Some(&lock))
            .rows
            .expect("rows");
        assert_eq!(rows.lock_sum, None, "a bucket value is the @1 rule");
    }

    #[test]
    fn another_item_shows_no_line_whatever_the_parts_are() {
        let manifest = samples::manifest();
        let lock = LockBreakdown::single(way(LockFirst::Display, 300, 300));
        let other = refused("password_min_length = 4, >= 10 required");
        let current = samples::report_current_state();
        let device = Device {
            last_claim: current.last_claim.as_ref(),
            last_check: None,
            manifest: Some(&manifest),
            lock: Some(&lock),
            held: None,
            fresh_length: None,
            read_now: None,
            job: None,
            system_route: false,
        };
        let view = view_on(&EN, &other, &device);
        assert_eq!(view.rows.expect("rows").lock_sum, None);
        assert_eq!(view.lock_now, None);
    }

    #[test]
    fn a_missing_value_with_a_fresh_measurement_says_what_the_settings_are_now() {
        let manifest = manifest_with_lock(2);
        let mut status = samples::report_screen_lock();
        status.last_claim.as_mut().expect("claim").results.clear();
        status.issues[0].message =
            "Gateway at 2026-11-16T10:00:00Z: screen_lock missing, required on macos".into();
        let lock = LockBreakdown::single(way(LockFirst::Display, 300, 300));
        let view = lock_rows(&EN, &status, Some(&manifest), Some(&lock));
        assert_eq!(view.rows, None);
        assert_eq!(
            view.lock_now.as_deref(),
            Some(
                "Your settings now: The display turns off first, 5 min + password 5 min = 10 min. Press Check now to send it."
            )
        );
        let view = lock_rows(&EN, &status, Some(&manifest), None);
        assert_eq!(view.lock_now, None);
        // The rule of the manifest is screen_lock@1: no line.
        let old = manifest_with_lock(1);
        let view = lock_rows(&EN, &status, Some(&old), Some(&lock));
        assert_eq!(view.lock_now, None);
    }

    #[test]
    fn a_measurement_older_than_the_applied_one_is_dropped() {
        let first = LockBreakdown::single(way(LockFirst::Display, 300, 300));
        let second = LockBreakdown::single(way(LockFirst::Display, 300, 0));
        let mut slot = LockSlot::default();
        let slow = slot.start();
        let fast = slot.start();
        assert!(slot.apply(fast, Some(second.clone())));
        assert!(
            !slot.apply(slow, Some(first.clone())),
            "the older result is dropped"
        );
        assert_eq!(slot.value, Some(second.clone()));
        // A screen without the item clears the slot and drops what is under way.
        let under_way = slot.start();
        slot.clear();
        assert_eq!(slot.value, None);
        assert!(!slot.apply(under_way, Some(first.clone())));
        assert_eq!(slot.value, None);
    }

    #[test]
    fn only_a_successful_operation_on_a_screen_with_the_item_measures() {
        assert!(measures_lock(true, true));
        assert!(
            !measures_lock(false, true),
            "a failed refresh does not measure"
        );
        assert!(!measures_lock(true, false));
    }

    /// What the measurement read, as the card lists it, with the default screen saver time.
    #[cfg(target_os = "macos")]
    fn reads_of(saver: open_pact_client::Lock, saver_default: bool) -> LockReads {
        use open_pact_client::Lock::Seconds;
        LockReads {
            saver,
            saver_default,
            displays: vec![
                (Some(LockSource::Adapter), Seconds(1800)),
                (Some(LockSource::Battery), Seconds(300)),
            ],
            password: Seconds(0),
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_reads_list_the_saver_default_and_each_display_time() {
        use LockFirst::{Display, ScreenSaver};
        let breakdown = LockBreakdown {
            reads: Some(reads_of(open_pact_client::Lock::Seconds(1200), true)),
            ..LockBreakdown::from_sources(way(ScreenSaver, 1200, 0), way(Display, 300, 0))
        };
        let cs = breakdown.reads_text(&CS).expect("reads");
        assert_eq!(
            cs,
            "Spořič obrazovky: 20 min (výchozí hodnota macOS, nenastaveno)\nVypnout monitor na adaptéru: 30 min\nVypnout monitor na baterii: 5 min\nProdleva před požadováním hesla: Požadovat hned"
        );
        let en = breakdown.reads_text(&EN).expect("reads");
        assert!(
            en.starts_with("Screen saver: 20 min (macOS default, not set)\n"),
            "{en}"
        );
        assert!(en.contains("Password delay: Immediately"), "{en}");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_saver_that_is_off_is_listed_as_off() {
        use LockFirst::Display;
        let breakdown = LockBreakdown {
            reads: Some(LockReads {
                saver: open_pact_client::Lock::None,
                saver_default: false,
                displays: vec![(None, open_pact_client::Lock::Seconds(300))],
                password: open_pact_client::Lock::Seconds(0),
            }),
            ..LockBreakdown::single(way(Display, 300, 0))
        };
        let cs = breakdown.reads_text(&CS).expect("reads");
        assert!(cs.starts_with("Spořič obrazovky: vypnutý\n"), "{cs}");
    }

    #[test]
    fn the_fix_names_the_saver_once_at_its_shortest_target() {
        use LockFirst::ScreenSaver;
        let breakdown =
            LockBreakdown::from_sources(way(ScreenSaver, 1200, 0), way(ScreenSaver, 900, 0));
        assert_eq!(breakdown.fix_steps(300), vec![LockFix::Saver(300)]);
        let text = (EN.issue.lock_fix)(&EN, &breakdown.fix_steps(300));
        assert!(
            text.starts_with("Set System Settings > Wallpaper > Screen Saver"),
            "{text}"
        );
        assert!(text.contains("to 5 min or less."), "{text}");
    }

    #[test]
    fn a_password_delay_that_uses_the_whole_limit_fixes_the_password_row() {
        use LockFirst::Display;
        let breakdown = LockBreakdown::single(way(Display, 300, 300));
        assert_eq!(
            breakdown.fix_steps(300),
            vec![LockFix::Display(None, 300), LockFix::Password]
        );
    }

    #[test]
    fn nothing_is_fixed_within_the_limit() {
        use LockFirst::Display;
        let breakdown = LockBreakdown::single(way(Display, 300, 0));
        assert!(breakdown.fix_steps(300).is_empty());
    }

    #[test]
    fn a_mac_with_two_equal_sources_still_fixes_one_row_per_source() {
        use LockFirst::Display;
        let breakdown = LockBreakdown::from_sources(way(Display, 600, 0), way(Display, 600, 0));
        assert_eq!(
            breakdown.text(&EN),
            "The display turns off first, 10 min + password 0 = 10 min."
        );
        let steps = breakdown.fix_steps(300);
        assert_eq!(
            steps,
            vec![
                LockFix::Display(Some(LockSource::Battery), 300),
                LockFix::Display(Some(LockSource::Adapter), 300),
            ]
        );
        let en = (EN.issue.lock_fix)(&EN, &steps);
        assert!(
            en.contains("Turn display off on power adapter when inactive to 5 min or less."),
            "{en}"
        );
        assert!(
            en.contains("Turn display off on battery when inactive to 5 min or less."),
            "{en}"
        );
        assert!(!en.contains("Turn display off when inactive"), "{en}");
        let cs = (CS.issue.lock_fix)(&CS, &steps);
        assert!(
            cs.contains("Při napájení z adaptéru vypnout monitor"),
            "{cs}"
        );
        assert!(
            cs.contains("Při napájení z baterie vypnout monitor"),
            "{cs}"
        );
        assert!(cs.contains("na 5 min nebo méně"), "{cs}");
        assert!(!cs.contains("„Vypnout monitor, je‑li"), "{cs}");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_parts_of_a_measurement_make_the_line_or_leave_it_out() {
        use Lock::{None as Off, Seconds, Unknown};
        use open_pact_client::{DisplaySources, Lock, ScreenLockParts};
        // The reads are checked by their own tests; these compare the sums only.
        let of = |saver, display, password| {
            LockBreakdown::of(&ScreenLockParts::new(saver, display, password)).map(|mut b| {
                b.reads = None;
                b
            })
        };
        assert_eq!(
            of(Off, Seconds(300), Seconds(300)),
            Some(LockBreakdown::single(way(LockFirst::Display, 300, 300)))
        );
        assert_eq!(
            of(Seconds(120), Seconds(300), Seconds(0)),
            Some(LockBreakdown::single(way(LockFirst::ScreenSaver, 120, 0)))
        );
        let never = Some(LockBreakdown::one(LockOutcome::Never));
        assert_eq!(of(Off, Off, Seconds(0)), never, "nothing starts the lock");
        assert_eq!(of(Off, Seconds(300), Off), never, "no password is needed");
        assert_eq!(of(Unknown, Seconds(300), Seconds(0)), None);
        assert_eq!(of(Off, Seconds(300), Unknown), None);
        // The sources pick the trigger per source: the screen saver fires first on the adapter.
        let sources = DisplaySources {
            adapter: Seconds(900),
            battery: Seconds(300),
            ups: None,
        };
        let parts = ScreenLockParts::new(Seconds(600), Seconds(900), Seconds(300))
            .with_sources(Some(sources));
        let breakdown = LockBreakdown::of(&parts)
            .map(|b| LockBreakdown { reads: None, ..b })
            .expect("breakdown");
        assert_eq!(
            breakdown,
            LockBreakdown::from_sources(
                way(LockFirst::ScreenSaver, 600, 300),
                way(LockFirst::Display, 300, 300)
            )
        );
        assert!(
            breakdown
                .text(&EN)
                .starts_with("On power adapter: the screen saver comes first, 10 min"),
            "{}",
            breakdown.text(&EN)
        );
        // Sources whose trigger and time are equal make one line.
        let equal = DisplaySources {
            adapter: Seconds(900),
            battery: Seconds(1200),
            ups: None,
        };
        let parts = ScreenLockParts::new(Seconds(600), Seconds(1200), Seconds(300))
            .with_sources(Some(equal));
        assert_eq!(
            LockBreakdown::of(&parts).map(|b| b.text(&EN)),
            Some(LockBreakdown::single(way(LockFirst::ScreenSaver, 600, 300)).text(&EN))
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_mac_that_does_not_lock_is_a_result_and_never_dropped() {
        use Lock::{None as Off, Seconds};
        use open_pact_client::{DisplaySources, Lock, ScreenLockParts};
        let never_text = "Your settings now: this Mac does not lock automatically. Turn on the password after the screen saver or display turns off.";
        // The password is never asked.
        let parts = ScreenLockParts::new(Off, Seconds(300), Off);
        let breakdown = LockBreakdown::of(&parts).expect("a Mac that does not lock is a result");
        assert!(breakdown.never_locks());
        assert_eq!(breakdown.total_secs(), None);
        assert_eq!((EN.issue.lock_never_now)(&breakdown.text(&EN)), never_text);
        assert_eq!(
            (CS.issue.lock_never_now)(&breakdown.text(&CS)),
            "Vaše nastavení teď: tento Mac se automaticky nezamyká. Zapněte vyžadování hesla po spuštění spořiče obrazovky nebo vypnutí displeje."
        );
        // Nothing starts the lock.
        let parts = ScreenLockParts::new(Off, Off, Seconds(0));
        assert_eq!(
            LockBreakdown::of(&parts).map(|b| b.never_locks()),
            Some(true)
        );
        // One source locks and the other never does: each source is listed, "never" first.
        let never = DisplaySources {
            adapter: Seconds(300),
            battery: Off,
            ups: None,
        };
        let parts = ScreenLockParts::new(Off, Off, Seconds(0)).with_sources(Some(never));
        let breakdown = LockBreakdown::of(&parts)
            .map(|b| LockBreakdown { reads: None, ..b })
            .expect("a result");
        assert_eq!(
            breakdown.text(&EN),
            "On battery: this Mac does not lock automatically.\nOn power adapter: the display turns off first, 5 min + password 0 = 5 min."
        );
        assert_eq!(
            breakdown.text(&CS),
            "Na baterii: tento Mac se automaticky nezamyká.\nNa adaptéru: dřív nastane monitor 5 min + heslo 0 = 5 min."
        );
        // An unreadable part is still no result.
        assert_eq!(
            LockBreakdown::of(&ScreenLockParts::new(Off, Seconds(300), Lock::Unknown)),
            None
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_ups_profile_is_the_third_source_with_the_same_rules() {
        use Lock::Seconds;
        use open_pact_client::{DisplaySources, Lock, ScreenLockParts};
        let sources = DisplaySources {
            adapter: Seconds(300),
            battery: Seconds(300),
            ups: Some(Seconds(900)),
        };
        let parts = ScreenLockParts::new(Lock::None, Seconds(900), Seconds(300))
            .with_sources(Some(sources));
        let breakdown = LockBreakdown::of(&parts)
            .map(|b| LockBreakdown { reads: None, ..b })
            .expect("a result");
        assert_eq!(breakdown.total_secs(), Some(1200));
        assert_eq!(
            breakdown.text(&EN),
            "On UPS: the display turns off first, 15 min + password 5 min = 20 min.\nOn battery: the display turns off first, 5 min + password 5 min = 10 min.\nOn power adapter: the display turns off first, 5 min + password 5 min = 10 min."
        );
        assert!(
            breakdown
                .text(&CS)
                .starts_with("Na záložním zdroji: dřív nastane monitor 15 min")
        );
        // The same display time on the adapter and the UPS makes no difference to the one lines.
        let same = DisplaySources {
            ups: Some(Seconds(300)),
            ..sources
        };
        let parts =
            ScreenLockParts::new(Lock::None, Seconds(300), Seconds(300)).with_sources(Some(same));
        assert_eq!(
            LockBreakdown::of(&parts).map(|b| b.text(&EN)),
            Some(LockBreakdown::single(way(LockFirst::Display, 300, 300)).text(&EN))
        );
    }

    #[test]
    fn a_never_source_shows_as_the_settings_now_and_never_as_the_value() {
        let manifest = manifest_with_lock(2);
        let status = screen_lock_report(ControlValue::Integer(10));
        let never = LockBreakdown::from_outcomes(&[
            (LockSource::Battery, LockOutcome::Never),
            (
                LockSource::Adapter,
                LockOutcome::Locks(way(LockFirst::Display, 300, 0)),
            ),
        ]);
        let rows = lock_rows(&EN, &status, Some(&manifest), Some(&never))
            .rows
            .expect("rows");
        assert_eq!(
            rows.lock_sum.as_deref(),
            Some(
                "Your settings now: On battery: this Mac does not lock automatically.\nOn power adapter: the display turns off first, 5 min + password 0 = 5 min. Turn on the password after the screen saver or display turns off."
            )
        );
        let all = LockBreakdown::from_outcomes(&[
            (LockSource::Battery, LockOutcome::Never),
            (LockSource::Adapter, LockOutcome::Never),
        ]);
        let rows = lock_rows(&CS, &status, Some(&manifest), Some(&all))
            .rows
            .expect("rows");
        assert_eq!(
            rows.lock_sum.as_deref(),
            Some(
                "Vaše nastavení teď: tento Mac se automaticky nezamyká. Zapněte vyžadování hesla po spuštění spořiče obrazovky nebo vypnutí displeje."
            )
        );
        // A missing value shows it too.
        let mut missing = samples::report_screen_lock();
        missing.last_claim.as_mut().expect("claim").results.clear();
        missing.issues[0].message =
            "Gateway at 2026-11-16T10:00:00Z: screen_lock missing, required on macos".into();
        let view = lock_rows(&EN, &missing, Some(&manifest), Some(&all));
        assert_eq!(
            view.lock_now.as_deref(),
            Some(
                "Your settings now: this Mac does not lock automatically. Turn on the password after the screen saver or display turns off."
            )
        );
    }

    #[test]
    fn a_total_that_rounds_up_says_the_minutes_it_counts_as() {
        let manifest = manifest_with_lock(2);
        let status = screen_lock_report(ControlValue::Integer(6));
        let lock = LockBreakdown::single(way(LockFirst::Display, 300, 5));
        let rows = lock_rows(&EN, &status, Some(&manifest), Some(&lock))
            .rows
            .expect("rows");
        assert_eq!(
            rows.lock_sum.as_deref(),
            Some(
                "The display turns off first, 5 min + password 5 s = 5 min 5 s. (counted as 6 min)"
            )
        );
        let rows = lock_rows(&CS, &status, Some(&manifest), Some(&lock))
            .rows
            .expect("rows");
        assert!(
            rows.lock_sum
                .as_deref()
                .is_some_and(|t| t.ends_with("= 5 min 5 s. (počítá se jako 6 min)")),
            "{:?}",
            rows.lock_sum
        );
        // A whole-minute total needs no note.
        let status = screen_lock_report(ControlValue::Integer(10));
        let whole = LockBreakdown::single(way(LockFirst::Display, 300, 300));
        let rows = lock_rows(&EN, &status, Some(&manifest), Some(&whole))
            .rows
            .expect("rows");
        assert!(!rows.lock_sum.expect("line").contains("counted as"));
    }

    #[test]
    fn the_held_manifest_gives_the_rule_version_when_the_status_cannot_confirm_it() {
        // Value none, no confirmed manifest: the value alone cannot tell the rule.
        let manifest = manifest_with_lock(2);
        let status = screen_lock_report(ControlValue::Text("none".into()));
        let lock = LockBreakdown::single(way(LockFirst::Display, 300, 300));
        let device = Device {
            last_claim: status.last_claim.as_ref(),
            last_check: None,
            manifest: None,
            lock: Some(&lock),
            held: None,
            fresh_length: None,
            read_now: None,
            job: None,
            system_route: false,
        };
        assert_eq!(
            view_on(&EN, &status.issues[0], &device)
                .rows
                .expect("rows")
                .lock_sum,
            None
        );
        let device = Device {
            held: Some(&manifest),
            ..device
        };
        let rows = view_on(&EN, &status.issues[0], &device).rows.expect("rows");
        assert!(
            rows.lock_sum.is_some(),
            "the held manifest says screen_lock@2"
        );
        // It never judges: no agreed manifest, no verdict.
        assert_eq!(
            device.judged("screen_lock", &ControlValue::Integer(1)),
            None
        );
        // A held manifest with the @1 rule keeps the line out.
        let old = manifest_with_lock(1);
        let device = Device {
            held: Some(&old),
            ..device
        };
        let rows = view_on(&EN, &status.issues[0], &device).rows.expect("rows");
        assert_eq!(rows.lock_sum, None);
    }

    #[test]
    fn a_failing_item_shows_the_device_and_the_company_apart() {
        let manifest = samples::manifest();
        let status = samples::report_current_state();
        let device = Device {
            last_claim: status.last_claim.as_ref(),
            last_check: None,
            manifest: Some(&manifest),
            lock: None,
            held: None,
            fresh_length: Some(4),
            read_now: None,
            job: None,
            system_route: false,
        };
        let issue = refused("password_min_length = 4, >= 10 required");
        let view = view_on(&EN, &issue, &device);
        let rows = view.rows.expect("the claim holds a value");
        assert_eq!(view.title, "Minimum password length");
        assert_eq!(
            rows.now,
            "Now on this computer: 4 characters (checked 16 Nov, 11:00)"
        );
        assert_eq!(rows.required, "Required: at least 10 characters needed");
        assert_eq!(
            rows.company.as_deref(),
            Some("Company check: rejected 16 Nov, 11:00")
        );
        assert!(!rows.fixed);
        assert_eq!(view.action, mac_button(10), "only a Mac gets the button");
        assert!(view.fix.is_some(), "an unfixed item keeps its fix");
        assert_eq!(view.note, None);
        let czech = view_on(&CS, &issue, &device).rows.expect("rows");
        assert_eq!(czech.required, "Firma vyžaduje: alespoň 10 znaků");
        assert_eq!(
            czech.company.as_deref(),
            Some("Kontrola firmy: odmítnuto 16. 11. 11:00")
        );
        assert!(
            czech
                .now
                .starts_with("Teď na počítači: 4 znaky (zkontrolováno ")
        );
    }

    #[test]
    fn the_count_and_the_card_read_the_same_fresh_reading() {
        let manifest = samples::manifest();
        let mut status = samples::report_current_state();
        status
            .issues
            .retain(|issue| issue.message.contains("password_min_length"));
        let stale = Device::of(&status, None, Some(&manifest));
        let fresh = Device {
            read_now: Some((10, at("2026-12-01T00:00:00Z"))),
            ..stale
        };
        assert_eq!(fixed_count(&EN, &status, None, &stale), 0);
        assert_eq!(
            fixed_count(&EN, &status, None, &fresh),
            1,
            "the card shows the rule as fixed, so the count includes it"
        );
        let rows = view_on(&EN, &status.issues[0], &fresh).rows.expect("rows");
        assert!(rows.fixed);
        assert_eq!(rows.now_note, "read now");
        assert_eq!(
            view_on(&CS, &status.issues[0], &fresh)
                .rows
                .expect("rows")
                .now_note,
            "přečteno teď"
        );
        let stale_rows = view_on(&EN, &status.issues[0], &stale).rows.expect("rows");
        assert!(
            stale_rows.now_note.starts_with("checked "),
            "{}",
            stale_rows.now_note
        );
    }

    #[test]
    fn two_readings_in_one_second_are_ordered_by_their_fractions() {
        let check = check_of("2026-11-16T12:00:00.800Z", 4, false);
        let value = |read_at: &str| {
            Device {
                last_check: Some(&check),
                read_now: Some((10, at(read_at))),
                ..Device::default()
            }
            .value("password_min_length")
            .expect("a value")
        };
        // The read at .200 is older than the check at .800: the check wins.
        let older = value("2026-11-16T12:00:00.200Z");
        assert_eq!(older.value, ControlValue::Integer(4));
        assert!(!older.read_now);
        // A read at .900 is newer: it wins.
        let newer = value("2026-11-16T12:00:00.900Z");
        assert_eq!(newer.value, ControlValue::Integer(10));
        assert!(newer.read_now);
    }

    #[test]
    fn the_requirement_of_an_age_reads_as_days() {
        let manifest = samples::manifest();
        let status = samples::report_current_state();
        let device = Device {
            last_claim: status.last_claim.as_ref(),
            last_check: None,
            manifest: Some(&manifest),
            lock: None,
            held: None,
            fresh_length: None,
            read_now: None,
            job: None,
            system_route: false,
        };
        let issue = refused("antimalware_signature_age_days = 6, <= 3 required");
        let rows = view_on(&EN, &issue, &device).rows.expect("rows");
        assert_eq!(rows.required, "Required: at most 3 days allowed");
        assert!(rows.now.starts_with("Now on this computer: 6 days old"));
        let rows = view_on(&CS, &issue, &device).rows.expect("rows");
        assert_eq!(rows.required, "Firma vyžaduje: nejvýše 3 dny");
    }

    #[test]
    fn a_passing_check_newer_than_the_verdict_marks_the_item_fixed() {
        let manifest = samples::manifest();
        let status = samples::report_current_state();
        let check = check_of("2026-11-16T14:30:00Z", 12, true);
        let device = Device {
            last_claim: status.last_claim.as_ref(),
            last_check: Some(&check),
            manifest: Some(&manifest),
            lock: None,
            held: None,
            fresh_length: None,
            read_now: None,
            job: None,
            system_route: false,
        };
        let issue = refused("password_min_length = 4, >= 10 required");
        let view = view_on(&EN, &issue, &device);
        let rows = view.rows.expect("rows");
        assert!(rows.fixed);
        assert_eq!(
            rows.now,
            "Now on this computer: 12 characters (checked 16 Nov, 15:30)"
        );
        assert_eq!(
            rows.company.as_deref(),
            Some("Company check: rejected 16 Nov, 11:00")
        );
        assert_eq!(view.action, Some(IssueAction::CheckNow));
        assert_eq!(view.fix, None, "a fixed item shows no fix");
        assert_eq!(
            IssueAction::CheckNow.label(&EN),
            EN.status.check_now,
            "the next action is Check now"
        );
        assert!(view_on(&CS, &issue, &device).rows.expect("rows").fixed);
    }

    #[test]
    fn a_passing_check_older_than_the_verdict_does_not_mark_the_item_fixed() {
        let mut status = samples::report_current_state();
        status.last_claim = None;
        let check = check_of("2026-11-16T09:00:00Z", 12, true);
        let device = Device {
            last_claim: None,
            last_check: Some(&check),
            ..Device::default()
        };
        let rows = view_on(
            &EN,
            &refused("password_min_length = 4, >= 10 required"),
            &device,
        )
        .rows
        .expect("rows");
        assert!(!rows.fixed);
    }

    #[test]
    fn a_failing_check_newer_than_the_verdict_is_not_fixed_and_shows_its_value() {
        let check = check_of("2026-11-16T14:30:00Z", 6, false);
        let device = Device {
            last_claim: None,
            last_check: Some(&check),
            ..Device::default()
        };
        let view = view_on(
            &EN,
            &refused("password_min_length = 4, >= 10 required"),
            &device,
        );
        let rows = view.rows.expect("rows");
        assert!(!rows.fixed);
        assert!(rows.now.starts_with("Now on this computer: 6 characters"));
        assert_eq!(view.action, None);
    }

    #[test]
    fn an_item_with_no_local_value_shows_the_gateway_rows_as_before() {
        let issue = refused("password_min_length = 4, >= 10 required");
        let view = view_on(&EN, &issue, &Device::default());
        assert_eq!(view.rows, None);
        assert_eq!(
            view.title,
            "Passwords can be as short as 4 characters, at least 10 needed"
        );
        assert_eq!(
            view.note.as_deref(),
            Some("Your company refused this on 16 Nov, 11:00")
        );
        // A check that measured another control gives this item nothing.
        let other = ClaimReport {
            controls: vec![ControlReport {
                id: "firewall".into(),
                value: ControlValue::Text("on".into()),
                ok: Some(true),
                causes: Vec::new(),
            }],
            ..check_of("2026-11-16T14:30:00Z", 12, true)
        };
        let device = Device {
            last_claim: None,
            last_check: Some(&other),
            ..Device::default()
        };
        assert_eq!(view_on(&EN, &issue, &device), view);
    }

    #[test]
    fn an_older_check_leaves_the_newer_claim_value() {
        let status = samples::report_current_state();
        let check = check_of("2026-11-16T09:00:00Z", 12, true);
        let device = Device {
            last_claim: status.last_claim.as_ref(),
            last_check: Some(&check),
            ..Device::default()
        };
        let value = device
            .value("password_min_length")
            .expect("the claim value");
        assert_eq!(value.value, ControlValue::Integer(4));
    }

    fn missing(id: &str) -> Issue {
        issue(
            &format!("Gateway at 2026-11-16T10:00:00Z: {id} missing, required on macos"),
            Some("open-pact-client check"),
        )
    }

    #[test]
    fn an_unknown_gateway_value_still_shows_the_local_value_and_the_fixed_state() {
        let manifest = samples::manifest();
        let check = check_of("2026-11-16T14:30:00Z", 12, true);
        let device = Device {
            last_claim: None,
            last_check: Some(&check),
            manifest: Some(&manifest),
            lock: None,
            held: None,
            fresh_length: None,
            read_now: None,
            job: None,
            system_route: false,
        };
        let view = view_on(
            &EN,
            &refused("password_min_length = unknown, >= 10 required"),
            &device,
        );
        let rows = view.rows.expect("the check holds a newer value");
        assert!(rows.fixed);
        assert!(rows.now.starts_with("Now on this computer: 12 characters"));
        assert_eq!(view.action, Some(IssueAction::CheckNow));
    }

    #[test]
    fn an_unknown_value_counts_its_time_bar_on_unknown_grace() {
        let manifest = samples::manifest();
        let device = Device {
            last_claim: None,
            last_check: None,
            manifest: Some(&manifest),
            ..Device::default()
        };
        let unknown = view_on(
            &EN,
            &refused("password_min_length = unknown, >= 10 required"),
            &device,
        );
        assert_eq!(
            unknown.grace,
            Some(Duration::days(7)),
            "unknown_grace is 7d"
        );
        let wrong = view_on(
            &EN,
            &refused("password_min_length = 4, >= 10 required"),
            &device,
        );
        assert_eq!(
            wrong.grace,
            Some(Duration::days(1)),
            "the control grace is 1d"
        );
    }

    #[test]
    fn a_missing_gateway_result_still_shows_the_local_value_and_is_never_fixed() {
        let check = check_of("2026-11-16T14:30:00Z", 12, true);
        let device = Device {
            last_claim: None,
            last_check: Some(&check),
            ..Device::default()
        };
        let view = view_on(&EN, &missing("password_min_length"), &device);
        let rows = view.rows.expect("the check holds a newer value");
        assert!(rows.now.starts_with("Now on this computer: 12 characters"));
        assert!(!rows.fixed, "the requirement is not in the message");
    }

    #[test]
    fn the_newest_measurement_wins_and_the_check_of_the_app_wins_a_tie() {
        let status = samples::report_current_state();
        let tie = check_of("2026-11-16T10:00:00Z", 6, false);
        let device = Device {
            last_claim: status.last_claim.as_ref(),
            last_check: Some(&tie),
            ..Device::default()
        };
        let value = device.value("password_min_length").expect("a value");
        assert_eq!(
            value.value,
            ControlValue::Integer(6),
            "the check wins, as it does in the list"
        );
        let newer = check_of("2026-11-16T14:30:00Z", 12, true);
        let device = Device {
            last_claim: status.last_claim.as_ref(),
            last_check: Some(&newer),
            ..Device::default()
        };
        let value = device.value("password_min_length").expect("a value");
        assert_eq!(value.value, ControlValue::Integer(12));
    }

    #[test]
    fn a_newer_source_without_the_control_leaves_the_older_source() {
        let mut status = samples::report_current_state();
        let claim = status.last_claim.as_mut().expect("a claim");
        claim.sent_at = Some("2026-11-16T14:30:00Z".into());
        claim.results.remove("password_min_length");
        let older = check_of("2026-11-16T14:00:00Z", 12, true);
        let device = Device {
            last_claim: status.last_claim.as_ref(),
            last_check: Some(&older),
            ..Device::default()
        };
        let value = device
            .value("password_min_length")
            .expect("the check value");
        assert_eq!(value.value, ControlValue::Integer(12));
    }

    #[test]
    fn a_value_is_fixed_only_when_it_passes_the_requirement_of_the_manifest() {
        // The check says ok; the manifest asks for more than the value gives.
        let check = check_of("2026-11-16T14:30:00Z", 12, true);
        let status = samples::report_current_state();
        let strict = held(&password_manifest("{ min = 14 }"));
        let strict_status = status_signing(&strict, true);
        let device = Device {
            fresh_length: Some(12),
            read_now: None,
            ..Device::of(&strict_status, Some(&check), Some(&strict))
        };
        let issue = refused("password_min_length = 4, >= 10 required");
        let view = view_on(&EN, &issue, &device);
        let rows = view.rows.expect("rows");
        assert!(!rows.fixed);
        assert_eq!(rows.required, "Required: at least 14 characters needed");
        assert_eq!(view.action, mac_button(14));
        // The same value passes the manifest of 10, even when the app's ok flag says no.
        let failing = check_of("2026-11-16T14:30:00Z", 12, false);
        let manifest = samples::manifest();
        let device = Device::of(&status, Some(&failing), Some(&manifest));
        assert!(view_on(&EN, &issue, &device).rows.expect("rows").fixed);
    }

    #[test]
    fn a_claim_log_of_another_device_gives_no_local_rows() {
        let mut status = samples::report_current_state();
        let check = check_of("2026-11-16T14:30:00Z", 12, true);
        let own = Device::of(&status, Some(&check), None);
        assert!(own.value("password_min_length").is_some());
        status.issues.push(issue(
            "The saved claim belongs to another device.",
            Some("open-pact-client log show"),
        ));
        let foreign = Device::of(&status, Some(&check), None);
        assert_eq!(foreign.value("password_min_length"), None);
        let shown = view_on(
            &EN,
            &refused("password_min_length = 4, >= 10 required"),
            &foreign,
        );
        assert_eq!(shown.rows, None);
    }

    #[test]
    fn the_company_row_of_a_warning_shows_the_answer_time() {
        let status = samples::report_current_state();
        let device = Device::of(&status, None, None);
        let view = view_on(
            &EN,
            &refused("password_min_length = 4, >= 10 required, access ends in 19h"),
            &device,
        );
        let rows = view.rows.expect("rows");
        assert_eq!(
            rows.company.as_deref(),
            Some("Company check: answered 16 Nov, 11:00")
        );
        assert!(
            view.note
                .as_deref()
                .is_some_and(|note| note.starts_with("Would also block")),
            "a warning under a denial: {:?}",
            view.note
        );
        let czech = view_on(
            &CS,
            &refused("password_min_length = 4, >= 10 required, access ends in 19h"),
            &device,
        );
        assert_eq!(
            czech.rows.expect("rows").company.as_deref(),
            Some("Kontrola firmy: odpověď 16. 11. 11:00")
        );
    }

    #[test]
    fn enumerated_values_read_as_the_names_of_the_catalog() {
        let claim = claim_with(&[("screen_lock", ControlValue::Text("gt_15min".into()))]);
        let manifest = samples::manifest();
        let device = Device {
            last_claim: Some(&claim),
            last_check: None,
            manifest: Some(&manifest),
            lock: None,
            held: None,
            fresh_length: None,
            read_now: None,
            job: None,
            system_route: false,
        };
        let issue = refused("screen_lock = le_15min, one of le_15min, le_5min required");
        let rows = view_on(&EN, &issue, &device).rows.expect("rows");
        assert_eq!(
            rows.now,
            "Now on this computer: Locks after more than 15 min (checked 16 Nov, 15:30)"
        );
        // Both buckets that end at 15 minutes read as one range.
        assert_eq!(rows.required, "Required: Locks within 15 min");
        let rows = view_on(&CS, &issue, &device).rows.expect("rows");
        assert!(
            rows.now.contains("Zamkne se až po více než 15 min"),
            "{}",
            rows.now
        );
        assert_eq!(rows.required, "Firma vyžaduje: Zamkne se do 15 min");
    }

    #[test]
    fn a_lock_bucket_is_named_by_its_range() {
        let claim = claim_with(&[("screen_lock", ControlValue::Text("gt_15min".into()))]);
        let named = |required: &str, words: &Words| {
            let manifest = held(&samples::manifest_text(&samples::manifest_control(
                "screen_lock",
                r#"["le_5min", "le_15min", "gt_15min", "none", "unknown"]"#,
                required,
            )));
            let device = Device {
                last_claim: Some(&claim),
                last_check: None,
                manifest: Some(&manifest),
                lock: None,
                held: None,
                fresh_length: None,
                read_now: None,
                job: None,
                system_route: false,
            };
            // What the gateway printed does not matter: the manifest says what is required.
            let issue = refused("screen_lock = none, one of unrelated required");
            view_on(words, &issue, &device).rows.expect("rows").required
        };
        let cases = [
            (
                r#"["le_5min"]"#,
                "Required: 5 minutes or less",
                "Firma vyžaduje: 5 minut nebo méně",
            ),
            (
                r#"["le_15min"]"#,
                "Required: Locks after more than 5, up to 15 min",
                "Firma vyžaduje: Zamyká se po více než 5, nejvýše 15 min",
            ),
            (
                r#"["gt_15min"]"#,
                "Required: Locks after more than 15 min",
                "Firma vyžaduje: Zamkne se až po více než 15 min",
            ),
        ];
        for (required, english, czech) in cases {
            assert_eq!(named(required, &EN), english);
            assert_eq!(named(required, &CS), czech);
        }
        // A list that is not the two buckets up to 15 minutes keeps the list of the ranges.
        assert_eq!(
            named(r#"["gt_15min", "le_15min"]"#, &EN),
            "Required: one of locks after more than 15 min, locks after more than 5, up to 15 min"
        );
        // The short label of the bucket names its lower bound too.
        assert_eq!(
            crate::manifest::value_label("screen_lock", "le_15min", false),
            "> 5, ≤ 15 min"
        );
    }

    #[test]
    fn a_cleared_log_never_reads_as_null() {
        let claim = claim_with(&[("log_cleared", ControlValue::Null)]);
        let manifest = samples::manifest();
        let device = Device {
            last_claim: Some(&claim),
            last_check: None,
            manifest: Some(&manifest),
            lock: None,
            held: None,
            fresh_length: None,
            read_now: None,
            job: None,
            system_route: false,
        };
        let issue = refused("log_cleared = 2026-11-01T00:00:00Z, null required");
        for words in [&EN, &CS] {
            let rows = view_on(words, &issue, &device).rows.expect("rows");
            assert!(!rows.now.contains("null"), "{}", rows.now);
            assert!(!rows.required.contains("null"), "{}", rows.required);
        }
        let rows = view_on(&EN, &issue, &device).rows.expect("rows");
        assert!(rows.now.contains("Never cleared"), "{}", rows.now);
        assert_eq!(rows.required, "Required: Never cleared");
        assert!(rows.fixed, "null meets a requirement of null");
    }

    #[test]
    fn an_item_that_is_not_judged_shows_the_requirement_as_the_gateway_printed_it() {
        let claim = claim_with(&[("firewall", ControlValue::Text("on".into()))]);
        let device = Device {
            last_claim: Some(&claim),
            last_check: None,
            ..Device::default()
        };
        let issue = refused("firewall = off, one of le_5min, le_15min required");
        let rows = view_on(&EN, &issue, &device).rows.expect("rows");
        assert_eq!(rows.required, "Required: one of le_5min, le_15min");
        assert!(!rows.fixed, "an item with no manifest is not judged");
    }

    fn claim_with(results: &[(&str, ControlValue)]) -> ClaimEvidence {
        let mut claim = samples::report_current_state().last_claim.expect("a claim");
        claim.results = results
            .iter()
            .map(|(id, value)| ((*id).to_owned(), value.clone()))
            .collect();
        claim.sent_at = Some("2026-11-16T14:30:00Z".into());
        claim
    }

    fn held(text: &str) -> Manifest {
        Manifest::parse(text.as_bytes()).expect("a fictional manifest")
    }

    fn password_manifest(required: &str) -> String {
        samples::manifest_text(&samples::manifest_control(
            "password_min_length",
            "{ integer = { min = 0, max = 2147483647 } }",
            required,
        ))
    }

    fn firewall_manifest(output: &str, required: &str) -> Manifest {
        held(&samples::manifest_text(&samples::manifest_control(
            "firewall", output, required,
        )))
    }

    #[test]
    fn a_value_that_holds_a_comma_stays_one_value_of_the_manifest() {
        // The manifest declares the value "off, on". The gateway prints the list of its two
        // requirements as "one of off, on, unknown", which reads as three values: the app reads
        // the manifest, not that text.
        let manifest = firewall_manifest(
            r#"["on", "off", "unknown", "off, on"]"#,
            r#"["off, on", "unknown"]"#,
        );
        let issue = refused("firewall = off, one of off, on, unknown required");
        let fixed = |value: &str| {
            let claim = claim_with(&[("firewall", ControlValue::Text(value.into()))]);
            let device = Device {
                last_claim: Some(&claim),
                last_check: None,
                manifest: Some(&manifest),
                lock: None,
                held: None,
                fresh_length: None,
                read_now: None,
                job: None,
                system_route: false,
            };
            view_on(&EN, &issue, &device).rows.expect("rows").fixed
        };
        assert!(!fixed("on"));
        assert!(fixed("off, on"));
    }

    #[test]
    fn a_manifest_that_writes_its_controls_inline_is_read_like_any_other() {
        let manifest = held(&samples::manifest_text(
            r#"control = [{ id = "firewall", check = "builtin:firewall@1", output = ["on", "off", "unknown"], required = { macos = "on", windows = "on", linux = "on" }, grace = "1d" }]
"#,
        ));
        let claim = claim_with(&[("firewall", ControlValue::Text("on".into()))]);
        let device = Device {
            last_claim: Some(&claim),
            last_check: None,
            manifest: Some(&manifest),
            lock: None,
            held: None,
            fresh_length: None,
            read_now: None,
            job: None,
            system_route: false,
        };
        let rows = view_on(&EN, &refused("firewall = off, on required"), &device)
            .rows
            .expect("rows");
        assert!(rows.fixed);
        assert_eq!(rows.required, "Required: On");
    }

    #[test]
    fn an_exact_time_requirement_is_judged_by_the_core() {
        let manifest = held(&samples::manifest_text(&samples::manifest_control(
            "log_cleared",
            "{ timestamp = true, nullable = true }",
            r#""2026-11-16T14:30:00Z""#,
        )));
        let issue = refused("log_cleared = 2026-11-01T00:00:00Z, 2026-11-16T14:30:00Z required");
        let judged = |value: &str| {
            let claim = claim_with(&[("log_cleared", ControlValue::Text(value.into()))]);
            let device = Device {
                last_claim: Some(&claim),
                last_check: None,
                manifest: Some(&manifest),
                lock: None,
                held: None,
                fresh_length: None,
                read_now: None,
                job: None,
                system_route: false,
            };
            view_on(&EN, &issue, &device).rows.expect("rows")
        };
        assert_eq!(
            judged("2026-11-16T14:30:00Z").required,
            "Required: 2026-11-16T14:30:00Z"
        );
        assert!(judged("2026-11-16T14:30:00Z").fixed);
        assert!(!judged("2026-11-01T00:00:00Z").fixed);
        assert!(!judged("2026-11-16T14:30:01Z").fixed);
    }

    #[test]
    fn the_manifest_counts_only_when_the_status_reports_agreement() {
        let manifest = samples::manifest();
        let check = check_of("2026-11-16T14:30:00Z", 12, true);
        let issue = refused("password_min_length = 4, >= 10 required");
        let status = samples::report_current_state();
        // Signed and enforced agree: the manifest judges the item.
        let rows = view_on(
            &EN,
            &issue,
            &Device::of(&status, Some(&check), Some(&manifest)),
        )
        .rows
        .expect("rows");
        assert!(rows.fixed);
        assert_eq!(rows.required, "Required: at least 10 characters needed");
        // The enforced manifest is unknown or another one: the item is not judged and the
        // requirement shows as the gateway printed it.
        let mut unknown = samples::report_current_state();
        unknown.manifest.as_mut().expect("evidence").enforced = None;
        let mut other = samples::report_current_state();
        other.manifest.as_mut().expect("evidence").enforced =
            Some(open_pact_core::ManifestHash::of(b"another"));
        let mut none = samples::report_current_state();
        none.manifest = None;
        for status in [&unknown, &other, &none] {
            let device = Device::of(status, Some(&check), Some(&manifest));
            assert!(device.manifest.is_none());
            let rows = view_on(&EN, &issue, &device).rows.expect("rows");
            assert!(!rows.fixed);
            assert_eq!(rows.required, "Required: >= 10");
            assert_eq!(fixed_count(&EN, status, None, &device), 0);
        }
        // A manifest the core cannot read is no manifest.
        assert_eq!(crate::rejection::held_manifest("not a manifest"), None);
    }

    #[test]
    fn a_missing_result_is_judged_by_the_manifest_too() {
        let manifest = samples::manifest();
        let check = check_of("2026-11-16T14:30:00Z", 12, true);
        let device = Device {
            last_claim: None,
            last_check: Some(&check),
            manifest: Some(&manifest),
            lock: None,
            held: None,
            fresh_length: None,
            read_now: None,
            job: None,
            system_route: false,
        };
        let rows = view_on(&EN, &missing("password_min_length"), &device)
            .rows
            .expect("rows");
        assert!(rows.fixed);
        assert_eq!(rows.required, "Required: at least 10 characters needed");
    }

    #[test]
    fn the_czech_secure_boot_sentence_says_what_the_check_is_about() {
        assert_eq!(
            crate::rejection::requirement_sentence(&CS, "secure_boot"),
            "Počítač při startu spouští jen důvěryhodný software"
        );
    }

    #[test]
    fn the_headline_counts_only_the_items_that_still_need_a_fix() {
        let status = samples::report_current_state();
        let check = samples::current_state_check();
        assert_eq!(status.issues.len(), 2);
        let manifest = samples::manifest();
        let fixed = fixed_count(
            &EN,
            &status,
            None,
            &Device::of(&status, Some(&check), Some(&manifest)),
        );
        assert_eq!(fixed, 1, "the password item is fixed");
        assert_eq!(headline_fixed(&status, &EN, fixed).heading, "Fix 1 thing");
        assert_eq!(headline_fixed(&status, &CS, fixed).heading, "Opravte 1 věc");
        assert_eq!(headline(&status, &EN).heading, "Fix 2 things");
        let mut waiting = samples::report_current_state();
        waiting
            .issues
            .retain(|issue| issue.message.contains("password_min_length"));
        let fixed = fixed_count(
            &EN,
            &waiting,
            None,
            &Device::of(&waiting, Some(&check), Some(&manifest)),
        );
        let head = headline_fixed(&waiting, &EN, fixed);
        assert_eq!(head.heading, "Fixes wait for the company check");
        assert!(
            !head.detail.contains("Fix the items below"),
            "{}",
            head.detail
        );
        assert_eq!(
            headline_fixed(&waiting, &CS, fixed).heading,
            "Opravy čekají na kontrolu firmy"
        );
    }

    #[test]
    fn the_detail_under_the_headline_speaks_of_the_unfixed_items_only() {
        let status = samples::report_current_state();
        let check = samples::current_state_check();
        let manifest = samples::manifest();
        let fixed = fixed_count(
            &EN,
            &status,
            None,
            &Device::of(&status, Some(&check), Some(&manifest)),
        );
        assert_eq!(fixed, 1);
        let one = headline_fixed(&status, &EN, fixed).detail;
        assert!(
            one.ends_with("Fix the items not marked Fixed, then press Check now."),
            "{one}"
        );
        let czech = headline_fixed(&status, &CS, fixed).detail;
        assert!(
            czech.ends_with(
                "Opravte položky bez označení Opraveno a pak stiskněte Zkontrolovat teď."
            ),
            "{czech}"
        );
        // Two open items and one fixed item: the fixed one is listed too, so the line says which to fix.
        let mut three = samples::report_current_state();
        three.issues.push(refused("firewall = off, on required"));
        let detail = headline_fixed(&three, &EN, 1).detail;
        assert!(
            detail.ends_with("Fix the items not marked Fixed, then press Check now."),
            "{detail}"
        );
        let two = headline(&status, &EN).detail;
        assert!(
            two.ends_with("Fix the items below, then press Check now."),
            "{two}"
        );
    }

    #[test]
    fn a_system_job_device_is_not_sent_to_check_now_after_the_fix_line() {
        let mut status = report(Verdict::ActionNeeded, 2);
        status.schedule.system_job = true;
        let detail = headline(&status, &EN).detail;
        assert!(detail.ends_with("Fix the items below."), "{detail}");
        assert!(!detail.contains("Check now"), "{detail}");
        let one = headline(&report_with_system(1), &EN).detail;
        assert!(one.ends_with("Fix the item below."), "{one}");
        let czech = headline(&status, &CS).detail;
        assert!(czech.ends_with("Opravte položky níže."), "{czech}");
        assert!(!czech.contains("Zkontrolovat teď"), "{czech}");
        let unfixed = headline_fixed(&status, &EN, 1).detail;
        assert!(
            unfixed.ends_with("Fix the items not marked Fixed."),
            "{unfixed}"
        );

        // Any other device keeps the hint.
        status.schedule.system_job = false;
        let detail = headline(&status, &EN).detail;
        assert!(
            detail.ends_with("Fix the items below, then press Check now."),
            "{detail}"
        );
    }

    #[test]
    fn a_system_job_device_with_every_item_fixed_is_not_sent_to_check_now() {
        let mut status = report_with_system(1);
        let detail = headline_fixed(&status, &EN, 1);
        assert_eq!(detail.heading, "Fixes wait for the company check");
        assert!(!detail.detail.contains("Check now"), "{}", detail.detail);
        let czech = headline_fixed(&status, &CS, 1).detail;
        assert!(!czech.contains("Zkontrolovat teď"), "{czech}");

        status.schedule.system_job = false;
        let other = headline_fixed(&status, &EN, 1).detail;
        assert!(other.contains("Check now"), "{other}");
    }

    fn report_with_system(count: usize) -> Report {
        let mut status = report(Verdict::ActionNeeded, count);
        status.schedule.system_job = true;
        status
    }

    #[test]
    fn a_fixed_item_drops_the_grace_that_ends_unless_fixed() {
        let status = samples::report_current_state();
        let check = check_of("2026-11-16T14:30:00Z", 12, true);
        let manifest = samples::manifest();
        let device = Device::of(&status, Some(&check), Some(&manifest));
        let warning = refused("password_min_length = 4, >= 10 required, access ends in 19h");
        let open = view_on(&EN, &warning, &Device::of(&status, None, Some(&manifest)));
        assert!(
            open.note
                .as_deref()
                .is_some_and(|note| note.starts_with("Would also block VPN on")),
            "{:?}",
            open.note
        );
        let view = view_on(&EN, &warning, &device);
        assert!(view.rows.expect("rows").fixed);
        assert_eq!(view.note, None);
    }

    #[test]
    fn a_missing_result_words_the_requirement_sentence_in_czech() {
        let check = check_of("2026-11-16T14:30:00Z", 12, true);
        let device = Device {
            last_claim: None,
            last_check: Some(&check),
            ..Device::default()
        };
        let issue = missing("password_min_length");
        let rows = view_on(&CS, &issue, &device).rows.expect("rows");
        assert_eq!(
            rows.required,
            "Firma vyžaduje: Nejkratší heslo, které počítač přijme"
        );
        let rows = view_on(&EN, &issue, &device).rows.expect("rows");
        assert_eq!(
            rows.required,
            "Required: The shortest password the device accepts"
        );
    }

    #[test]
    fn a_changed_rule_shows_its_name_and_the_old_and_new_requirement_in_words() {
        let state = |required: &str| {
            format!("{required} (grace 7d, reports value); check password_min_length")
        };
        assert_eq!(
            change_name(&EN, "password_min_length"),
            "Minimum password length"
        );
        assert_eq!(
            change_name(&CS, "password_min_length"),
            "Minimální délka hesla"
        );
        assert_eq!(change_name(&EN, "claim_max_age"), "Results valid for");
        assert_eq!(
            change_value(
                &EN,
                "password_min_length",
                &state("must be >= 12 on macos, windows, linux")
            ),
            "at least 12 characters needed, time to fix 7 days, reports value, check password_min_length"
        );
        assert_eq!(
            change_value(
                &CS,
                "password_min_length",
                &state("must be >= 12 on macos, windows, linux")
            ),
            "alespoň 12 znaků, lhůta na opravu 7 dní, hlásí value, kontrola password_min_length"
        );
        assert_eq!(
            change_value(
                &EN,
                "screen_lock",
                "must be le_5min on macos, windows; not required on linux (grace 3d, reports value); check screen_lock"
            ),
            "locks within 5 min on macOS, Windows; not required on Linux, time to fix 3 days, reports value, check screen_lock"
        );
        // A widened output and a new check version are changes that need consent: they show.
        let firewall = |output: &str, check: &str| {
            format!(
                "must be on on macos, windows, linux (grace 1d, reports {output}); check {check}"
            )
        };
        let before = change_value(
            &EN,
            "firewall",
            &firewall("on, off, unknown", "builtin:firewall@1"),
        );
        let widened = change_value(
            &EN,
            "firewall",
            &firewall("on, off, partial, unknown", "builtin:firewall@1"),
        );
        let lock = |check: &str| {
            format!(
                "must be on on macos, windows, linux (grace 1d, reports on, off, unknown); check {check}"
            )
        };
        let newer = change_value(&EN, "screen_lock", &lock("builtin:screen_lock@2"));
        let older = change_value(&EN, "screen_lock", &lock("builtin:screen_lock@1"));
        assert_ne!(before, widened);
        assert!(
            widened.contains("reports on, off, partial, unknown"),
            "{widened}"
        );
        assert_ne!(older, newer);
        assert!(older.ends_with("check version 1"), "{older}");
        assert!(newer.ends_with("check version 2"), "{newer}");
        let czech = change_value(&CS, "screen_lock", &lock("builtin:screen_lock@2"));
        assert!(czech.ends_with("verze kontroly 2"), "{czech}");
        // Only an exact value of the catalog reads in words, in both languages.
        let czech_widened = change_value(
            &CS,
            "firewall",
            &firewall("on, off, partial, unknown", "builtin:firewall@1"),
        );
        assert!(
            czech_widened.contains("hlásí zapnuto, vypnuto, částečné, neznámé"),
            "{czech_widened}"
        );
        // A rule that swaps "RFC 3339 UTC" for the words that the app uses for it is a change that
        // the translation would hide: each side then shows the manifest's own list.
        let time = |output: &str| {
            format!(
                "must be on on macos, windows, linux (grace 1d, reports {output}); check builtin:firewall@1"
            )
        };
        for (words, shown) in [(&EN, "UTC time"), (&CS, "čas v UTC")] {
            let (new, old) = change_values(
                words,
                "firewall",
                &time("RFC 3339 UTC, unknown"),
                &time(&format!("{shown}, unknown")),
            );
            assert_ne!(new, old);
            assert!(
                new.contains(shown) && old.contains("RFC 3339 UTC"),
                "{new} / {old}"
            );
            assert!(new.contains('"') && old.contains('"'), "{new} / {old}");
            // A change in another field at the same time does not hide it: the field that the
            // words hide shows both raw values, and the time to fix shows its change in words.
            let both = |grace: &str, output: &str| {
                format!(
                    "must be on on macos, windows, linux (grace {grace}, reports {output}); check builtin:firewall@1"
                )
            };
            let (new, old) = change_values(
                words,
                "firewall",
                &both("1d", "RFC 3339 UTC, unknown"),
                &both("2d", &format!("{shown}, unknown")),
            );
            assert_ne!(new, old);
            assert!(new.contains(&format!("\"{shown}, unknown\"")), "{new}");
            assert!(old.contains("\"RFC 3339 UTC, unknown\""), "{old}");
            assert!(new.contains("2 ") && old.contains("1 "), "{new} / {old}");
            assert!(
                !new.contains("\"2d\"") && !old.contains("\"1d\""),
                "{new} / {old}"
            );
            // A change that reads differently needs no quotes.
            let (new, old) = change_values(words, "firewall", &time("on"), &time("on, off"));
            assert!(
                !new.starts_with('"') && !old.starts_with('"'),
                "{new} / {old}"
            );
        }
        // A text value that looks like a range is a value, not a range: only the core's own shape of
        // a number output reads as one.
        let looks = |output: &str| {
            format!(
                "must be on on macos, windows, linux (grace 1d, reports {output}); check builtin:firewall@1"
            )
        };
        let appended = change_value(&EN, "firewall", &looks("on, off, unknown, integer 0..=1"));
        assert!(
            appended.contains("reports on, off, unknown, integer 0..=1"),
            "{appended}"
        );
        assert!(!appended.contains("whole number"), "{appended}");
        let czech_appended =
            change_value(&CS, "firewall", &looks("on, off, unknown, integer 0..=1"));
        assert!(czech_appended.contains("integer 0..=1"), "{czech_appended}");
        assert!(!czech_appended.contains("celé číslo"), "{czech_appended}");
        // The first value of a text list is a text too: no "unknown" follows it as the core writes.
        assert!(
            change_value(&EN, "firewall", &looks("integer 0..=1, on"))
                .contains("reports integer 0..=1, on")
        );
        assert!(
            change_value(&EN, "firewall", &looks("RFC 3339 UTC, on"))
                .contains("reports RFC 3339 UTC, on")
        );
        assert!(
            change_value(&EN, "os_patch_age_days", "must be <= 14 on macos (grace 1d, reports integer 0..=3650, unknown); check builtin:os_patch_age_days@1")
                .contains("reports whole number 0 to 3650, unknown"),
        );
        assert_eq!(change_value(&EN, "claim_max_age", "12h"), "12 h");
        // A schedule whose only change is the address of the VPN shows both addresses.
        let vpn = |address: &str| {
            format!(
                "only while vpn.example.test answers at {address}, every 55 minutes, and at once when a result gets worse or a failing control passes again"
            )
        };
        for words in [&EN, &CS] {
            let old = change_value(words, "schedule", &vpn("10.0.0.1:443"));
            let new = change_value(words, "schedule", &vpn("10.0.0.2:443"));
            assert_ne!(old, new);
            assert!(old.contains("10.0.0.1:443") && new.contains("10.0.0.2:443"));
        }
        assert_eq!(
            change_value(&EN, "disclosed_metadata", "manifest_hash, nonce"),
            "rule version, one-time code"
        );
    }

    #[test]
    fn a_schedule_note_is_true_for_every_reason_the_core_asks_for_consent() {
        // The place form that sends at once on connect where the flat form waited for its
        // interval: nothing is checked less often, the check and the send happen sooner.
        let flat: open_pact_core::Schedule = serde_json::from_value(serde_json::json!({
            "mode": "vpn", "vpn_probe": "10.0.0.1:443", "interval": "1h"
        }))
        .expect("a fictional schedule");
        let places: open_pact_core::Schedule = serde_json::from_value(serde_json::json!({
            "vpn": { "probe": "10.0.0.1:443", "interval": "1h" }
        }))
        .expect("a fictional schedule");
        assert!(open_pact_core::schedule_widened(Some(&flat), Some(&places)));
        for words in [&EN, &CS] {
            let policy = "every 55 minutes";
            let shown = crate::words::policy_text(words, policy);
            let on = widened_notes(words, true, Some(policy));
            let kept = widened_notes(words, true, None);
            // The first note holds for any reason: it names no place and no rate.
            assert_eq!(on[0], words.status.widened_note);
            assert!(!on[0].contains("VPN"));
            assert_eq!(on.len(), 3);
            assert_eq!(kept, [words.status.widened_note]);
            // The note of the turn-on does not need a wider schedule: a manifest that keeps its
            // schedule still turns sending on when it is off, and the screen shows the schedule.
            assert_eq!(
                widened_notes(words, false, Some(policy)),
                [words.status.widened_on_note.to_owned(), shown]
            );
            assert!(widened_notes(words, false, None).is_empty());
        }
        assert_eq!(
            EN.status.widened_note,
            "The new rules change when the app checks or sends results. When automatic checks are on, they follow the new rules once you agree."
        );
        assert_eq!(
            EN.status.widened_on_note,
            "Agreeing turns automatic checks on with the schedule shown."
        );
        assert!(CS.status.widened_on_note.contains("zapnou"));
        assert!(CS.status.widened_note.contains("po vašem souhlasu"));
    }

    /// The button that a failing length of the manifest gets on the computer that runs the test.
    fn mac_button(min: i32) -> Option<IssueAction> {
        cfg!(target_os = "macos").then_some(IssueAction::SetMinLength(min))
    }

    fn manifest_requiring(min: i32) -> Manifest {
        let controls = samples::manifest_control(
            "password_min_length",
            "{ integer = { min = 0, max = 2147483647 } }",
            &format!("{{ min = {min} }}"),
        );
        Manifest::parse(samples::manifest_text(&controls).as_bytes()).expect("a manifest")
    }

    fn status_signing(manifest: &Manifest, enforced: bool) -> Report {
        let mut status = samples::report_current_state();
        status.manifest = Some(open_pact_client::status::ManifestEvidence {
            signed: manifest.hash().clone(),
            enforced: enforced.then(|| manifest.hash().clone()),
            agreement: "same".into(),
            consent_deadline: None,
        });
        status
    }

    fn mac_button_length(min: i32) -> Option<i32> {
        cfg!(target_os = "macos").then_some(min)
    }

    fn reading<'a>(manifest: &'a Manifest, fresh: Option<i32>) -> Device<'a> {
        Device {
            manifest: Some(manifest),
            fresh_length: fresh,
            read_now: None,
            ..Device::default()
        }
    }

    #[test]
    fn a_fresh_reading_below_the_requirement_gets_the_button_on_a_mac() {
        let manifest = manifest_requiring(12);
        let id = "password_min_length";
        // Only a Mac gets the button; the other systems keep the hint of the library.
        assert_eq!(
            reading(&manifest, Some(4)).length_to_raise(id),
            mac_button_length(12)
        );
        // A policy with no length rule reads as 0.
        assert_eq!(
            reading(&manifest, Some(0)).length_to_raise(id),
            mac_button_length(12)
        );
        // A met requirement, another control, and a policy that the app cannot read or change
        // (unknown, `minChars`, a missing reading): no button.
        assert_eq!(reading(&manifest, Some(12)).length_to_raise(id), None);
        assert_eq!(reading(&manifest, Some(30)).length_to_raise(id), None);
        assert_eq!(reading(&manifest, None).length_to_raise(id), None);
        assert_eq!(
            reading(&manifest, Some(4)).length_to_raise("screen_lock"),
            None
        );
        // Without a held manifest nothing is judged.
        let no_manifest = Device {
            fresh_length: Some(4),
            read_now: None,
            ..Device::default()
        };
        assert_eq!(no_manifest.length_to_raise(id), None);
    }

    #[test]
    fn a_requirement_that_the_step_refuses_gets_no_button() {
        let device_for = |min: i32| {
            let manifest = manifest_requiring(min);
            reading(&manifest, Some(4)).length_to_raise("password_min_length")
        };
        assert_eq!(device_for(1000), mac_button_length(1000));
        assert_eq!(device_for(1001), None);
        assert_eq!(device_for(0), None);
    }

    #[test]
    fn a_manifest_with_another_hash_than_the_signed_one_is_no_judge() {
        let held = manifest_requiring(12);
        let signed = manifest_requiring(14);
        let status = status_signing(&signed, true);
        assert!(Device::of(&status, None, Some(&held)).manifest.is_none());
        assert!(Device::of(&status, None, Some(&signed)).manifest.is_some());
        // The gateway enforces another manifest than the signed one: the same.
        let status = status_signing(&held, false);
        assert!(Device::of(&status, None, Some(&held)).manifest.is_none());
        let status = status_signing(&held, true);
        let device = Device {
            fresh_length: Some(4),
            read_now: None,
            ..Device::of(&status, None, Some(&held))
        };
        assert_eq!(
            device.length_to_raise("password_min_length"),
            mac_button_length(12)
        );
    }

    #[test]
    fn other_systems_group_by_the_signed_local_manifest_without_a_gateway_answer() {
        let held = manifest_requiring(12);
        let other = manifest_requiring(14);
        // The gateway is unreachable: no enforced hash, so no manifest for judging.
        let status = status_signing(&held, false);
        let device = Device::of(&status, None, Some(&held));
        assert!(device.manifest.is_none());
        assert!(grouping_manifest(&status, &device).is_some());
        // A local manifest with another hash than the signed one groups nothing.
        let device = Device::of(&status, None, Some(&other));
        assert!(grouping_manifest(&status, &device).is_none());
    }

    #[test]
    fn a_missing_result_gets_the_button_only_with_a_fresh_reading() {
        let manifest = manifest_requiring(10);
        let issue = issue(
            "Gateway at 2026-11-16T11:00:00Z: password_min_length missing, required on macos",
            None,
        );
        let view = view_on(&EN, &issue, &reading(&manifest, Some(4)));
        assert_eq!(view.action, mac_button(10));
        // Not read, or in a shape that is not changed (`minChars`, unknown): no button.
        let view = view_on(&EN, &issue, &reading(&manifest, None));
        assert_eq!(view.action, None);
    }

    /// An issue with the fix text that the client library gives a Mac for a short length.
    fn mac_length_issue(message: &str) -> Issue {
        let mut issue = refused(message);
        issue.fix = Some(MAC_PASSWORD_HINT.into());
        issue
    }

    #[test]
    fn the_fix_text_names_the_button_only_when_the_button_is_shown() {
        let manifest = manifest_requiring(10);
        let issue = mac_length_issue("password_min_length = 4, >= 10 required");
        for (w, with, without) in [
            (&EN, "Press Set minimum length", "configuration profile"),
            (
                &CS,
                "Stiskněte Nastavit minimální délku",
                "konfiguračním profilu",
            ),
        ] {
            let button = view_on(w, &issue, &reading(&manifest, Some(4)));
            let shown = button.fix.expect("a fix");
            if cfg!(target_os = "macos") {
                assert!(button.action.is_some());
                assert!(shown.contains(with), "{shown}");
            }
            // The reading is missing: no button, and no word of one.
            let hidden = view_on(w, &issue, &reading(&manifest, None));
            let text = hidden.fix.expect("a fix");
            assert_eq!(hidden.action, None);
            assert!(text.contains(without), "{text}");
            assert!(!text.contains(with) && !text.contains("Press") && !text.contains("Stiskněte"));
            // The same with no manifest at all, and for an item without local rows.
            let none = view_on(w, &issue, &Device::default());
            assert_eq!(none.fix.as_deref(), Some(text.as_str()));
        }
    }

    #[test]
    fn a_missing_result_with_the_button_gets_the_text_of_the_button() {
        let manifest = manifest_requiring(10);
        // The gateway says the result is missing, and the status carries the generic text.
        let mut issue = refused("password_min_length missing, required on macos");
        issue.fix = Some("Fix the reported item. Tell IT if the cause is unclear.".into());
        for (w, with) in [
            (&EN, "Press Set minimum length"),
            (&CS, "Stiskněte Nastavit minimální délku"),
        ] {
            let shown = view_on(w, &issue, &reading(&manifest, Some(4)));
            if cfg!(target_os = "macos") {
                assert!(shown.action.is_some());
                assert!(
                    shown.fix.as_deref().unwrap().contains(with),
                    "{:?}",
                    shown.fix
                );
            }
            // No button: the text of the computer without a button, not the generic one.
            let hidden = view_on(w, &issue, &reading(&manifest, None));
            assert_eq!(hidden.action, None);
            let text = hidden.fix.as_deref().unwrap_or_default();
            assert!(!text.contains(with));
            assert_eq!(text, w.issue.password_hint_no_button);
            assert!(!text.contains("Fix the reported item"));
        }
    }

    #[test]
    fn the_requirement_of_the_button_is_the_integer_minimum_of_the_manifest() {
        let manifest = manifest_requiring(10);
        let device = reading(&manifest, None);
        assert_eq!(
            device.password_requirement("password_min_length"),
            cfg!(target_os = "macos").then_some(10)
        );
        assert_eq!(device.password_requirement("firewall"), None);
        assert_eq!(
            Device::default().password_requirement("password_min_length"),
            None
        );
    }

    #[test]
    fn the_english_words_of_the_mac_hint_name_the_button() {
        assert!(library_text(&EN, MAC_PASSWORD_HINT).contains("Press Set minimum length"));
        assert!(library_text(&CS, MAC_PASSWORD_HINT).contains("Nastavit minimální délku"));
        assert!(!MAC_PASSWORD_HINT.contains("Press") && !MAC_PASSWORD_HINT.contains("sudo"));
    }

    #[test]
    fn the_button_names_the_length_in_both_languages() {
        let action = IssueAction::SetMinLength(12);
        assert_eq!(action.label(&EN), "Set minimum length to 12…");
        assert_eq!(action.label(&CS), "Nastavit minimální délku na 12…");
    }

    /// The first item of a Windows sample, worded for a device that holds `check` and the rules of
    /// the pictures. The device is the one of the sample: its claim names Windows.
    fn why_view(words: &Words, report: &Report, check: Option<&ClaimReport>) -> IssueView {
        why_view_by(words, report, check, false)
    }

    /// `why_view` for an app whose Background task button does (`system_route`) or does not
    /// install the SYSTEM task.
    fn why_view_by(
        words: &Words,
        report: &Report,
        check: Option<&ClaimReport>,
        system_route: bool,
    ) -> IssueView {
        let manifest = samples::manifest_why();
        let device = Device {
            last_claim: report.last_claim.as_ref(),
            last_check: check,
            manifest: Some(&manifest),
            system_route,
            ..Device::default()
        };
        view_on(words, &report.issues[0], &device)
    }

    #[test]
    fn a_failing_value_says_why_and_what_to_set_from_the_causes_of_its_check() {
        let report = samples::report_why_windows();
        let check = samples::why_windows_check();
        let view = why_view(&EN, &report, Some(&check));
        assert_eq!(
            view.why,
            vec![
                "The screen saver is (None).",
                "On battery, turning off the screen or sleep does not lock this computer either."
            ]
        );
        assert_eq!(view.pane, Some(Pane::WindowsScreenSaver));
        // The saver card gives the machine limit as its command, and keeps its page.
        assert_eq!(view.commands.len(), 1);
        assert!(!view.needs_admin);
        let fix = view.fix.expect("steps");
        assert!(
            fix.contains("Screen saver") && fix.contains("Wait to 5 min or less"),
            "{fix}"
        );
        let czech = why_view(&CS, &report, Some(&check));
        assert_eq!(
            czech.why,
            vec![
                "Není vybraný žádný spořič obrazovky.",
                "Na baterii počítač nezamkne ani vypnutí obrazovky, ani režim spánku."
            ]
        );
        let fix = czech.fix.expect("steps");
        assert!(fix.contains("čekání na 5 min nebo méně"), "{fix}");
        assert!(!fix.contains("{}"), "{fix}");
    }

    #[test]
    fn a_policy_cause_gives_a_command_to_copy_and_no_page_to_open() {
        let report = samples::report_why_policy();
        let check = samples::why_policy_check();
        let view = why_view(&CS, &report, Some(&check));
        assert_eq!(
            view.why,
            vec!["Počítač se podle zásady zamyká po 20 min. Spořič obrazovky se nepočítá."]
        );
        assert_eq!(view.pane, None);
        assert!(!view.commands.is_empty());
        let command = open_pact_client::commands_text(&view.commands);
        assert!(command.starts_with("reg add \"HKLM\\"), "{command}");
        assert!(command.contains("/d 300 /f"), "{command}");
    }

    #[test]
    fn a_screen_off_lock_card_gives_its_numbers_and_the_machine_limit_in_both_languages() {
        let report = samples::report_why_lock();
        let check = samples::why_lock_check();
        let view = why_view(&EN, &report, Some(&check));
        assert_eq!(
            view.why,
            vec![
                "On battery, the screen turns off after 4 min and Windows asks for sign-in 4 min later: 8 min in total."
            ]
        );
        // The limit is the command, and the saver page stays for a person without the right.
        assert_eq!(
            view.commands,
            vec![open_pact_client::FixCommand::LockPolicy { secs: 300 }]
        );
        assert_eq!(view.pane, Some(Pane::WindowsScreenSaver));
        let fix = view.fix.expect("steps");
        assert!(fix.contains("must lock after 5 min or less"), "{fix}");
        assert!(fix.contains("every user of this computer"), "{fix}");
        assert!(fix.contains("Without administrator rights"), "{fix}");
        assert!(!fix.contains("{}"), "{fix}");
        let czech = why_view(&CS, &report, Some(&check));
        assert_eq!(
            czech.why,
            vec![
                "Na baterii se obrazovka vypne po 4 min a Windows chce přihlášení až po dalších 4 min: celkem 8 min."
            ]
        );
        let fix = czech.fix.expect("steps");
        assert!(
            fix.contains("Počítač se musí zamknout nejpozději po 5 min."),
            "{fix}"
        );
        assert!(
            fix.contains("Platí to pro všechny uživatele počítače."),
            "{fix}"
        );
        assert!(
            fix.contains("Bez práv správce použijte místo toho spořič obrazovky."),
            "{fix}"
        );
        assert!(!fix.contains("{}"), "{fix}");
    }

    #[test]
    fn a_limit_that_is_written_and_not_read_yet_asks_for_the_restart_and_offers_no_command() {
        let report = samples::report_why_restart();
        let check = samples::why_restart_check();
        let view = why_view(&EN, &report, Some(&check));
        assert_eq!(
            view.why[0],
            "The limit of 5 min applies after the next restart."
        );
        assert!(view.commands.is_empty() && view.pane.is_none());
        let fix = view.fix.expect("steps");
        assert!(fix.contains("Restart the computer"), "{fix}");
        let czech = why_view(&CS, &report, Some(&check));
        assert_eq!(
            czech.why[0],
            "Limit 5 min začne platit až po příštím restartu."
        );
        assert!(czech.commands.is_empty() && czech.pane.is_none());
        let fix = czech.fix.expect("steps");
        assert!(fix.contains("Restartujte počítač"), "{fix}");
        assert!(!fix.contains("{}"), "{fix}");
    }

    #[test]
    fn a_record_of_an_older_client_with_the_lock_time_only_gets_the_button_on_windows() {
        let report = samples::report_why_lock();
        let mut old = samples::why_lock_check();
        old.controls[0].value = ControlValue::Integer(20);
        old.controls[0].causes = vec![open_pact_client::Cause::LockAfter { secs: 1200 }];
        let view = why_view(&EN, &report, Some(&old));
        assert_eq!(
            view.commands,
            vec![open_pact_client::FixCommand::LockPolicy { secs: 300 }]
        );
        let fix = view.fix.expect("steps");
        assert!(fix.contains("must lock after 5 min or less"), "{fix}");
    }

    #[test]
    fn a_policy_on_the_saver_leaves_the_button_and_the_ask_it_line_and_no_saver_page() {
        let report = samples::report_why_lock();
        let mut forced = samples::why_lock_check();
        forced.controls[0].value = ControlValue::Integer(20);
        forced.controls[0].causes = vec![
            open_pact_client::Cause::SaverByPolicy,
            open_pact_client::Cause::SleepLock {
                secs: 1200,
                source: None,
            },
        ];
        let view = why_view(&EN, &report, Some(&forced));
        assert_eq!(view.pane, None);
        assert_eq!(
            view.commands,
            vec![open_pact_client::FixCommand::LockPolicy { secs: 300 }]
        );
        let fix = view.fix.expect("steps");
        assert!(fix.contains("ask IT"), "{fix}");
        assert!(!fix.contains("use the screen saver instead"), "{fix}");
        let czech = why_view(&CS, &report, Some(&forced));
        let fix = czech.fix.expect("steps");
        assert!(fix.contains("zeptejte IT"), "{fix}");
        assert!(!fix.contains("{}") && !fix.contains("ask IT"), "{fix}");
    }

    #[test]
    fn a_password_length_card_gives_its_number_the_command_and_what_the_rule_covers() {
        let report = samples::report_why_password();
        let check = samples::why_password_check();
        let view = why_view(&EN, &report, Some(&check));
        assert_eq!(
            view.why,
            vec![
                "Windows on this computer has no minimum password length, so a local account can have a short password or none."
            ]
        );
        assert_eq!(view.pane, None);
        assert_eq!(
            view.commands,
            vec![open_pact_client::FixCommand::PasswordLength { chars: 10 }]
        );
        let fix = view.fix.expect("steps");
        assert!(fix.contains("not your password"), "{fix}");
        assert!(fix.contains("Microsoft account"), "{fix}");
        assert!(!fix.contains("{}"), "{fix}");
        let czech = why_view(&CS, &report, Some(&check));
        assert_eq!(
            czech.why,
            vec![
                "Windows v tomto počítači nemají nastavenou minimální délku hesla, takže místní účet může mít krátké heslo nebo žádné."
            ]
        );
        let fix = czech.fix.expect("steps");
        assert!(fix.contains("ne vaše heslo"), "{fix}");
        assert!(fix.contains("účtu Microsoft"), "{fix}");
        assert!(
            fix.contains("Požádejte toho, kdo počítač spravuje."),
            "{fix}"
        );
        assert!(!fix.contains("{}"), "{fix}");
        // A length that is a number says it.
        let mut eight = samples::why_password_check();
        eight.controls[0].value = ControlValue::Integer(8);
        eight.controls[0].causes = vec![open_pact_client::Cause::PasswordMinimum { chars: 8 }];
        let view = why_view(&EN, &report, Some(&eight));
        assert_eq!(
            view.why,
            vec!["The minimum password length of local accounts on this computer is 8."]
        );
        let czech = why_view(&CS, &report, Some(&eight));
        assert_eq!(
            czech.why,
            vec!["Minimální délka hesla místních účtů v tomto počítači je 8."]
        );
    }

    #[test]
    fn a_value_that_needs_the_administrator_right_gets_the_pill_the_button_and_the_task_text() {
        let report = samples::report_why_admin();
        let check = samples::why_admin_check();
        let view = why_view_by(&EN, &report, Some(&check), true);
        assert!(view.needs_admin);
        assert_eq!(view.action, Some(IssueAction::InstallJob));
        assert_eq!(view.why.len(), 1);
        assert!(view.why[0].contains("administrator"), "{:?}", view.why);
        // The text of the Background task button stays the library text of the status.
        assert_eq!(
            view.fix.as_deref(),
            Some(library_text(&EN, open_pact_client::NEEDS_ADMIN_STEPS).as_str())
        );
        let czech = why_view_by(&CS, &report, Some(&check), true);
        assert_eq!(
            czech.why,
            vec![
                "Tuto hodnotu může přečíst jen kontrola spuštěná jako správce. Tato kontrola běžela bez těchto práv."
            ]
        );
    }

    #[test]
    fn a_value_that_needs_the_administrator_gets_no_button_where_the_app_cannot_install_the_task() {
        let report = samples::report_why_nobutton();
        let check = samples::why_admin_check();
        for words in [&EN, &CS] {
            let view = why_view_by(words, &report, Some(&check), false);
            assert!(view.needs_admin);
            // The pill and the cause stay; the button that would install a task that cannot read
            // the value does not, and no text names it.
            assert_eq!(view.action, None);
            assert_eq!(
                view.fix.as_deref(),
                Some(library_text(words, open_pact_client::NEEDS_ADMIN_ASK_IT_STEPS).as_str())
            );
        }
        let czech = why_view_by(&CS, &report, Some(&check), false);
        assert!(
            czech.fix.as_deref().is_some_and(|fix| fix.contains("IT")
                && !fix.contains("Stiskněte")
                && !fix.contains("{}")),
            "{:?}",
            czech.fix
        );
        // The task text of the status names the button, so it is no text for this card either.
        let mut status_text = samples::report_why_nobutton();
        status_text.issues[0].fix = Some(SYSTEM_TASK_HINT.into());
        let view = why_view_by(&EN, &status_text, Some(&check), false);
        assert_eq!(
            view.fix.as_deref(),
            Some(library_text(&EN, open_pact_client::NEEDS_ADMIN_ASK_IT_STEPS).as_str())
        );
    }

    #[test]
    fn a_log_that_keeps_too_few_days_names_both_logs_and_the_day_it_passes_from_the_measurement() {
        let report = samples::report_why_log();
        let check = samples::why_log_check();
        // The oldest record of the shorter log is from 2026-11-04T14:30Z: it is 30 days old at
        // 2026-12-04, whatever day the card opens.
        // The day of 30 days after the oldest record, in the zone of this computer, as the card reads it.
        let passes = OffsetDateTime::from_unix_timestamp(1793802600 + 30 * 86_400).unwrap();
        let local = passes.to_offset(UtcOffset::local_offset_at(passes).unwrap_or(UtcOffset::UTC));
        let day = format!(
            "{:04}-{:02}-{:02}",
            local.year(),
            u8::from(local.month()),
            local.day()
        );
        let day = day.as_str();
        let english = why_view(&EN, &report, Some(&check));
        assert_eq!(
            english.why,
            vec![
                "The Security log is limited to 64 MB and keeps 31 d of history. The System log is limited to 20 MB and keeps 12 d. The shorter one counts."
            ]
        );
        assert_eq!(english.pane, Some(Pane::EventViewer));
        // Only the System log is too small, so only it gets a command. It sets 256 MB, which the
        // card counts with the 64 MB of the Security log.
        assert_eq!(
            english.commands,
            vec![open_pact_client::FixCommand::LogSize {
                log: open_pact_client::EventLog::System,
                mib: 256
            }]
        );
        let fix = english.fix.expect("steps");
        assert!(fix.contains("do not hold 30 days"), "{fix}");
        assert!(fix.contains("up to 320 MB of disk"), "{fix}");
        assert!(
            fix.contains(&format!("can pass on {day} at the earliest.")),
            "{fix} {day}"
        );
        let czech = why_view(&CS, &report, Some(&check));
        assert_eq!(
            czech.why,
            vec![
                "Protokol Security má nejvýše 64 MB a uchovává historii 31 d. Protokol System má nejvýše 20 MB a uchovává 12 d. Počítá se kratší."
            ]
        );
        let fix = czech.fix.expect("steps");
        assert!(fix.contains("nevejde 30 dní historie"), "{fix}");
        assert!(fix.contains("až 320 MB disku"), "{fix}");
        assert!(fix.contains(&format!("projít nejdříve {day}.")), "{fix}");
        assert!(!fix.contains("{}"), "{fix}");
        // A check without the files has no command: the card keeps the steps for the owner's hand.
        let mut unread = samples::why_log_check();
        if let open_pact_client::Cause::LogDays { files, .. } = &mut unread.controls[0].causes[0] {
            *files = None;
        }
        let view = why_view(&EN, &report, Some(&unread));
        assert!(view.commands.is_empty());
        let fix = view.fix.expect("steps");
        assert!(fix.contains("Do not lower a size"), "{fix}");
        assert!(fix.contains(&format!("passes on {day}.")), "{fix} {day}");
    }

    #[test]
    fn logs_that_are_large_enough_say_the_day_and_offer_no_command() {
        let report = samples::report_why_log();
        let check = samples::why_log_wait_check();
        let passes = OffsetDateTime::from_unix_timestamp(1793802600 + 30 * 86_400).unwrap();
        let local = passes.to_offset(UtcOffset::local_offset_at(passes).unwrap_or(UtcOffset::UTC));
        let day = format!(
            "{:04}-{:02}-{:02}",
            local.year(),
            u8::from(local.month()),
            local.day()
        );
        let english = why_view(&EN, &report, Some(&check));
        assert!(english.commands.is_empty());
        assert_eq!(english.pane, None);
        let fix = english.fix.expect("steps");
        assert!(
            fix.starts_with("The logs are large enough for 30 days of history."),
            "{fix}"
        );
        assert!(
            fix.contains(&format!("can pass on {day} at the earliest.")),
            "{fix}"
        );
        let czech = why_view(&CS, &report, Some(&check));
        assert!(czech.commands.is_empty());
        let fix = czech.fix.expect("steps");
        assert!(
            fix.starts_with("Protokoly jsou dost velké na 30 dní historie."),
            "{fix}"
        );
        assert!(fix.contains(&format!("projít nejdříve {day}.")), "{fix}");
        assert!(!fix.contains("{}"), "{fix}");
    }

    #[test]
    fn the_windows_password_length_card_gives_the_command_up_to_14_and_the_setting_above_it_without_a_cause()
     {
        let report = samples::report_why_windows();
        let manifest = open_pact_core::Manifest::parse(
            samples::manifest_text(&samples::manifest_control(
                "password_min_length",
                "{ integer = { min = 0, max = 128 }, values = [\"none\"] }",
                "{ min = 12 }",
            ))
            .as_bytes(),
        )
        .expect("a fictional manifest");
        let device = Device {
            last_claim: report.last_claim.as_ref(),
            manifest: Some(&manifest),
            ..Device::default()
        };
        let fix = device
            .cause_fix("password_min_length", &ControlValue::Integer(8), &[])
            .expect("a fix");
        // Up to 14 characters the card gives the command that sets the manifest number.
        assert_eq!(
            fix.commands,
            vec![open_pact_client::FixCommand::PasswordLength { chars: 12 }]
        );
        assert!(fix.steps.contains("to 12."), "{}", fix.steps);
        assert!(fix.steps.contains("Microsoft account"), "{}", fix.steps);
        // A requirement of 15 or more names the setting of Windows, and no command.
        let long = open_pact_core::Manifest::parse(
            samples::manifest_text(&samples::manifest_control(
                "password_min_length",
                "{ integer = { min = 0, max = 128 }, values = [\"none\"] }",
                "{ min = 15 }",
            ))
            .as_bytes(),
        )
        .expect("a fictional manifest");
        let long_device = Device {
            last_claim: report.last_claim.as_ref(),
            manifest: Some(&long),
            ..Device::default()
        };
        let beyond = long_device
            .cause_fix("password_min_length", &ControlValue::Integer(8), &[])
            .expect("steps");
        assert!(beyond.commands.is_empty());
        assert!(beyond.steps.contains("at least 15"), "{}", beyond.steps);
        // A length that already meets the requirement gets no command: it would lower the minimum.
        let met = device
            .cause_fix("password_min_length", &ControlValue::Integer(14), &[])
            .expect("steps");
        assert!(met.commands.is_empty());
        // The manifest that the status does not confirm names no requirement and no command.
        let unconfirmed = Device {
            last_claim: report.last_claim.as_ref(),
            held: Some(&manifest),
            ..Device::default()
        };
        let none = unconfirmed
            .cause_fix("password_min_length", &ControlValue::Integer(8), &[])
            .expect("steps");
        assert!(none.commands.is_empty());
        assert!(!none.steps.contains("12"), "{}", none.steps);
        // Another control with no cause has no card of its own: the text of the gateway stays.
        assert_eq!(
            device.cause_fix("firewall", &ControlValue::from("off"), &[]),
            None
        );
    }

    #[test]
    fn the_causes_of_a_value_that_is_fixed_or_has_no_check_are_not_shown() {
        let report = samples::report_why_windows();
        // The claim log holds the value, and it holds no causes.
        let view = why_view(&EN, &report, None);
        assert!(view.why.is_empty() && view.pane.is_none() && view.commands.is_empty());
        // A check that meets the requirement is the fixed state: nothing is left to explain.
        let mut fixed = samples::why_windows_check();
        fixed.controls[0].value = ControlValue::Integer(5);
        fixed.controls[0].ok = Some(true);
        let view = why_view(&EN, &report, Some(&fixed));
        assert!(view.rows.as_ref().is_some_and(|rows| rows.fixed));
        assert!(view.why.is_empty() && view.pane.is_none() && view.fix.is_none());
    }

    #[test]
    fn the_value_its_time_and_its_causes_come_from_the_one_measurement_the_list_shows() {
        // The claim of 10:00 holds `none`. The SYSTEM job measured later.
        let report = samples::report_why_windows();
        let manifest = samples::manifest_why();
        let job_of = |value: ControlValue, cause: Option<Cause>| {
            let mut schedule = samples::report_good().schedule;
            schedule.system_job_last_check = Some("2026-11-16T11:00:00Z".into());
            schedule
                .system_job_results
                .insert("screen_lock".into(), value);
            if let Some(cause) = cause {
                schedule
                    .system_job_causes
                    .insert("screen_lock".into(), vec![cause]);
            }
            schedule
        };
        // A policy locks after 20 min: the value, its time and its cause are the job's.
        let policy = job_of(
            ControlValue::Integer(20),
            Some(Cause::LockPolicy { secs: 1200 }),
        );
        let device = Device {
            last_claim: report.last_claim.as_ref(),
            manifest: Some(&manifest),
            job: Some(&policy),
            ..Device::default()
        };
        let value = device.value("screen_lock").expect("a value");
        assert_eq!(value.value, ControlValue::Integer(20));
        assert_eq!(value.at, parse_rfc3339("2026-11-16T11:00:00Z").unwrap());
        assert_eq!(value.causes, vec![Cause::LockPolicy { secs: 1200 }]);
        let view = view_on(&EN, &report.issues[0], &device);
        assert_eq!(
            view.why,
            vec!["A policy locks this computer after 20 min. The screen saver does not count."]
        );
        // The job measured the same value as the claim: its cause belongs to that value.
        let off = job_of(ControlValue::from("none"), Some(Cause::SaverOff));
        let device = Device {
            last_claim: report.last_claim.as_ref(),
            manifest: Some(&manifest),
            job: Some(&off),
            ..Device::default()
        };
        let value = device.value("screen_lock").expect("a value");
        assert_eq!(value.causes, vec![Cause::SaverOff]);
        assert_eq!(value.at, parse_rfc3339("2026-11-16T11:00:00Z").unwrap());
        // A job that the screen does not list gives no cause to the value of the claim.
        let device = Device {
            job: None,
            ..device
        };
        assert!(device.value("screen_lock").unwrap().causes.is_empty());
        // A job without the control leaves the claim value as it was.
        let mut empty = job_of(ControlValue::from("none"), None);
        empty.system_job_results.clear();
        let device = Device {
            job: Some(&empty),
            ..device
        };
        let value = device.value("screen_lock").expect("the claim value");
        assert_eq!(value.value, ControlValue::from("none"));
        assert!(value.causes.is_empty());
    }
}
