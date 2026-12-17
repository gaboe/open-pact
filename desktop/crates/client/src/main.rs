#![cfg_attr(
    dylint_lib = "gmac_lints",
    allow(large_file, reason = "split pending; tracked by the 800-line cap")
)]
#![cfg_attr(windows, windows_subsystem = "windows")]

use gpui::{prelude::*, *};
use gpui_component::{
    Disableable, Sizable,
    button::{Button, ButtonVariants},
    checkbox::Checkbox,
    input::{Input, InputState},
    switch::Switch,
};
use gpui_kit_assets::IconName;
use open_pact_client::{
    AcceptPreview, ApprovedSetup, ClaimReport, JoinChoices, JoinPreview, JoinStep, Session,
    StepState, UninstallFailure, UninstallPlan, UninstallStep, WAITING_FOR_JOB, status::Report,
};
use open_pact_core::{DeviceStatus, Manifest, Schedule};
use runner::desktop::{CopyNote, Details, StripCopy, copy_text};
use runner::whats_new;
use std::rc::Rc;

mod whats_new_view;
use runner::{
    Runner,
    client::{self, RemovalNote},
    desktop::*,
    engine::{self, Engine, Opened, Progress, Reply, owns_progress},
    lang::{self, Lang},
    ownership::{self, OtherCopy},
    rejection::{held_manifest, requirement_label},
    status_text::*,
    text::*,
    theme::ThemeChoice,
    update::{self, Platform, UpdateState},
    words::{OpenStep, Words, library_text, policy_text},
};
use rust_gui_testing_gpui::ProbeExt;
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

#[cfg(all(test, target_os = "macos"))]
mod gui_check;
mod rules_view;
mod sent_view;
mod status_view;

/// The app name in the window title, the menus and the launch.
const APP_NAME: &str = "open-pact";

/// The narrowest and the shortest the window can be made. Every screen wraps its text inside it.
const MIN_WIDTH: f32 = 420.;
const MIN_HEIGHT: f32 = 420.;
/// Below this width a row puts its value under its label.
const NARROW_WIDTH: f32 = 480.;

#[derive(Clone)]
enum Screen {
    /// The first screen: the app reads what this computer has, and says which step it is on.
    Loading,
    /// The command line tool is not installed: the owner installs it first.
    Install,
    Invitation,
    /// The preview, and the invitation it was made from. "Sign and join" signs that invitation,
    /// never the text that the input holds by then.
    Review(Arc<JoinPreview>, String),
    /// A new join on Windows needs an elevated process; the app offers to restart as administrator.
    NeedsAdmin,
    Joining(Vec<JoinStep>),
    /// The saved enrolment cannot be read, so the app does not know whether the device joined.
    /// The error line says why; "Check again" reads it once more.
    Unreadable,
    Status(Arc<Report>),
    Changed(Arc<(AcceptPreview, bool)>),
    /// The company rules: the signed manifest, its controls, and each stored version checked against
    /// the log.
    Rules(Arc<open_pact_client::CompanyRules>),
    /// What this device sent to the company, newest first, read from its own log. Reads only.
    Sent(Arc<open_pact_client::SentData>),
    /// The list of what removing open-pact does: the client library's steps, and the notes of the
    /// app: how the owner removes the app and the command line tool copy by hand.
    Uninstall(Arc<(UninstallPlan, Vec<RemovalNote>)>),
    /// The removal stopped and the new list could not be made. Nothing here runs a removal: a new
    /// list has to come first.
    UninstallLost(String),
    /// open-pact is removed: what was done, what is still there, and what the owner still does.
    Removed(Removed),
    /// IT approved the device, but the list of what comes next was not approved as a whole: the
    /// steps that are left, for the owner to approve.
    Approve(ApprovedSetup),
}

/// What a removal did, by its real result.
#[derive(Clone, Default)]
struct Removed {
    /// The steps that finished.
    done: Vec<String>,
    /// What is still there after the run.
    left: Vec<String>,
    notes: Vec<RemovalNote>,
    /// The disk was read again after the run. Without it the result is not confirmed, and the
    /// screen does not say that open-pact is removed.
    verified: bool,
    /// A TPM key that this account cannot delete stays. Open-pact is not removed while it does.
    key_kept: bool,
    /// A step failed. The result screen keeps a button that makes a new list and tries again.
    failed: bool,
}

/// What became of a join link that the system gave the app.
enum LinkStep {
    Used,
    /// The app cannot take it yet; ask again shortly.
    Waiting,
    Refused,
}

/// How the last Check now ended. It stays until the next operation starts. The line under the
/// button is worded when drawn, in the language that is shown.
#[derive(Clone, Debug, PartialEq)]
enum CheckLine {
    /// The company accepted the result. The text is the time (RFC 3339) of the check.
    Accepted(String),
    /// The company did not accept it. The text is the time (RFC 3339) of the check.
    Rejected(String),
    /// The SYSTEM job of this device measures and sends. The text is the time (RFC 3339) of its
    /// last check, which the job wrote after this click asked it to run.
    SystemJobDone(String),
    /// The SYSTEM job did not record a newer check within the wait. The text is the time (RFC 3339)
    /// of its last check when the click asked it, or empty.
    SystemJobLate(String),
    /// The check did not finish.
    Failed(CheckFailure),
}

/// Why a check did not finish, as far as the app knows. The line says only what the app can say in
/// the shown language; the full error stays in the Details for IT.
#[derive(Clone, Copy, Debug, PartialEq)]
enum CheckFailure {
    /// Another task of the app holds the home of the client (the home lock timed out).
    HomeBusy,
    Unknown,
}

/// The start of the error that the home lock raises (`home_lock.rs` of the client library).
const HOME_LOCK_ERROR: &str = "Another open-pact command (";

fn check_failure(error: &str) -> CheckFailure {
    if error.starts_with(HOME_LOCK_ERROR) {
        CheckFailure::HomeBusy
    } else {
        CheckFailure::Unknown
    }
}

/// The line under the Check now button, and whether it is good news.
fn check_line_text(w: &Words, line: &CheckLine) -> (String, bool) {
    match line {
        CheckLine::Accepted(at) => ((w.status.check_accepted)(&clock_time(at)), true),
        CheckLine::Rejected(at) => ((w.status.check_rejected)(&clock_time(at)), false),
        CheckLine::SystemJobDone(at) => ((w.status.system_job_works)(&job_time(w, at)), true),
        CheckLine::SystemJobLate(_) => (w.status.system_job_late.to_owned(), false),
        CheckLine::Failed(CheckFailure::HomeBusy) => (w.status.check_failed_busy.to_owned(), false),
        CheckLine::Failed(CheckFailure::Unknown) => (w.status.check_failed.to_owned(), false),
    }
}

/// A time of the SYSTEM job in the shown language: the date and time, or the text as it is when it
/// cannot be read.
fn job_time(w: &Words, rfc3339: &str) -> String {
    open_pact_core::timestamp::parse_rfc3339(rfc3339)
        .and_then(|time| (w.time.short_date_time)(runner::zone::to_local(time)))
        .unwrap_or_else(|| rfc3339.to_owned())
}

fn route_of(system_measures: bool) -> CheckRoute {
    if system_measures {
        CheckRoute::SystemJob
    } else {
        CheckRoute::Claim
    }
}

/// Whether the SYSTEM job takes this operation instead of the window measuring. Both Check now and
/// the accept of new rules end in a check, and on a device whose job measures and sends, neither
/// may make a claim from the window.
fn job_handles(operation: &Operation, route: CheckRoute) -> bool {
    route == CheckRoute::SystemJob
        && matches!(
            operation,
            Operation::Check | Operation::Accept(_) | Operation::RunFix(_)
        )
}

/// How long Check now waits for the SYSTEM job to record a newer check.
const SYSTEM_CHECK_WAIT: Duration = Duration::from_secs(120);

/// Which way Check now goes: the app checks and sends a claim itself, or it asks the SYSTEM job,
/// which is then the one source that measures and sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CheckRoute {
    Claim,
    SystemJob,
}

/// The time (RFC 3339) of the check that just ended, from the reply of that check alone: a status
/// that is read afterwards may already show the claim of a later check. Without a readable time it
/// is the time now.
fn answered_at(check: &ClaimReport) -> String {
    match open_pact_core::timestamp::parse_rfc3339(&check.sent_at) {
        Some(_) => check.sent_at.clone(),
        None => open_pact_core::timestamp::rfc3339_secs(time::OffsetDateTime::now_utc()),
    }
}

/// The time of day of a time (RFC 3339) in the shown zone, or the text as it is when it cannot be
/// read.
fn clock_time(rfc3339: &str) -> String {
    open_pact_core::timestamp::parse_rfc3339(rfc3339)
        .map(|time| time_of_day(runner::zone::to_local(time)))
        .unwrap_or_else(|| rfc3339.to_owned())
}

/// The time of day of an instant that is already in the shown zone, such as `14:32`.
fn time_of_day(time: time::OffsetDateTime) -> String {
    format!("{:02}:{:02}", time.hour(), time.minute())
}

/// What the Check now button shows.
#[derive(Debug, PartialEq)]
struct CheckButton {
    label: &'static str,
    /// The loading mark. A loading button takes no click, and it keeps its focus.
    loading: bool,
}

fn check_button(w: &Words, running_check: bool) -> CheckButton {
    CheckButton {
        label: if running_check {
            w.status.checking
        } else {
            w.status.check_now
        },
        loading: running_check,
    }
}

/// A button that takes the focus when its click is accepted (the library keeps the focus where it
/// was on a mouse press; a click that the app refuses leaves it there) and when asked to. It reads the focus handle that the button keeps under its own
/// id, so the same handle that the keyboard reaches is the one that is focused.
#[derive(IntoElement)]
struct FocusingButton {
    id: ElementId,
    button: Button,
    focus_now: bool,
    focus_on_click: bool,
    on_click: ClickHandler,
}

/// Runs the click, and says whether the app accepted it.
type ClickHandler = Box<dyn Fn(&ClickEvent, &mut Window, &mut App) -> bool + 'static>;

impl RenderOnce for FocusingButton {
    fn render(self, window: &mut Window, cx: &mut App) -> impl IntoElement {
        // A component pushes its type name on the element id path while it renders. The button
        // renders one level below this component, so the lookup pushes the same name.
        let id = self.id;
        let handle = window.with_id(ElementId::from(std::any::type_name::<Button>()), |window| {
            window
                .use_keyed_state(id, cx, |_, cx| cx.focus_handle())
                .read(cx)
                .clone()
        });
        if self.focus_now {
            window.focus(&handle, cx);
        }
        let on_click = self.on_click;
        let focus_on_click = self.focus_on_click;
        self.button.on_click(move |event, window, cx| {
            if on_click(event, window, cx) && focus_on_click {
                window.focus(&handle, cx);
            }
        })
    }
}

/// True when `operation` installs, updates, removes or re-sets up the program files, or runs the task
/// step of the whole computer (`system_route`): the steps that an installer which still runs would
/// race for the same files. A read, a check and a setting are not among them.
fn changes_the_install(operation: &Operation, system_route: bool) -> bool {
    match operation {
        Operation::Install(_)
        | Operation::InstallForComputer
        | Operation::UpdateCli(_)
        | Operation::RemoveCopy(_)
        | Operation::Uninstall(_)
        | Operation::Restart(_) => true,
        Operation::Schedule(enable) => *enable && system_route,
        _ => false,
    }
}

enum Operation {
    Open,
    Install(bool),
    Preview(String),
    /// The invitation the owner reviewed (empty to resume), the manifest they read, and the
    /// approved steps that follow the enrolment (a resume of an older record, or the Approve
    /// screen).
    Join(
        String,
        Option<open_pact_core::ManifestHash>,
        Option<ApprovedSetup>,
        // The key store that the preview showed and the owner approved. The join makes its new key
        // there and probes nothing.
        Option<open_pact_client::KeyStore>,
        // The plan showed no new key, because the home held one: the join stops when it is gone.
        bool,
    ),
    /// Starts this app again through the UAC prompt, then quits this instance. The join link, when
    /// the join started from one, goes to the new process.
    Restart(Option<String>),
    Status,
    Check,
    /// Sets the minimum password length of this Mac through the administrator prompt, then checks.
    SetMinLength(i32),
    /// Runs the fix commands of one card as an administrator, then checks again. The values are
    /// the ones that the card shows the text of: no string reaches the run.
    RunFix(Vec<open_pact_client::FixCommand>),
    Changes,
    /// The company rules and their history. Reads only; writes no file.
    Rules,
    /// What this device sent and where, read from its log. Reads only; writes no file. The number
    /// is how many of the newest sends the page shows: the read asks for one more, to know whether
    /// an older send is left.
    SentData(usize),
    /// The manifest the owner read in the preview: only that one is signed.
    Accept(open_pact_core::ManifestHash),
    Schedule(bool),
    /// Installs the release MSI for the whole computer through the administrator prompt, then sets
    /// the computer-wide task up when the status wants it.
    InstallForComputer,
    UpdateCli(String),
    RemoveCopy(OtherCopy),
    UninstallPreview,
    Uninstall(Arc<(UninstallPlan, Vec<RemovalNote>)>),
}

/// How the password length step ended.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
enum SetResult {
    Cancelled,
    /// Nothing was written.
    Refused(Notice),
    /// The step is over; the note is set when the app could not confirm the new length. The number
    /// is the length that the read after the step showed, when it showed one.
    Done(Option<Notice>, Option<Reading>),
}

/// A length that a read showed, and when the read happened.
type Reading = (i32, time::OffsetDateTime);

/// Sets the minimum password length of this Mac: read and edit as the user, one administrator
/// prompt for the write, a read back as the user. Only a Mac has the step.
#[cfg(target_os = "macos")]
fn set_min_length(runner: &Runner, min: i32) -> Result<SetResult, String> {
    use open_pact_client::password_policy::{self as policy, Plan, Proof};
    use runner::password_policy::{Set, run_as_administrator};
    let (expected_sha256, plist) = match policy::plan_raise(min)? {
        // The policy already holds it: nothing to ask, the check shows it.
        Plan::Already(_) => return Ok(SetResult::Done(None, None)),
        Plan::Change {
            expected_sha256,
            plist,
            ..
        } => (expected_sha256, plist),
    };
    let script = policy::root_script(&expected_sha256, &plist)?;
    let unknown = match run_as_administrator(runner, &script)? {
        Set::Cancelled => return Ok(SetResult::Cancelled),
        Set::PolicyChanged => return Ok(SetResult::Refused(Notice::PolicyChanged)),
        Set::Busy => return Ok(SetResult::Refused(Notice::AnotherChange)),
        Set::Failed(reason) => {
            return Ok(SetResult::Refused(Notice::Text(format!(
                "The password rule was not changed: the administrator step stopped ({reason})."
            ))));
        }
        Set::Done => false,
        Set::Unknown => true,
    };
    // The policy is read again whatever the script said, and the check runs after this.
    let proof = policy::prove_min_length(min);
    let fresh = match &proof {
        Proof::Met(now) => Some(*now),
        Proof::Below(shown) => reading_of(shown),
        Proof::Unreadable => None,
    }
    // The time is the one of the read, not of what follows it.
    .map(|length| (length, time::OffsetDateTime::now_utc()));
    let note = if unknown {
        // The script did not say what happened: the notice stays whatever the read shows.
        Some(Notice::ResultUnknown)
    } else {
        match proof {
            Proof::Met(_) => None,
            Proof::Unreadable => Some(Notice::Unconfirmed),
            Proof::Below(shown) => Some(Notice::Text(format!(
                "The policy was written, but it reads as {shown}, not {min} or more."
            ))),
        }
    };
    Ok(SetResult::Done(note, fresh))
}

/// The length that a reading of the policy shows: a number, or 0 for a policy with no length rule.
/// None for a policy that the app does not read.
#[cfg(target_os = "macos")]
fn reading_of(shown: &str) -> Option<i32> {
    match shown {
        "none" => Some(0),
        other => other.parse().ok(),
    }
}

/// What the password step gives back when the check after it ran. The note about the policy and the
/// reading of the step stay visible beside the failure of the check.
fn after_recheck(
    rechecked: Result<(ClaimReport, Report), String>,
    note: Option<Notice>,
    reading: Option<Reading>,
) -> Result<Outcome, String> {
    match (rechecked, note, reading) {
        (Ok((check, status)), note, reading) => {
            Ok(Outcome::Rechecked(check, status, note, reading))
        }
        (Err(error), None, None) => Err(error),
        (Err(error), note, reading) => Ok(Outcome::RecheckFailed(note, error, reading)),
    }
}

/// What a run of the commands of a card means for the window. `Err` is the end of the operation,
/// with the notice to show: the system is as it was, so no check runs. `Ok` is the note that stays
/// beside the check, which runs at once.
fn fix_outcome(ran: runner::fix_run::Ran, restart: bool) -> Result<Option<Notice>, Notice> {
    use runner::fix_run::Ran;
    match ran {
        Ran::Cancelled => Err(Notice::NotChanged),
        Ran::NotStarted(why) => Err(Notice::Text(why)),
        // A machine policy takes its value at the next start of Windows, so the note says so.
        // The script kept every setting that was already there (a value as strict as the rule, or a
        // startup policy switch that exists): nothing was written, so no restart is due. The check
        // below shows the value as it is, and it decides whether that is enough.
        Ran::NothingWritten => Ok(Some(Notice::FixNotNeeded)),
        Ran::Done if restart => Ok(Some(Notice::FixRestart)),
        Ran::Done => Ok(None),
        // A step before the failing one may have changed the system: the check runs anyway.
        Ran::Failed(code) => Ok(Some(Notice::FixFailed(code))),
        // The script stopped before its write, because it could not read the value of its command.
        Ran::CouldNotRead => Ok(Some(Notice::FixCouldNotRead)),
        Ran::Unknown => Ok(Some(Notice::FixUnknown)),
    }
}

/// The note beside the check of a run that opened the next page: the owner sets the PIN there. A page
/// that could not open says why. `opened` is `None` when no page was due.
fn with_page_opened(note: Option<Notice>, opened: Option<Result<(), String>>) -> Option<Notice> {
    let next = match opened {
        None => return note,
        Some(Ok(())) => Notice::ContinueInBitLocker,
        Some(Err(error)) => Notice::Both(
            Box::new(Notice::ContinueInBitLocker),
            Box::new(Notice::Text(error)),
        ),
    };
    Some(match note {
        None => next,
        Some(note) => Notice::Both(Box::new(note), Box::new(next)),
    })
}

/// The line under the Check now button that the answer of an operation gives, or `None` for an
/// answer that holds no check (a fix command that never ran, a status read). The check after a fix
/// command comes inside `Noted`, or as `FixRecheckFailed` when it failed. The failed check after
/// the password step (`RecheckFailed`) leaves the line as it was. An error is a failed check
/// only for the operation that is a check; the error of a fix command is one that came before it
/// ran, and the notice shows it.
fn check_line_of(result: &Result<Outcome, String>, was_check: bool) -> Option<CheckLine> {
    match result {
        Ok(outcome) => outcome_check_line(outcome),
        Err(error) if was_check => Some(CheckLine::Failed(check_failure(error))),
        Err(_) => None,
    }
}

/// A failed check that the line under the button already says in the shown language: the notice
/// under the content does not repeat its error in English. The error stays in the Details.
fn shown_by_line_only(result: &Result<Outcome, String>, ended: Option<&CheckLine>) -> bool {
    matches!(ended, Some(CheckLine::Failed(_)))
        && matches!(result, Err(_) | Ok(Outcome::FixRecheckFailed(None, _)))
}

fn outcome_check_line(outcome: &Outcome) -> Option<CheckLine> {
    match outcome {
        Outcome::Check(check, _) => {
            let at = answered_at(check);
            Some(if check.accepted {
                CheckLine::Accepted(at)
            } else {
                CheckLine::Rejected(at)
            })
        }
        Outcome::SystemCheck(_, end) => Some(if end.finished {
            CheckLine::SystemJobDone(end.last_check.clone().unwrap_or_default())
        } else {
            CheckLine::SystemJobLate(end.last_check.clone().unwrap_or_default())
        }),
        Outcome::Noted(inner, _) => outcome_check_line(inner),
        Outcome::FixRecheckFailed(_, error) => Some(CheckLine::Failed(check_failure(error))),
        _ => None,
    }
}

/// What the command of a card gives back when the check after it ran. The note about the command
/// stays beside the check, and beside the failure of the check.
fn after_fix(rechecked: Result<Outcome, String>, note: Option<Notice>) -> Result<Outcome, String> {
    match (rechecked, note) {
        (Ok(checked), None) => Ok(checked),
        (Ok(checked), Some(note)) => Ok(Outcome::Noted(Box::new(checked), note)),
        // The command ran, so a failed check is a check that failed, not an error of the click.
        (Err(error), note) => Ok(Outcome::FixRecheckFailed(note, error)),
    }
}

#[cfg(not(target_os = "macos"))]
fn set_min_length(_runner: &Runner, _min: i32) -> Result<SetResult, String> {
    Err("The minimum password length is set only on a Mac.".into())
}

/// The minimum password length that this Mac enforces, read just now as the user, when the policy
/// can be changed to `min` (a dry run of the change). This runs a process: call it off the window
/// thread.
#[cfg(all(target_os = "macos", not(test), not(feature = "snapshot")))]
fn read_policy_length(min: i32) -> Option<i32> {
    open_pact_client::password_policy::editable_min_length(min)
}

/// What the reading finds where the app does not read a policy: no reading, and in a test the number
/// that the test sets. No test reads the policy of the Mac it runs on.
#[cfg(not(all(target_os = "macos", not(test), not(feature = "snapshot"))))]
static FAKE_POLICY_READING: Mutex<Option<i32>> = Mutex::new(None);

#[cfg(not(all(target_os = "macos", not(test), not(feature = "snapshot"))))]
fn read_policy_length(_min: i32) -> Option<i32> {
    *FAKE_POLICY_READING
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

enum Outcome {
    /// `None`: there is no installed command line tool yet.
    Opened(Option<Opened>),
    Installed(Opened),
    /// The preview, and the invitation it was made from.
    Preview(JoinPreview, String),
    Status(Report),
    /// A schedule change: the status, and the executable that the user job records now.
    Scheduled(Report, Option<PathBuf>),
    /// The release MSI is installed for the whole computer. The flag is true when Windows has to
    /// restart before it is in place.
    ComputerInstalled(Report, bool),
    /// The install for the whole computer stopped, or the status read after it failed. The status
    /// is there when it could be read again (the install button then reflects the installed MSI);
    /// the flag is true when Windows has to restart before the install is in place, whatever else
    /// went wrong; the text is the cause.
    ComputerInstallFailed(Option<Report>, bool, String),
    /// The installer for the whole computer still runs after the wait: no failure and no success.
    /// The status is there when it could be read. The window keeps the state of a running install
    /// (`UpdateState::StillRunning`), so no second attempt starts and the poll shows how it ended.
    ComputerInstallRunning(Option<Report>, update::Attempt),
    /// The status, the first claim, why the device key is a file when the join said so, and why the
    /// menu bar item did not come up.
    Joined(Report, Option<ClaimReport>, Option<String>, Option<String>),
    /// The join stopped before it sent anything: it needs an elevated process.
    NeedsElevation,
    /// The administrator copy of the app started.
    Restarted,
    /// The MSI program goes after this app quits: the elevated script waits for the app to exit.
    ProgramRemoving,
    Check(ClaimReport, Report),
    /// Check now on a device whose SYSTEM job measures and sends: the status, and how the wait for
    /// the job ended. No claim was made here.
    SystemCheck(Report, open_pact_client::SystemCheck),
    /// The owner closed the administrator prompt: nothing was changed.
    NotChanged,
    /// The password length step wrote nothing: the note says why.
    Refused(Notice),
    /// The password length changed. The check ran; the note says what the app could not confirm.
    /// The last number is the length that the read after the step showed.
    Rechecked(ClaimReport, Report, Option<Notice>, Option<Reading>),
    /// The password length step ended with a note, and the check that follows it failed: both are
    /// shown, so that the failure of the check does not hide the note. Without a note, the
    /// reading of the step is still kept.
    RecheckFailed(Option<Notice>, String, Option<Reading>),
    /// The command of a card ran, and the check after it failed. The note says what the app could
    /// not confirm about the command. Unlike `RecheckFailed`, this failure is the answer of a
    /// check that the click started, so it writes the line under the button.
    FixRecheckFailed(Option<Notice>, String),
    /// The command of a card ran and the check after it gave the outcome inside; the note says what
    /// the app could not confirm about the command. The window shows both.
    Noted(Box<Outcome>, Notice),
    /// The preview, and whether agreeing turns automatic sending on (false when unknown).
    Changes(AcceptPreview, bool),
    /// The company rules, read without a write.
    Rules(open_pact_client::CompanyRules),
    /// What the log of this device holds about its newest sends, and how many of them the page
    /// shows.
    SentData(open_pact_client::SentData, usize),
    /// The accept signed and moved the device, and the check ran at once. `warning`: automatic
    /// sending did not turn on (the failure and the command to retry). `check`: the claim of the
    /// check, or why the check failed; `None` where the SYSTEM job checks and this app does not.
    Accepted {
        status: Report,
        warning: Option<String>,
        check: Option<Result<ClaimReport, String>>,
    },
    /// The accept signed nothing: the company published another manifest than the one shown.
    /// The text says so; the preview is read again.
    AcceptRefused(String),
    Removed(String, Vec<OtherCopy>),
    /// The one read of the saved enrolment could not tell whether the device joined. It holds
    /// the reason, and the failure of a join that came before it.
    Unreadable(Unreadable),
    /// The join failed. The report is the saved state after the failure, and the text is why.
    /// The status, the cause, and the scripts for IT that the cause leaves out.
    /// The bool is true for a refusal that needs administrator rights, which never takes the
    /// update advice of an app that comes from the installer. The last field is why the device
    /// key is a file when the join said so before it failed.
    JoinFailed(Report, String, Vec<String>, bool, Option<String>),
    UninstallPreview(UninstallPlan, Vec<RemovalNote>),
    /// What the removal did, by its real result.
    Uninstalled(Removed),
    /// The removal stopped with this error. The list is made again from what is left, so that the
    /// next press does what the screen says.
    UninstallFailed(String, UninstallPlan, Vec<RemovalNote>),
    /// The removal stopped, and no new list could be made: the error, and nothing to run.
    UninstallLost(String),
    /// The join signed nothing: the company published another manifest after the owner read one.
    /// The text, and the invitation that the owner reviewed: the new review is made from it.
    ManifestChanged(String, String),
    /// The steps after the enrolment need the owner's approval first: the list to show, with the
    /// settings it was made from. A list that changed after it was shown comes back the same way.
    /// The reason of step 3 rides along, so that the card keeps why the key is a file.
    ApprovalNeeded(ApprovedSetup, Option<String>),
}

/// Does the list the owner approved: the client library's steps, which remove only what this
/// user's client owns and never elevate. Then it reads what is left, so that the result shows what
/// is done and what is still there. The notes say what the owner removes by hand: the app, and the
/// command line tool copy.
/// What the screen shows after a removal stopped: the list made again from what is left, so that
/// the next press does what the screen says. When no new list can be made, there is nothing to run.
fn after_failed_removal(
    error: String,
    left: Result<UninstallPlan, String>,
    notes: Vec<RemovalNote>,
) -> Outcome {
    match left {
        Ok(plan) => Outcome::UninstallFailed(error, plan, notes),
        Err(again) => Outcome::UninstallLost(format!("{error} {again}")),
    }
}

/// How the owner removes the app and the command line tool copy by hand, for the app that runs.
fn app_notes(runner: &Runner) -> Vec<RemovalNote> {
    std::env::current_exe()
        .map(|exe| client::app_removal_notes(runner, &exe))
        .unwrap_or_default()
}

/// The lines that the client library wrote, as notes. They stay in English.
fn library_notes(lines: Vec<String>) -> impl Iterator<Item = RemovalNote> {
    lines.into_iter().map(RemovalNote::Library)
}

/// What the removal screen says first. Only a confirmed read with nothing left and no kept TPM key
/// says that open-pact is removed.
fn removed_title(removed: &Removed, w: &Words) -> &'static str {
    if !removed.verified {
        w.remove.unconfirmed
    } else if removed.left.is_empty() && !removed.key_kept {
        w.remove.removed
    } else {
        w.remove.partly_removed
    }
}

/// The client program that the uninstall really ran: the installed copy when it is there, else the
/// bundled one, which the app runs from its own folder.
fn uninstall_program(installed: &Path, bundled: &Path) -> PathBuf {
    if installed.is_file() {
        installed.to_path_buf()
    } else {
        bundled.to_path_buf()
    }
}

/// How the owner types the client program: its full path, in single quotes when it holds a
/// character that a shell reads, and with `&` in front on Windows, where PowerShell runs a quoted
/// path only that way. Single quotes keep `$` and `&` as they are.
fn client_command_text(cli: &Path) -> String {
    let path = cli.display().to_string();
    let plain = |c: char| c.is_alphanumeric() || "/\\:._-~+@%".contains(c);
    if path.chars().all(plain) {
        path
    } else if cfg!(windows) {
        format!("& '{}'", path.replace('\'', "''"))
    } else {
        format!("'{}'", path.replace('\'', "'\\''"))
    }
}

/// Whether the approved list names a SYSTEM job of this install. Only then does the removal ask for
/// administrator rights.
fn elevated_removal_needed(plan: &UninstallPlan) -> bool {
    plan.system_job.is_some()
}

/// The install type of the running app, as the app decides it at start. The copy of the command
/// line client in LOCALAPPDATA never decides it: an MSI install has its client in Program Files.
fn running_install() -> update::WindowsInstall {
    let exe = std::env::current_exe().unwrap_or_default();
    update::windows_install_here(&exe.to_string_lossy())
}

/// How an uninstall reaches the parts that need administrator rights. An MSI install removes its
/// program and its SYSTEM job in one elevated script. Any other install removes only the SYSTEM job,
/// through the prompt of that job.
#[derive(Debug, PartialEq, Eq)]
enum UninstallRoute {
    /// The per-user steps only: no administrator step.
    PerUser,
    /// The SYSTEM job first, through its own prompt.
    SystemJob,
    /// The MSI install: the per-user steps, then one elevated script for the rest.
    MsiScript,
}

fn uninstall_route(install: update::WindowsInstall, plan: &UninstallPlan) -> UninstallRoute {
    if install == update::WindowsInstall::Msi {
        UninstallRoute::MsiScript
    } else if elevated_removal_needed(plan) {
        UninstallRoute::SystemJob
    } else {
        UninstallRoute::PerUser
    }
}

/// The removal of an MSI install. The per-user steps run first, without administrator rights, and a
/// failed step keeps the program. Otherwise one elevated script removes the SYSTEM job and the
/// program, and the app quits once the script has started.
async fn remove_through_msi(
    runner: &Runner,
    session: &Session,
    plan: &UninstallPlan,
    notes: &[RemovalNote],
    program: &Path,
    program_left: &str,
) -> Result<Outcome, String> {
    let outcome = remove_everything(session, plan, notes, program, None).await?;
    let Outcome::Uninstalled(removed) = outcome else {
        return Ok(outcome);
    };
    if removed.failed {
        return Ok(Outcome::Uninstalled(removed));
    }
    let started = match ownership::msi_product_code() {
        Some(code) => {
            let (run, home) = (runner.clone(), session.home().to_path_buf());
            let system = plan.system_job.is_some();
            engine::blocking(move || engine::remove_msi_program(&run, &home, system, &code)).await
        }
        None => Err(
            "The Windows Installer product of open-pact is not in the registry. Remove open-pact in Windows Settings, or ask IT.".to_owned(),
        ),
    };
    Ok(match started {
        Ok(()) => Outcome::ProgramRemoving,
        Err(error) => Outcome::Uninstalled(program_not_removed(removed, error, program_left)),
    })
}

/// The MSI removal that did not start: the program stays, so the list names it, and the error names
/// the exact commands for IT.
fn program_not_removed(mut removed: Removed, error: String, program_left: &str) -> Removed {
    removed.failed = true;
    removed.left.push(program_left.to_owned());
    removed.notes.extend(library_notes(vec![error]));
    removed
}

/// The failed step of the elevated removal, when it did not finish. The error holds the exact
/// command for IT, and the step is listed with the other failed steps.
fn system_job_failure(result: Result<(), String>) -> Option<UninstallFailure> {
    let error = result.err()?;
    Some(UninstallFailure {
        left: UninstallStep::StopJob {
            job: "SYSTEM job".into(),
            location: "SYSTEM job in Windows Task Scheduler".into(),
            identity: None,
        },
        error,
        key_of_another_home: false,
    })
}

/// The text of a run that the library refused before any step ran. The failed SYSTEM job step is
/// not in that run, so its reason and its command for IT join the text here.
fn refused_removal_text(error: String, system: Option<UninstallFailure>) -> String {
    match system {
        None => error,
        Some(failure) => format!("{error}\n{}: {}", failure.left, failure.error),
    }
}

async fn remove_everything(
    session: &Session,
    plan: &UninstallPlan,
    app_notes: &[RemovalNote],
    program: &Path,
    system: Option<UninstallFailure>,
) -> Result<Outcome, String> {
    let mut finished = match session.uninstall(plan).await {
        Ok(finished) => finished,
        Err(error) => return Err(refused_removal_text(format!("{error:#}"), system)),
    };
    // The SYSTEM job ran before this run. Its failure is listed with the other failed steps.
    finished.failed.extend(system);
    // `finished` holds what the run really removed. What is left, and what stays, come from a new
    // read of the disk, never from the list before the run.
    let mut removed = Removed {
        done: finished.done.iter().map(ToString::to_string).collect(),
        ..Removed::default()
    };
    removed.failed = !finished.failed.is_empty();
    removed
        .notes
        .extend(finished.kept.iter().cloned().map(RemovalNote::Kept));
    // The owner may have no terminal command: the next steps name the program the app runs.
    let client = client_command_text(program);
    // A step that failed does not stop the run. The screen says why, and what to do next, in the
    // words of the client library, below the title that says that open-pact is only partly removed.
    removed.notes.extend(library_notes(
        finished
            .failed
            .iter()
            .flat_map(|failure| {
                let mut lines = vec![format!("{}: {}", failure.left, failure.error)];
                lines.extend(failure.next_step(&client));
                lines
            })
            .collect(),
    ));
    match session.uninstall_plan() {
        Ok(left) => {
            removed.verified = true;
            removed.left = left.steps.iter().map(ToString::to_string).collect();
            // The SYSTEM job is a note of the list, not a step: a new read that still finds it keeps
            // the result from saying that open-pact is removed.
            removed.left.extend(left.system_job.clone());
            // A TPM key that this account cannot delete stays: the screen never says that
            // open-pact is removed while it is there.
            removed.key_kept = left.key_note.is_some();
            // The gateway note is the one of the list before the run: the run deleted the
            // enrolment, and a device that another process enrolled meanwhile is not the one that
            // was removed.
            removed
                .notes
                .extend(library_notes(left.notes_for(plan.gateway_note())));
        }
        Err(error) => {
            removed
                .notes
                .push(RemovalNote::ReadAgainFailed(format!("{error:#}")));
            removed.notes.extend(library_notes(plan.notes()));
        }
    }
    removed.notes.extend(app_notes.iter().cloned());
    Ok(Outcome::Uninstalled(removed))
}

impl Outcome {
    /// The result column of the operation log, in the words of the language.
    /// The error of an outcome that the log shows as a failure of its operation, though the
    /// operation gave a value back: the password step was written and the check after it failed.
    fn failure(&self) -> Option<String> {
        match self {
            Self::RecheckFailed(_, error, _) | Self::FixRecheckFailed(_, error) => {
                Some(error.clone())
            }
            Self::Noted(inner, _) => inner.failure(),
            Self::ComputerInstallFailed(_, _, error) => Some(error.clone()),
            _ => None,
        }
    }

    fn summary(&self, w: &Words) -> String {
        let e = &w.engine;
        let first = |text: &str| text.lines().next().unwrap_or_default().to_owned();
        match self {
            Self::Opened(None) => e.not_installed.into(),
            Self::Opened(Some(found)) | Self::Installed(found) => (e.opened)(
                &verdict_text(w, found.status.verdict),
                ownership::other_count(&found.others),
            ),
            Self::Preview(preview, _) => {
                (e.preview)(&preview.company.name, preview.company.matches_invitation)
            }
            Self::Status(status)
            | Self::Scheduled(status, _)
            | Self::ComputerInstalled(status, _) => verdict_text(w, status.verdict),
            // The registration shows its own result: the verdict is the one of the rules.
            Self::Joined(status, ..) => (e.joined)(status.approval.state),
            Self::NeedsElevation => e.needs_admin.into(),
            Self::Restarted => e.restarted.into(),
            Self::ProgramRemoving => e.removing_program.into(),
            Self::Check(check, _) if check.accepted => e.accepted.into(),
            Self::Check(check, _) => (e.denied)(&check.reasons.join("; ")),
            Self::SystemCheck(_, end) if end.finished => (w.status.system_job_works)(
                &end.last_check
                    .as_deref()
                    .map_or_else(String::new, |at| job_time(w, at)),
            ),
            Self::SystemCheck(..) => w.status.system_job_late.into(),
            Self::NotChanged => w.issue.not_changed.into(),
            Self::Refused(notice) => notice.text(w),
            Self::Rechecked(check, _, _, _) if check.accepted => e.accepted.into(),
            Self::Noted(inner, _) => inner.summary(w),
            Self::RecheckFailed(Some(note), _, _) | Self::FixRecheckFailed(Some(note), _) => {
                note.text(w)
            }
            Self::RecheckFailed(None, error, _) | Self::FixRecheckFailed(None, error) => {
                error.clone()
            }
            Self::Rechecked(check, _, _, _) => (e.denied)(&check.reasons.join("; ")),
            Self::Changes(changes, _) => (e.changes)(changes.changes.len()),
            Self::Rules(_) => w.status.company_rules.into(),
            Self::SentData(..) => w.sent.title.into(),
            Self::Accepted { status, check, .. } => match check {
                None | Some(Ok(_)) => verdict_text(w, status.verdict),
                Some(Err(error)) => format!(
                    "{}; {}",
                    verdict_text(w, status.verdict),
                    (e.check_failed)(error)
                ),
            },
            Self::AcceptRefused(_) => e.manifest_changed.into(),
            Self::Removed(output, _) => library_text(w, &first(output)),
            Self::UninstallPreview(plan, notes) => (e.steps_notes)(plan.steps.len(), notes.len()),
            Self::Uninstalled(removed) => {
                (e.steps_done_left)(removed.done.len(), removed.left.len())
            }
            Self::UninstallFailed(error, ..) | Self::UninstallLost(error) => {
                (e.failed)(&library_text(w, &first(error)))
            }
            Self::ManifestChanged(..) => e.manifest_changed.into(),
            Self::ApprovalNeeded(approved, _) => (e.waits_for_approval)(approved.steps.len()),
            Self::Unreadable(unreadable) => {
                (e.unknown)(unreadable.text(w).lines().last().unwrap_or_default())
            }
            Self::JoinFailed(_, why, ..) | Self::ComputerInstallFailed(_, _, why) => {
                (e.failed)(&library_text(w, &first(why)))
            }
            Self::ComputerInstallRunning(..) => (w.update.still_running)(update::CURRENT),
        }
    }
}

/// Why the app cannot tell whether this device joined. The words are picked when the text is
/// shown, so a language switch changes it too.
#[derive(Clone, Debug, PartialEq)]
enum Reason {
    /// The error of the library, in English.
    Failed(String),
    /// The enrolment changed in every try of the read.
    Changed,
}

impl Reason {
    fn text(&self, w: &Words) -> String {
        match self {
            Reason::Failed(why) => library_text(w, why),
            Reason::Changed => w.link.changed_while_read.to_owned(),
        }
    }
}

/// The line about the saved state. A read gives its reason, in the words of the shown language.
/// A status read that failed after a failed join keeps the English text of its error.
#[derive(Clone, Debug, PartialEq)]
enum ReadState {
    Read(Reason),
    Status(String),
}

/// The state of this device is unknown, so the app cannot tell whether it joined.
#[derive(Clone, Debug, PartialEq)]
struct Unreadable {
    /// The error of a join that failed before the read. It is English text of the library.
    join_failure: Option<String>,
    state: Option<ReadState>,
    /// Why the device key is a file, when the join got to step 3 before it failed.
    key_reason: Option<String>,
}

impl Unreadable {
    fn read(reason: Reason) -> Self {
        Self {
            join_failure: None,
            state: Some(ReadState::Read(reason)),
            key_reason: None,
        }
    }

    /// The text of the error line, in the language of `w`.
    fn text(&self, w: &Words) -> String {
        let state = self.state.as_ref().map(|state| match state {
            ReadState::Read(reason) => (w.link.unreadable)(&reason.text(w)),
            ReadState::Status(error) => library_text(w, error),
        });
        self.join_failure
            .iter()
            .map(|failure| library_text(w, failure))
            .chain(state)
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// A join link that the app refuses, or does not use.
#[derive(Clone, Debug, PartialEq)]
enum LinkNotice {
    Refused(runner::link::LinkError),
    AlreadyJoined,
    NotUsed(Reason),
}

impl LinkNotice {
    fn text(&self, w: &Words) -> String {
        match self {
            LinkNotice::Refused(error) => error.text(&w.link),
            LinkNotice::AlreadyJoined => w.link.already_joined.to_owned(),
            LinkNotice::NotUsed(reason) => (w.link.link_unused_unreadable)(&reason.text(w)),
        }
    }
}

/// A text of the error line. The kind and its data are kept, and the words are picked when the
/// line is shown, so that a language switch changes a line that is already on screen.
#[derive(Clone, Debug, PartialEq)]
enum Notice {
    /// A text that needs no words: an error of the runtime, or a line that the library wrote.
    Text(String),
    /// The accept signed, but automatic sending did not turn on: the library's note.
    SendingNotOn(String),
    Link(LinkNotice),
    Unreadable(Unreadable),
    /// A button was pressed while a step still runs.
    Busy,
    /// The administrator prompt was closed, so the password length is as it was.
    NotChanged,
    /// The password rule changed while the owner confirmed, so nothing was written.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    PolicyChanged,
    /// Another change of the password length holds the lock.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    AnotherChange,
    /// The password length was written, but the app could not read it back.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    Unconfirmed,
    /// The administrator step gave no answer that the app can read, so it cannot tell whether the
    /// rule changed.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    ResultUnknown,
    /// The command of a card ended with this exit code. The check runs after it.
    FixFailed(i32),
    /// The command of a card made Windows offer a startup PIN. The owner sets the PIN in BitLocker
    /// Drive Encryption, which the app opens when it can. The check runs after it.
    ContinueInBitLocker,
    /// The command of a card gave no end that the app can read. The check runs after it.
    FixUnknown,
    /// The command of a card set a machine policy that Windows reads after a restart.
    FixRestart,
    /// The limit of the card was already met when the app read it again, so nothing ran.
    FixNotNeeded,
    /// The script could not read the current value of its command, so it wrote nothing. The check
    /// runs after it.
    FixCouldNotRead,
    /// Two notices at once: the first, then the second.
    Both(Box<Notice>, Box<Notice>),
    /// The SYSTEM job cannot be installed yet: the app waits for the administrator step.
    SystemWait,
    /// The command line tool inside the package app is missing. The path is the one that the app
    /// looked at.
    PackageToolMissing(String),
}

impl Notice {
    /// A note that is no failure: the banner shows it in the warning colour, also beside another
    /// notice that follows it.
    fn is_note(&self) -> bool {
        match self {
            Notice::FixRestart | Notice::FixNotNeeded | Notice::ContinueInBitLocker => true,
            Notice::Both(first, _) => first.is_note(),
            _ => false,
        }
    }

    fn text(&self, w: &Words) -> String {
        match self {
            Notice::Busy => w.chrome.busy.to_owned(),
            Notice::NotChanged => w.issue.not_changed.to_owned(),
            Notice::PolicyChanged => w.issue.policy_changed.to_owned(),
            Notice::AnotherChange => w.issue.another_change.to_owned(),
            Notice::Unconfirmed => w.issue.unconfirmed.to_owned(),
            Notice::ResultUnknown => w.issue.result_unknown.to_owned(),
            Notice::FixFailed(code) => (w.issue.run_failed)(*code),
            Notice::FixUnknown => w.issue.run_unknown.to_owned(),
            Notice::FixRestart => w.issue.run_restart.to_owned(),
            Notice::ContinueInBitLocker => w.issue.continue_in_bitlocker.to_owned(),
            Notice::FixNotNeeded => w.issue.run_not_needed.to_owned(),
            Notice::FixCouldNotRead => w.issue.run_could_not_read.to_owned(),
            Notice::Both(first, second) => format!("{} {}", first.text(w), second.text(w)),
            Notice::SystemWait => w.screen.system_wait.to_owned(),
            Notice::PackageToolMissing(path) => (w.screen.package_tool_missing)(path),
            Notice::Text(text) => library_text(w, text),
            Notice::SendingNotOn(note) => {
                format!("{} {}", w.status.sending_not_on, library_text(w, note))
            }
            Notice::Link(link) => link.text(w),
            Notice::Unreadable(unreadable) => unreadable.text(w),
        }
    }
}

/// What the window does when the open finds no command line tool to run.
#[derive(Debug, PartialEq, Eq)]
enum MissingTool {
    /// Ask the owner to install the bundled copy.
    Install,
    /// The package app has no tool inside it. Installing a second copy would not repair the app.
    PackageBroken,
}

fn screen_without_tool(package: bool) -> MissingTool {
    if package {
        MissingTool::PackageBroken
    } else {
        MissingTool::Install
    }
}

/// How often the status screen reads the status again without a click.
const STATUS_PERIOD: Duration = Duration::from_secs(15 * 60);

struct AppView {
    engine: Engine,
    runner: Runner,
    bundled: PathBuf,
    /// The command line tool this app installed. The OS job runs it, and the library gets it as
    /// the job executable.
    installed: PathBuf,
    screen: Screen,
    invitation: Entity<InputState>,
    /// The invitation of the last join link that filled the input. A restart as administrator
    /// hands the link on, while the input still holds this text.
    link: Option<String>,
    /// Whether the invitation field is open. The field is also open while it holds text, for example after a link.
    invitation_open: bool,
    /// The disclosure opened the invitation field: the keyboard goes to it at the next draw.
    invitation_focus: bool,
    also_terminal: bool,
    busy: bool,
    /// The number of the operation in flight, or the last one. Each operation's progress loop
    /// belongs to its own number, because `busy` alone is false and true again within one update
    /// when a finished operation starts its successor.
    operation: u64,
    error: Option<Notice>,
    terminal: bool,
    /// What the Copy button of the Terminal strip says after a click.
    copy_note: CopyNote,
    /// The note of the Copy command button of an item card, and the card whose button it is.
    command_note: CopyNote,
    command_copied: Option<usize>,
    all_controls: bool,
    /// Whether the rules that only other systems ask for are open in the all-results list.
    other_systems_open: bool,
    last_check: Option<ClaimReport>,
    /// A check runs now: Operation::Check, or the check after a fix command from the moment the
    /// command has ended. Only its button shows the loading state.
    running_check: bool,
    /// How the last check ended, for the line under the button.
    check_line: Option<CheckLine>,
    /// The status Check now button takes the focus at its next draw: a check just ended.
    refocus_check: bool,
    /// The card of a command that needs the recovery key asks whether the key is saved, in place
    /// of its run button. A new check or run, and the answer "Not yet", close the question.
    recovery_asked: bool,
    /// The "Not yet" button takes the focus at its next draw: the question just opened.
    focus_question: bool,
    /// The run button of that card takes the focus at its next draw: the question was declined.
    refocus_run: bool,
    /// The scroll state of the page, and the place of the status Check now button and its line
    /// in it. When a check ends the page scrolls there, so the result is in view.
    page_scroll: ScrollHandle,
    check_anchor: ScrollAnchor,
    /// The minimum password length that this Mac enforces, read by the app itself (0 for no length
    /// rule). It is read again after every step that shows a status, and the button of the password
    /// length needs it.
    policy_length: Option<i32>,
    /// The app's latest own reading of that length and when it was made. The status row shows it
    /// when it is newer than the last check result.
    policy_read_now: Option<(i32, time::OffsetDateTime)>,
    /// The key file of the device key, when the key is a file on Windows. The status screen names
    /// it for as long as it is the key.
    key_file: Option<PathBuf>,
    /// Why the key is a file, as the join said (`key_file_reason` of step 3), when this app ran it.
    key_reason: Option<String>,
    /// The number of the latest reading that was started. Only the result of that reading is
    /// applied: any other result is stale.
    policy_started: u64,
    /// The values that the manifest of this device declares for its controls. The status screen
    /// reads the requirement of an enumerated item only against them.
    /// The manifest this device holds, read by the core. The status screen judges its items by it.
    manifest: Option<Manifest>,
    /// The step events of the call in flight, such as the wait for the scheduled job.
    steps: Vec<JoinStep>,
    /// Command line tools on PATH that this app did not install, and the output of the removal.
    others: Vec<OtherCopy>,
    /// The executable of the user job that runs now. The app never removes that copy.
    active: Option<PathBuf>,
    /// A SYSTEM choice is saved and not installed yet, so the user job keeps running meanwhile.
    system_pending: bool,
    removal_output: Option<String>,
    /// The device runs its scheduled job as SYSTEM. Only an elevated process can install it.
    system_job: bool,
    /// The SYSTEM job is the one thing that measures and sends here: Check now asks it to run.
    system_measures: bool,
    /// Turning automatic sending on goes through the machine client and the administrator prompt:
    /// a SYSTEM job, or a SYSTEM choice that is still pending.
    system_route: bool,
    /// The app runs with an administrator token. Read once, when the app is built: such an app
    /// starts no computer-wide step.
    elevated: bool,
    /// The pending SYSTEM choice waits for a step that the status names, so the switch must not
    /// install a user job in its place.
    enable_blocked: bool,
    /// The administrator button installs the release MSI for the whole computer: the app is no MSI
    /// app, and the status says the helper program of the computer is missing or older.
    machine_msi: bool,
    /// The open-pact MSI is installed for the whole computer: the registry says so
    /// (`ownership::msi_install_locations`), whatever the last status said about the helper
    /// program. `show_status` reads it. A test sets it.
    machine_msi_present: bool,
    /// The status shows the administrator button of the computer-wide task.
    install_button: bool,
    /// The computer-wide task exists on this system. `main` sets it. A test leaves it off.
    windows: bool,
    /// The app runs from the release MSI, so Windows Installer owns the helper program of the
    /// computer. `main` sets it. A test leaves it off.
    msi: bool,
    /// The scripts for IT that the screen left out and the Details for IT already hold.
    noted_scripts: Vec<String>,
    /// Fixtures set this RFC 3339 time. The app uses the real clock.
    clock: Option<String>,
    update: UpdateState,
    /// The language the window shows. `main` sets the start language, and a switch changes it.
    lang: Lang,
    /// Why the last save of the language choice failed. It is worded when shown, in the current
    /// language, and a save that works clears it.
    language_save: Option<lang::Failure>,
    /// Why the saved language choice could not be read at start. The window shows the system
    /// language instead. A save that works clears it, because the file is written again.
    language_load: Option<lang::Failure>,
    /// Whether the notice after an update shows. It names the running version.
    just_updated: bool,
    /// The release notes of the running version that the build carries. A GUI check replaces them.
    release_notes: Option<&'static str>,
    /// The settings file that keeps the last seen version. A GUI check points it at a temp file.
    last_seen_path: Option<std::path::PathBuf>,
    /// How the notes of an offered update are fetched.
    notes_fetch: whats_new_view::Fetch,
    /// Light, Dark or System, as the user chose it.
    theme: ThemeChoice,
    /// Why the last save of the theme choice failed. A save that works clears it.
    theme_save: Option<lang::Failure>,
    /// The order of the background saves of the language and of the theme.
    language_saves: runner::file_lock::Latest,
    theme_saves: runner::file_lock::Latest,
    /// The switch of the menu bar item runs through it, so a quit waits for a write that runs.
    menu_bar_saves: runner::file_lock::Latest,
    /// The menu bar item that this app ships (`Contents/Helpers/open-pact-tray.app`), or none: the
    /// status card shows its switch only for an app that has one.
    tray: Option<PathBuf>,
    /// The saved choice that the switch shows. Only the settings file decides it.
    menu_bar: lang::MenuBar,
    /// A change of the switch runs: the switch waits for it, so two changes never overlap.
    menu_bar_busy: bool,
    /// Why the item could not be turned on or off. It is worded when shown.
    menu_bar_error: Option<String>,
    /// The settings file of the switch, and what puts the item in place. A GUI check points them at
    /// a temp file and a stub, so it never reaches the settings or the launchd of the person who
    /// runs it.
    menu_bar_settings: Option<PathBuf>,
    menu_bar_agent: engine::MenuBarAgent,
    /// The zip copy of this app that an earlier install left behind, when this one is the package.
    old_copy: Option<PathBuf>,
    /// The client uninstall has a step to do here. The invitation screen offers the removal then.
    removable: bool,
    /// The app runs from the macOS package. The package owns its command line tool, so the app
    /// never asks to install it.
    package: bool,
    /// The step of the start that runs now, for the loading screen.
    open_step: Arc<Mutex<Option<OpenStep>>>,
    /// The window is too narrow for a label and its value side by side. The last draw sets it.
    narrow: bool,
    /// How the screen lock time adds up on this Mac, measured when the status screen was built.
    lock: LockSlot,
    /// The controls of the status screen that scroll into view on focus, by name.
    zones: runner::desktop::FocusZones,
    /// What the last status said about the company's rules: confirmed in force, a new manifest
    /// waiting, or not confirmed. The Company rules screen shows the strip of a waiting manifest,
    /// and says "In force" only for a confirmed one.
    agreement: status_view::Agreement,
    /// The focus handles of the section headers of the Company rules screen, by name.
    rules_handles: std::cell::RefCell<std::collections::HashMap<SharedString, FocusHandle>>,
    /// The version that this device signed, with its hash, as the company history last showed it.
    /// The status screen names the version only while its hash is the one the status reports.
    signed_version: Option<(open_pact_core::ManifestHash, i64)>,
    /// The signed and the enforced hash of the last status that was accepted. The number above
    /// holds only while the status reports the same hash as signed and as enforced.
    version_key: Option<VersionKey>,
    /// The hash that the history read in flight is for.
    version_reading: Option<open_pact_core::ManifestHash>,
    /// A status was accepted and the screen may start the read of its number.
    version_wanted: bool,
    /// The status came from a refresh: its read replaces the stored number, also when the hashes
    /// did not change, because two versions can hold the same manifest.
    version_refresh: bool,
    /// The Company rules screen stored the number in this visit.
    detail_number: bool,
    /// The operation that started last, for a test to read.
    #[cfg(test)]
    last_started: Option<std::mem::Discriminant<Operation>>,
    /// Reads the version of the signed rules from the company history. The status screen starts it
    /// when a status arrives; a test gives it a fake.
    version_source: VersionSource,
    /// The generation of the number. A new status with other hashes, a read that starts, and a
    /// history without a number each count it up; the answer of an older read is dropped.
    version_load: u64,
    /// The Sent data screen: the rows that are open, how many sends show, and the Copy buttons.
    sent: sent_view::SentView,
    /// The systems and the versions of the Company rules screen that are open, by their place in
    /// the list.
    open_systems: std::collections::BTreeSet<usize>,
    open_versions: std::collections::BTreeSet<usize>,
    /// The rule that explains itself, as (its system, its place in that system's controls). One
    /// rule is open at a time.
    open_rule: Option<(usize, usize)>,
    /// The drop-downs of the language and of the appearance, at the top right of every screen.
    language_choice: Entity<runner::choice::Choice<Lang>>,
    theme_choice: Entity<runner::choice::Choice<ThemeChoice>>,
    /// The timer of the status period. The window owns it: dropping the window ends it.
    status_clock: Option<Task<()>>,
}

impl AppView {
    /// `child` in a box that scrolls the page by the least amount to show it when it gets the
    /// keyboard focus. The box takes no tab stop: the control inside it keeps its own.
    fn in_view(
        &self,
        name: impl Into<SharedString>,
        child: impl IntoElement,
        cx: &Context<Self>,
    ) -> Div {
        runner::desktop::in_view(&self.zones, &self.page_scroll, name, child, cx)
    }

    fn new(
        screen: Screen,
        engine: Engine,
        runner: Runner,
        bundled: PathBuf,
        installed: PathBuf,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let page_scroll = ScrollHandle::new();
        Self {
            zones: Default::default(),
            engine,
            runner,
            bundled,
            installed,
            screen,
            invitation: cx.new(|cx| InputState::new(window, cx).placeholder("opi1:…")),
            link: None,
            invitation_open: false,
            invitation_focus: false,
            also_terminal: true,
            busy: false,
            operation: 0,
            error: None,
            terminal: false,
            copy_note: CopyNote::default(),
            command_note: CopyNote::default(),
            command_copied: None,
            all_controls: false,
            other_systems_open: false,
            last_check: None,
            running_check: false,
            check_line: None,
            refocus_check: false,
            recovery_asked: false,
            focus_question: false,
            refocus_run: false,
            page_scroll: page_scroll.clone(),
            check_anchor: ScrollAnchor::for_handle(page_scroll),
            policy_length: None,
            policy_started: 0,
            policy_read_now: None,
            key_file: None,
            key_reason: None,
            manifest: None,
            steps: Vec::new(),
            others: Vec::new(),
            active: None,
            system_pending: false,
            removal_output: None,
            system_job: false,
            system_measures: false,
            system_route: false,
            elevated: update::running_elevated(),
            enable_blocked: false,
            machine_msi: false,
            machine_msi_present: false,
            install_button: false,
            windows: false,
            msi: false,
            noted_scripts: Vec::new(),
            clock: None,
            update: UpdateState::None,
            lang: Lang::En,
            language_save: None,
            language_load: None,
            theme: ThemeChoice::System,
            theme_save: None,
            just_updated: false,
            release_notes: RELEASE_NOTES,
            last_seen_path: lang::settings_path(),
            notes_fetch: whats_new::fetch_notes,
            language_saves: Default::default(),
            theme_saves: Default::default(),
            menu_bar_saves: Default::default(),
            tray: None,
            menu_bar: lang::MenuBar::Shown,
            menu_bar_busy: false,
            menu_bar_error: None,
            menu_bar_settings: lang::settings_path(),
            menu_bar_agent: engine::real_menu_bar_agent,
            old_copy: None,
            removable: false,
            package: false,
            open_step: Arc::new(Mutex::new(None)),
            narrow: false,
            lock: LockSlot::default(),
            agreement: Default::default(),
            rules_handles: Default::default(),
            signed_version: None,
            version_key: None,
            version_reading: None,
            version_wanted: false,
            version_refresh: false,
            detail_number: false,
            status_clock: None,
            #[cfg(test)]
            last_started: None,
            // A test never reads the company: it gives the app a fake where it needs one.
            #[cfg(test)]
            version_source: std::rc::Rc::new(|_, _| Box::pin(std::future::ready(Ok(None)))),
            #[cfg(not(test))]
            version_source: std::rc::Rc::new(read_rules_version),
            version_load: 0,
            sent: sent_view::SentView::new(),
            open_systems: Default::default(),
            open_rule: None,
            open_versions: Default::default(),
            language_choice: {
                let entity = cx.entity().downgrade();
                cx.new(|_| {
                    runner::choice::Choice::new(vec![Lang::Cs, Lang::En], move |lang, _, cx| {
                        entity
                            .update(cx, |view, cx| view.set_language(lang, cx))
                            .ok();
                    })
                })
            },
            theme_choice: {
                let entity = cx.entity().downgrade();
                cx.new(|_| {
                    runner::choice::Choice::new(ThemeChoice::ALL.to_vec(), move |theme, _, cx| {
                        entity.update(cx, |view, cx| view.set_theme(theme, cx)).ok();
                    })
                })
            },
        }
    }

    /// Measures the parts of the screen lock time of this Mac, off the window thread, when the
    /// status screen shows a screen lock item. The window shows the line when the measurement ends.
    /// Other systems show no line.
    fn shows_lock_item(&self) -> bool {
        matches!(&self.screen, Screen::Status(status)
            if status.issues.iter().any(|issue| issue.message.contains("screen_lock")))
    }

    fn measure_lock(&mut self, cx: &mut Context<Self>) {
        let generation = self.lock.start();
        #[cfg(target_os = "macos")]
        cx.spawn(async move |this, cx| {
            let measured = cx
                .background_executor()
                .spawn(async { LockBreakdown::of(&open_pact_client::screen_lock_parts()) })
                .await;
            let _ = this.update(cx, |this, cx| {
                if this.lock.apply(generation, measured) {
                    cx.notify();
                }
            });
        })
        .detach();
        #[cfg(not(target_os = "macos"))]
        let _ = (cx, generation);
    }

    /// Shows the window in `lang` and saves the choice. Choosing the shown language again saves it
    /// again. The save waits for the settings lock on the background, so the click returns at once.
    /// A save that fails keeps `lang` for this run, and the banner says why.
    fn set_language(&mut self, lang: Lang, cx: &mut Context<Self>) {
        self.show_language(lang, cx);
        let saves = self.language_saves.clone();
        let number = saves.next();
        cx.spawn(async move |this, cx| {
            let order = saves.clone();
            let failure = cx
                .background_executor()
                .spawn(async move {
                    order.run(number, || {
                        lang::save_choice(lang::settings_path().as_deref(), lang)
                    })
                })
                .await;
            // A save that a newer choice replaced says nothing: the newer one reports. A result that
            // arrives after a newer choice was made says nothing either.
            let Some(failure) = failure else { return };
            this.update(cx, |view, cx| {
                if !view.language_saves.is_latest(number) {
                    return;
                }
                if failure.is_none() {
                    view.language_load = None;
                }
                view.language_save = failure;
                cx.notify();
            })
            .ok();
        })
        .detach();
        cx.notify();
    }

    /// The "Show in menu bar" switch: saves the choice, then puts the item in place or takes it
    /// away. The engine runs both off the window thread. A save that fails changes nothing, and the
    /// switch keeps what the file says. An item that cannot be turned on or off keeps the saved
    /// choice and shows the reason under the switch.
    /// Reads the choice from the settings file, which the item writes from its own process. It
    /// leaves the choice alone while a switch of this window is in flight: that switch ends with its
    /// own read. `true` when the choice changed.
    fn read_menu_bar(&mut self) -> bool {
        if self.menu_bar_busy {
            return false;
        }
        let file = lang::start_menu_bar(self.menu_bar_settings.as_deref());
        std::mem::replace(&mut self.menu_bar, file) != file
    }

    fn set_menu_bar(&mut self, choice: lang::MenuBar, cx: &mut Context<Self>) {
        let Some(tray) = self.tray.clone() else {
            return;
        };
        if self.menu_bar_busy {
            return;
        }
        self.menu_bar_busy = true;
        self.menu_bar_error = None;
        let (settings, installed, agent) = (
            self.menu_bar_settings.clone(),
            self.installed.clone(),
            self.menu_bar_agent,
        );
        let words = self.lang.words();
        let saves = self.menu_bar_saves.clone();
        let number = saves.next();
        let reply = self.engine.call(
            "Menu bar item",
            |change: &engine::MenuBarChange, _| match &change.error {
                Some(error) => error.clone(),
                None => "Done".to_owned(),
            },
            async move {
                engine::blocking(move || {
                    Ok(saves
                        .run(number, || {
                            engine::change_menu_bar(
                                settings.as_deref(),
                                &installed,
                                &tray,
                                choice,
                                agent,
                                words,
                            )
                        })
                        .unwrap_or_default())
                })
                .await
            },
        );
        cx.spawn(async move |this, cx| {
            let change = reply.await;
            this.update(cx, |view, cx| {
                view.menu_bar_busy = false;
                match change {
                    Ok(change) => view.menu_bar_error = change.error,
                    Err(error) => view.menu_bar_error = Some(error),
                }
                // The file is the one source: it says what the switch shows after any write.
                view.menu_bar = lang::start_menu_bar(view.menu_bar_settings.as_deref());
                cx.notify();
            })
            .ok();
        })
        .detach();
        cx.notify();
    }

    /// Shows the window in `theme` and saves the choice on the background. A save that fails keeps
    /// `theme` for this run, and the banner says why.
    fn set_theme(&mut self, theme: ThemeChoice, cx: &mut Context<Self>) {
        self.theme = theme;
        runner::desktop::set_theme(theme, cx);
        let saves = self.theme_saves.clone();
        let number = saves.next();
        cx.spawn(async move |this, cx| {
            let failure = cx
                .background_executor()
                .spawn(async move {
                    saves.run(number, || {
                        lang::save_theme(lang::settings_path().as_deref(), theme)
                    })
                })
                .await;
            let Some(failure) = failure else { return };
            this.update(cx, |view, cx| {
                if !view.theme_saves.is_latest(number) {
                    return;
                }
                view.theme_save = failure;
                cx.notify();
            })
            .ok();
        })
        .detach();
        cx.notify();
    }

    /// Shows the window in `lang` without saving the choice. The next draw words every line in it.
    fn show_language(&mut self, lang: Lang, cx: &mut Context<Self>) {
        if lang != self.lang {
            self.lang = lang;
            set_menus(cx, APP_NAME, &lang.words().menu);
        }
        cx.notify();
    }

    /// The text of the error line, worded in the language that the window shows now. The line is
    /// kept as its kind and data, so a switch changes it on the next draw.
    fn error_text(&self) -> Option<String> {
        self.error
            .as_ref()
            .map(|error| error.text(self.lang.words()))
    }

    /// Sends one operation to the runtime. The step events of the call go to `steps`, which the
    /// window reads while the call runs.
    fn start_call(
        &self,
        operation: Operation,
        steps: Arc<Mutex<Vec<JoinStep>>>,
        open_step: Arc<Mutex<Option<OpenStep>>>,
        rechecking: Arc<AtomicBool>,
    ) -> Reply<Outcome> {
        let words = self.lang.words();
        let on_job = job_handles(&operation, self.check_route());
        // The words of the MSI removal line, read here because the operation runs on another thread.
        let program_left = words.engine.program_left;
        let engine = self.engine.with_words(words);
        let progress: Progress = Arc::new(move |step| {
            *open_step.lock().unwrap_or_else(|e| e.into_inner()) = Some(step);
        });
        let runner = self.runner.clone();
        let bundled = self.bundled.clone();
        let installed = self.installed.clone();
        let log = engine.log.clone();
        let steps_after = steps.clone();
        let on_step = move || {
            let steps = steps.clone();
            move |step: JoinStep| take_step_event(&steps, step)
        };
        let system_route = self.system_route;
        match operation {
            Operation::Open => engine.call("Open", Outcome::summary, async move {
                engine::open(runner, log, bundled, installed, progress)
                    .await
                    .map(Outcome::Opened)
            }),
            Operation::Install(also_terminal) => {
                engine.call("Install", Outcome::summary, async move {
                    engine::install(runner, log, bundled, installed, also_terminal, progress)
                        .await
                        .map(Outcome::Installed)
                })
            }
            Operation::Preview(invitation) => {
                engine.call("Join preview", Outcome::summary, async move {
                    preview_of(&session_of(&installed)?, &invitation).await
                })
            }
            Operation::Join(invitation, manifest_hash, approved, key_store, key_reuse) => engine
                .call(
                    if invitation.is_empty() {
                        "Resume join"
                    } else {
                        "Join"
                    },
                    Outcome::summary,
                    async move {
                        let kept = installed.clone();
                        let ended: Result<Outcome, String> = async move {
                            let session = session_of(&installed)?;
                            let choices = JoinChoices {
                                software_key: false,
                                no_wait: false,
                                // The owner approved the list, with its job, when they signed. A list that
                                // was approved on the Approve screen carries its own choice.
                                // The app has no checkbox here: the raw choice is on. The approved list carries its own
                                // sending line, and the client never reads `false` out of a manifest without [schedule].
                                auto_send: true,
                                // The join signs the manifest the owner read, or nothing.
                                manifest_hash,
                                // A join that holds no saved list asks for approval first. The command does
                                // the list that was shown only while it is still that list.
                                approved,
                                // The store of the list the owner approved: the join keeps to it.
                                key_store,
                                key_reuse,
                            };
                            let cancel = std::future::pending::<()>();
                            let joined = if invitation.is_empty() {
                                session.resume_join(choices, cancel, on_step()).await
                            } else {
                                session.join(&invitation, choices, cancel, on_step()).await
                            };
                            let joined = match joined {
                                Ok(joined) => joined,
                                Err(error) => {
                                    let failure = join_failure(&error, &invitation);
                                    // The step 3 reason, when the join got that far, stays on the card.
                                    let reason = crate::key_reason_of(
                                        &steps_after.lock().unwrap_or_else(|e| e.into_inner()),
                                    );
                                    match failure {
                                        Ok(Outcome::ApprovalNeeded(approved, _)) => {
                                            return Ok(Outcome::ApprovalNeeded(approved, reason));
                                        }
                                        Ok(_) => return failure,
                                        Err(_) => {}
                                    }
                                    // The screen shows the saved state, not what the join hoped for. It
                                    // comes from one read, which also gives the reason when it is unknown.
                                    return failed_join_of(
                                        &error,
                                        failure,
                                        read_status(&session).await,
                                        reason,
                                    );
                                }
                            };
                            let status = status_of(&session).await?;
                            let reason = crate::key_reason_of(
                                &steps_after.lock().unwrap_or_else(|e| e.into_inner()),
                            );
                            Ok(Outcome::Joined(status, joined.claim, reason, None))
                        }
                        .await;
                        // The menu bar item comes up in the session of the join, whatever the join
                        // gave. A failure of a joined device shows under the switch at once.
                        let tray_error = engine::keep_tray(&kept).await.err();
                        match ended {
                            Ok(Outcome::Joined(status, claim, reason, _)) => {
                                Ok(Outcome::Joined(status, claim, reason, tray_error))
                            }
                            other => other,
                        }
                    },
                ),
            Operation::Restart(link) => {
                engine.call("Restart as administrator", Outcome::summary, async move {
                    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
                    engine::blocking(move || {
                        engine::restart_elevated(&runner, &exe, link.as_deref())
                    })
                    .await?;
                    Ok(Outcome::Restarted)
                })
            }
            Operation::Status => engine.call("Status", Outcome::summary, async move {
                read_status(&session_of(&installed)?).await
            }),
            Operation::Check if on_job => engine.call("Check", Outcome::summary, async move {
                let session = session_of(&installed)?;
                let end = session
                    .check_on_system_job(SYSTEM_CHECK_WAIT)
                    .await
                    .map_err(|e| format!("{e:#}"))?;
                let status = status_of(&session).await?;
                Ok(Outcome::SystemCheck(status, end))
            }),
            Operation::Check => engine.call("Check", Outcome::summary, async move {
                let session = session_of(&installed)?;
                let check = session
                    .check_with(on_step())
                    .await
                    .map_err(|e| format!("{e:#}"))?;
                let status = status_of(&session).await?;
                Ok(Outcome::Check(check, status))
            }),
            Operation::SetMinLength(min) => engine.call_marking(
                "Set minimum password length",
                Outcome::summary,
                Outcome::failure,
                async move {
                    let session = engine::session(&installed)?;
                    // The policy is read, edited and hashed as the user. Root gets one script that
                    // writes it only while the policy still has that hash.
                    let (note, reading) =
                        match engine::blocking(move || set_min_length(&runner, min)).await? {
                            SetResult::Cancelled => return Ok(Outcome::NotChanged),
                            SetResult::Refused(notice) => return Ok(Outcome::Refused(notice)),
                            SetResult::Done(note, reading) => (note, reading),
                        };
                    // The check runs at once, so that the screen shows the policy as it is.
                    let rechecked = async {
                        let check = session
                            .check_with(on_step())
                            .await
                            .map_err(|e| format!("{e:#}"))?;
                        let status = status_of(&session).await?;
                        Ok::<_, String>((check, status))
                    }
                    .await;
                    after_recheck(rechecked, note, reading)
                },
            ),
            Operation::RunFix(commands) => engine.call_marking(
                "Run fix command",
                Outcome::summary,
                Outcome::failure,
                async move {
                    let session = engine::session(&installed)?;
                    // The card may be older than the system: the limits are read again, and a
                    // command whose limit is already met does not run.
                    let commands = engine::blocking(move || {
                        Ok(runner::fix_run::still_needed(
                            &commands,
                            open_pact_client::read_now,
                        ))
                    })
                    .await?;
                    let note = if commands.is_empty() {
                        // Nothing runs; the check below shows the value as it is now.
                        Some(Notice::FixNotNeeded)
                    } else {
                        let restart = commands.iter().any(|command| command.needs_restart());
                        let page = commands
                            .iter()
                            .find_map(open_pact_client::FixCommand::continues_in);
                        // One administrator prompt covers the whole card. Cancelled or not started,
                        // the system is as it was, so no check runs.
                        let ran = engine::blocking(move || {
                            Ok(runner::fix_run::run_fix(&runner, &commands))
                        })
                        .await?;
                        // The page opens only after a run that wrote: not after a policy that
                        // somebody set, a read that failed, or a step that failed.
                        let page = page.filter(|_| ran == runner::fix_run::Ran::Done);
                        let note = match fix_outcome(ran, restart) {
                            Ok(note) => note,
                            Err(notice) => return Ok(Outcome::Refused(notice)),
                        };
                        // The page opens before the check, so the owner can start at once.
                        let opened = match page {
                            Some(page) => {
                                Some(engine::blocking(move || Ok(runner::open_pane(page))).await?)
                            }
                            None => None,
                        };
                        with_page_opened(note, opened)
                    };
                    // The window reads this flag and shows the check as running.
                    rechecking.store(true, Ordering::Release);
                    let rechecked = async {
                        if on_job {
                            let end = session
                                .check_on_system_job(SYSTEM_CHECK_WAIT)
                                .await
                                .map_err(|e| format!("{e:#}"))?;
                            Ok(Outcome::SystemCheck(status_of(&session).await?, end))
                        } else {
                            let check = session
                                .check_with(on_step())
                                .await
                                .map_err(|e| format!("{e:#}"))?;
                            Ok(Outcome::Check(check, status_of(&session).await?))
                        }
                    }
                    .await;
                    after_fix(rechecked, note)
                },
            ),
            Operation::Changes => engine.call("Accept preview", Outcome::summary, async move {
                let session = session_of(&installed)?;
                let preview = session
                    .accept_preview()
                    .await
                    .map_err(|e| format!("{e:#}"))?;
                let turns_on = session.agreeing_turns_sending_on(&preview);
                Ok(Outcome::Changes(preview, turns_on))
            }),
            Operation::Rules => engine.call("Company rules", Outcome::summary, async move {
                let session = session_of(&installed)?;
                let rules = session
                    .company_rules()
                    .await
                    .map_err(|e| format!("{e:#}"))?;
                Ok(Outcome::Rules(rules))
            }),
            Operation::SentData(shown) => {
                engine.call("Sent data", Outcome::summary, async move {
                    let session = session_of(&installed)?;
                    // Only the newest sends are read, and one more than the page shows.
                    let sent = session
                        .sent_data(Some(shown + 1))
                        .map_err(|e| format!("{e:#}"))?;
                    Ok(Outcome::SentData(sent, shown))
                })
            }
            // The job is the one source that measures and sends on this device: the accept only
            // signs, and the job is asked to check under the new rules. No claim is made here.
            Operation::Accept(shown) if on_job => {
                engine.call("Accept", Outcome::summary, async move {
                    let session = session_of(&installed)?;
                    let warning = match session.accept_with(Some(shown), on_step()).await {
                        Ok(warning) => warning,
                        Err(error)
                            if format!("{error:#}") == open_pact_client::MANIFEST_CHANGED =>
                        {
                            return Ok(Outcome::AcceptRefused(format!("{error:#}")));
                        }
                        Err(error) => return Err(format!("{error:#}")),
                    };
                    // Best effort: a request that fails leaves the job to check when it is due.
                    let _ = session.check_on_system_job(Duration::ZERO).await;
                    let status = status_of(&session).await?;
                    Ok(Outcome::Accepted {
                        status,
                        warning,
                        check: None,
                    })
                })
            }
            Operation::Accept(shown) => engine.call("Accept", Outcome::summary, async move {
                let session = session_of(&installed)?;
                // The check runs at once under the same lock, so that the screen shows the result
                // under the new manifest.
                let (warning, check) = match session
                    .accept_and_check_with(Some(shown), on_step())
                    .await
                {
                    Ok(both) => both,
                    Err(error) if format!("{error:#}") == open_pact_client::MANIFEST_CHANGED => {
                        return Ok(Outcome::AcceptRefused(format!("{error:#}")));
                    }
                    Err(error) => return Err(format!("{error:#}")),
                };
                let status = status_of(&session).await?;
                Ok(Outcome::Accepted {
                    status,
                    warning,
                    check: Some(check),
                })
            }),
            Operation::Schedule(enabled) => engine.call(
                if enabled {
                    "Schedule on"
                } else {
                    "Schedule off"
                },
                Outcome::summary,
                async move {
                    let session = session_of(&installed)?;
                    if enabled && cfg!(windows) && system_route {
                        let home = session.home().to_path_buf();
                        engine::blocking(move || engine::install_system_job(&runner, &log, &home))
                            .await?;
                    } else if let Err(error) = session.schedule(enabled).await {
                        // The cause goes on the main screen, the script for IT to the Details, as
                        // for a join.
                        let (why, scripts) = schedule_failure(&error);
                        let administrator = open_pact_client::is_administrator_needed(&error);
                        return failed_join_as(
                            Err(why),
                            scripts,
                            administrator,
                            read_status(&session).await,
                            None,
                        );
                    }
                    // The job changed: the executable it records is read again, never kept.
                    let status = status_of(&session).await?;
                    Ok(Outcome::Scheduled(
                        status,
                        session.job_executable().ok().flatten(),
                    ))
                },
            ),
            Operation::InstallForComputer => engine.call(
                "Install for the whole computer",
                Outcome::summary,
                async move {
                    let session = session_of(&installed)?;
                    let (run, record) = (runner.clone(), log.clone());
                    let installed_msi =
                        engine::blocking(move || engine::install_for_computer(&run, &record)).await;
                    // The installer outlives the wait: the task of the computer must not start
                    // against a helper program that may not be in place, and the window keeps the
                    // state of a running install until the script says how it ended.
                    if let Ok(finished) = &installed_msi
                        && finished.still_running
                    {
                        return Ok(Outcome::ComputerInstallRunning(
                            status_of(&session).await.ok(),
                            finished.attempt.unwrap_or(update::Attempt::NONE),
                        ));
                    }
                    let (mut restart, mut failure) = match installed_msi {
                        Ok(finished) => (finished.restart_windows, None),
                        // The install failed, but a restart that an earlier or this attempt asked
                        // for stays due.
                        Err(error) => (update::restart_pending().is_some(), Some(error)),
                    };
                    // A restart of Windows that is due comes before the task of the computer: the
                    // task step would run against a helper program that is not in place yet.
                    let pending = update::restart_pending().is_some();
                    restart |= pending;
                    // The helper program of the computer is in place now. A restart of Windows comes
                    // first; otherwise the computer-wide task follows through its own prompt.
                    if failure.is_none() && !restart && !pending && system_route && cfg!(windows) {
                        let home = session.home().to_path_buf();
                        failure = engine::blocking(move || {
                            engine::install_system_job(&runner, &log, &home)
                        })
                        .await
                        .err();
                        // A change of the task can leave a restart due as well.
                        restart |= failure.is_some() && update::restart_pending().is_some();
                    }
                    let status = status_of(&session).await;
                    computer_install_outcome(restart, failure, status)
                },
            ),
            Operation::UpdateCli(line) => engine.call(
                "Update the command line tool",
                Outcome::summary,
                async move {
                    let call = update::shell_invocation(Platform::current(), &line);
                    let run = runner.clone();
                    engine::blocking(move || update::run(&run, &call)).await?;
                    status_of(&session_of(&installed)?)
                        .await
                        .map(Outcome::Status)
                },
            ),
            Operation::UninstallPreview => {
                engine.call("Remove preview", Outcome::summary, async move {
                    let plan = session_of(&installed)?
                        .uninstall_plan()
                        .map_err(|e| format!("{e:#}"))?;
                    Ok(Outcome::UninstallPreview(plan, app_notes(&runner)))
                })
            }
            Operation::Uninstall(view) => {
                engine.call("Remove open-pact", Outcome::summary, async move {
                    let session = session_of(&installed)?;
                    let (plan, notes) = (&view.0, &view.1);
                    let program = uninstall_program(&installed, &bundled);
                    // The SYSTEM job is removed by a prompt of its own, or by the MSI script. Either way the
                    // list is checked before the prompt.
                    if elevated_removal_needed(plan)
                        && let Err(error) = session.check_uninstall_plan(plan)
                    {
                        return Ok(after_failed_removal(
                            format!("{error:#}"),
                            session.uninstall_plan().map_err(|e| format!("{e:#}")),
                            app_notes(&runner),
                        ));
                    }
                    let run = match uninstall_route(running_install(), plan) {
                        UninstallRoute::MsiScript => {
                            remove_through_msi(
                                &runner,
                                &session,
                                plan,
                                notes,
                                &program,
                                program_left,
                            )
                            .await
                        }
                        route => {
                            // The SYSTEM job needs the administrator prompt, so it goes first.
                            let system = if route == UninstallRoute::SystemJob {
                                let (run, home) = (runner.clone(), session.home().to_path_buf());
                                match engine::blocking(move || {
                                    engine::remove_system_job(&run, &home)
                                })
                                .await
                                {
                                    // The task changed while the prompt waited. Nothing was removed,
                                    // so the run stops here and keeps the user task.
                                    Err(error) if error == engine::SYSTEM_JOB_CHANGED => {
                                        return Ok(after_failed_removal(
                                            error,
                                            session.uninstall_plan().map_err(|e| format!("{e:#}")),
                                            app_notes(&runner),
                                        ));
                                    }
                                    result => system_job_failure(result),
                                }
                            } else {
                                None
                            };
                            remove_everything(&session, plan, notes, &program, system).await
                        }
                    };
                    match run {
                        Ok(outcome) => Ok(outcome),
                        // Show what is left, not the list that was approved before this run.
                        // When no new list can be made, no run button stays on the screen.
                        Err(error) => Ok(after_failed_removal(
                            error,
                            session.uninstall_plan().map_err(|e| format!("{e:#}")),
                            app_notes(&runner),
                        )),
                    }
                })
            }
            Operation::RemoveCopy(copy) => {
                engine.call("Remove another copy", Outcome::summary, async move {
                    let (run, target, home) = (runner.clone(), copy, installed.clone());
                    // The live receipt decides what the job runs now, not what the window saw at open.
                    let output = engine::blocking(move || {
                        engine::remove_copy(&run, &target, || engine::live_active(&home))
                    })
                    .await?;
                    let others = engine::blocking(move || {
                        Ok(engine::find_other_copies(&runner, &installed, &bundled))
                    })
                    .await?;
                    Ok(Outcome::Removed(output, others))
                })
            }
        }
    }

    /// The timer of the status period: one tick per STATUS_PERIOD, for as long as the window lives.
    fn status_clock(cx: &mut Context<Self>) -> Task<()> {
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(STATUS_PERIOD).await;
                if this.update(cx, |view, cx| view.status_tick(cx)).is_err() {
                    break;
                }
            }
        })
    }

    /// One tick of the status period. It reads the status like the reload button, and only on the
    /// status screen. A tick while an operation runs starts nothing and shows no busy note.
    fn status_tick(&mut self, cx: &mut Context<Self>) {
        if self.busy || self.update.running() || !matches!(self.screen, Screen::Status(_)) {
            return;
        }
        self.run(Operation::Status, cx);
    }

    fn run(&mut self, operation: Operation, cx: &mut Context<Self>) {
        self.start(operation, cx);
    }

    /// The first click of a command that needs the recovery key: nothing runs, and the card asks
    /// whether the key is saved. True when the question opened.
    fn ask_recovery(&mut self, cx: &mut Context<Self>) -> bool {
        if self.refused_as_busy(false, false, cx) {
            return false;
        }
        self.recovery_asked = true;
        self.focus_question = true;
        cx.notify();
        true
    }

    /// The answer to the question of the recovery key: "Yes, it is saved" runs the commands once,
    /// "Not yet" runs nothing and gives the focus back to the run button.
    fn answer_recovery(
        &mut self,
        saved: Option<Vec<open_pact_client::FixCommand>>,
        cx: &mut Context<Self>,
    ) -> bool {
        match saved {
            // `start` closes the question when it starts the run. A click that it refuses as busy
            // leaves the question open, so the owner answers it again when the app is free.
            Some(commands) => self.start(Operation::RunFix(commands), cx),
            None => {
                self.recovery_asked = false;
                self.refocus_run = true;
                cx.notify();
                true
            }
        }
    }

    /// True when an operation of this window runs: the click that asked for another one starts
    /// nothing. A second click on Check now (`check`) says nothing, because the check it asks for
    /// already runs; any other click gets the busy note. The update bar goes through here too, so
    /// no second operation of this window starts beside a running one.
    fn refused_as_busy(&mut self, check: bool, installs: bool, cx: &mut Context<Self>) -> bool {
        // An update of the app that runs counts as a running operation: it starts the install script
        // (or a process that outlives the app), and a step of this window beside it would race the
        // script for the same files and outcome (verify10 A-P3-1). An installer that still runs after
        // the wait (`StillRunning`) blocks only what installs or changes the install (`installs`): a
        // check, a status refresh and the settings stay usable until the script says how it ended.
        let update_blocks = match self.update {
            UpdateState::Running(_) => true,
            UpdateState::StillRunning(..) => installs,
            _ => false,
        };
        if !self.busy && !update_blocks {
            return false;
        }
        // A second click on Check now before the button is drawn as loading starts nothing
        // and says nothing: the check it asks for already runs.
        if self.running_check && check {
            return true;
        }
        // A click that arrives during a step is not lost without a word, but the note of
        // another kind (a changed manifest, an error) stays: the end of the step would clear
        // this one, and it would take that one with it.
        if self.error.is_none() {
            self.error = Some(Notice::Busy);
        }
        cx.notify();
        true
    }

    /// "What's new" of an offered update: the notes of that version are fetched.
    fn open_offer_notes(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(version) = self.update.offered().map(str::to_owned) else {
            return;
        };
        whats_new_view::open(
            &version,
            self.lang.words(),
            whats_new_view::Source::Fetch(self.notes_fetch),
            None,
            window,
            cx,
        );
    }

    /// "What's new" of the notice after an update: the notes that the app carries. A build without
    /// them opens the release page instead.
    fn open_just_updated_notes(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.just_updated {
            return;
        }
        let Some(text) = self.release_notes else {
            cx.open_url(&whats_new::release_page(update::CURRENT));
            return;
        };
        let source = whats_new_view::Source::Given(text);
        let view = cx.entity();
        let closed: whats_new_view::Closed = Rc::new(move |_, cx| {
            view.update(cx, |this, cx| this.dismiss_just_updated(cx));
        });
        whats_new_view::open(
            update::CURRENT,
            self.lang.words(),
            source,
            Some(closed),
            window,
            cx,
        );
    }

    /// Ends the notice after an update, and records the version as seen, so it shows once.
    fn dismiss_just_updated(&mut self, cx: &mut Context<Self>) {
        if !std::mem::take(&mut self.just_updated) {
            return;
        }
        let path = self.last_seen_path.clone();
        // `run` counts the save as pending, so a quit right after the click waits for it: the
        // notice does not come back at the next start.
        let saves = runner::file_lock::Latest::default();
        let number = saves.next();
        cx.background_executor()
            .spawn(async move {
                saves.run(number, || save_last_seen(path.as_deref()));
            })
            .detach();
        cx.notify();
    }

    /// The notice after an update, on the status screen: the version that runs, with its notes and a
    /// Close button.
    fn just_updated_notice(&self, cx: &mut Context<Self>) -> Option<Div> {
        if !self.just_updated || !matches!(self.screen, Screen::Status(_)) {
            return None;
        }
        let w = self.lang.words();
        let (ink, _, wash) = runner::desktop::tone_colors(runner::text::Tone::Info);
        Some(
            div()
                .flex()
                .flex_none()
                .items_center()
                .justify_between()
                .gap_3()
                .px_4()
                .py(px(6.))
                .bg(rgb(wash))
                .text_color(rgb(ink))
                .text_size(px(13.))
                .font_weight(FontWeight::SEMIBOLD)
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child((w.update.updated)(update::CURRENT)),
                )
                .child(
                    div()
                        .flex()
                        .gap_2()
                        .child(
                            Button::new("whats-new-notice")
                                .label(w.update.whats_new_button)
                                .small()
                                .primary()
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.open_just_updated_notes(window, cx)
                                }))
                                .probe("whats-new-notice-button")
                                .role("button"),
                        )
                        .child(
                            Button::new("whats-new-close")
                                .label(w.update.close_button)
                                .small()
                                .ghost()
                                .on_click(
                                    cx.listener(|this, _, _, cx| this.dismiss_just_updated(cx)),
                                )
                                .probe("whats-new-close-button")
                                .role("button"),
                        ),
                ),
        )
    }

    /// The click on the update bar: the update of the app starts unless an operation of this
    /// window runs.
    fn start_app_update(&mut self, cx: &mut Context<Self>) {
        if self.refused_as_busy(false, true, cx) {
            return;
        }
        let runner = self.runner.clone();
        let words = self.lang.words();
        start_update(&mut self.update, cx, runner, words, |view| &mut view.update);
    }

    /// Starts `operation`. False when the app refused the click: it is busy, or the operation
    /// waits for the system.
    /// Where Check now goes. On a device whose SYSTEM job measures and sends, this window never
    /// checks and never sends a claim: it would be a second, weaker source (it cannot read the
    /// administrator-only values, so it would send `unknown`).
    fn check_route(&self) -> CheckRoute {
        route_of(self.system_measures)
    }

    fn start(&mut self, operation: Operation, cx: &mut Context<Self>) -> bool {
        // The install for the whole computer and the update of the app read one outcome file each,
        // and both come from this window: they never run at once, and neither does any other step
        // beside a running update (see `refused_as_busy`).
        let installs = changes_the_install(&operation, self.system_route);
        if self.refused_as_busy(matches!(operation, Operation::Check), installs, cx) {
            return false;
        }
        if matches!(operation, Operation::Schedule(true)) && self.enable_blocked {
            self.error = Some(Notice::SystemWait);
            cx.notify();
            return false;
        }
        // The task of the computer waits for the restart of Windows that is due: the helper program of
        // the computer is not in place before it. The click shows the restart text and runs nothing.
        if (matches!(operation, Operation::InstallForComputer)
            || (matches!(operation, Operation::Schedule(true)) && self.system_route))
            && let Some((version, recorded)) = self.restart_due_version()
        {
            let text = (self.lang.words().update.restart_windows)(&version);
            let shown = matches!(self.update, UpdateState::RestartWindows(_));
            self.update = std::mem::take(&mut self.update).after_restart_click(&version, recorded);
            // The restart bar says it already: a second copy of the sentence in the error box says
            // nothing new.
            if !shown {
                self.error = Some(Notice::Text(text));
            }
            cx.notify();
            return false;
        }
        // An app that runs as administrator starts nothing for the whole computer: the installer and
        // the task would run in the account of whoever approved the prompt, like an update.
        if refused_while_elevated(&operation, self.system_route, self.elevated) {
            self.error = Some(Notice::Text(engine::ELEVATED_REFUSAL.to_owned()));
            cx.notify();
            return false;
        }
        #[cfg(test)]
        {
            self.last_started = Some(std::mem::discriminant(&operation));
        }
        self.busy = true;
        self.running_check = matches!(operation, Operation::Check);
        // Only a new check clears the line (a refresh keeps it), or a change of screen.
        if self.running_check {
            self.check_line = None;
        }
        self.refocus_check = false;
        // A status refresh leaves the question open; a check or a run closes it.
        if !matches!(operation, Operation::Status) {
            self.recovery_asked = false;
        }
        self.operation += 1;
        let mine = self.operation;
        self.error = None;
        self.removal_output = None;
        self.steps.clear();
        *self.open_step.lock().unwrap_or_else(|e| e.into_inner()) = None;
        if matches!(operation, Operation::Join(..)) {
            self.screen = Screen::Joining(Vec::new());
        }
        #[cfg(test)]
        {
            refuse_outside_temp(&self.installed);
            refuse_outside_temp(&self.bundled);
        }
        // A test answers the window with `on_reply`: no call starts and no task waits on a runtime
        // thread, which could wake the GPUI test scheduler from there.
        if cfg!(test) {
            return true;
        }
        let progress = Arc::new(Mutex::new(Vec::<JoinStep>::new()));
        let incoming = progress.clone();
        let open_step = self.open_step.clone();
        let seen_step = self.open_step.clone();
        // Set by the operation when the check after a fix command starts.
        let rechecking = Arc::new(AtomicBool::new(false));
        let seen_recheck = rechecking.clone();
        cx.spawn(async move |this, cx| {
            let mut seen = None;
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(100))
                    .await;
                let Ok(keep_running) = this.update(cx, |this, cx| {
                    if !owns_progress(this.operation, mine, this.busy) {
                        return false;
                    }
                    if seen_recheck.load(Ordering::Acquire) && !this.running_check {
                        this.note_recheck_started();
                        cx.notify();
                    }
                    let step = *seen_step.lock().unwrap_or_else(|e| e.into_inner());
                    if step != seen {
                        seen = step;
                        cx.notify();
                    }
                    let steps = incoming.lock().unwrap_or_else(|e| e.into_inner()).clone();
                    if steps != this.steps {
                        if let Screen::Joining(events) = &mut this.screen {
                            *events = steps.clone();
                        }
                        this.steps = steps;
                        cx.notify();
                    }
                    true
                }) else {
                    break;
                };
                if !keep_running {
                    break;
                }
            }
        })
        .detach();
        let reply = self.start_call(operation, progress, open_step, rechecking);
        cx.spawn(async move |this, cx| {
            let result = reply.await;
            let _ = this.update(cx, |this, cx| {
                let succeeded = result.is_ok();
                this.on_reply(result, cx);
                if measures_lock(succeeded, this.shows_lock_item()) {
                    this.measure_lock(cx);
                } else if succeeded {
                    this.lock.clear();
                }
            });
        })
        .detach();
        cx.notify();
        true
    }

    /// The command of a fix card has ended and its check runs: the Check now button shows it, and
    /// the line of the older check goes, as when the check starts from the button.
    fn note_recheck_started(&mut self) {
        self.running_check = true;
        self.check_line = None;
    }

    /// The answer of the operation in flight arrived.
    fn on_reply(&mut self, result: Result<Outcome, String>, cx: &mut Context<Self>) {
        let ended = check_line_of(&result, self.running_check);
        self.busy = false;
        self.running_check = false;
        // The note of a click during the step has done its work.
        if self.error == Some(Notice::Busy) {
            self.error = None;
        }
        // The line under the button says the failure in the shown language. The full error stays
        // in the Details for IT, so the notice under the content does not repeat it in English.
        if !shown_by_line_only(&result, ended.as_ref()) {
            self.finish(result, cx);
        }
        // A successor that the finish started owns the line from here on.
        if !self.running_check {
            self.settle_check(ended);
        }
        // The line belongs to the status screen: another screen clears it.
        if !matches!(self.screen, Screen::Status(_)) {
            self.check_line = None;
            self.refocus_check = false;
        }
        cx.notify();
    }

    /// A check ended: keep its line and give the focus back to the status Check now button, so a
    /// keyboard user can repeat the check. Any other operation leaves the line as it is.
    fn settle_check(&mut self, ended: Option<CheckLine>) {
        if let Some(line) = ended {
            self.refocus_check = true;
            self.check_line = Some(line);
        }
    }

    fn finish(&mut self, result: Result<Outcome, String>, cx: &mut Context<Self>) {
        // The length that the read after the password step showed: the screen shows it at once,
        // not the older number, until the next reading is applied.
        let mut fresh = None;
        match result {
            Ok(Outcome::Opened(None)) => match screen_without_tool(self.package) {
                MissingTool::Install => self.screen = Screen::Install,
                // The package owns the tool inside the app. A copy in the user's folder would
                // not be the one that the package upgrades, so the window offers no install.
                MissingTool::PackageBroken => {
                    self.error = Some(Notice::PackageToolMissing(
                        self.installed.display().to_string(),
                    ));
                }
            },
            // An install goes on like an open: a device with join steps still open resumes them.
            Ok(Outcome::Opened(Some(opened))) | Ok(Outcome::Installed(opened)) => {
                let resume = opened.resume_join();
                let warning = opened.warning.clone();
                self.adopt(opened);
                if resume.is_some() {
                    self.run(Operation::Join(String::new(), None, None, None, false), cx);
                    // Starting an operation clears the error; the warning of the open stays.
                    self.error = self.error.take().or(warning.map(Notice::Text));
                }
            }
            Ok(Outcome::Preview(preview, invitation)) => {
                self.screen = Screen::Review(Arc::new(preview), invitation);
            }
            Ok(Outcome::Status(status)) => {
                // The detail stored the number in this visit: the way back needs no new read.
                let from_detail = std::mem::take(&mut self.detail_number);
                self.show_status(status);
                self.version_refresh = !from_detail;
            }
            Ok(Outcome::Scheduled(status, active)) => {
                self.active = active;
                self.show_status(status);
            }
            Ok(Outcome::ComputerInstalled(status, restart)) => {
                self.show_status(status);
                self.computer_install_ended(restart);
            }
            Ok(Outcome::ComputerInstallRunning(status, attempt)) => {
                // The state holds the attempt of the installer that runs: only its own exit code
                // and its own file end the state, and the window starts no second attempt before.
                self.update = UpdateState::StillRunning(update::CURRENT.to_owned(), attempt);
                if let Some(status) = status {
                    self.show_status(status);
                }
            }
            Ok(Outcome::ComputerInstallFailed(status, restart, why)) => {
                // The notice comes first: nothing below can lose it.
                self.computer_install_ended(restart);
                if let Some(status) = status {
                    self.show_status(status);
                }
                self.error = Some(Notice::Text(why));
            }
            Ok(Outcome::Joined(status, claim, reason, tray_error)) => {
                // The status screen names the key file for as long as the device key is one. The
                // join knows why, so the reason shows until the app closes.
                // A resume skips step 3 and says `existing_file`: it keeps the reason the card has.
                if !(reason.as_deref() == Some("existing_file") && self.key_reason.is_some()) {
                    self.key_reason = reason;
                }
                // A denied first claim is a result, not a failure: show which checks failed.
                if let Some(claim) = claim {
                    self.all_controls |= !claim.accepted;
                    self.last_check = Some(claim);
                }
                self.show_status(status);
                self.menu_bar_error = tray_error;
            }
            Ok(Outcome::NeedsElevation) => self.screen = Screen::NeedsAdmin,
            // The administrator copy runs now: this instance has nothing left to do.
            Ok(Outcome::Restarted) => cx.quit(),
            // The elevated script waits for this app to exit before it removes the program.
            Ok(Outcome::ProgramRemoving) => cx.quit(),
            Ok(Outcome::Check(check, status)) => {
                // A denied claim is a result, not a failure: show which checks failed.
                if !check.accepted {
                    self.all_controls = true;
                }
                self.last_check = Some(check);
                self.show_status(status);
            }
            // The job measured and sent. This window shows its status and holds no claim of its own.
            Ok(Outcome::SystemCheck(status, _)) => self.show_status(status),
            Ok(Outcome::NotChanged) => self.error = Some(Notice::NotChanged),
            Ok(Outcome::Refused(notice)) => self.error = Some(notice),
            Ok(Outcome::Rechecked(check, status, note, reading)) => {
                fresh = reading;
                if !check.accepted {
                    self.all_controls = true;
                }
                self.last_check = Some(check);
                self.show_status(status);
                self.error = note;
            }
            // The check shows the state of the card; the note says what the command did.
            Ok(Outcome::Noted(inner, note)) => {
                self.finish(Ok(*inner), cx);
                self.error = Some(match self.error.take() {
                    Some(error) => Notice::Both(Box::new(note), Box::new(error)),
                    None => note,
                });
                return;
            }
            // The same notice as a failed check after the password step.
            Ok(Outcome::FixRecheckFailed(note, error)) => {
                self.finish(Ok(Outcome::RecheckFailed(note, error, None)), cx);
                return;
            }
            Ok(Outcome::RecheckFailed(note, error, reading)) => {
                fresh = reading;
                self.error = Some(match note {
                    Some(note) => Notice::Both(Box::new(note), Box::new(Notice::Text(error))),
                    None => Notice::Text(error),
                });
            }
            Ok(Outcome::Changes(changes, turns_on)) => {
                self.screen = Screen::Changed(Arc::new((changes, turns_on)))
            }
            Ok(Outcome::Rules(rules)) => {
                self.reset_rules_view(&rules);
                // The page scroll is shared by every screen: the rules start at their top.
                self.page_scroll.set_offset(gpui::point(px(0.), px(0.)));
                self.screen = Screen::Rules(Arc::new(rules));
            }
            Ok(Outcome::SentData(sent, shown)) => {
                if matches!(self.screen, Screen::Sent(_)) {
                    // "Show older" read more: the rows that are open and the place on the page stay.
                    self.sent.shown = shown;
                    self.sent.texts.get_mut().clear();
                } else {
                    self.reset_sent_view();
                    // The page scroll is shared by every screen: the page starts at its top.
                    self.page_scroll.set_offset(gpui::point(px(0.), px(0.)));
                }
                self.screen = Screen::Sent(Arc::new(sent));
            }
            Ok(Outcome::Accepted {
                status,
                warning,
                check,
            }) => {
                self.show_status(status);
                let sending = warning.map(Notice::SendingNotOn);
                let failed = match check {
                    Some(Ok(check)) => {
                        // A denied claim is a result, not a failure: show which checks failed.
                        if !check.accepted {
                            self.all_controls = true;
                        }
                        self.last_check = Some(check);
                        None
                    }
                    Some(Err(error)) => Some(Notice::Text(error)),
                    None => None,
                };
                self.error = match (sending, failed) {
                    (Some(sending), Some(failed)) => {
                        Some(Notice::Both(Box::new(sending), Box::new(failed)))
                    }
                    (sending, failed) => sending.or(failed),
                };
            }
            // Nothing was signed: read the manifest that the company publishes now.
            Ok(Outcome::AcceptRefused(text)) => {
                self.run(Operation::Changes, cx);
                self.error = Some(Notice::Text(text));
            }
            Ok(Outcome::Removed(output, others)) => {
                self.removal_output = Some(output);
                self.others = others;
            }
            Ok(Outcome::UninstallPreview(plan, notes)) => {
                self.removable = plan.has_work() || self.msi;
                self.screen = Screen::Uninstall(Arc::new((plan, notes)));
            }
            Ok(Outcome::UninstallFailed(error, plan, notes)) => {
                self.removable = plan.has_work() || self.msi;
                self.screen = Screen::Uninstall(Arc::new((plan, notes)));
                self.error = Some(Notice::Text(error));
            }
            // A run that could not be checked again leaves no list to run: the owner asks for a
            // new one, and the run button comes back only with a list that was made.
            Ok(Outcome::UninstallLost(error)) => {
                self.screen = Screen::UninstallLost(error);
            }
            Ok(Outcome::Uninstalled(removed)) => {
                self.removable = !removed.verified || !removed.left.is_empty();
                self.screen = Screen::Removed(removed);
            }
            // Nothing was signed: read the manifest that the company publishes now.
            Ok(Outcome::ManifestChanged(text, invitation)) => {
                self.screen = Screen::Invitation;
                self.run(Operation::Preview(invitation), cx);
                self.error = Some(Notice::Text(text));
            }
            Ok(Outcome::ApprovalNeeded(approved, reason)) => {
                if reason.is_some() {
                    self.key_reason = reason;
                }
                self.screen = Screen::Approve(approved);
            }
            Ok(Outcome::Unreadable(unreadable)) => {
                // A join that failed after step 3 has its key: the card keeps why it is a file.
                if unreadable.key_reason.is_some() {
                    self.key_reason = unreadable.key_reason.clone();
                }
                self.screen = Screen::Unreadable;
                self.error = Some(Notice::Unreadable(unreadable));
            }
            Ok(Outcome::JoinFailed(status, why, scripts, administrator, reason)) => {
                // A join that failed after step 3 has its key: the card still says why it is a file.
                if reason.is_some() {
                    self.key_reason = reason;
                }
                self.show_status(status);
                let why = self.failure_without_scripts(why, scripts, administrator);
                self.error = Some(Notice::Text(why));
            }
            Err(error) => self.error = Some(Notice::Text(error)),
        }
        // An update script may have written its outcome while this window ran.
        self.reread_update(pending_update_outcome());
        self.load_rules_version(cx);
        self.refresh_policy_length(fresh, cx);
    }

    /// The install for the whole computer ended. A restart of Windows that is due is the state
    /// `UpdateState::RestartWindows`, the one owner of that notice: no operation clears it, only a
    /// later boot does.
    fn computer_install_ended(&mut self, restart: bool) {
        if restart && !matches!(self.update, UpdateState::RestartWindows(_)) {
            self.update = UpdateState::RestartWindows(update::CURRENT.to_owned());
        }
    }

    /// The install for the whole computer that the window had stopped waiting for ended without a
    /// failure: the state went from `StillRunning` to `None`. The helper program of the computer is
    /// in place now, but `machine_msi` still holds the reading from before the install. The status is
    /// read again, and its reply recomputes the flag. The read is a busy operation, so a click on the
    /// install button before it ends starts nothing (see `refused_as_busy`).
    fn late_install_ended(&mut self, cx: &mut Context<Self>) {
        self.run(Operation::Status, cx);
    }

    /// The version of the restart of Windows that is due: the state of the banner, or the restart
    /// file. A test reads no file of the user.
    /// The second part says whether our own restart state holds it (the banner or the restart
    /// file): a restart that only Windows asks for is no state of the app.
    fn restart_due_version(&self) -> Option<(String, bool)> {
        match &self.update {
            UpdateState::RestartWindows(version) => Some((version.clone(), true)),
            _ if cfg!(test) => None,
            _ => update::restart_pending_recorded(),
        }
    }

    /// Takes an outcome that an update script wrote after the app started (see
    /// [`UpdateState::after_outcome`]).
    fn reread_update(&mut self, pending: UpdateState) {
        let (update, unseen) = std::mem::take(&mut self.update).after_outcome(pending);
        self.update = update;
        if let Some(failure) = unseen {
            self.note_update_failure(failure);
        }
    }

    /// A failed update that the banner cannot show, because a newer offer is there: its cause is a
    /// notice, so the owner learns why it failed, and the offer stays. A notice that is shown
    /// already is not replaced: the cause is added to it.
    fn note_update_failure(&mut self, failure: UpdateState) {
        let Some(text) = failure.text(self.lang.words()) else {
            return;
        };
        let cause = Notice::Text(text);
        // A notice that is shown stays, and the cause goes beside it: dropping the cause would
        // leave the owner without the reason of the failure (verify10 A-P3-8).
        self.error = Some(match self.error.take() {
            None | Some(Notice::Busy) => cause,
            Some(shown) if shown == cause => shown,
            Some(shown) => Notice::Both(Box::new(shown), Box::new(cause)),
        });
    }

    /// Whether the number of `hash` is the number of the rules in force: the last status reports
    /// `hash` as signed and as enforced.
    fn number_applies(&self, hash: &open_pact_core::ManifestHash) -> bool {
        self.version_key
            .as_ref()
            .is_some_and(|(signed, enforced)| signed == hash && enforced.as_ref() == Some(hash))
    }

    /// Reads the version number of the signed rules from the company history on the background,
    /// when a status was accepted that can show it: not a revoked device, and the signed rules are
    /// the ones in force. A read that runs for the same hash is used again. The company rules card
    /// shows the number when it arrives. A read that fails changes nothing: the card stays without
    /// a number and the dashboard says nothing, but the Details for IT show how the read ended.
    fn load_rules_version(&mut self, cx: &mut Context<Self>) {
        if !std::mem::take(&mut self.version_wanted) {
            return;
        }
        let refresh = std::mem::take(&mut self.version_refresh);
        let Screen::Status(status) = &self.screen else {
            return;
        };
        if status.approval.state == Some(open_pact_core::DeviceStatus::Revoked) {
            return;
        }
        let Some(evidence) = status.manifest.as_ref() else {
            return;
        };
        if evidence.enforced.as_ref() != Some(&evidence.signed) {
            return;
        }
        let hash = evidence.signed.clone();
        // The number of this very manifest is known already, or its read is running. A refresh
        // reads again and does not use a read that runs: the same hash can belong to another
        // version now, and the older answer must not store its number.
        if (!refresh
            && self
                .signed_version
                .as_ref()
                .is_some_and(|(known, _)| *known == hash))
            || (!refresh && self.version_reading.as_ref() == Some(&hash))
        {
            return;
        }
        self.version_reading = Some(hash);
        self.version_load += 1;
        let started = self.version_load;
        let read = (self.version_source)(&self.engine, &self.installed);
        cx.spawn(async move |this, cx| {
            let version = read.await;
            let _ = this.update(cx, |this, cx| {
                if this.version_load == started {
                    this.version_reading = None;
                    match version {
                        Ok(Some((hash, number))) if this.number_applies(&hash) => {
                            this.signed_version = Some((hash, number));
                        }
                        // The history names no number: the card shows none, as the detail does.
                        Ok(None) => this.signed_version = None,
                        _ => {}
                    }
                }
                // The Details for IT show the end of the read, also when it gave no number.
                cx.notify();
            });
        })
        .detach();
    }

    /// Reads the password length of this Mac again, as the user, while the status screen shows an
    /// item of it. The button of the item is offered only for what this reading shows.
    fn refresh_policy_length(&mut self, fresh: Option<Reading>, cx: &mut Context<Self>) {
        // The reading is for the minimum that the held manifest requires of this Mac.
        let target = match &self.screen {
            Screen::Status(status)
                if status
                    .issues
                    .iter()
                    .any(|issue| issue.message.contains("password_min_length")) =>
            {
                let shown = status_view::shown_check(
                    status,
                    self.last_check.as_ref(),
                    self.check_line.as_ref(),
                );
                Device::of(status, shown.local, self.manifest.as_ref())
                    .password_requirement("password_min_length")
            }
            _ => None,
        };
        // No reading offers the button until the dry run of the newest reading succeeds. The number
        // that the read after the step showed stands in for the row until then.
        self.policy_started += 1;
        let started = self.policy_started;
        self.policy_length = None;
        self.policy_read_now = target.and(fresh);
        let Some(min) = target else {
            return;
        };
        cx.spawn(async move |this, cx| {
            // The reading runs a process. This task runs on the window thread, where no Tokio
            // runtime is entered, so the executor of the window does the blocking work.
            let reading = cx
                .background_executor()
                .spawn(async move { read_policy_length(min) })
                .await;
            let _ = this.update(cx, |this, cx| {
                if this.apply_policy_reading(started, reading) {
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// Takes a reading that finished. Only the newest reading that was started counts: the result
    /// of an older one is dropped, also while the newest one is still running.
    fn apply_policy_reading(&mut self, started: u64, reading: Option<i32>) -> bool {
        if started != self.policy_started {
            return false;
        }
        self.policy_length = reading;
        if let Some(length) = reading {
            self.policy_read_now = Some((length, time::OffsetDateTime::now_utc()));
        }
        true
    }

    /// The local results that the status screen judges its items by.
    fn device<'a>(&'a self, status: &'a Report) -> Device<'a> {
        let shown = status_view::shown_check(status, self.last_check.as_ref(), None);
        Device {
            job: shown.job_results.then_some(&status.schedule),
            system_route: self.system_route,
            lock: self.lock.value.as_ref(),
            fresh_length: self.policy_length,
            read_now: self.policy_read_now,
            // The held manifest tells the rule version for the lock line, even when the gateway
            // cannot confirm it; it judges nothing.
            held: self.manifest.as_ref(),
            ..Device::of(status, shown.local, self.manifest.as_ref())
        }
    }

    /// The join link to restart with: the one that filled the input, while the input is unchanged.
    fn restart_link(&self, cx: &App) -> Option<String> {
        let link = self.link.as_deref()?;
        (self.invitation.read(cx).value().trim() == link).then(|| runner::link::link(link))
    }

    /// The one place where everything that the system gives the app is accepted or refused: the
    /// queue loop in `main` calls only this. A note or a link waits while the app is busy, so that
    /// the end of the open or the install cannot overwrite it.
    fn open_incoming(
        &mut self,
        incoming: &runner::link::Incoming,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> LinkStep {
        match incoming_step(incoming, link_waits(self.busy, &self.screen)) {
            IncomingStep::Wait => LinkStep::Waiting,
            IncomingStep::Note(error) => {
                self.error = Some(Notice::Link(LinkNotice::Refused(error)));
                cx.notify();
                LinkStep::Refused
            }
            IncomingStep::Invitation(opi1) => self.take_link(opi1, window, cx),
        }
    }

    /// Reads the saved enrolment once. That read decides whether the invitation of a link goes
    /// into the input, into `self.link` and into a preview: only a device that is known not to
    /// have joined takes it. The owner still presses "Sign and join".
    fn take_link(&mut self, opi1: String, window: &mut Window, cx: &mut Context<Self>) -> LinkStep {
        let enrolment = session_of(&self.installed)
            .map(|session| Enrolment::of(session.is_enrolled()))
            .unwrap_or_else(|why| Enrolment::Unknown(Reason::Failed(why)));
        match link_decision(enrolment, &self.screen) {
            LinkDecision::Take => {
                // The review of an earlier invitation goes first. Its company, key and checks must
                // not stay beside the button that signs the new invitation, if the new preview
                // fails. The review of the new invitation comes back when it loaded.
                self.screen = Screen::Invitation;
                self.invitation
                    .update(cx, |input, cx| input.set_value(opi1.clone(), window, cx));
                self.link = Some(opi1.clone());
                self.run(Operation::Preview(opi1), cx);
                LinkStep::Used
            }
            LinkDecision::AlreadyJoined { refresh } => {
                if refresh {
                    self.run(Operation::Status, cx);
                }
                self.error = Some(Notice::Link(LinkNotice::AlreadyJoined));
                cx.notify();
                LinkStep::Refused
            }
            LinkDecision::Unread(reason) => {
                self.error = Some(Notice::Link(LinkNotice::NotUsed(reason)));
                cx.notify();
                LinkStep::Refused
            }
        }
    }

    /// The device status that the app found when it opened, with the other copies of the tool.
    fn adopt(&mut self, opened: Opened) {
        self.removable = opened.removable || self.msi;
        self.others = opened.others;
        self.active = opened.active;
        self.error = opened.warning.map(Notice::Text);
        self.menu_bar_error = opened.tray_error;
        self.show_status(opened.status);
    }

    /// Whether the Install screen offers "Also add it to Terminal". An MSI install already has its
    /// folder on the PATH of the computer, so the option would list the tool a second time.
    fn terminal_offered(&self) -> bool {
        !self.msi
    }

    /// What the Install button asks for: the tool on the PATH of the user only when the option shows
    /// and is checked.
    fn terminal_wanted(&self) -> bool {
        self.terminal_offered() && self.also_terminal
    }

    /// What the app knows about the helper program of the computer, for the status rules.
    fn machine(&self) -> Machine {
        Machine {
            windows: self.windows,
            msi: self.msi,
            msi_present: self.machine_msi_present,
        }
    }

    /// Keeps a script for IT out of the main screen and in the Details for IT, once.
    fn note_script(&mut self, script: String) {
        if !self.noted_scripts.contains(&script) {
            self.runner.note("Script for IT", &script);
            self.noted_scripts.push(script);
        }
    }

    /// The plain line that stands in place of a script for IT: the button that does its work, or the
    /// installer, or the person who runs it. Only Windows has such scripts.
    fn script_replacement(&self) -> &'static str {
        let w = self.lang.words();
        if self.machine_msi {
            w.status.press_install_for_computer
        } else if self.install_button {
            PRESS_SET_UP
        } else if self.msi {
            w.status.update_through_msi
        } else {
            w.status.client_by_it
        }
    }

    /// The cause of a failure, with the plain line that stands in place of its scripts, which wait
    /// in the Details for IT.
    fn failure_without_scripts(
        &mut self,
        why: String,
        scripts: Vec<String>,
        administrator: bool,
    ) -> String {
        if scripts.is_empty() {
            return why;
        }
        for script in scripts {
            self.note_script(script);
        }
        // A refusal that needs administrator rights names its cause alone: the update advice is for
        // a missing or stale helper program, which a schedule refusal does not say.
        let replacement = if administrator {
            ""
        } else {
            self.script_replacement()
        };
        failure_line(
            &why,
            replacement,
            self.lang.words().status.administrator_by_it,
        )
    }

    fn show_status(&mut self, mut status: Report) {
        // A number read for other hashes is not the number of these rules: a new status with
        // another signed or enforced hash, or with none enforced, drops it and the read in flight.
        let key = status
            .manifest
            .as_ref()
            .map(|evidence| (evidence.signed.clone(), evidence.enforced.clone()));
        if key != self.version_key {
            self.signed_version = None;
            self.version_reading = None;
            self.version_load += 1;
            self.version_key = key;
        }
        self.version_wanted = true;
        // The item can hide itself from its own menu, in another process: the file says what shows.
        self.read_menu_bar();
        self.key_file = key_file_of(&self.installed, names_key_file());
        if self.key_file.is_none() {
            self.key_reason = None;
        }
        self.manifest = held_manifest_of(&self.installed);
        self.agreement = status_view::agreement_of(&status);
        // The MSI of the computer comes from the registry, not from the status: the status of a
        // device with a task of the user has no state for the computer-wide client.
        if let Some(present) = machine_msi_registered() {
            self.machine_msi_present = present;
        }
        self.system_job = status.schedule.system_job;
        self.system_measures = status.schedule.measures_in_system_job();
        self.system_pending = status.schedule.system_job_pending;
        let machine = self.machine();
        self.system_route = job_install_with(&status.schedule, machine) == JobInstall::System;
        self.enable_blocked = enable_blocked_with(&status.schedule, machine);
        let shown = install_button_shown_with(&status.schedule, "", machine);
        // The button installs the release MSI first when the status says the helper program of the
        // computer is missing or older than the app.
        self.machine_msi = shown && machine_msi_needed(&status.schedule, machine);
        self.install_button = shown && self.system_route;
        // A script for IT never reaches the main screen: the button does its work, a plain line
        // names the next step, and the script stays in the Details for IT.
        if self.windows {
            for script in move_scripts_aside(&mut status, self.script_replacement()) {
                self.note_script(script);
            }
        }
        name_task_button(&mut status, self.machine_msi);
        self.screen = if is_enrolled(&status) {
            Screen::Status(Arc::new(status))
        } else {
            Screen::Invitation
        };
    }

    /// One notice about another command line tool, with the exact command that removes it.
    fn copies_view(&self, cx: &mut Context<Self>) -> Option<Div> {
        if self.others.is_empty() && self.removal_output.is_none() {
            return None;
        }
        let w = self.lang.words();
        let mut view = column().gap_2();
        // The machine client can come first on PATH. It never hides a copy that the app can remove.
        if let Some(active) = ownership::active_copy(&self.others, self.active.as_deref()) {
            view = view.child(note((w.status.job_runs_stays)(
                &active.path.display().to_string(),
                if self.system_pending {
                    w.status.stays_until_switch
                } else {
                    w.status.stays_while_job_runs
                },
            )));
        }
        if let Some((copy, removal)) =
            ownership::first_removable(&self.others, Platform::current(), self.active.as_deref())
        {
            let copy = copy.clone();
            let runs_only = if self.system_job {
                w.status.all_users_machine_client.to_owned()
            } else {
                self.active
                    .as_deref()
                    .unwrap_or(&self.installed)
                    .display()
                    .to_string()
            };
            view = view
                .child(banner(
                    (w.status.other_copy)(&copy.path.display().to_string(), &runs_only),
                    pal().blue_ink,
                    pal().blue_wash,
                ))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_3()
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(runs(w.status.runs, removal.shown)),
                        )
                        .child(
                            Button::new("remove-copy")
                                .label(w.status.remove_copy)
                                .small()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.run(Operation::RemoveCopy(copy.clone()), cx)
                                })),
                        ),
                );
        }
        if let Some(machine) = ownership::machine_copy(&self.others) {
            view = view.child(note((w.status.machine_copy)(
                &machine.path.display().to_string(),
            )));
        }
        if let Some(output) = &self.removal_output {
            view = view
                .child(note(w.status.output_of_removal))
                // "Done." is a text of the app, and the output of a command stays as it is.
                .child(code(library_text(w, output)));
        }
        Some(view)
    }

    fn button(
        &self,
        id: &'static str,
        text: &'static str,
        operation: impl Fn(&Self, &App) -> Operation + 'static,
        primary: bool,
        cx: &Context<Self>,
    ) -> Button {
        let button = Button::new(id)
            .label(text)
            // A click during a step is not disabled: its handler shows the busy note and starts nothing.
            .debug_selector(|| id.to_owned())
            .on_click(cx.listener(move |this, _, _, cx| {
                let operation = operation(this, cx);
                this.run(operation, cx);
            }));
        if primary { button.primary() } else { button }
    }

    fn action(
        &self,
        id: &'static str,
        text: &'static str,
        operation: impl Fn(&Self, &App) -> Operation + 'static,
        cx: &Context<Self>,
    ) -> Button {
        self.button(id, text, operation, true, cx)
    }

    /// The changed controls of a manifest, one row each: the new value, and the old one under it.
    fn change_rows(&self, w: &Words, changes: &[open_pact_client::ManifestChange]) -> Div {
        let mut list = table();
        for change in changes {
            let (now, was) = match (change.after.as_deref(), change.before.as_deref()) {
                (Some(after), Some(before)) if !before.is_empty() => {
                    let (now, old) = change_values(w, &change.id, before, after);
                    (now, (w.status.was_item)(&old))
                }
                (after, before) => (
                    after.map_or_else(
                        || w.status.removed_item.to_owned(),
                        |after| change_value(w, &change.id, after),
                    ),
                    match before {
                        None | Some("") => w.status.new_item.to_owned(),
                        Some(before) => (w.status.was_item)(&change_value(w, &change.id, before)),
                    },
                ),
            };
            // Every part may shrink and wrap, so a long schedule never leaves the window.
            // Below the narrow width the old value stacks under the new one, and both
            // stack under the id, as the rows of the status screen do.
            list = list.child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .py(px(9.))
                    .border_b_1()
                    .border_color(rgb(pal().rule_2))
                    .when(self.narrow, |row| row.flex_col().items_stretch().gap_1())
                    // The name keeps room for its words, and a long one wraps inside that room.
                    .child(
                        div()
                            .flex_none()
                            .max_w(px(200.))
                            .child(change_name(w, &change.id)),
                    )
                    .child(
                        div()
                            .min_w_0()
                            .flex()
                            .gap_2()
                            .when(self.narrow, |value| value.flex_col().gap_1())
                            .child(div().min_w_0().text_color(rgb(pal().ink_2)).child(now))
                            .child(div().min_w_0().text_color(rgb(pal().muted)).child(was)),
                    ),
            );
        }
        list
    }

    fn content(&mut self, cx: &mut Context<Self>) -> Div {
        let w = self.lang.words();
        match self.screen.clone() {
            Screen::Loading => {
                let step = *self.open_step.lock().unwrap_or_else(|e| e.into_inner());
                let working = if self.busy {
                    step.map_or(w.chrome.working, |step| (w.screen.open_step)(step))
                } else {
                    ""
                };
                column()
                    .child(title(w.screen.loading_title))
                    .when(self.busy, |view| view.child(note(working)))
                    // An open that ended without a screen leaves this one. The error line says
                    // why, and the owner can run the open again.
                    .when(!self.busy, |view| {
                        view.child(actions().child(self.button(
                            "open-again",
                            w.update.retry_button,
                            |_, _| Operation::Open,
                            true,
                            cx,
                        )))
                    })
            }
            Screen::Install => {
                let version = engine::bundled_version(&self.runner.logs())
                    .unwrap_or_else(|| w.screen.bundled_tool.into());
                // The place that the install writes to, not a guess: the runner decided it.
                let location = self.installed.display().to_string();
                column()
                    .child(title(w.screen.install_title))
                    .child(
                        div()
                            .text_color(rgb(pal().ink_2))
                            .child(w.screen.install_intro),
                    )
                    .child(
                        table()
                            .child(row(
                                w.screen.command_line_tool,
                                div().font_family(mono()).text_size(px(13.)).child(location),
                            ))
                            .child(row(w.screen.version, version)),
                    )
                    .when(cfg!(windows), |column| {
                        column.child(note(if self.system_job {
                            w.screen.system_job_here
                        } else {
                            w.screen.system_job_elsewhere
                        }))
                    })
                    .when(self.terminal_offered(), |screen| {
                        screen.child(
                            column()
                                .gap_1()
                                .child(
                                    Checkbox::new("also-terminal")
                                        .label(w.screen.also_terminal)
                                        .checked(self.also_terminal)
                                        .disabled(self.busy)
                                        .on_click(cx.listener(|this, checked: &bool, _, cx| {
                                            this.also_terminal = *checked;
                                            cx.notify();
                                        })),
                                )
                                .child(note(w.screen.path_note).pl(px(26.))),
                        )
                    })
                    .child(
                        actions()
                            .child(
                                self.button(
                                    "uninstall-from-install",
                                    w.remove.button,
                                    |_, _| Operation::UninstallPreview,
                                    false,
                                    cx,
                                )
                                .ghost(),
                            )
                            .child(self.action(
                                "install",
                                w.screen.install_continue,
                                |this, _| Operation::Install(this.terminal_wanted()),
                                cx,
                            )),
                    )
                    .child(runs(w.screen.install_runs, "open-pact-client --version"))
            }
            Screen::Invitation => {
                // The field shows when the disclosure opened it, or when it holds text (a link fills it).
                let typed = self.invitation.read(cx).value();
                let open = invitation_field_open(self.invitation_open, &typed);
                let key = SharedString::from("invitation-open");
                column()
                    .child(title(w.screen.join_title))
                    .child(
                        div()
                            .text_color(rgb(pal().ink_2))
                            .child(w.link.invitation_instruction),
                    )
                    // A link that filled the field leaves no disclosure: the field stays open with its text.
                    .when(typed.is_empty(), |view| {
                        let header = self.disclosure_header(
                            &key,
                            self.invitation_open,
                            div().child(w.screen.invitation_disclosure),
                            |view| {
                                view.invitation_open = !view.invitation_open;
                                // Opening it moves the keyboard to the field, as the field always did.
                                view.invitation_focus = view.invitation_open;
                            },
                            cx,
                        );
                        view.child(self.in_view(key.clone(), header, cx))
                    })
                    .when(open, |view| {
                        view.child(
                            column()
                                .gap_1p5()
                                .px(px(4.))
                                .pb(px(8.))
                                .child(label(w.screen.invitation_label))
                                .child(
                                    Input::new(&self.invitation)
                                        .probe("invitation")
                                        .role("textbox")
                                        .value(|| self.invitation.read(cx).value().to_string()),
                                )
                                .child(runner::desktop::note(w.screen.invitation_source)),
                        )
                    })
                    .child(
                        actions()
                            .when(self.removable, |actions| {
                                actions.child(
                                    self.button(
                                        "uninstall-from-invitation",
                                        w.remove.button,
                                        |_, _| Operation::UninstallPreview,
                                        false,
                                        cx,
                                    )
                                    .ghost(),
                                )
                            })
                            .when(open, |actions| {
                                actions.child(self.action(
                                    "continue",
                                    w.screen.continue_button,
                                    |this, cx| {
                                        Operation::Preview(pasted_invitation(
                                            &this.invitation.read(cx).value(),
                                        ))
                                    },
                                    cx,
                                ))
                            }),
                    )
            }
            Screen::Unreadable => column()
                .gap(px(14.))
                .child(title(w.link.unreadable_title))
                .child(
                    div()
                        .text_color(rgb(pal().ink_2))
                        .child(w.link.unreadable_body),
                )
                .child(actions().child(self.action(
                    "check-again",
                    w.link.check_again,
                    |_, _| Operation::Status,
                    cx,
                ))),
            Screen::Review(preview, reviewed) => {
                let matches = preview.company.matches_invitation;
                let (signing, signing_invitation) = (preview.clone(), reviewed.clone());
                let key_color = rgb(if matches { pal().good } else { pal().bad });
                let shown = if self.all_controls { usize::MAX } else { 5 };
                let mut checks = table();
                for control in preview.controls.iter().take(shown) {
                    let (name, requirement) = if w.check.translated {
                        (
                            control_label(w, &control.id, runner::rejection::this_os()),
                            requirement_label(w, &control.id, &control.requirement),
                        )
                    } else {
                        (control.title.clone(), control.requirement.clone())
                    };
                    checks = checks.child(row(name, requirement));
                }
                if preview.controls.len() > 5 && !self.all_controls {
                    checks = checks.child(row(
                        note((w.screen.and_more)(preview.controls.len() - 5)),
                        ghost("show-all", w.screen.show_all).on_click(cx.listener(
                            |this, _, _, cx| {
                                this.all_controls = true;
                                cx.notify();
                            },
                        )),
                    ));
                }
                let view = column()
                    .gap(px(14.))
                    .child(title((w.screen.asks_to_check)(&preview.company.name)))
                    .child(note((w.link.gateway)(
                        &runner::link::gateway_host(&preview.gateway)
                            .unwrap_or_else(|| w.link.unreadable_address.to_owned()),
                    )))
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_2()
                            .text_size(px(13.))
                            .text_color(key_color)
                            .child(div().font_weight(FontWeight::BOLD).child(if matches {
                                "✓"
                            } else {
                                "!"
                            }))
                            .child(w.screen.company_key)
                            .child(
                                div()
                                    .px(px(7.))
                                    .py(px(2.))
                                    .rounded(px(5.))
                                    .bg(rgb(if matches {
                                        pal().good_wash
                                    } else {
                                        pal().bad_wash
                                    }))
                                    .font_family(mono())
                                    .text_size(px(12.))
                                    .child(preview.company.key_fingerprint.clone()),
                            )
                            .child(if matches {
                                w.screen.key_matches
                            } else {
                                w.screen.key_differs
                            }),
                    )
                    .child(checks)
                    .child(note((w.screen.sent_to_company)(
                        &preview
                            .disclosed_metadata
                            .iter()
                            .map(|name| library_text(w, name))
                            .collect::<Vec<_>>()
                            .join(", "),
                    )));
                let lines: Vec<String> = preview
                    .plan
                    .iter()
                    .map(|action| library_text(w, &action.to_string()))
                    .collect();
                view.child(plan_list(w.setup.plan_heading, lines))
                    .child(note(match &preview.schedule {
                        Some(schedule) => (w.setup.schedule_note)(&schedule_text(w, schedule)),
                        None => w.setup.no_schedule.to_owned(),
                    }))
                    .child(
                        actions()
                            .child(
                                Button::new("cancel")
                                    .label(w.screen.cancel)
                                    .disabled(self.busy)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.screen = Screen::Invitation;
                                        cx.notify();
                                    }))
                                    .probe("cancel")
                                    .role("button"),
                            )
                            .child(
                                self.action(
                                    "join",
                                    w.screen.sign_and_join,
                                    move |_, _| join_operation(&signing, &signing_invitation),
                                    cx,
                                )
                                .disabled(!matches),
                            ),
                    )
            }
            Screen::NeedsAdmin => column()
                .gap(px(14.))
                .child(title(w.screen.needs_admin_title))
                .child(
                    div()
                        .text_color(rgb(pal().ink_2))
                        .child((w.screen.needs_admin_body)(
                            if self.restart_link(cx).is_some() {
                                w.link.reopens_with_invitation
                            } else {
                                w.screen.paste_again
                            },
                        )),
                )
                .child(
                    actions()
                        .child(
                            Button::new("back")
                                .label(w.screen.cancel)
                                .disabled(self.busy)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.error = None;
                                    this.screen = Screen::Invitation;
                                    cx.notify();
                                }))
                                .probe("back")
                                .role("button"),
                        )
                        .child(self.action(
                            "restart-admin",
                            w.screen.restart_as_admin,
                            |this, cx| Operation::Restart(this.restart_link(cx)),
                            cx,
                        )),
                ),
            Screen::Joining(events) => column()
                .gap(px(14.))
                .child(title(w.screen.joining_title))
                .child(
                    column()
                        .gap_4()
                        .children(events.iter().map(|event| step_view(w, event))),
                )
                .child(note(w.screen.closing_safe))
                .child(actions().child(self.action(
                    "reload",
                    w.status.refresh_status,
                    |_, _| Operation::Status,
                    cx,
                ))),
            Screen::Status(status) => self.status_content(&status, cx),
            Screen::Uninstall(view) => {
                let (plan, app_notes) = (&view.0, &view.1);
                let steps: Vec<String> = plan
                    .steps
                    .iter()
                    .map(|step| library_text(w, &step.to_string()))
                    .collect();
                let notes: Vec<String> = library_notes(plan.notes())
                    .chain(app_notes.iter().cloned())
                    .map(|note| note.text(w))
                    .collect();
                // An MSI install always has its program left until the run removes it, so the run stays.
                let msi = self.msi;
                let mut steps = steps;
                if msi {
                    steps.push(w.engine.program_left.to_owned());
                }
                let nothing = !plan.has_work() && !msi;
                let view = view.clone();
                column()
                    .gap(px(14.))
                    .child(title(w.remove.title))
                    .child(div().text_color(rgb(pal().ink_2)).child(w.remove.intro))
                    .child(if nothing {
                        note(w.remove.nothing_left).into_any_element()
                    } else if steps.is_empty() {
                        // Only the SYSTEM job is left: its note below says so.
                        div().into_any_element()
                    } else {
                        plan_list(w.remove.list_heading, steps).into_any_element()
                    })
                    .children(notes.into_iter().map(note))
                    .child(
                        actions()
                            .child(
                                Button::new("cancel-uninstall")
                                    .label(w.remove.cancel)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.run(Operation::Status, cx)
                                    })),
                            )
                            .child(
                                Button::new("uninstall-everything")
                                    .label(w.remove.run)
                                    .danger()
                                    .disabled(nothing)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.run(Operation::Uninstall(view.clone()), cx)
                                    })),
                            ),
                    )
            }
            Screen::UninstallLost(error) => column()
                .gap(px(14.))
                .child(title(w.remove.lost_title))
                .child(
                    div()
                        .text_color(rgb(pal().ink_2))
                        .child((w.remove.lost_body)(&library_text(w, &error))),
                )
                .child(
                    actions()
                        .child(
                            Button::new("cancel-uninstall")
                                .label(w.remove.cancel)
                                .on_click(
                                    cx.listener(|this, _, _, cx| this.run(Operation::Status, cx)),
                                ),
                        )
                        .child(self.action(
                            "uninstall-again",
                            w.remove.new_list,
                            |_, _| Operation::UninstallPreview,
                            cx,
                        )),
                ),
            Screen::Removed(removed) => column()
                .gap(px(14.))
                .child(title(removed_title(&removed, w)))
                .child(plan_list(
                    w.remove.done_heading,
                    removed
                        .done
                        .iter()
                        .map(|step| library_text(w, step))
                        .collect(),
                ))
                .when(!removed.left.is_empty(), |view| {
                    view.child(plan_list(
                        w.remove.left_heading,
                        removed
                            .left
                            .iter()
                            .map(|step| library_text(w, step))
                            .collect(),
                    ))
                })
                .children(removed.notes.iter().map(|removal| note(removal.text(w))))
                .child(
                    actions()
                        .child(
                            Button::new("close")
                                .label(w.remove.close)
                                .on_click(cx.listener(|_, _, _, cx| cx.quit())),
                        )
                        .when(removed.failed, |actions| {
                            actions.child(self.action(
                                "uninstall-again",
                                w.remove.new_list,
                                |_, _| Operation::UninstallPreview,
                                cx,
                            ))
                        }),
                ),
            Screen::Approve(approved) => column()
                .gap(px(14.))
                .child(title(w.setup.approve_title))
                .child(
                    div()
                        .text_color(rgb(pal().ink_2))
                        .child(w.setup.approve_body),
                )
                .child(plan_list(
                    w.setup.approve_heading,
                    approved
                        .steps
                        .iter()
                        .map(|step| library_text(w, step))
                        .collect(),
                ))
                .child(
                    actions()
                        .child(self.button(
                            "approve-later",
                            w.setup.approve_later,
                            |_, _| Operation::Status,
                            false,
                            cx,
                        ))
                        // The button sends the list that this screen shows, not a plain yes: the join
                        // does it only while the device would still do the same.
                        .child(self.action(
                            "approve-rest",
                            w.setup.approve_run,
                            move |_, _| {
                                Operation::Join(
                                    String::new(),
                                    None,
                                    Some(approved.clone()),
                                    None,
                                    false,
                                )
                            },
                            cx,
                        )),
                ),
            Screen::Rules(rules) => self.rules_screen(&rules, cx),
            Screen::Sent(sent) => self.sent_screen(&sent, cx),
            Screen::Changed(preview) => {
                let (changes, turns_on) = (&preview.0, preview.1);
                let shown = changes.published_hash.clone();
                let list = self.change_rows(w, &changes.changes);
                column()
                    .child(verdict(
                        Tone::Info,
                        w.status.changed_title,
                        w.status.changed_body,
                    ))
                    .child(list)
                    .children(
                        widened_notes(
                            w,
                            changes.schedule_widened,
                            changes.schedule.as_deref().filter(|_| turns_on),
                        )
                        .into_iter()
                        .map(note),
                    )
                    .child(
                        actions()
                            .child(self.button(
                                "later",
                                w.status.later,
                                |_, _| Operation::Status,
                                false,
                                cx,
                            ))
                            .child(self.action(
                                "accept",
                                w.status.review_and_sign,
                                move |_, _| Operation::Accept(shown.clone()),
                                cx,
                            )),
                    )
            }
        }
    }
}

/// The reasons the company gave for not accepting the last check: a headline, then one row per
/// reason with its measured value, its requirement, and its grace.
fn rejection_panel(w: &Words, check: &ClaimReport) -> Div {
    let sent = runner::text::readable_local(w, &check.sent_at);
    let rows = check.reasons.iter().map(|reason| {
        let row = runner::rejection::reason_row(
            w,
            reason,
            open_pact_core::timestamp::parse_rfc3339(&check.sent_at),
            runner::zone::to_local,
        );
        let readable = row.detail.is_some();
        div()
            .flex()
            .items_start()
            .gap_3()
            .px_4()
            .py(px(10.))
            .border_t_1()
            .border_color(rgb(pal().rule_2))
            .child(
                div()
                    .flex_none()
                    .w(px(12.))
                    .mt(px(7.))
                    .flex()
                    .justify_center()
                    .child(dot(pal().bad).size(px(8.))),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_w_0()
                    .gap_0p5()
                    .child(
                        div()
                            .when(readable, |name| name.font_weight(FontWeight::SEMIBOLD))
                            .when(!readable, |name| {
                                name.text_size(px(14.)).text_color(rgb(pal().ink_2))
                            })
                            .child(row.name),
                    )
                    .when_some(row.detail, |item, detail| {
                        item.child(
                            div()
                                .text_size(px(14.))
                                .text_color(rgb(pal().ink_2))
                                .child(detail),
                        )
                    }),
            )
            .when_some(row.grace, |line, grace| {
                let now = time::OffsetDateTime::now_utc();
                line.child(pill(grace.text(w, now), grace.tone(now)).flex_none())
            })
    });
    div()
        .debug_selector(|| "rejection-panel".to_owned())
        .flex()
        .flex_col()
        .rounded(px(10.))
        .border_1()
        .border_color(rgb(pal().rule))
        .child(
            div()
                .flex()
                .items_center()
                .gap_3()
                .px_4()
                .py_3()
                .child(dot(pal().bad))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_w_0()
                        .gap_0p5()
                        .child(
                            div()
                                .text_size(px(16.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .child(w.status.rejected_title),
                        )
                        .child(note(if check.reasons.is_empty() {
                            (w.status.rejected_no_reason)(&sent)
                        } else {
                            (w.status.rejected_fix)(&sent)
                        })),
                ),
        )
        .children(rows)
}

/// Puts a step event into the rows of the join window: one row per step. The gateway sends a
/// start, then an end (or a wait) for the same step, so a later event of a step takes the row that
/// the earlier one made, and the list keeps the order in which the steps began.
fn record_step(rows: &mut Vec<JoinStep>, event: JoinStep) {
    match rows.iter_mut().find(|row| row.step == event.step) {
        Some(row) => *row = event,
        None => rows.push(event),
    }
}

/// Hands one step event of a call to the rows that the join window reads while the call runs.
fn take_step_event(steps: &Mutex<Vec<JoinStep>>, event: JoinStep) {
    let mut rows = steps.lock().unwrap_or_else(|e| e.into_inner());
    record_step(&mut rows, event);
}

/// Whether the note says the screen waits for the scheduled job. It does while the last lock
/// step is a wait; the end step that follows a wait stops it.
fn waiting_for_job_note(steps: &[JoinStep]) -> bool {
    steps
        .iter()
        .rev()
        .find(|step| step.title == WAITING_FOR_JOB)
        .is_some_and(|step| step.state == StepState::Waiting)
}

fn step_view(w: &Words, event: &JoinStep) -> Div {
    let done = event.state == StepState::Done;
    let text = library_text(w, &event.title);
    let detail = step_detail(w, event.detail.as_ref());
    let icon = if done {
        div()
            .size(px(18.))
            .flex_none()
            .mt(px(2.))
            .rounded_full()
            .bg(rgb(pal().good_fill))
            .flex()
            .items_center()
            .justify_center()
            .text_color(rgb(pal().on_fill))
            .text_size(px(11.))
            .font_weight(FontWeight::BOLD)
            .child("✓")
    } else {
        div()
            .size(px(18.))
            .flex_none()
            .mt(px(2.))
            .rounded_full()
            .border_2()
            .border_color(rgb(pal().blue))
    };
    div().flex().gap_3().items_start().child(icon).child(
        column()
            .gap_0p5()
            .child(div().font_weight(FontWeight::SEMIBOLD).child(text))
            .when(!detail.is_empty(), |view| view.child(note(detail))),
    )
}

/// A heading and one numbered note per line: what the owner approves with one button.
fn plan_list(heading: &str, lines: Vec<String>) -> Div {
    column()
        .gap_1p5()
        .child(label(heading.to_owned()))
        .children(lines.into_iter().enumerate().map(|(at, text)| {
            div()
                .flex()
                .gap_2()
                .child(
                    div()
                        .flex_none()
                        .w(px(22.))
                        .text_color(rgb(pal().muted))
                        .child(format!("{}.", at + 1)),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_size(px(14.))
                        .text_color(rgb(pal().ink_2))
                        .child(text),
                )
        }))
}

/// The gateway's answer to a check in the words of the language. An answer the app does not know
/// stays as the gateway sent it.
fn response_word(w: &Words, response: &str) -> String {
    match response {
        "accepted" => w.status.accepted_result,
        "denied" => w.status.denied_result,
        "warnings" => w.status.warnings_result,
        other => other,
    }
    .to_owned()
}

/// A value of a manifest change in the words of the language. A schedule is said as the status
/// screen says it. Other values are rules and their durations.
fn schedule_text(w: &Words, schedule: &Schedule) -> String {
    let line = schedule.to_string();
    let line = line.strip_prefix("Automatic claims: ").unwrap_or(&line);
    let line = &policy_text(w, line);
    let mut letters = line.chars();
    let first = letters
        .next()
        .map(|c| c.to_uppercase().collect::<String>())
        .unwrap_or_default();
    format!("{first}{}.", letters.as_str().trim_end_matches('.'))
}

/// The device status with the online parts, as the status screen shows it.
/// A join that stopped for lack of administrator rights, before it sent anything, is a screen with
/// a restart button. Any other failure is a text.
/// Whether the invitation field shows: the disclosure opened it, or it holds text, for example after a link.
fn invitation_field_open(open: bool, text: &str) -> bool {
    open || !text.is_empty()
}

/// The invitation that a pasted text names: the opi1 text of a join link, or the text itself.
/// A link that does not decode stays as pasted, so that the decoder gives its refusal.
fn pasted_invitation(text: &str) -> String {
    runner::link::invitation(text.trim()).unwrap_or_else(|_| text.to_string())
}

fn join_failure(error: &anyhow::Error, invitation: &str) -> Result<Outcome, String> {
    if error.is::<open_pact_client::NeedsElevation>() {
        Ok(Outcome::NeedsElevation)
    } else if let Some(needed) = error.downcast_ref::<open_pact_client::ApprovalNeeded>() {
        Ok(Outcome::ApprovalNeeded(needed.approved(), None))
    } else if let Some(changed) = error.downcast_ref::<open_pact_client::PlanChanged>() {
        // The device would do something else now than the list that was shown: show the new list.
        Ok(Outcome::ApprovalNeeded(changed.approved(), None))
    } else if error.is::<open_pact_client::ManifestChanged>() {
        Ok(Outcome::ManifestChanged(
            format!("{error:#}"),
            invitation.to_owned(),
        ))
    } else {
        // The cause alone: the scripts for IT wait in the Details for IT, see `join_scripts`.
        Err(open_pact_client::failure_of(error).cause)
    }
}

/// True when a click would start an administrator step of the computer-wide install (the release MSI
/// or the SYSTEM task) from an app that runs as administrator, which starts none (see
/// `engine::ELEVATED_REFUSAL`).
fn refused_while_elevated(operation: &Operation, system_route: bool, elevated: bool) -> bool {
    elevated
        && match operation {
            Operation::InstallForComputer => true,
            Operation::Schedule(true) => system_route && cfg!(windows),
            _ => false,
        }
}

/// The cause of a failure with the plain line that stands in place of its scripts. A cause that is
/// empty never falls back to `replacement` (the update text, say): it says that the change needs
/// administrator rights and where the script is.
fn failure_line(why: &str, replacement: &str, administrator: &str) -> String {
    if why.is_empty() {
        return administrator.to_owned();
    }
    [why, replacement]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

/// What a failed schedule change says on the main screen: its cause, and the scripts for IT apart.
fn schedule_failure(error: &anyhow::Error) -> (String, Vec<String>) {
    (
        open_pact_client::failure_of(error).cause,
        join_scripts(error),
    )
}

/// The scripts for IT that a failed join holds: a failed step of the setup gives them apart from its
/// text, and any other error that holds a script gives it with its cause cut out.
fn join_scripts(error: &anyhow::Error) -> Vec<String> {
    let mut scripts: Vec<String> = Vec::new();
    for link in error.chain() {
        if let Some(failed) = link.downcast_ref::<open_pact_client::SetupFailed>() {
            scripts.extend(failed.1.iter().cloned());
        }
    }
    for script in open_pact_client::failure_of(error).scripts {
        if !scripts.contains(&script) {
            scripts.push(script);
        }
    }
    scripts
}

/// What one read of the saved enrolment says about this device.
#[derive(Debug, PartialEq)]
enum Enrolment {
    NotEnrolled,
    Enrolled,
    /// The read failed: the state is unknown, which is not the same as "not joined".
    Unknown(Reason),
}

impl Enrolment {
    fn of(read: anyhow::Result<bool>) -> Self {
        match read {
            Ok(true) => Self::Enrolled,
            Ok(false) => Self::NotEnrolled,
            Err(error) if error.is::<open_pact_client::EnrolmentChanged>() => {
                Self::Unknown(Reason::Changed)
            }
            Err(error) => Self::Unknown(Reason::Failed(format!("{error:#}"))),
        }
    }
}

/// What the window does with the invitation of a join link, given the one read of the enrolment.
/// Only `Take` fills the input, stores the link in `AppView::link`, shows the invitation screen
/// and starts the preview. The other two leave the input, the stored link and the screen as they
/// are, except that `AlreadyJoined` may load the saved status.
#[derive(Debug, PartialEq)]
enum LinkDecision {
    Take,
    /// The device joined. `refresh`: the screen does not show the status yet.
    AlreadyJoined {
        refresh: bool,
    },
    /// The state is unknown. The reason goes to the error line.
    Unread(Reason),
}

fn link_decision(enrolment: Enrolment, screen: &Screen) -> LinkDecision {
    match enrolment {
        Enrolment::NotEnrolled => LinkDecision::Take,
        Enrolment::Enrolled => LinkDecision::AlreadyJoined {
            refresh: !matches!(screen, Screen::Status(_)),
        },
        Enrolment::Unknown(reason) => LinkDecision::Unread(reason),
    }
}

/// Whether what the system gave the app must wait: the app is busy (it opens, installs or joins),
/// or it waits for the command line tool. A note that came earlier would be overwritten by the end
/// of that work.
fn link_waits(busy: bool, screen: &Screen) -> bool {
    busy || matches!(screen, Screen::Install | Screen::Loading)
}

enum IncomingStep {
    Wait,
    /// A link that is too long, holds no invitation or is not a join link, with the reason.
    Note(runner::link::LinkError),
    /// The invitation of a link, checked.
    Invitation(String),
}

fn incoming_step(incoming: &runner::link::Incoming, waits: bool) -> IncomingStep {
    if waits {
        return IncomingStep::Wait;
    }
    match incoming {
        runner::link::Incoming::TooLong => IncomingStep::Note(runner::link::LinkError::TooLong),
        runner::link::Incoming::Link(url) => match runner::link::invitation(url) {
            Ok(opi1) => IncomingStep::Invitation(opi1),
            Err(error) => IncomingStep::Note(error),
        },
    }
}

/// Whether the saved state holds a join: an approval state or a manifest.
fn is_enrolled(status: &Report) -> bool {
    status.approval.state.is_some() || status.manifest.is_some()
}

/// The status after the one read of the enrolment, or `Outcome::Unreadable` when that read could
/// not tell. A report that disagrees with the read (the file changed in between) is unreadable
/// too, because the screen follows the read and never a second guess.
async fn read_status(session: &Session) -> Result<Outcome, String> {
    let first = Enrolment::of(session.is_enrolled());
    if let Enrolment::Unknown(reason) = first {
        return Ok(Outcome::Unreadable(Unreadable::read(reason)));
    }
    Ok(status_after_read(&first, status_of(session).await?))
}

fn status_after_read(first: &Enrolment, report: Report) -> Outcome {
    match first {
        Enrolment::Unknown(reason) => Outcome::Unreadable(Unreadable::read(reason.clone())),
        known if (*known == Enrolment::Enrolled) != is_enrolled(&report) => {
            Outcome::Unreadable(Unreadable::read(Reason::Changed))
        }
        _ => Outcome::Status(report),
    }
}

/// The outcome of a failed join, given the status read after it. A known state decides the screen.
/// An unknown one leaves the Joining screen for one that says so: the text of the failure and the
/// read error, and a way to read again.
/// The join that the owner starts from the review: the manifest they read and the key store of the
/// plan they saw, so that the join makes its key there and does not decide again.
fn join_operation(preview: &open_pact_client::JoinPreview, invitation: &str) -> Operation {
    Operation::Join(
        invitation.to_owned(),
        Some(preview.manifest_hash.clone()),
        None,
        preview.key_store(),
        preview.key_reuse(),
    )
}

/// The failed join of `Operation::Join` for `error`. An invitation refusal names its cause
/// alone, as a refusal that needs administrator rights does: its answer waits for IT, and the
/// install advice stays off the main screen.
fn failed_join_of(
    error: &anyhow::Error,
    failure: Result<Outcome, String>,
    saved: Result<Outcome, String>,
    reason: Option<String>,
) -> Result<Outcome, String> {
    let administrator = open_pact_client::is_invitation_refused(error);
    failed_join_as(failure, join_scripts(error), administrator, saved, reason)
}

/// Keeps the cause of a failed join on the main screen, with `administrator` saying whether the
/// cause stands alone: a refusal that needs administrator rights, or a refused invitation.
fn failed_join_as(
    failure: Result<Outcome, String>,
    scripts: Vec<String>,
    administrator: bool,
    saved: Result<Outcome, String>,
    reason: Option<String>,
) -> Result<Outcome, String> {
    let Err(why) = failure else {
        return failure;
    };
    Ok(match saved {
        Ok(Outcome::Status(status)) => {
            Outcome::JoinFailed(status, why, scripts, administrator, reason)
        }
        Ok(Outcome::Unreadable(unreadable)) => Outcome::Unreadable(Unreadable {
            join_failure: Some(why),
            key_reason: reason,
            ..unreadable
        }),
        Err(unread) => Outcome::Unreadable(Unreadable {
            join_failure: Some(why),
            state: Some(ReadState::Status(unread)),
            key_reason: reason,
        }),
        Ok(_) => Outcome::Unreadable(Unreadable {
            join_failure: Some(why),
            state: None,
            key_reason: reason,
        }),
    })
}

/// The review of `invitation`. The administrator check goes first, so that the owner does not
/// paste the invitation twice.
async fn preview_of(session: &Session, invitation: &str) -> Result<Outcome, String> {
    if session
        .join_needs_elevation()
        .map_err(|e| format!("{e:#}"))?
    {
        return Ok(Outcome::NeedsElevation);
    }
    session
        .join_preview(invitation)
        .await
        .map(|preview| Outcome::Preview(preview, invitation.to_owned()))
        .map_err(|e| format!("{e:#}"))
}

/// The manifest of this device, read by the core. A manifest that cannot be read is none, and the
/// status screen then judges no item.
/// The reading of the version number of the signed rules: the hash that the company history names
/// as signed here, and its number.
type VersionRead = std::pin::Pin<
    Box<
        dyn std::future::Future<
                Output = Result<Option<(open_pact_core::ManifestHash, i64)>, String>,
            >,
    >,
>;
type VersionSource = std::rc::Rc<dyn Fn(&Engine, &Path) -> VersionRead>;
/// The signed and the enforced hash of a status.
type VersionKey = (
    open_pact_core::ManifestHash,
    Option<open_pact_core::ManifestHash>,
);

/// How the log of the Details for IT words the end of the read, in the words of the language.
fn version_summary(
    version: &Option<(open_pact_core::ManifestHash, i64)>,
    w: &runner::words::Words,
) -> String {
    match version {
        Some((_, number)) => (w.status.rules_version_name)(*number),
        None => w.status.rules_version_unknown.to_owned(),
    }
}

/// Reads the company history on the runtime and gives the version that this device signed.
#[cfg_attr(test, allow(dead_code))]
fn read_rules_version(engine: &Engine, installed: &Path) -> VersionRead {
    let installed = installed.to_path_buf();
    Box::pin(
        engine.call("Company rules version", version_summary, async move {
            let session = session_of(&installed)?;
            let rules = session
                .company_rules()
                .await
                .map_err(|e| format!("{e:#}"))?;
            Ok(rules_view::signed_version(&rules))
        }),
    )
}

fn held_manifest_of(installed: &Path) -> Option<Manifest> {
    session_of(installed)
        .ok()
        .and_then(|session| std::fs::read_to_string(session.home().join("manifest.toml")).ok())
        .and_then(|text| held_manifest(&text))
}

/// Whether the app names the key file of the device key: only on Windows. A test names it on every
/// system, so that it can read what the card does when it opens.
fn names_key_file() -> bool {
    cfg!(windows) || cfg!(test)
}

/// The key file that the device key is, on Windows. Another OS keeps a file only as a fallback that
/// the owner did not choose, and the screen names none.
fn key_file_of(installed: &Path, windows: bool) -> Option<PathBuf> {
    if !windows {
        return None;
    }
    let session = session_of(installed).ok()?;
    open_pact_client::device_key_file(session.home())
}

/// Why the device key is a file: the `key_file_reason` of the step that enrols the device, whether
/// that step ran or was skipped because the join resumed.
fn key_reason_of(steps: &[JoinStep]) -> Option<String> {
    steps
        .iter()
        .filter(|step| step.step == 3)
        .find_map(|step| step.detail.as_ref()?.get("key_file_reason")?.as_str())
        .map(str::to_owned)
}

/// The session of this device. A test never reaches the profile of the user or a real tool: its
/// session lives in a folder of the temp directory beside a tool that does not exist.
fn session_of(installed: &Path) -> Result<Session, String> {
    #[cfg(test)]
    {
        refuse_outside_temp(installed);
        let home = installed.with_file_name("home");
        Session::open(Some(home), installed.to_path_buf()).map_err(|error| format!("{error:#}"))
    }
    #[cfg(not(test))]
    engine::session(installed)
}

/// The tool that a test gives the app: an absolute path in the temp directory, where no file is.
#[cfg(test)]
fn test_tool() -> PathBuf {
    std::env::temp_dir()
        .join("open-pact-app-test")
        .join("open-pact-client")
}

/// A test starts no command that is not in the temp directory: a real tool and the profile of the
/// user are out of reach of a test.
#[cfg(test)]
fn refuse_outside_temp(path: &Path) {
    assert!(
        path.is_absolute() && path.starts_with(std::env::temp_dir()),
        "a test must not run a command at {}: give the app a tool in the temp directory",
        path.display()
    );
}

/// Whether the registry says that the open-pact MSI is installed for the whole computer and its
/// folder holds the client program (a registry entry of a half-removed install is not enough). A test
/// reads no registry: it sets `machine_msi_present` itself, and this says nothing.
fn machine_msi_registered() -> Option<bool> {
    if cfg!(test) || !cfg!(windows) {
        None
    } else {
        Some(ownership::msi_client_present())
    }
}

/// The outcome of an update that the script wrote since the last read, as the banner shows it. A
/// test reads no file of the user.
fn pending_update_outcome() -> UpdateState {
    if cfg!(test) {
        UpdateState::None
    } else {
        update::pending_state()
    }
}

async fn status_of(session: &Session) -> Result<Report, String> {
    session.status(true).await.map_err(|e| format!("{e:#}"))
}

/// The outcome of the install for the whole computer, from how its steps ended: `restart` (Windows
/// has to restart), the `failure` of the install or of the task that followed it, and the status
/// read after them. A failure or a failed read never loses the restart notice, and a status that
/// could be read refreshes the install button.
fn computer_install_outcome(
    restart: bool,
    failure: Option<String>,
    status: Result<Report, String>,
) -> Result<Outcome, String> {
    Ok(match (failure, status) {
        (None, Ok(status)) => Outcome::ComputerInstalled(status, restart),
        (None, Err(read)) => Outcome::ComputerInstallFailed(None, restart, read),
        (Some(why), Ok(status)) => Outcome::ComputerInstallFailed(Some(status), restart, why),
        (Some(why), Err(_)) => Outcome::ComputerInstallFailed(None, restart, why),
    })
}

impl Render for AppView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let w = self.lang.words();
        self.narrow = window.viewport_size().width < px(NARROW_WIDTH);
        // A check just ended on the status screen: the page scrolls to the Check now button and its
        // line, because the focus move alone does not scroll.
        if self.refocus_check && matches!(self.screen, Screen::Status(_)) {
            // The page is shared by every screen: a scroll that waits for the next frame is dropped
            // when another screen is shown by then.
            let anchor = self.check_anchor.clone();
            let scroll = self.page_scroll.clone();
            let entity = cx.entity();
            // The controls of the check area. Where the keyboard focus is when the scroll lands
            // decides who wins.
            let check_area: Vec<FocusHandle> = {
                let zones = self.zones.borrow();
                ["check", "checks"]
                    .into_iter()
                    .filter_map(|name| zones.get(name).map(|zone| zone.handle.clone()))
                    .collect()
            };
            window.on_next_frame(move |window, cx| {
                if !matches!(entity.read(cx).screen, Screen::Status(_)) {
                    return;
                }
                // `scroll_to` writes the offset one frame later. The offset of this frame is kept,
                // and given back after that write when the user has moved the focus out of the check
                // area by then: the focus scroll of that control wins over the deferred scroll.
                let kept = std::rc::Rc::new(std::cell::Cell::new(None));
                window.on_next_frame({
                    let (kept, scroll) = (kept.clone(), scroll.clone());
                    move |_, _| kept.set(Some(scroll.offset()))
                });
                anchor.scroll_to(window, cx);
                let on_status = entity.clone();
                window.on_next_frame(move |window, cx| {
                    // The write above moved the page. It is dropped when another screen is shown by
                    // now, and when the user has moved the focus out of the check area.
                    let shown = matches!(on_status.read(cx).screen, Screen::Status(_));
                    let left = window.focused(cx).is_some()
                        && !check_area
                            .iter()
                            .any(|handle| handle.contains_focused(window, cx));
                    if let (true, Some(offset)) = (!shown || left, kept.get()) {
                        scroll.set_offset(offset);
                    }
                });
                // The scroll moves no pixel until the page is drawn again.
                let view = entity.entity_id();
                window.on_next_frame(move |_, cx| cx.notify(view));
            });
        }
        // The title bar call of Windows cannot show its failure without a console.
        if let Some(failure) = runner::desktop::take_frame_failure() {
            self.engine
                .log
                .record("Title bar colour", Err::<String, _>(failure));
        }
        // The disclosure opened the invitation field: the keyboard goes to it.
        if std::mem::take(&mut self.invitation_focus) && self.invitation_open {
            let focus = self.invitation.read(cx).focus_handle(cx);
            window.focus(&focus, cx);
        }
        let content = self.content(cx);
        // The status button took the flag if it was drawn; on another screen it lapses.
        self.refocus_check = false;
        let (lang, theme) = (self.lang, self.theme);
        self.language_choice.update(cx, |choice, cx| {
            choice.show(
                w.chrome.language_label,
                vec!["Čeština".into(), "English".into()],
                vec![IconName::Globe, IconName::Globe],
                lang,
                cx,
            )
        });
        self.theme_choice.update(cx, |choice, cx| {
            choice.show(
                w.theme.label,
                vec![
                    w.theme.light.into(),
                    w.theme.dark.into(),
                    w.theme.system.into(),
                ],
                runner::desktop::theme_icons(),
                theme,
                cx,
            )
        });
        let (language, appearance) = (self.language_choice.clone(), self.theme_choice.clone());
        // A save error sits beside the switches, in the fixed header, so it is in view on every page.
        let save_errors = div()
            .id("save-errors")
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .text_size(px(12.))
            .text_color(rgb(pal().bad))
            .children(
                self.language_save
                    .as_ref()
                    .map(|failure| (w.chrome.save_failed)(&failure.text(w))),
            )
            .children(
                self.theme_save
                    .as_ref()
                    .map(|failure| (w.theme.save_failed)(&failure.text(w))),
            );
        // The element exists only with an error: an empty one would still take a gap of the row.
        let has_error = self.language_save.is_some() || self.theme_save.is_some();
        let switch = div()
            .flex()
            .flex_wrap()
            .items_center()
            .justify_end()
            .gap_x_4()
            .gap_y_1()
            .when(has_error, |row| row.child(save_errors))
            .child(appearance)
            .child(language);
        // One readable column, centred, so a wide or full-screen window does not stretch lines.
        let mut page = column().w_full().min_w_0().max_w(px(960.)).gap_4();
        if let Some(old) = &self.old_copy {
            page = page.child(banner(
                (w.chrome.old_zip_copy)(&old.display().to_string()),
                pal().blue_ink,
                pal().blue_wash,
            ));
        }
        if let Some(copies) = self.copies_view(cx) {
            page = page.child(copies);
        }
        page = page.child(content);
        // The loading screen names its step itself.
        if self.busy && !matches!(self.screen, Screen::Loading) {
            let waiting = waiting_for_job_note(&self.steps);
            page = page.child(note(if waiting {
                w.chrome.waiting_for_job
            } else {
                w.chrome.working
            }));
        }
        if let Some(text) = self.error_text() {
            // The restart note is a warning, not a failure.
            let (ink, wash) = if self.error.as_ref().is_some_and(Notice::is_note) {
                (pal().warn_ink, pal().warn_wash)
            } else {
                (pal().bad, pal().bad_wash)
            };
            page = page.child(banner(text, ink, wash));
        }
        if let Some(failure) = &self.language_load {
            page = page.child(banner(
                (w.chrome.load_failed)(&failure.text(w)),
                pal().bad,
                pal().bad_wash,
            ));
        }
        // The "What's new" button of an offered update: the app builds it, so a GUI check can find it.
        let whats_new = self.update.offered().is_some().then(|| {
            Button::new("whats-new")
                .label(w.update.whats_new_button)
                .small()
                .ghost()
                .on_click(cx.listener(|this, _, window, cx| this.open_offer_notes(window, cx)))
                .probe("whats-new-button")
                .role("button")
                .into_any_element()
        });
        let banner = update_banner(
            w,
            &self.update,
            self.busy,
            cx.listener(|this, _, _, cx| this.start_app_update(cx)),
            Some(Box::new(cx.listener(|this, _, _, cx| {
                if !this.busy {
                    runner::desktop::restart_app(&this.update, cx, &this.runner);
                }
            }))),
            whats_new,
        );
        let notice = self.just_updated_notice(cx);
        // The cards of the status screen lie on a warm page; every other screen stays white.
        let page_color = match &self.screen {
            Screen::Status(status) if status.approval.state != Some(DeviceStatus::Revoked) => {
                pal().card_page
            }
            _ => pal().page,
        };
        // The switches stay above the page, so they never scroll out of the reach of the keyboard.
        let header = div()
            .flex()
            .flex_none()
            .justify_center()
            .px_7()
            .pt_4()
            .pb_2()
            .bg(rgb(page_color))
            .child(
                div()
                    .w_full()
                    .max_w(px(960.))
                    .debug_selector(|| "switches".to_owned())
                    .child(switch),
            );
        let scrolled = self.page_scroll.clone();
        let page = div()
            .id("client")
            .flex()
            .flex_col()
            .items_center()
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .track_scroll(&self.page_scroll)
            .p_7()
            .child(page)
            .probe("client-page")
            .scroll_y()
            .scroll_offset(move || scrolled.offset());
        div()
            .size_full()
            .flex()
            .flex_col()
            .pt(px(runner::desktop::TOP_INSET))
            .bg(rgb(page_color))
            .text_color(rgb(pal().ink))
            .text_size(px(15.))
            .children(banner)
            .children(notice)
            .child(header)
            .child(page)
            .child(terminal_drawer_with(
                w,
                self.terminal,
                || {
                    Details::operations(w, &self.engine.log, &self.runner)
                        .with_schedule(w, self.schedule_line())
                },
                StripCopy {
                    note: self.copy_note.outcome(),
                    on_copy: Box::new({
                        let view = cx.weak_entity();
                        move |text, _, cx| {
                            let _ = view.update(cx, |this, cx| {
                                copy_text(this, cx, text, |view| &mut view.copy_note)
                            });
                        }
                    }),
                },
                cx.listener(|this, _, _, cx| {
                    this.terminal = !this.terminal;
                    cx.notify();
                }),
            ))
    }
}

/// Saves the running version as the last one seen. A failure is printed, and the notice shows
/// again at the next start.
fn save_last_seen(path: Option<&std::path::Path>) {
    if let Some(failure) = lang::save_last_seen(path, update::CURRENT) {
        eprintln!("Cannot save the last seen version: {failure:?}");
    }
}

/// The release notes of this version, which build.rs embeds when the repository has them.
#[cfg(has_release_notes)]
const RELEASE_NOTES: Option<&str> =
    Some(include_str!(concat!(env!("OUT_DIR"), "/release-notes.md")));
#[cfg(not(has_release_notes))]
const RELEASE_NOTES: Option<&str> = None;

fn main() {
    // One window per session: a second process brings the first window to the front and ends, before
    // it reads any outcome file or opens a window of its own.
    runner::single_window::claim_or_exit(runner::update::App::Client, APP_NAME);
    runner::zone::read_start_offset();
    #[cfg(all(feature = "snapshot", target_os = "macos"))]
    if let Some(output) = std::env::var_os("OPEN_PACT_SHOTS") {
        snapshots(PathBuf::from(output));
        return;
    }
    runner::tool_path();
    let runner = Runner::default();
    let (lang, language_load) = lang::start_language(lang::settings_path().as_deref());
    let theme = lang::start_theme(lang::settings_path().as_deref());
    // A first start records the version and shows nothing; a newer version than the last one that
    // started shows the notice after an update (see `runner::whats_new::at_start`).
    let last_seen = lang::start_last_seen(lang::settings_path().as_deref());
    let just_updated = match whats_new::at_start(last_seen.as_deref(), update::CURRENT) {
        whats_new::Start::Record => {
            save_last_seen(lang::settings_path().as_deref());
            false
        }
        whats_new::Start::Updated => true,
        whats_new::Start::Nothing => false,
    };
    let engine = Engine::start(lang.words()).expect("the background runtime");
    // Join links reach the app as an argument (a new process, on Windows) or from the system while
    // it runs (macOS). Both go to the window through one channel.
    let queue = runner::link::LinkQueue::default();
    let incoming = queue.receiver();
    // The link of the command line goes in first, before the receiver of second processes starts:
    // a link that the receiver has confirmed is never dropped for it. A full queue refuses; it
    // never evicts.
    for argument in std::env::args().skip(1) {
        if argument.to_ascii_lowercase().starts_with("open-pact:") && !queue.try_push(argument) {
            eprintln!("Too many open-pact:// links on the command line: the rest were not opened.");
        }
    }
    #[cfg(windows)]
    engine.log.record(
        "Register open-pact:// links",
        std::env::current_exe()
            .and_then(|exe| runner::link::register_windows(&exe))
            .map(|how| match how {
                runner::link::Registration::Machine { .. } => runner::engine::Said::of(|w| {
                    library_text(w, "The machine install registers open-pact:// links (HKLM)")
                }),
                runner::link::Registration::User => runner::engine::Said::of(|w| {
                    library_text(w, "open-pact:// links open this app")
                }),
            })
            .map_err(|e| e.to_string()),
    );
    // The machine package closes this app for an upgrade. Restart Manager opens it again after an
    // upgrade that the signed-in user runs.
    #[cfg(windows)]
    engine.log.record(
        "Register the restart after an upgrade",
        runner::restart::at_start(runner::restart::register_application_restart)
            .map(|text| runner::engine::Said::of(|w| library_text(w, &text))),
    );
    // A second process that was given a link hands it to this window with a message; the link goes
    // into the same queue as a link of the command line.
    #[cfg(windows)]
    engine.log.record(
        "Receive links of a second start",
        runner::single_window::receive_links(runner::update::App::Client, queue.clone()),
    );
    let bundled = std::env::current_exe()
        .map_err(|e| e.to_string())
        .and_then(|path| client::bundled_path(&path))
        .unwrap_or_else(|_| PathBuf::from(client::cli_name()));
    // The OS job runs the installed copy, never a copy on PATH. After a macOS package install that
    // copy is the one inside the app, which the package upgrades: the app has no second copy to keep.
    let kind = std::env::current_exe()
        .map(|exe| client::install_kind(&runner, &exe))
        .unwrap_or(client::InstallKind::Direct);
    let installed = match kind {
        client::InstallKind::MacPackage(client::Package::Client) => bundled.clone(),
        _ => client::installed_path().unwrap_or_else(|_| bundled.clone()),
    };
    let old_copy = client::old_zip_copy_here(kind);
    // macOS confirms no link to its sender, so a full queue drops its oldest link for the newest.
    let open_urls = move |urls: Vec<String>| {
        for url in urls {
            queue.push_newest(url);
        }
    };
    let package = matches!(
        kind,
        client::InstallKind::MacPackage(client::Package::Client)
    );
    launch(
        APP_NAME,
        520.,
        680.,
        Some((MIN_WIDTH, MIN_HEIGHT)),
        Start { lang, theme },
        open_urls,
        move |window, cx| {
            cx.new(|cx| {
                let mut app = AppView::new(
                    Screen::Loading,
                    engine,
                    runner,
                    bundled,
                    installed,
                    window,
                    cx,
                );
                app.lang = lang;
                app.theme = theme;
                app.language_load = language_load;
                app.just_updated = just_updated;
                app.old_copy = old_copy;
                app.package = package;
                app.tray = engine::own_tray();
                app.menu_bar = lang::start_menu_bar(app.menu_bar_settings.as_deref());
                // The item hides itself in another process: the window shows the file again
                // whenever it comes to the front, not only at the next status refresh.
                cx.observe_window_activation(window, |app, window, cx| {
                    if window.is_window_active() && app.read_menu_bar() {
                        cx.notify();
                    }
                })
                .detach();
                app.status_clock = Some(AppView::status_clock(cx));
                let exe = std::env::current_exe().unwrap_or_default();
                app.windows = cfg!(windows);
                app.msi = cfg!(windows)
                    && update::windows_install_here(&exe.to_string_lossy())
                        == update::WindowsInstall::Msi;
                // What an update that ran before the app closed said (a failure, or a restart of
                // Windows that is still due).
                app.update = update::pending_state();
                app.run(Operation::Open, cx);
                // A link that arrives while the app opens waits until the screen can take it.
                cx.spawn_in(window, async move |this, cx| {
                    while let Ok(item) = incoming.recv().await {
                        loop {
                            let step = this.update_in(cx, |view, window, cx| {
                                view.open_incoming(&item, window, cx)
                            });
                            if !matches!(step, Ok(LinkStep::Waiting)) {
                                break;
                            }
                            cx.background_executor()
                                .timer(Duration::from_millis(200))
                                .await;
                        }
                    }
                })
                .detach();
                let runner = app.runner.clone();
                watch_updates(cx, runner.clone(), |view: &mut AppView| &mut view.update);
                runner::desktop::watch_outcome(
                    cx,
                    |view: &mut AppView| &mut view.update,
                    |view: &AppView| view.busy,
                    |view: &mut AppView, failure: UpdateState| view.note_update_failure(failure),
                    |view: &mut AppView, cx: &mut Context<AppView>| view.late_install_ended(cx),
                );
                handle_check_for_updates(
                    cx,
                    runner,
                    |view: &AppView| view.lang.words(),
                    |view: &mut AppView| &mut view.update,
                );
                app
            })
        },
    );
}

/// The sample removal list with the note about how the app is removed replaced by `app`.
#[cfg(all(feature = "snapshot", target_os = "macos"))]
fn with_app_note(app: client::AppInstall) -> (UninstallPlan, Vec<RemovalNote>) {
    let (plan, mut notes) = runner::samples::uninstall_plan();
    notes[0] = RemovalNote::App(app);
    (plan, notes)
}

#[cfg(all(feature = "snapshot", target_os = "macos"))]
fn snapshots(output: PathBuf) {
    use runner::samples;
    let step = |step: u8, title: &str, state: StepState| open_pact_client::JoinStep {
        step,
        title: title.into(),
        state,
        detail: None,
    };
    let revoked = || {
        let mut report = samples::report(open_pact_client::status::Verdict::ActionNeeded, 2);
        report.approval.state = Some(DeviceStatus::Revoked);
        report
    };
    let status = || samples::report(open_pact_client::status::Verdict::ActionNeeded, 2);
    let copy = OtherCopy::new(
        "/opt/fictional/bin/open-pact-client".into(),
        ownership::Source::Homebrew,
    );
    for (name, screen) in [
        ("client-0-loading", Screen::Loading),
        ("client-0-loading-cs", Screen::Loading),
        ("client-0-package-broken", Screen::Loading),
        ("client-0-package-broken-cs", Screen::Loading),
        ("client-0-install", Screen::Install),
        ("client-0-install-cs", Screen::Install),
        ("client-0-install-420", Screen::Install),
        ("client-0-install-420-cs", Screen::Install),
        ("client-0-install-460", Screen::Install),
        ("client-0-loading-420", Screen::Loading),
        ("client-1-invitation-420", Screen::Invitation),
        ("client-1-invitation-open-420", Screen::Invitation),
        (
            "client-2-review-420",
            Screen::Review(Arc::new(samples::preview()), "opi1:fictional".into()),
        ),
        ("client-4-action-420", Screen::Status(Arc::new(status()))),
        ("client-4-action-420-cs", Screen::Status(Arc::new(status()))),
        ("client-4-action-460", Screen::Status(Arc::new(status()))),
        ("client-b-fix", Screen::Status(Arc::new(samples::report_card_fix()))),
        ("client-b-fix-cs", Screen::Status(Arc::new(samples::report_card_fix()))),
        ("client-b-fix-420", Screen::Status(Arc::new(samples::report_card_fix()))),
        ("client-b-fix-420-cs", Screen::Status(Arc::new(samples::report_card_fix()))),
        ("client-b-good", Screen::Status(Arc::new(samples::report_card_good()))),
        ("client-b-good-cs", Screen::Status(Arc::new(samples::report_card_good()))),
        ("client-b-good-420", Screen::Status(Arc::new(samples::report_card_good()))),
        ("client-b-good-420-cs", Screen::Status(Arc::new(samples::report_card_good()))),
        ("client-b-dashboard", Screen::Status(Arc::new(samples::report_dashboard()))),
        ("client-b-dashboard-cs", Screen::Status(Arc::new(samples::report_dashboard()))),
        // The company history has not arrived: the rules card has no number.
        ("client-b-dashboard-loading", Screen::Status(Arc::new(samples::report_dashboard()))),
        ("client-b-dashboard-loading-cs", Screen::Status(Arc::new(samples::report_dashboard()))),
        // The narrowest window that the app opens in.
        ("client-b-dashboard-420", Screen::Status(Arc::new(samples::report_dashboard()))),
        ("client-b-dashboard-420-cs", Screen::Status(Arc::new(samples::report_dashboard()))),
        ("client-b-dashboard-loading-420", Screen::Status(Arc::new(samples::report_dashboard()))),
        ("client-b-dashboard-loading-420-cs", Screen::Status(Arc::new(samples::report_dashboard()))),
        ("client-n-lost-response", Screen::Status(Arc::new(samples::report_lost_response()))),
        ("client-m-current-state", Screen::Status(Arc::new(samples::report_current_state()))),
        ("client-m-current-state-cs", Screen::Status(Arc::new(samples::report_current_state()))),
        ("client-m-current-state-420", Screen::Status(Arc::new(samples::report_current_state()))),
        ("client-m-current-state-420-cs", Screen::Status(Arc::new(samples::report_current_state()))),
        ("client-n-check-running", Screen::Status(Arc::new(samples::report_good()))),
        ("client-n-check-running-cs", Screen::Status(Arc::new(samples::report_good()))),
        ("client-n-check-running-420", Screen::Status(Arc::new(samples::report_good()))),
        ("client-n-check-running-420-cs", Screen::Status(Arc::new(samples::report_good()))),
        ("client-n-check-done", Screen::Status(Arc::new(samples::report_good()))),
        ("client-n-check-done-cs", Screen::Status(Arc::new(samples::report_good()))),
        ("client-n-check-done-420", Screen::Status(Arc::new(samples::report_good()))),
        ("client-n-check-done-420-cs", Screen::Status(Arc::new(samples::report_good()))),
        ("client-n-check-rejected-420", Screen::Status(Arc::new(samples::report_good()))),
        ("client-n-check-rejected-420-cs", Screen::Status(Arc::new(samples::report_good()))),
        ("client-n-check-locked-420", Screen::Status(Arc::new(samples::report_good()))),
        ("client-n-check-locked-420-cs", Screen::Status(Arc::new(samples::report_good()))),
        ("client-p-password-length", Screen::Status(Arc::new(samples::report_current_state()))),
        ("client-p-password-length-cs", Screen::Status(Arc::new(samples::report_current_state()))),
        ("client-p-password-length-420", Screen::Status(Arc::new(samples::report_current_state()))),
        ("client-p-password-length-420-cs", Screen::Status(Arc::new(samples::report_current_state()))),
        ("client-8-denied-420", Screen::Status(Arc::new(samples::report_denied()))),
        ("client-8-denied-420-cs", Screen::Status(Arc::new(samples::report_denied()))),
        (
            "client-9-actions-420",
            Screen::Status(Arc::new(samples::report_needs_action())),
        ),
        (
            "client-9-actions-420-cs",
            Screen::Status(Arc::new(samples::report_needs_action())),
        ),
        (
            "client-g-uninstall-420",
            Screen::Uninstall(Arc::new(with_app_note(client::AppInstall::MacosPackage))),
        ),
        (
            "client-g-uninstall-420-cs",
            Screen::Uninstall(Arc::new(with_app_note(client::AppInstall::MacosPackage))),
        ),
        ("client-k-cli-issues", Screen::Status(Arc::new(samples::report_cli_issues()))),
        ("client-k-cli-issues-cs", Screen::Status(Arc::new(samples::report_cli_issues()))),
        ("client-k-cli-issues-420-cs", Screen::Status(Arc::new(samples::report_cli_issues()))),
        ("client-n-lock-sum", Screen::Status(Arc::new(samples::report_screen_lock()))),
        ("client-n-lock-sum-cs", Screen::Status(Arc::new(samples::report_screen_lock()))),
        ("client-n-lock-sum-420", Screen::Status(Arc::new(samples::report_screen_lock()))),
        ("client-n-lock-sum-420-cs", Screen::Status(Arc::new(samples::report_screen_lock()))),
        ("client-n-lock-sources", Screen::Status(Arc::new(samples::report_screen_lock()))),
        ("client-n-lock-sources-cs", Screen::Status(Arc::new(samples::report_screen_lock()))),
        ("client-n-lock-now", Screen::Status(Arc::new(samples::report_screen_lock()))),
        ("client-n-lock-now-cs", Screen::Status(Arc::new(samples::report_screen_lock()))),
        ("client-n-lock-never", Screen::Status(Arc::new(samples::report_screen_lock()))),
        ("client-n-lock-never-cs", Screen::Status(Arc::new(samples::report_screen_lock()))),
        ("client-n-lock-ups", Screen::Status(Arc::new(samples::report_screen_lock()))),
        ("client-1-invitation", Screen::Invitation),
        ("client-1-invitation-link", Screen::Invitation),
        ("client-1-invitation-open", Screen::Invitation),
        ("client-1-invitation-cs", Screen::Invitation),
        (
            "client-2-review",
            Screen::Review(Arc::new(samples::preview()), "opi1:fictional".into()),
        ),
        (
            "client-2-review-cs",
            Screen::Review(Arc::new(samples::preview()), "opi1:fictional".into()),
        ),
        (
            "client-g-uninstall",
            Screen::Uninstall(Arc::new(samples::uninstall_plan())),
        ),
        (
            "client-g-uninstall-cs",
            Screen::Uninstall(Arc::new(samples::uninstall_plan())),
        ),
        (
            "client-g2-uninstall-package",
            Screen::Uninstall(Arc::new(with_app_note(client::AppInstall::MacosPackage))),
        ),
        (
            "client-g2-uninstall-package-cs",
            Screen::Uninstall(Arc::new(with_app_note(client::AppInstall::MacosPackage))),
        ),
        (
            "client-g3-uninstall-msi",
            Screen::Uninstall(Arc::new(with_app_note(client::AppInstall::WindowsInstaller))),
        ),
        (
            "client-g3-uninstall-msi-cs",
            Screen::Uninstall(Arc::new(with_app_note(client::AppInstall::WindowsInstaller))),
        ),
        (
            "client-3-joining",
            Screen::Joining(vec![
                step(1, "Signed and enrolled", StepState::Done),
                step(5, "Approved", StepState::Done),
                step(6, "Running the first check", StepState::Started),
            ]),
        ),
        ("client-3-needs-admin", Screen::NeedsAdmin),
        ("client-3-needs-admin-link", Screen::NeedsAdmin),
        ("client-3-needs-admin-link-cs", Screen::NeedsAdmin),
        ("client-3-unreadable", Screen::Unreadable),
        ("client-3-unreadable-cs", Screen::Unreadable),
        ("client-4-action", Screen::Status(Arc::new(status()))),
        (
            "client-4-already-joined",
            Screen::Status(Arc::new(status())),
        ),
        (
            "client-4-already-joined-cs",
            Screen::Status(Arc::new(status())),
        ),
        (
            "client-5-good",
            Screen::Status(Arc::new(samples::report_good())),
        ),
        (
            "client-r-rules",
            Screen::Rules(Arc::new(samples::rules_checked())),
        ),
        (
            "client-r-rules-cs",
            Screen::Rules(Arc::new(samples::rules_checked())),
        ),
        (
            "client-r-rules-420",
            Screen::Rules(Arc::new(samples::rules_checked())),
        ),
        (
            "client-r-rules-waiting",
            Screen::Rules(Arc::new(samples::rules_waiting())),
        ),
        (
            "client-r-rules-waiting-cs",
            Screen::Rules(Arc::new(samples::rules_waiting())),
        ),
        (
            "client-b-waiting",
            Screen::Status(Arc::new(samples::report_card_waiting())),
        ),
        (
            "client-b-waiting-cs",
            Screen::Status(Arc::new(samples::report_card_waiting())),
        ),
        (
            "client-b-pending",
            Screen::Status(Arc::new(samples::report_pending_rules())),
        ),
        (
            "client-b-pending-cs",
            Screen::Status(Arc::new(samples::report_pending_rules())),
        ),
        (
            "client-b-pending-fix",
            Screen::Status(Arc::new(samples::report_pending_and_fix())),
        ),
        (
            "client-b-pending-fix-cs",
            Screen::Status(Arc::new(samples::report_pending_and_fix())),
        ),
        (
            "client-b-pending-denied",
            Screen::Status(Arc::new(samples::report_pending_denied())),
        ),
        (
            "client-b-pending-denied-cs",
            Screen::Status(Arc::new(samples::report_pending_denied())),
        ),
        (
            "client-b-waiting-job",
            Screen::Status(Arc::new(samples::report_card_waiting_job())),
        ),
        (
            "client-b-waiting-job-cs",
            Screen::Status(Arc::new(samples::report_card_waiting_job())),
        ),
        (
            "client-b-waiting-job-older-cs",
            Screen::Status(Arc::new(samples::report_card_waiting_job_older())),
        ),
        (
            "client-s-language-open",
            Screen::Status(Arc::new(samples::report_card_good())),
        ),
        (
            "client-s-language-open-cs",
            Screen::Status(Arc::new(samples::report_card_good())),
        ),
        (
            "client-s-theme-open",
            Screen::Status(Arc::new(samples::report_card_good())),
        ),
        (
            "client-s-theme-open-cs",
            Screen::Status(Arc::new(samples::report_card_good())),
        ),
        (
            "client-r-rules-unknown",
            Screen::Rules(Arc::new(samples::rules_checked())),
        ),
        (
            "client-r-rules-split",
            Screen::Rules(Arc::new(samples::rules_split_views())),
        ),
        (
            "client-r-rules-unavailable",
            Screen::Rules(Arc::new(samples::rules_unavailable())),
        ),
        (
            "client-r-rules-alarm",
            Screen::Rules(Arc::new(samples::rules_alarm())),
        ),
        ("client-t-sent-empty", Screen::Sent(Arc::new(samples::sent_data_empty()))),
        ("client-t-sent-empty-cs", Screen::Sent(Arc::new(samples::sent_data_empty()))),
        ("client-t-sent-folded", Screen::Sent(Arc::new(samples::sent_data()))),
        ("client-t-sent-expanded", Screen::Sent(Arc::new(samples::sent_data()))),
        ("client-t-sent-expanded-cs", Screen::Sent(Arc::new(samples::sent_data()))),
        ("client-t-sent-expanded-420", Screen::Sent(Arc::new(samples::sent_data()))),
        ("client-t-sent-expanded-foreign", Screen::Sent(Arc::new(samples::sent_data_foreign()))),
        ("client-t-sent-raw", Screen::Sent(Arc::new(samples::sent_data()))),
        ("client-t-sent-damaged", Screen::Sent(Arc::new(samples::sent_data_damaged()))),
        ("client-t-sent-older", Screen::Sent(Arc::new(samples::sent_data_long(60)))),
        (
            "client-6-changed",
            Screen::Changed(Arc::new((samples::changes(), false))),
        ),
        (
            "client-6-changed-schedule-420",
            Screen::Changed(Arc::new(samples::changes_vpn_schedule())),
        ),
        (
            "client-6-changed-schedule-420-cs",
            Screen::Changed(Arc::new(samples::changes_vpn_schedule())),
        ),
        (
            "client-6-changed-schedule-cs",
            Screen::Changed(Arc::new(samples::changes_vpn_schedule())),
        ),
        ("client-4-action-cs", Screen::Status(Arc::new(status()))),
        ("client-5-good-cs", Screen::Status(Arc::new(samples::report_good()))),
        ("client-8-denied-cs", Screen::Status(Arc::new(samples::report_denied()))),
        ("client-9-actions-cs", Screen::Status(Arc::new(samples::report_needs_action()))),
        ("client-7-revoked", Screen::Status(Arc::new(revoked()))),
        ("client-7-revoked-cs", Screen::Status(Arc::new(revoked()))),
        ("client-8-denied", Screen::Status(Arc::new(samples::report_denied()))),
        ("client-8-denied-1512", Screen::Status(Arc::new(samples::report_denied()))),
        ("client-8-denied-2560", Screen::Status(Arc::new(samples::report_denied()))),
        (
            "client-9-actions",
            Screen::Status(Arc::new(samples::report_needs_action())),
        ),
        (
            "client-9-actions-2560",
            Screen::Status(Arc::new(samples::report_needs_action())),
        ),
        (
            "client-a-vpn-only",
            Screen::Status(Arc::new(samples::report_vpn_only())),
        ),
        (
            "client-b-update",
            Screen::Status(Arc::new(samples::report_with_update(Some(
                "brew upgrade open-pact-client",
            )))),
        ),
        (
            "client-c-update-bundled",
            Screen::Status(Arc::new(samples::report_with_update(None))),
        ),
        ("client-d-other-copy", Screen::Status(Arc::new(status()))),
        ("client-d2-old-zip-copy", Screen::Status(Arc::new(status()))),
        ("client-e-waiting", Screen::Status(Arc::new(status()))),
        ("client-f-operations", Screen::Status(Arc::new(status()))),
        ("client-f-operations-cs", Screen::Status(Arc::new(status()))),
        (
            "client-h-removed",
            Screen::Removed(Removed {
                done: vec![
                    "Turn off automatic sending: remove the LaunchAgent /home/example/Library/LaunchAgents/org.open-pact.report.0123456789abcdef.plist.".into(),
                    "Delete the device key (Secure Enclave, /home/example/.config/open-pact/device-se.key). This device can no longer sign claims.".into(),
                ],
                left: vec![
                    "Delete the empty folder /home/example/.config/open-pact.".into(),
                ],
                notes: vec![
                    RemovalNote::Library("Keep /home/example/.config/open-pact/notes.txt: it is not a file of open-pact.".into()),
                    RemovalNote::App(client::AppInstall::MacosBundle("/Users/example/Applications/open-pact.app".into())),
                ],
                verified: true,
                key_kept: false,
                failed: false,
            }),
        ),
        (
            "client-h-removed-cs",
            Screen::Removed(Removed {
                done: vec![
                    "Turn off automatic sending: remove the LaunchAgent /home/example/Library/LaunchAgents/org.open-pact.report.0123456789abcdef.plist.".into(),
                    "Delete the device key (Secure Enclave, /home/example/.config/open-pact/device-se.key). This device can no longer sign claims.".into(),
                ],
                left: vec![
                    "Delete the empty folder /home/example/.config/open-pact.".into(),
                ],
                notes: vec![
                    RemovalNote::Library("Keep /home/example/.config/open-pact/notes.txt: it is not a file of open-pact.".into()),
                    RemovalNote::App(client::AppInstall::MacosBundle("/Users/example/Applications/open-pact.app".into())),
                ],
                verified: true,
                key_kept: false,
                failed: false,
            }),
        ),
        ("client-1b-invitation-removable", Screen::Invitation),
        ("client-1b-invitation-removable-cs", Screen::Invitation),
        (
            "client-i-approve",
            Screen::Approve(ApprovedSetup {
                auto_send: true,
                steps: vec![
                    "After IT approves it, turn on automatic sending. Automatic claims: only while 10.0.0.1:443 answers, every 55 minutes, and at once when a result gets worse or a failing control passes again. The job is the LaunchAgent /Users/example/Library/LaunchAgents/org.open-pact.report.0123456789abcdef.plist.".into(),
                    "Run the checks and send the first claim.".into(),
                ],
                identity: open_pact_client::SetupIdentity {
                    manifest: open_pact_core::ManifestHash::of(b"fictional manifest"),
                    job: None,
                },
            }),
        ),
        (
            "client-i-approve-cs",
            Screen::Approve(ApprovedSetup {
                auto_send: true,
                steps: vec![
                    "After IT approves it, turn on automatic sending. Automatic claims: only while 10.0.0.1:443 answers, every 55 minutes, and at once when a result gets worse or a failing control passes again. The job is the LaunchAgent /Users/example/Library/LaunchAgents/org.open-pact.report.0123456789abcdef.plist.".into(),
                    "Run the checks and send the first claim.".into(),
                ],
                identity: open_pact_client::SetupIdentity {
                    manifest: open_pact_core::ManifestHash::of(b"fictional manifest"),
                    job: None,
                },
            }),
        ),
        (
            "client-j-uninstall-lost",
            Screen::UninstallLost("The job org.open-pact.report.0123456789abcdef is not in the list you approved. Nothing was removed. Run uninstall again for a new list.".into()),
        ),
        (
            "client-j-uninstall-lost-cs",
            Screen::UninstallLost("The job org.open-pact.report.0123456789abcdef is not in the list you approved. Nothing was removed. Run uninstall again for a new list.".into()),
        ),
    ] {
        // OPEN_PACT_SHOTS_ONLY=client-r draws only the pictures whose name starts so. The runner of
        // the pictures passes only names that end in _SHOTS, so OPEN_PACT_ONLY_SHOTS says the same.
        if let Ok(only) = std::env::var("OPEN_PACT_SHOTS_ONLY")
            .or_else(|_| std::env::var("OPEN_PACT_ONLY_SHOTS"))
            && !name.starts_with(&only)
        {
            continue;
        }
        let (width, height) = match name {
            _ if name.starts_with("client-r-rules") && name.contains("-420") => (420., 2800.),
            _ if name.starts_with("client-r-rules") => (520., 2500.),
            _ if name.starts_with("client-s-") => (520., 560.),
            _ if name.starts_with("client-b-waiting-job") => (520., 1500.),
            _ if name.starts_with("client-b-pending") => (520., 1500.),
            _ if name.contains("-420") => (420., 1500.),
            _ if name.contains("-460") => (460., 1100.),
            _ if name.starts_with("client-t-sent-expanded") || name == "client-t-sent-raw" => {
                (520., 1700.)
            }
            "client-9-actions" | "client-9-actions-cs" | "client-a-vpn-only" => (1100., 980.),
            "client-2-review" | "client-2-review-cs" => (520., 1240.),
            _ if name.starts_with("client-g") => (520., 1240.),
            _ if name.ends_with("-1512") => (1512., 982.),
            _ if name.ends_with("-2560") => (2560., 1440.),
            "client-k-cli-issues" | "client-k-cli-issues-cs" => (1100., 1100.),
            "client-m-current-state" | "client-m-current-state-cs" => (1100., 900.),
            "client-p-password-length" | "client-p-password-length-cs" => (1100., 900.),
            "client-b-fix" | "client-b-fix-cs" => (520., 1500.),
            dashboard if dashboard.starts_with("client-b-dashboard") => {
                (if dashboard.contains("-420") { 420. } else { 520. }, 1300.)
            }
            "client-b-waiting" | "client-b-waiting-cs" => (520., 1300.),
            _ => (520., 740.),
        };
        for theme in [ThemeChoice::Light, ThemeChoice::Dark] {
        // The Czech variants only change words, so one dark shot of each screen is enough.
        if theme == ThemeChoice::Dark && name.ends_with("-cs") {
            continue;
        }
        let shot = if theme == ThemeChoice::Dark {
            format!("{name}-dark")
        } else {
            name.to_owned()
        };
        let screen = screen.clone();
        // A name with "-open" clicks its drop-down once the first frames are drawn.
        type Act = Option<Box<dyn FnOnce(&mut Window, &mut App)>>;
        let open: std::rc::Rc<std::cell::RefCell<Act>> = Default::default();
        let opener = open.clone();
        runner::desktop::snapshot_after(&output, &shot, width, height, theme, |window, cx| {
            cx.new(|cx| {
                    let mut app = AppView::new(
                        screen,
                        Engine::start(&runner::words::EN).expect("the background runtime"),
                        Runner::default(),
                        "open-pact-client".into(),
                        "/Users/fictional/.local/bin/open-pact-client".into(),
                        window,
                        cx,
                    );
                    app.clock = Some("2026-11-16T15:00:00Z".into());
                    app.theme = theme;
                    app.lang = if name.ends_with("-cs") {
                        Lang::Cs
                    } else {
                        Lang::En
                    };
                    if name.starts_with("client-0-loading") {
                        app.busy = true;
                        *app.open_step.lock().unwrap() = Some(OpenStep::Gateway);
                    }
                    if name.starts_with("client-0-package-broken") {
                        app.error = Some(Notice::PackageToolMissing(
                            "/Applications/open-pact.app/Contents/Helpers/open-pact-client".into(),
                        ));
                    }
                    if name.starts_with("client-3-needs-admin-link") {
                        // A join link started the join, so the restart hands the link on.
                        let opi1 = samples::invitation_text();
                        app.link = Some(opi1.clone());
                        app.invitation = cx.new(|cx| {
                            InputState::new(window, cx)
                                .placeholder("opi1:…")
                                .default_value(opi1)
                        });
                    }
                    if name.starts_with("client-1-invitation-open") {
                        // The disclosure is open: the field shows.
                        app.invitation_open = true;
                    }
                    if name == "client-1-invitation-link" {
                        // What a join link leaves in the input before the review.
                        let opi1 = samples::invitation_text();
                        app.invitation = cx.new(|cx| {
                            InputState::new(window, cx)
                                .placeholder("opi1:…")
                                .default_value(opi1)
                        });
                    }
                    if name.starts_with("client-3-unreadable") {
                        app.error = Some(Notice::Unreadable(Unreadable::read(Reason::Failed(
                            "enrolment.json is damaged".into(),
                        ))));
                    }
                    if name.starts_with("client-4-already-joined") {
                        app.error = Some(Notice::Link(LinkNotice::AlreadyJoined));
                    }
                    if name.starts_with("client-b-update") || name.starts_with("client-c") {
                        app.update = UpdateState::Available("0.1.1".into());
                    }
                    if name.starts_with("client-b-fix")
                        || name.starts_with("client-b-good")
                        || name.starts_with("client-b-pending")
                    {
                        app.manifest = Some(samples::manifest_card());
                    }
                    if name.starts_with("client-b-dashboard") {
                        // The device holds the manifest it signed. The company history named its
                        // version 4, unless the frame shows the history still loading.
                        let signed = samples::manifest_card().hash().clone();
                        app.manifest = Some(samples::manifest_card());
                        if !name.contains("-loading") {
                            app.signed_version = Some((signed, 4));
                        }
                    }
                    if name.starts_with("client-n-lost-response") {
                        app.manifest = Some(samples::manifest());
                    }
                    if name.starts_with("client-m-current-state") {
                        app.last_check = Some(samples::current_state_check());
                        app.manifest = Some(samples::manifest());
                    }
                    if name.starts_with("client-n-check-running") {
                        app.busy = true;
                        app.running_check = true;
                    }
                    if name.starts_with("client-n-check-done") {
                        app.check_line = Some(CheckLine::Accepted("14:32".into()));
                    }
                    if name.starts_with("client-n-check-rejected") {
                        app.check_line = Some(CheckLine::Rejected("14:32".into()));
                    }
                    if name.starts_with("client-n-check-locked") {
                        app.check_line = Some(CheckLine::Failed(CheckFailure::HomeBusy));
                    }
                    if name.starts_with("client-n-lock") {
                        let way = |first, after_secs, password_secs| LockWay {
                            first,
                            after_secs,
                            password_secs,
                        };
                        let display = |after_secs, password_secs| {
                            way(LockFirst::Display, after_secs, password_secs)
                        };
                        let breakdown = if name.starts_with("client-n-lock-never") {
                            LockBreakdown::from_outcomes(&[
                                (LockSource::Battery, LockOutcome::Never),
                                (LockSource::Adapter, LockOutcome::Locks(display(300, 0))),
                            ])
                        } else if name.starts_with("client-n-lock-ups") {
                            LockBreakdown::from_outcomes(&[
                                (LockSource::Battery, LockOutcome::Locks(display(300, 300))),
                                (LockSource::Adapter, LockOutcome::Locks(display(300, 300))),
                                (LockSource::Ups, LockOutcome::Locks(display(900, 300))),
                            ])
                        } else if name.starts_with("client-n-lock-sources") {
                            LockBreakdown::from_sources(display(300, 300), display(900, 300))
                        } else if name.starts_with("client-n-lock-now") {
                            LockBreakdown::single(display(300, 0))
                        } else {
                            LockBreakdown::single(display(300, 300))
                        };
                        app.lock.apply(1, Some(breakdown));
                    }
                    if name.starts_with("client-p-password-length") {
                        // The manifest that the device holds judges the item: the length fails, so
                        // the item gets the button that sets it. The fresh reading of this Mac says 4.
                        app.manifest = Some(samples::manifest());
                        app.policy_length = Some(4);
                    }
                    if name.starts_with("client-8-denied") {
                        app.last_check = Some(samples::denied_check());
                        app.all_controls = true;
                    }
                    if name.starts_with("client-t-sent-expanded") || name == "client-t-sent-raw" {
                        app.sent
                            .open
                            .insert(samples::sent_data().sends[0].id);
                    }
                    if name == "client-t-sent-raw" {
                        app.sent
                            .raw_open
                            .insert(samples::sent_data().sends[0].id);
                    }
                    if name == "client-d2-old-zip-copy" {
                        app.old_copy = Some("/Users/fictional/Applications/open-pact.app".into());
                    }
                    if name.starts_with("client-1b-invitation-removable")
                        || name.starts_with("client-7-revoked")
                    {
                        app.removable = true;
                    }
                    if name == "client-d-other-copy" {
                        app.others = vec![copy.clone()];
                    }
                    if name.starts_with("client-f-operations") {
                        app.terminal = true;
                        let log = &app.engine.log;
                        let w = app.lang.words();
                        log.record(
                            "Open",
                            Ok((w.engine.opened)(
                                &runner::words::translate(w.engine.verdicts, "action needed"),
                                1,
                            )),
                        );
                        log.record(
                            "Move the scheduled job to the installed command line tool",
                            Ok::<String, String>("/opt/fictional/bin/open-pact-client -> /Users/fictional/.local/bin/open-pact-client".into()),
                        );
                        log.record("Check", Err::<String, _>("The gateway did not answer.".into()));
                        log.begin("Status");
                    }
                    if name == "client-e-waiting" {
                        app.busy = true;
                        app.steps = vec![step(0, WAITING_FOR_JOB, StepState::Waiting)];
                    }
                    let signed = match &app.screen {
                        Screen::Rules(rules) => Some(rules.signed_hash.clone()),
                        _ => None,
                    };
                    if name.contains("-waiting") && name.starts_with("client-r-rules")
                        || name.starts_with("client-b-waiting")
                    {
                        // The waiting version is another one than the signed version.
                        app.agreement = status_view::Agreement::Waiting(Some(samples::hash("b2")));
                    } else if name.starts_with("client-r-rules") && !name.contains("-unknown") {
                        // The pictures show a status that confirmed the agreement, unless a
                        // name says it did not.
                        app.agreement = signed.map_or(
                            status_view::Agreement::Unknown,
                            status_view::Agreement::Confirmed,
                        );
                    }
                    if let Screen::Rules(rules) = &app.screen {
                        let rules = rules.clone();
                        app.reset_rules_view(&rules);
                    }
                    if name.starts_with("client-s-language-open") {
                        let choice = app.language_choice.clone();
                        *opener.borrow_mut() =
                            Some(Box::new(move |window, cx| runner::choice::Choice::open(&choice, window, cx)));
                    }
                    if name.starts_with("client-s-theme-open") {
                        let choice = app.theme_choice.clone();
                        *opener.borrow_mut() =
                            Some(Box::new(move |window, cx| runner::choice::Choice::open(&choice, window, cx)));
                    }
                    app
                })
        }, move |window, cx| {
            if let Some(act) = open.borrow_mut().take() {
                act(window, cx);
            }
        });
        }
    }
}

#[cfg(test)]
mod tests {
    /// A refused change of the SYSTEM task has a cause that the library names. With no cause, the
    /// screen says that the change needs administrator rights, never the update text.
    #[test]
    fn a_refused_change_of_the_system_task_never_shows_the_update_text() {
        let update = "Update open-pact through the installer.";
        let administrator =
            "This change needs administrator rights. The script for IT is in the details.";
        assert_eq!(
            super::failure_line("", update, administrator),
            administrator
        );
        assert_eq!(
            super::failure_line(
                "Turning off the task needs administrator rights.",
                update,
                administrator
            ),
            format!("Turning off the task needs administrator rights.\n{update}")
        );
        for lang in [runner::lang::Lang::En, runner::lang::Lang::Cs] {
            let text = lang.words().status.administrator_by_it;
            assert!(!text.is_empty());
            assert_ne!(text, lang.words().status.update_through_msi);
        }
    }

    // Named imports: a glob would bring in the `#[gpui::test]` macro in place of `#[test]`.
    #[cfg(feature = "snapshot")]
    use super::AppView;
    #[cfg(feature = "snapshot")]
    use super::after_recheck;
    #[cfg(feature = "snapshot")]
    use super::status_after_read;
    use super::{
        Enrolment, IncomingStep, LinkDecision, LinkNotice, MissingTool, Notice, Outcome, Reason,
        Removed, Screen, Unreadable, after_failed_removal, client_command_text, failed_join_as,
        incoming_step, join_failure, link_decision, link_waits, remove_everything, removed_title,
        screen_without_tool, uninstall_program, waiting_for_job_note,
    };
    #[cfg(feature = "snapshot")]
    use crate::{rules_view, status_view};
    #[cfg(feature = "snapshot")]
    use runner::lang::Lang;
    use runner::link::Incoming;
    #[cfg(feature = "snapshot")]
    use runner::status_text::change_value as change_text;
    use runner::words::{CS, EN};
    #[cfg(feature = "snapshot")]
    use runner::{Runner, engine::Engine};
    #[cfg(feature = "snapshot")]
    use runner::{ownership, samples};
    #[cfg(feature = "snapshot")]
    use std::path::Path;
    use std::path::PathBuf;

    #[test]
    fn the_waiting_note_shows_only_while_the_last_wait_lasts() {
        use open_pact_client::{JoinStep, StepState, WAITING_FOR_JOB};
        let wait = |state| open_pact_client::JoinStep {
            step: 0,
            title: WAITING_FOR_JOB.to_owned(),
            state,
            detail: None,
        };
        let other = JoinStep {
            step: 1,
            title: "Check".to_owned(),
            state: StepState::Done,
            detail: None,
        };
        assert!(!waiting_for_job_note(&[]));
        assert!(waiting_for_job_note(&[wait(StepState::Waiting)]));
        assert!(waiting_for_job_note(&[
            wait(StepState::Waiting),
            other.clone()
        ]));
        assert!(!waiting_for_job_note(&[
            wait(StepState::Waiting),
            wait(StepState::Done)
        ]));
        assert!(!waiting_for_job_note(&[
            wait(StepState::Waiting),
            wait(StepState::Done),
            other,
        ]));
    }

    /// The join window shows one row per step. The call's events go through the same function as
    /// the window's intake, so a row takes the latest state of its own step, and the list keeps the
    /// order in which the steps began, even when the steps overlap.
    #[test]
    fn each_join_step_has_one_row_that_takes_its_latest_state() {
        use super::take_step_event;
        use open_pact_client::{JoinStep, StepState};
        use std::sync::{Arc, Mutex};
        let event = |step: u8, state: StepState, detail: Option<&str>| JoinStep {
            step,
            title: format!("Step {step}"),
            state,
            detail: detail.map(|text| serde_json::json!(text)),
        };
        let steps = Arc::new(Mutex::new(Vec::new()));
        // Step 2 starts before step 1 ends, and step 3 starts while step 2 waits.
        take_step_event(&steps, event(1, StepState::Started, None));
        take_step_event(&steps, event(2, StepState::Started, None));
        take_step_event(&steps, event(1, StepState::Done, Some("first")));
        take_step_event(&steps, event(3, StepState::Started, None));
        take_step_event(&steps, event(2, StepState::Waiting, Some("waiting")));
        take_step_event(&steps, event(2, StepState::Done, Some("second")));
        let rows = steps.lock().unwrap().clone();
        assert_eq!(
            rows,
            vec![
                event(1, StepState::Done, Some("first")),
                event(2, StepState::Done, Some("second")),
                event(3, StepState::Started, None),
            ]
        );
    }

    #[cfg(feature = "snapshot")]
    /// What the app protects after `outcome`, given what it protected before.
    fn protected_after(outcome: Outcome, before: Option<PathBuf>) -> Option<PathBuf> {
        match outcome {
            Outcome::Scheduled(_, active) => active,
            _ => before,
        }
    }

    #[cfg(feature = "snapshot")]
    #[test]
    fn a_schedule_change_replaces_the_protected_path() {
        let old = PathBuf::from("/opt/fictional/bin/open-pact-client");
        let copy = ownership::OtherCopy::new(old.clone(), ownership::Source::Other);
        let protected = |active: &Option<PathBuf>| ownership::is_active(&copy, active.as_deref());
        let before = Some(old.clone());
        assert!(protected(&before));
        // The SYSTEM job replaced the user job, or `schedule off` removed it: nothing is kept.
        let gone = protected_after(
            Outcome::Scheduled(samples::report_good(), None),
            before.clone(),
        );
        assert!(!protected(&gone));
        // A rewrite to the installed copy protects that copy only.
        let installed = PathBuf::from("/home/fictional/.local/bin/open-pact-client");
        let moved = protected_after(
            Outcome::Scheduled(samples::report_good(), Some(installed.clone())),
            before.clone(),
        );
        assert_eq!(moved.as_deref(), Some(installed.as_path()));
        assert!(!protected(&moved));
        // An operation that does not touch the job keeps what was read.
        let kept = protected_after(Outcome::Status(samples::report_good()), before.clone());
        assert_eq!(
            kept.as_deref(),
            Some(Path::new("/opt/fictional/bin/open-pact-client"))
        );
    }

    #[test]
    fn a_package_app_that_finds_no_tool_never_shows_the_install_screen() {
        assert_eq!(screen_without_tool(true), MissingTool::PackageBroken);
        assert_eq!(screen_without_tool(false), MissingTool::Install);
    }

    #[test]
    fn the_window_that_waits_for_the_open_takes_no_link_and_names_the_package_problem() {
        assert!(link_waits(false, &Screen::Loading));
        assert!(link_waits(true, &Screen::Loading));
        let broken = Notice::PackageToolMissing("/fictional/open-pact-client".into());
        assert!(broken.text(&EN).contains("/fictional/open-pact-client"));
        assert!(broken.text(&CS).contains("/fictional/open-pact-client"));
        assert_ne!(broken.text(&EN), broken.text(&CS));
        assert_ne!(Notice::Busy.text(&EN), Notice::Busy.text(&CS));
        assert_eq!(Notice::Busy.text(&EN), "Wait until the current step ends.");
    }

    /// An accept that signed but could not turn sending on shows the library's failure and its
    /// retry command, after words that the language owns.
    #[test]
    fn a_failed_turn_on_after_an_accept_is_shown_with_its_retry_command() {
        let note = "Automatic sending is not on: the job failed\nThe signed manifest is stored. Run `open-pact-client schedule on` to try again.";
        let shown = Notice::SendingNotOn(note.into());
        let (en, cs) = (shown.text(&EN), shown.text(&CS));
        assert!(en.starts_with("The manifest is signed, but automatic checks did not turn on."));
        assert!(cs.starts_with("Manifest je podepsaný, ale automatické kontroly se nezapnuly."));
        for text in [&en, &cs] {
            assert!(text.contains("schedule on"), "{text}");
        }
        assert_ne!(en, cs);
    }

    /// The English text that the engine stores is worded when it is shown, so a language switch
    /// changes an error that is already on screen, and so does the result in the Terminal strip.
    #[cfg(feature = "snapshot")]
    #[test]
    fn an_engine_error_and_a_terminal_result_read_in_the_language_that_is_shown() {
        let error = Notice::Text(
            "The restart as administrator was cancelled or did not start: access denied".into(),
        );
        assert_eq!(
            error.text(&EN),
            "The app did not restart as administrator: access denied"
        );
        assert_eq!(
            error.text(&CS),
            "Aplikace se nerestartovala jako správce: access denied"
        );
        assert_eq!(Notice::SystemWait.text(&EN), EN.screen.system_wait);
        assert_eq!(Notice::SystemWait.text(&CS), CS.screen.system_wait);
        let changes = Outcome::Changes(samples::changes(), false);
        assert_eq!(changes.summary(&EN), "4 changes");
        assert_eq!(changes.summary(&CS), "4 změny");
        // The registration log line shows the approval, not the verdict of the rules.
        let mut approved = samples::report(open_pact_client::status::Verdict::ActionNeeded, 1);
        approved.approval.state = Some(open_pact_core::DeviceStatus::Approved);
        let joined = Outcome::Joined(approved, None, None, None);
        assert_eq!(joined.summary(&EN), "registered, approved");
        assert_eq!(joined.summary(&CS), "zaregistrováno, schváleno");
        let failed = Outcome::UninstallLost(
            "The restart as administrator was cancelled or did not start: x".into(),
        );
        assert_eq!(
            failed.summary(&CS),
            "selhalo: Aplikace se nerestartovala jako správce: x"
        );
        // A written step whose check failed is a failure of the operation for the log.
        let after_write = Outcome::RecheckFailed(None, "The gateway did not answer.".into(), None);
        assert_eq!(
            after_write.failure().as_deref(),
            Some("The gateway did not answer.")
        );
        assert_eq!(changes.failure(), None);
    }

    /// The old and the new schedule of a change read in the language of the window.
    #[cfg(feature = "snapshot")]
    #[test]
    fn a_schedule_change_reads_in_czech_in_czech() {
        let sample = samples::changes_vpn_schedule();
        let change = &sample.0.changes[0];
        let (before, after) = (
            change.before.as_deref().unwrap(),
            change.after.as_deref().unwrap(),
        );
        assert!(change_text(&EN, &change.id, before).contains("every 55 min"));
        let czech = change_text(&CS, &change.id, before);
        assert!(czech.contains("každých 55 minut"), "{czech}");
        assert!(!czech.contains("every"), "{czech}");
        let czech_after = change_text(&CS, &change.id, after);
        assert!(
            czech_after.contains("když zjistí připojení, provede kontrolu a odešle výsledek hned"),
            "{czech_after}"
        );
        assert!(
            czech_after.contains("nejméně každých 55 minut"),
            "{czech_after}"
        );
        // The place form is wider for the core, so the screen shows the note. The device had a
        // schedule already, so agreeing does not turn sending on.
        assert!(sample.0.schedule_widened && !sample.1);
        // Another value stays a duration.
        assert_eq!(change_text(&CS, "claim_max_age", "55m"), "55 min");
    }

    #[test]
    fn a_refused_invitation_shows_its_advice_alone() {
        let answer =
            "Gateway answer (403 Forbidden): {\"reasons\":[\"invalid or used invitation\"]}";
        let refusal = open_pact_client::invitation_refusal(
            open_pact_client::ItText::say(open_pact_client::INVITATION_REFUSED)
                .then_script("", answer),
        );
        let Err(why) = join_failure(&refusal, "opi1:fictional") else {
            panic!("a refused invitation is a text");
        };
        assert_eq!(why, open_pact_client::INVITATION_REFUSED);
        let Ok(super::Outcome::JoinFailed(_, shown, scripts, alone, _)) = super::failed_join_of(
            &refusal,
            Err(why),
            Ok(super::Outcome::Status(runner::samples::report_good())),
            None,
        ) else {
            panic!("a failed join with its status");
        };
        assert!(alone, "the refusal names its cause alone");
        assert_eq!(shown, open_pact_client::INVITATION_REFUSED);
        assert!(
            scripts
                .iter()
                .any(|script| script.contains("Gateway answer (403 Forbidden)")),
            "the answer waits for IT"
        );
    }

    #[test]
    fn a_refusal_for_lack_of_elevation_maps_to_the_administrator_step() {
        let refusal = anyhow::Error::new(open_pact_client::NeedsElevation);
        assert!(matches!(
            join_failure(&refusal, "opi1:fictional"),
            Ok(Outcome::NeedsElevation)
        ));
        let wrapped = refusal.context("join");
        assert!(
            matches!(
                join_failure(&wrapped, "opi1:fictional"),
                Ok(Outcome::NeedsElevation)
            ),
            "a context layer keeps the refusal"
        );
    }

    fn unread() -> Enrolment {
        Enrolment::Unknown(Reason::Failed("enrolment.json is damaged".into()))
    }

    #[test]
    fn the_invitation_field_is_collapsed_until_opened_or_filled() {
        use crate::invitation_field_open;
        assert!(!invitation_field_open(false, ""));
        assert!(invitation_field_open(true, ""));
        assert!(invitation_field_open(false, "opi1:abc"));
    }

    #[test]
    fn a_pasted_join_link_gives_the_invitation_of_its_opi1_line() {
        use crate::pasted_invitation;
        let opi1 = runner::samples::invitation_text();
        let link = runner::link::link(&opi1);
        assert_eq!(pasted_invitation(&link), opi1);
        assert_eq!(pasted_invitation(&format!("  {link}\n")), opi1);
        assert_eq!(pasted_invitation(&opi1), opi1);
        // A link that holds no usable invitation stays as pasted, so the decoder refuses it.
        let junk = "open-pact://join?invitation=junk";
        assert_eq!(pasted_invitation(junk), junk);
    }

    #[test]
    fn a_link_fills_the_input_and_starts_a_preview_only_for_a_device_that_has_not_joined() {
        // The screen that a link leaves is the invitation screen, whatever the window showed.
        for screen in [Screen::Invitation, Screen::NeedsAdmin, Screen::Unreadable] {
            assert_eq!(
                link_decision(Enrolment::NotEnrolled, &screen),
                LinkDecision::Take
            );
        }
    }

    #[test]
    fn a_joined_device_takes_no_link_and_loads_its_status_unless_it_shows_it() {
        // Not `Take`: the input, the stored link and the preview stay as they were.
        assert_eq!(
            link_decision(Enrolment::Enrolled, &Screen::Invitation),
            LinkDecision::AlreadyJoined { refresh: true }
        );
        assert_eq!(
            link_decision(Enrolment::Enrolled, &Screen::Joining(Vec::new())),
            LinkDecision::AlreadyJoined { refresh: true }
        );
    }

    #[test]
    fn an_unreadable_state_takes_no_link_and_leaves_the_screen_alone() {
        for screen in [Screen::Invitation, Screen::NeedsAdmin, Screen::Unreadable] {
            match link_decision(unread(), &screen) {
                LinkDecision::Unread(reason) => {
                    assert_eq!(reason, Reason::Failed("enrolment.json is damaged".into()))
                }
                other => panic!("an unknown state must not take or refresh: {other:?}"),
            }
        }
    }

    #[test]
    fn one_read_of_the_enrolment_gives_three_states() {
        assert_eq!(Enrolment::of(Ok(false)), Enrolment::NotEnrolled);
        assert_eq!(Enrolment::of(Ok(true)), Enrolment::Enrolled);
        assert_eq!(
            Enrolment::of(Err(anyhow::anyhow!("denied"))),
            Enrolment::Unknown(Reason::Failed("denied".into()))
        );
    }

    #[test]
    fn a_changed_enrolment_in_every_try_gives_the_changed_reason() {
        let changed = anyhow::Error::new(open_pact_client::EnrolmentChanged);
        assert_eq!(
            Enrolment::of(Err(changed)),
            Enrolment::Unknown(Reason::Changed)
        );
    }

    #[test]
    fn a_note_or_a_link_waits_while_the_app_opens_so_that_the_open_cannot_overwrite_it() {
        assert!(link_waits(true, &Screen::Invitation));
        assert!(link_waits(false, &Screen::Install));
        assert!(!link_waits(false, &Screen::Invitation));
        // While the app waits, nothing reaches the error line, not even the note of a long link:
        // the queue item stays, and the loop asks again after the open, when `adopt` has run.
        let junk = Incoming::Link("open-pact://join?invitation=".into());
        for item in [Incoming::TooLong, junk] {
            assert!(matches!(incoming_step(&item, true), IncomingStep::Wait));
        }
        match incoming_step(&Incoming::TooLong, false) {
            IncomingStep::Note(error) => assert_eq!(
                error.text(&EN.link),
                "The link is too long. Ask IT for a new link."
            ),
            _ => panic!("a long link must give its note once the app can show it"),
        }
        let junk = Incoming::Link("open-pact://join?invitation=".into());
        assert!(matches!(
            incoming_step(&junk, false),
            IncomingStep::Note(error) if error.text(&EN.link) == "The link has no invitation in it. Ask IT for a new link."
        ));
    }

    #[test]
    fn the_texts_that_a_link_leaves_follow_the_shown_language() {
        let long = Notice::Link(LinkNotice::Refused(runner::link::LinkError::TooLong));
        assert_eq!(
            long.text(&CS),
            "Odkaz je příliš dlouhý. Požádejte IT o nový odkaz."
        );
        assert_eq!(
            long.text(&EN),
            "The link is too long. Ask IT for a new link."
        );
        let not_used = Notice::Link(LinkNotice::NotUsed(Reason::Failed(
            "enrolment.json is damaged".into(),
        )));
        assert_eq!(
            not_used.text(&CS),
            "Aplikace pozvánku z odkazu nepoužila, protože nemohla načíst svá uložená data: enrolment.json is damaged"
        );
        assert_eq!(
            not_used.text(&EN),
            "The app did not use the invitation link, because it could not read its saved data: enrolment.json is damaged"
        );
    }

    #[test]
    fn a_stored_notice_is_worded_when_shown_so_a_language_switch_changes_it() {
        // The line stays a kind and its data: switching the language changes the words it shows.
        let joined = Notice::Link(LinkNotice::AlreadyJoined);
        assert_eq!(joined.text(&EN), EN.link.already_joined);
        assert_eq!(joined.text(&CS), CS.link.already_joined);
        let changed = Notice::Unreadable(Unreadable::read(Reason::Changed));
        assert_eq!(
            changed.text(&EN),
            (EN.link.unreadable)(EN.link.changed_while_read)
        );
        assert_eq!(
            changed.text(&CS),
            (CS.link.unreadable)(CS.link.changed_while_read)
        );
    }

    #[test]
    fn a_failed_join_that_could_not_read_its_state_leaves_the_joining_screen_with_both_texts() {
        let unknown = Ok(Outcome::Unreadable(Unreadable::read(Reason::Failed(
            "denied".into(),
        ))));
        match failed_join_as(
            Err("the gateway said no".into()),
            Vec::new(),
            false,
            unknown,
            Some("no_usable_tpm".into()),
        ) {
            Ok(Outcome::Unreadable(unreadable)) => {
                assert_eq!(unreadable.key_reason.as_deref(), Some("no_usable_tpm"));
                let text = unreadable.text(&EN);
                assert!(text.contains("the gateway said no"), "{text}");
                assert!(text.contains("denied"), "{text}");
            }
            _ => panic!("an unknown state must leave the Joining screen"),
        }
        // A status that failed to load is unknown too.
        let lost = failed_join_as(
            Err("the gateway said no".into()),
            Vec::new(),
            false,
            Err("no home".into()),
            Some("software_key_asked".into()),
        );
        match lost {
            Ok(Outcome::Unreadable(unreadable)) => {
                assert_eq!(unreadable.key_reason.as_deref(), Some("software_key_asked"));
                let text = unreadable.text(&EN);
                assert!(text.contains("no home"), "{text}");
                assert!(text.contains("the gateway said no"), "{text}");
            }
            _ => panic!("a status that failed to load must leave the Joining screen"),
        }
        // A refusal for lack of elevation is not a failed join: it passes through.
        let elevation = failed_join_as(
            Ok(Outcome::NeedsElevation),
            Vec::new(),
            false,
            Err("ignored".into()),
            None,
        );
        assert!(matches!(elevation, Ok(Outcome::NeedsElevation)));
    }

    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn a_line_shown_in_en_reads_in_cs_after_the_switch_in_the_same_window(
        cx: &mut gpui::TestAppContext,
    ) {
        cx.update(runner::desktop::init);
        let (view, cx) = cx.add_window_view(|window, cx| {
            AppView::new(
                Screen::Install,
                Engine::start(&runner::words::EN).expect("the background runtime"),
                Runner::default(),
                crate::test_tool(),
                crate::test_tool(),
                window,
                cx,
            )
        });
        view.update_in(cx, |view, _, _| {
            view.lang = Lang::En;
            view.error = Some(Notice::Link(LinkNotice::AlreadyJoined));
        });
        cx.update(|window, cx| {
            window.draw(cx).clear(cx);
        });
        assert_eq!(
            view.read_with(cx, |view, _| view.error_text()),
            Some(EN.link.already_joined.to_owned())
        );
        // The CS button runs `show_language` (it also saves the choice, which a test must not do).
        view.update_in(cx, |view, _, cx| view.show_language(Lang::Cs, cx));
        cx.update(|window, cx| {
            window.draw(cx).clear(cx);
        });
        assert_eq!(
            view.read_with(cx, |view, _| view.error_text()),
            Some(CS.link.already_joined.to_owned())
        );
    }

    /// The Company rules page starts with this computer's system and the signed version open, and
    /// it draws for every state of the history, with and without the strip of a waiting manifest.
    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn the_rules_page_opens_this_system_and_the_signed_version_and_draws_each_history(
        cx: &mut gpui::TestAppContext,
    ) {
        cx.update(runner::desktop::init);
        for (rules, signed_row) in [
            (samples::rules_checked(), Some(0)),
            (samples::rules_unavailable(), None),
            (samples::rules_alarm(), None),
        ] {
            for agreement in [
                status_view::Agreement::Unknown,
                status_view::Agreement::Confirmed(rules.signed_hash.clone()),
                status_view::Agreement::Waiting(Some(samples::hash("b2"))),
            ] {
                let screen = Screen::Rules(std::sync::Arc::new(rules_copy(&rules)));
                let (view, cx) = cx.add_window_view(|window, cx| {
                    let mut app = AppView::new(
                        screen,
                        Engine::start(&runner::words::EN).expect("the background runtime"),
                        Runner::default(),
                        crate::test_tool(),
                        crate::test_tool(),
                        window,
                        cx,
                    );
                    app.agreement = agreement;
                    app.reset_rules_view(&rules);
                    app
                });
                cx.update(|window, cx| {
                    window.draw(cx).clear(cx);
                });
                view.read_with(cx, |view, _| {
                    assert_eq!(view.open_systems.iter().copied().collect::<Vec<_>>(), [0]);
                    assert_eq!(
                        view.open_versions.iter().copied().next(),
                        signed_row,
                        "the signed version is open"
                    );
                });
            }
        }
    }

    /// The checked history of the sample, but the gateway enforces another version than the one
    /// this device signed.
    #[cfg(feature = "snapshot")]
    fn rules_enforcing_another() -> open_pact_client::CompanyRules {
        let mut rules = samples::rules_checked();
        if let open_pact_client::History::Checked { enforced, .. } = &mut rules.history {
            *enforced = samples::hash("99");
        }
        rules
    }

    #[cfg(feature = "snapshot")]
    #[test]
    fn the_header_says_in_force_only_when_the_status_confirmed_it() {
        let rules = samples::rules_checked();
        let signed = rules.signed_hash.clone();
        assert_eq!(
            rules_view::header_state(&status_view::Agreement::Confirmed(signed.clone()), &rules),
            rules_view::HeaderState::InForce
        );
        assert_eq!(
            rules_view::header_state(&status_view::Agreement::Unknown, &rules),
            rules_view::HeaderState::Unknown(rules_view::Why::StatusUnconfirmed)
        );
        assert_eq!(
            rules_view::header_state(
                &status_view::Agreement::Waiting(Some(samples::hash("b2"))),
                &rules_enforcing_another()
            ),
            rules_view::HeaderState::Waiting
        );
        // A history that could not be read says nothing against a confirmed status.
        assert_eq!(
            rules_view::header_state(
                &status_view::Agreement::Confirmed(signed),
                &samples::rules_unavailable()
            ),
            rules_view::HeaderState::InForce
        );
        assert_eq!(
            rules_view::header_state(&status_view::Agreement::Unknown, &samples::rules_alarm()),
            rules_view::HeaderState::Unknown(rules_view::Why::StatusUnconfirmed)
        );
    }

    /// The status checked version A. The owner then signed B with the command line and opened the
    /// rules: the screen shows B, and no result of the status may be put on it.
    #[cfg(feature = "snapshot")]
    #[test]
    fn a_status_for_another_version_does_not_put_in_force_on_the_signed_one() {
        let rules = samples::rules_checked();
        assert_ne!(rules.signed_hash, samples::hash("a0"));
        let confirmed_a = status_view::Agreement::Confirmed(samples::hash("a0"));
        assert_eq!(
            rules_view::header_state(&confirmed_a, &rules),
            rules_view::HeaderState::Unknown(rules_view::Why::StatusForOtherVersion)
        );
        // The same with a history that could not be read.
        assert_eq!(
            rules_view::header_state(&confirmed_a, &samples::rules_unavailable()),
            rules_view::HeaderState::Unknown(rules_view::Why::StatusForOtherVersion)
        );
        // The status saw the signed version waiting while the gateway enforces another one: the
        // comparison with the signed version alone decides, so no strip.
        let waiting_signed = status_view::Agreement::Waiting(Some(rules.signed_hash.clone()));
        assert!(!rules_view::waiting_for_acceptance(
            &waiting_signed,
            &rules_enforcing_another()
        ));
        // A waiting version that is not the signed one is still offered, while the gateway
        // enforces another version.
        let waiting_c = status_view::Agreement::Waiting(Some(samples::hash("c3")));
        assert!(rules_view::waiting_for_acceptance(
            &waiting_c,
            &rules_enforcing_another()
        ));
    }

    /// The status saw B waiting. The owner restored the signed version A with the command line, and
    /// the checked history enforces A again: no strip, and the header names the other version.
    #[cfg(feature = "snapshot")]
    #[test]
    fn a_restored_signed_version_drops_the_waiting_prompt() {
        let rules = samples::rules_checked();
        let waiting_b = status_view::Agreement::Waiting(Some(samples::hash("b2")));
        assert!(!rules_view::waiting_for_acceptance(&waiting_b, &rules));
        assert_eq!(
            rules_view::header_state(&waiting_b, &rules),
            rules_view::HeaderState::Unknown(rules_view::Why::StatusForOtherVersion)
        );
    }

    /// The status saw B waiting. The owner then signed C, and the checked history enforces C: the
    /// screen shows no strip and no "New version waiting", whatever the older status holds.
    #[cfg(feature = "snapshot")]
    #[test]
    fn a_checked_history_that_enforces_the_signed_version_drops_the_waiting_prompt() {
        let mut rules = samples::rules_checked();
        let signed = samples::hash("c3");
        rules.signed_hash = signed.clone();
        if let open_pact_client::History::Checked { enforced, .. } = &mut rules.history {
            *enforced = signed;
        }
        let waiting_b = status_view::Agreement::Waiting(Some(samples::hash("b2")));
        assert!(!rules_view::waiting_for_acceptance(&waiting_b, &rules));
        assert_eq!(
            rules_view::header_state(&waiting_b, &rules),
            rules_view::HeaderState::Unknown(rules_view::Why::StatusForOtherVersion)
        );
    }

    /// Two verified rows hold the enforced hash. An older gateway names no row, so the card shows
    /// no number; a gateway that names the row it loaded gives the number.
    #[cfg(feature = "snapshot")]
    #[test]
    fn a_hash_held_by_two_rows_names_a_number_only_when_the_gateway_names_the_row() {
        let mut rules = samples::rules_checked();
        let signed = rules.signed_hash.clone();
        if let open_pact_client::History::Checked { versions, .. } = &mut rules.history {
            let other = versions
                .iter_mut()
                .find(|row| row.check != open_pact_client::VersionCheck::SignedHere)
                .expect("a row that this device did not sign");
            other.manifest_hash = signed.clone();
            other.check = open_pact_client::VersionCheck::SignedHere;
        }
        assert_eq!(rules_view::signed_version(&rules), None);
        if let open_pact_client::History::Checked {
            enforced_version, ..
        } = &mut rules.history
        {
            *enforced_version = Some(1);
        }
        assert_eq!(rules_view::signed_version(&rules), Some((signed, 1)));
    }

    #[cfg(feature = "snapshot")]
    #[test]
    fn a_confirmed_status_does_not_hide_that_the_server_now_names_another_version() {
        let mut rules = samples::rules_checked();
        let signed = rules.signed_hash.clone();
        if let open_pact_client::History::Checked { enforced, .. } = &mut rules.history {
            *enforced = samples::hash("99");
        }
        assert_eq!(
            rules_view::header_state(&status_view::Agreement::Confirmed(signed), &rules),
            rules_view::HeaderState::Unknown(rules_view::Why::ServerNamesAnother)
        );
    }

    #[cfg(feature = "snapshot")]
    fn rules_window(
        cx: &mut gpui::TestAppContext,
        rules: open_pact_client::CompanyRules,
        agreement: status_view::Agreement,
    ) -> (gpui::Entity<AppView>, &mut gpui::VisualTestContext) {
        cx.update(runner::desktop::init);
        let (view, cx) = cx.add_window_view(|window, cx| {
            let mut app = AppView::new(
                Screen::Rules(std::sync::Arc::new(rules_copy(&rules))),
                Engine::start(&runner::words::EN).expect("the background runtime"),
                Runner::default(),
                crate::test_tool(),
                crate::test_tool(),
                window,
                cx,
            );
            app.agreement = agreement;
            app.reset_rules_view(&rules);
            app
        });
        draw(cx);
        (view, cx)
    }

    /// Tab reaches every header of the systems and of the versions, and Enter and Space fold and
    /// unfold them.
    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn the_rules_headers_are_tab_stops_and_enter_and_space_toggle_them(
        cx: &mut gpui::TestAppContext,
    ) {
        use gpui::{KeyUpEvent, Keystroke, PlatformInput};
        let (view, cx) = rules_window(
            cx,
            samples::rules_checked(),
            status_view::Agreement::Confirmed(samples::rules_checked().signed_hash),
        );
        let headers: std::collections::BTreeMap<String, gpui::FocusHandle> =
            view.read_with(cx, |view, _| {
                view.rules_handles
                    .borrow()
                    .iter()
                    .map(|(name, handle)| (name.to_string(), handle.clone()))
                    .collect()
            });
        // Three systems, the seven rows of the sample history, and the five rules of this computer
        // that its open section lists (the sixth does not apply to this Mac).
        assert_eq!(headers.len(), 15, "{:?}", headers.keys());
        let stops = tab_stops(cx);
        for (name, handle) in &headers {
            assert!(stops.contains(handle), "{name} is in the Tab order");
        }
        let press = |cx: &mut gpui::VisualTestContext, key: &'static str| {
            cx.update(|window, cx| {
                window.dispatch_keystroke(Keystroke::parse(key).unwrap(), cx);
                window.dispatch_event(
                    PlatformInput::KeyUp(KeyUpEvent {
                        keystroke: Keystroke::parse(key).unwrap(),
                    }),
                    cx,
                );
            });
            draw(cx);
        };
        // The second version starts folded, and the first system (this computer) starts open.
        for (name, key, opens) in [
            ("rules-version-1", "enter", true),
            ("rules-version-1", "space", false),
            ("rules-system-0", "enter", false),
            ("rules-system-0", "space", true),
        ] {
            let handle = headers[name].clone();
            cx.update(|window, cx| window.focus(&handle, cx));
            draw(cx);
            press(cx, key);
            let (systems, versions) = view.read_with(cx, |view, _| {
                (view.open_systems.clone(), view.open_versions.clone())
            });
            let open = if name.starts_with("rules-version") {
                versions.contains(&1)
            } else {
                systems.contains(&0)
            };
            assert_eq!(open, opens, "{key} on {name}");
        }
    }

    /// A rule of this computer opens in place by Enter and by Space and closes the same way; one
    /// rule is open at a time. A rule that does not apply to this computer has no row.
    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn a_rule_explains_itself_in_place_and_only_one_is_open_at_a_time(
        cx: &mut gpui::TestAppContext,
    ) {
        use gpui::{KeyUpEvent, Keystroke, PlatformInput};
        let (view, cx) = rules_window(
            cx,
            samples::rules_checked(),
            status_view::Agreement::Confirmed(samples::rules_checked().signed_hash),
        );
        let handle = |cx: &mut gpui::VisualTestContext, name: &str| {
            view.read_with(cx, |view, _| view.rules_handles.borrow().get(name).cloned())
        };
        assert!(
            handle(cx, "rules-rule-0-antimalware_active_threats").is_none(),
            "a rule that does not apply to this computer has no row"
        );
        let open = |cx: &mut gpui::VisualTestContext| view.read_with(cx, |view, _| view.open_rule);
        assert_eq!(open(cx), None, "every rule starts closed");
        let press = |cx: &mut gpui::VisualTestContext, key: &'static str| {
            cx.update(|window, cx| {
                window.dispatch_keystroke(Keystroke::parse(key).unwrap(), cx);
                window.dispatch_event(
                    PlatformInput::KeyUp(KeyUpEvent {
                        keystroke: Keystroke::parse(key).unwrap(),
                    }),
                    cx,
                );
            });
            draw(cx);
        };
        // (row, key, the rule that is open afterwards)
        for (name, key, now) in [
            ("rules-rule-0-firewall", "enter", Some((0, 1))),
            ("rules-rule-0-firewall", "space", None),
            ("rules-rule-0-firewall", "enter", Some((0, 1))),
            ("rules-rule-0-password_min_length", "space", Some((0, 3))),
            ("rules-rule-0-password_min_length", "enter", None),
        ] {
            let header = handle(cx, name).unwrap_or_else(|| panic!("{name} has a header"));
            cx.update(|window, cx| window.focus(&header, cx));
            draw(cx);
            press(cx, key);
            assert_eq!(open(cx), now, "{key} on {name}");
        }
        // A new screen of the rules starts with every rule closed.
        view.update(cx, |view, _| view.open_rule = Some((0, 1)));
        let rules = samples::rules_checked();
        view.update(cx, |view, _| view.reset_rules_view(&rules));
        assert_eq!(open(cx), None);
    }

    /// A header of the page is a button for a screen reader, and it says whether its section is
    /// open, as the accordion of GPUI Kit does.
    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn the_rules_headers_expose_the_button_role_and_the_expanded_state(
        cx: &mut gpui::TestAppContext,
    ) {
        use gpui::{Element as _, ParentElement as _};
        let (view, cx) = rules_window(
            cx,
            samples::rules_checked(),
            status_view::Agreement::Confirmed(samples::rules_checked().signed_hash),
        );
        // The test platform never turns the accessibility tree on, so the test reads what the
        // header writes into its node, as the tree builder does.
        for open in [true, false] {
            let header = view.update_in(cx, |view, _, cx| {
                view.disclosure_header(
                    &"rules-version-test".into(),
                    open,
                    gpui::div().child("Version"),
                    |_| {},
                    cx,
                )
            });
            assert_eq!(header.a11y_role(), Some(gpui::Role::Button));
            let mut node = gpui::accesskit::Node::new(gpui::Role::Button);
            header.write_a11y_info(&mut node);
            assert_eq!(node.is_expanded(), Some(open));
        }
    }

    /// The status that could not confirm the agreement still offers the preview of the changes; a
    /// confirmed status does not, and a waiting manifest has the button in its strip.
    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn the_status_offers_the_changes_when_the_company_could_not_be_asked(
        cx: &mut gpui::TestAppContext,
    ) {
        cx.update(runner::desktop::init);
        for (report, changes, rules) in [
            (samples::report_gateway_unknown(), true, true),
            (samples::report_card_good(), false, true),
            (samples::report_card_waiting(), true, true),
        ] {
            let (_view, cx) = check_window(cx, report);
            draw(cx);
            assert_eq!(cx.debug_bounds("changes").is_some(), changes);
            assert_eq!(cx.debug_bounds("rules").is_some(), rules);
        }
    }

    /// The status lists the hero, the consent notice, the update of the CLI, what is to fix, the
    /// rejection, and the company rules, in this order. There is no card or switch for the automatic checks: the schedule is the company's. The waiting rules
    /// are no card to fix; the automatic check that names the same manifest is no card either.
    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn the_cards_come_in_order_and_the_waiting_rules_are_no_fix(cx: &mut gpui::TestAppContext) {
        cx.update(runner::desktop::init);
        let mut report = samples::report_pending_and_fix();
        report.update = samples::report_with_update(Some("brew upgrade open-pact")).update;
        let (view, cx) = check_window(cx, report);
        view.update_in(cx, |view, _, _| {
            view.last_check = Some(samples::denied_check())
        });
        draw(cx);
        let bounds = |cx: &mut gpui::VisualTestContext, name: &'static str| {
            cx.debug_bounds(name)
                .unwrap_or_else(|| panic!("{name} is drawn"))
        };
        let hero = bounds(cx, "check");
        let notice = bounds(cx, "pending-notice");
        let update = bounds(cx, "cli-update");
        let first = bounds(cx, "item-card-0");
        let second = bounds(cx, "item-card-1");
        let rejection = bounds(cx, "rejection-panel");
        let rules = bounds(cx, "rules");
        let pending = bounds(cx, "rules-pending");
        let refresh = bounds(cx, "refresh");
        assert!(
            cx.debug_bounds("item-card-2").is_none(),
            "the waiting rules and their answer are no cards"
        );
        assert!(
            hero.bottom() <= notice.top(),
            "the notice is under the hero"
        );
        assert!(
            notice.bottom() <= update.top(),
            "the update comes after the notice"
        );
        assert!(update.bottom() <= first.top());
        assert!(first.bottom() <= second.top());
        assert!(second.bottom() <= rejection.top());
        assert!(rejection.bottom() <= rules.top());
        assert!(
            rules.bottom() <= pending.bottom(),
            "the line is in the rules card"
        );
        assert!(
            cx.debug_bounds("auto-checks").is_none() && cx.debug_bounds("schedule").is_none(),
            "no card and no switch for the automatic checks"
        );
        assert!(rules.bottom() <= refresh.top());
    }

    /// Waiting rules alone: the review button is in the hero, Check now is the secondary button,
    /// there is no notice and no card to fix, and the rules card holds the blue line.
    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn waiting_rules_alone_put_the_review_button_in_the_hero(cx: &mut gpui::TestAppContext) {
        cx.update(runner::desktop::init);
        let (view, cx) = check_window(cx, samples::report_card_waiting_job());
        draw(cx);
        let review = cx
            .debug_bounds("changes")
            .expect("the hero has the review button");
        let rules = cx.debug_bounds("rules").expect("the rules card is drawn");
        let pending = cx
            .debug_bounds("rules-pending")
            .expect("the blue line is drawn");
        let check = cx.debug_bounds("check").expect("Check now is drawn");
        assert!(cx.debug_bounds("pending-notice").is_none());
        assert!(cx.debug_bounds("item-card-0").is_none(), "no card to fix");
        assert!(
            review.bottom() <= check.top(),
            "the review button is above Check now"
        );
        assert!(check.bottom() <= rules.top());
        assert!(rules.top() <= pending.top());
        // The click starts the review of the changes.
        cx.simulate_click(review.center(), gpui::Modifiers::none());
        view.read_with(cx, |view, _| {
            assert_eq!(
                view.last_started,
                Some(std::mem::discriminant(&crate::Operation::Changes))
            );
        });
    }

    /// Beside other fixes the notice has the button, and the click starts the same review.
    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn the_notice_beside_other_fixes_starts_the_review(cx: &mut gpui::TestAppContext) {
        cx.update(runner::desktop::init);
        let (view, cx) = check_window(cx, samples::report_pending_and_fix());
        draw(cx);
        let notice = cx
            .debug_bounds("pending-notice")
            .expect("the notice is drawn");
        let review = cx
            .debug_bounds("changes")
            .expect("the notice has the review button");
        assert!(notice.contains(&review.center()));
        cx.simulate_click(review.center(), gpui::Modifiers::none());
        view.read_with(cx, |view, _| {
            assert_eq!(
                view.last_started,
                Some(std::mem::discriminant(&crate::Operation::Changes))
            );
        });
    }

    /// A read of the company history that a test controls: it ends when the test says.
    #[cfg(feature = "snapshot")]
    #[derive(Clone, Default)]
    struct Gate(
        std::rc::Rc<
            std::cell::RefCell<(
                Option<Result<Option<(open_pact_core::ManifestHash, i64)>, String>>,
                Option<std::task::Waker>,
            )>,
        >,
    );

    #[cfg(feature = "snapshot")]
    impl Gate {
        fn open(&self, answer: Result<Option<(open_pact_core::ManifestHash, i64)>, String>) {
            let mut state = self.0.borrow_mut();
            state.0 = Some(answer);
            if let Some(waker) = state.1.take() {
                waker.wake();
            }
        }
    }

    #[cfg(feature = "snapshot")]
    impl std::future::Future for Gate {
        type Output = Result<Option<(open_pact_core::ManifestHash, i64)>, String>;

        fn poll(
            self: std::pin::Pin<&mut Self>,
            task: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Self::Output> {
            let mut state = self.0.borrow_mut();
            match state.0.take() {
                Some(answer) => std::task::Poll::Ready(answer),
                None => {
                    state.1 = Some(task.waker().clone());
                    std::task::Poll::Pending
                }
            }
        }
    }

    /// Gives the app a history read that counts its starts and ends when the gate opens.
    #[cfg(feature = "snapshot")]
    fn gated_reads(
        view: &gpui::Entity<AppView>,
        cx: &mut gpui::VisualTestContext,
    ) -> (Gate, std::rc::Rc<std::cell::Cell<usize>>) {
        let gate = Gate::default();
        let starts = std::rc::Rc::new(std::cell::Cell::new(0));
        view.update_in(cx, |view, _, _| {
            let (gate, starts) = (gate.clone(), starts.clone());
            view.version_source = std::rc::Rc::new(move |_, _| {
                starts.set(starts.get() + 1);
                Box::pin(gate.clone())
            });
        });
        (gate, starts)
    }

    /// What the rules card shows as its second line, from the drawn window.
    #[cfg(feature = "snapshot")]
    fn card_meta(cx: &mut gpui::VisualTestContext, meta: &str) -> bool {
        draw(cx);
        cx.debug_bounds(Box::leak(format!("rules-meta:{meta}").into_boxed_str()))
            .is_some()
    }

    /// The status screen starts the read of the company history, and the card shows the version
    /// when it arrives. A read that fails or finds none leaves the card without a number and the
    /// page without an error.
    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn the_rules_card_shows_its_version_after_the_history_loads_and_none_when_it_fails(
        cx: &mut gpui::TestAppContext,
    ) {
        let signed = samples::manifest_card().hash().clone();
        for (answer, shown) in [
            (Ok(Some((signed.clone(), 4))), true),
            (Ok(None), false),
            (Err("the company is not reachable".to_owned()), false),
        ] {
            let (view, cx) = check_window(cx, samples::report_dashboard());
            let (gate, _) = gated_reads(&view, cx);
            view.update_in(cx, |view, _, cx| {
                view.busy = true;
                view.on_reply(Ok(Outcome::Status(samples::report_dashboard())), cx);
            });
            // Until the history arrives the card has no number.
            assert!(!card_meta(cx, "version 4"));
            gate.open(answer);
            cx.run_until_parked();
            assert_eq!(card_meta(cx, "version 4"), shown);
            view.read_with(cx, |view, _| {
                assert!(view.error.is_none(), "the dashboard shows no error");
            });
        }
    }

    /// The card names a version only while the status reports the signed rules as enforced. A
    /// status with another or no enforced hash drops the number, and the answer of a read that
    /// was in flight for the older status is ignored.
    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn a_status_with_other_enforced_rules_drops_the_number_and_a_late_reply_does_not_bring_it_back(
        cx: &mut gpui::TestAppContext,
    ) {
        let signed = samples::manifest_card().hash().clone();
        let other = |enforced: Option<open_pact_core::ManifestHash>| {
            let mut report = samples::report_dashboard();
            report.manifest.as_mut().expect("evidence").enforced = enforced;
            report
        };
        for enforced in [Some(samples::hash("99")), None] {
            // The number is known, then the status changes.
            let (view, cx) = check_window(cx, samples::report_dashboard());
            let (gate, starts) = gated_reads(&view, cx);
            view.update_in(cx, |view, _, cx| {
                view.on_reply(Ok(Outcome::Status(samples::report_dashboard())), cx);
            });
            gate.open(Ok(Some((signed.clone(), 4))));
            cx.run_until_parked();
            assert!(card_meta(cx, "version 4"));
            view.update_in(cx, |view, _, cx| {
                view.on_reply(Ok(Outcome::Status(other(enforced.clone()))), cx);
            });
            assert!(!card_meta(cx, "version 4"), "the status is for other rules");
            assert_eq!(
                view.read_with(cx, |view, _| view.signed_version.clone()),
                None
            );

            // A read for the first status is still running when the status changes: its late
            // reply brings no number.
            let (view, cx) = check_window(cx, samples::report_dashboard());
            let (gate, starts_late) = gated_reads(&view, cx);
            view.update_in(cx, |view, _, cx| {
                view.on_reply(Ok(Outcome::Status(samples::report_dashboard())), cx);
                view.on_reply(Ok(Outcome::Status(other(enforced.clone()))), cx);
            });
            gate.open(Ok(Some((signed.clone(), 4))));
            cx.run_until_parked();
            assert!(!card_meta(cx, "version 4"), "a late reply is ignored");
            assert_eq!(
                view.read_with(cx, |view, _| view.signed_version.clone()),
                None
            );
            assert_eq!(starts.get(), 1);
            assert_eq!(
                starts_late.get(),
                1,
                "a status of other rules starts no read"
            );
        }
    }

    /// The refresh button reads the history again for the card, also when the signed and the
    /// enforced hash did not change: two versions can hold one manifest.
    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn a_refresh_with_the_same_hashes_replaces_the_stored_number(cx: &mut gpui::TestAppContext) {
        let signed = samples::manifest_card().hash().clone();
        let (view, cx) = check_window(cx, samples::report_dashboard());
        let (gate, starts) = gated_reads(&view, cx);
        view.update_in(cx, |view, _, cx| {
            view.on_reply(Ok(Outcome::Status(samples::report_dashboard())), cx);
        });
        gate.open(Ok(Some((signed.clone(), 2))));
        cx.run_until_parked();
        assert!(card_meta(cx, "version 2"));
        assert_eq!(starts.get(), 1);
        let (gate, starts) = gated_reads(&view, cx);
        view.update_in(cx, |view, _, cx| {
            view.on_reply(Ok(Outcome::Status(samples::report_dashboard())), cx);
        });
        assert_eq!(starts.get(), 1, "the refresh reads the history again");
        gate.open(Ok(Some((signed, 1))));
        cx.run_until_parked();
        assert!(card_meta(cx, "version 1"));
        assert!(!card_meta(cx, "version 2"));
    }

    /// A refresh does not reuse a card read that runs: the held older answer stores no number.
    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn a_refresh_starts_a_new_read_and_the_held_older_answer_is_dropped(
        cx: &mut gpui::TestAppContext,
    ) {
        let signed = samples::manifest_card().hash().clone();
        let (view, cx) = check_window(cx, samples::report_dashboard());
        let (held, _) = gated_reads(&view, cx);
        view.update_in(cx, |view, _, cx| {
            view.on_reply(Ok(Outcome::Status(samples::report_dashboard())), cx);
        });
        let (fresh, starts) = gated_reads(&view, cx);
        view.update_in(cx, |view, _, cx| {
            view.on_reply(Ok(Outcome::Status(samples::report_dashboard())), cx);
        });
        assert_eq!(starts.get(), 1, "the refresh starts a new read");
        fresh.open(Ok(Some((signed.clone(), 1))));
        cx.run_until_parked();
        held.open(Ok(Some((signed, 2))));
        cx.run_until_parked();
        assert!(card_meta(cx, "version 1"));
        assert!(!card_meta(cx, "version 2"));
    }

    /// A card read that succeeds with no number clears the stored number.
    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn a_card_read_without_a_number_clears_the_stored_number(cx: &mut gpui::TestAppContext) {
        let signed = samples::manifest_card().hash().clone();
        let (view, cx) = check_window(cx, samples::report_dashboard());
        let (gate, _) = gated_reads(&view, cx);
        view.update_in(cx, |view, _, cx| {
            view.on_reply(Ok(Outcome::Status(samples::report_dashboard())), cx);
        });
        gate.open(Ok(Some((signed, 1))));
        cx.run_until_parked();
        assert!(card_meta(cx, "version 1"));
        let (gate, _) = gated_reads(&view, cx);
        view.update_in(cx, |view, _, cx| {
            view.on_reply(Ok(Outcome::Status(samples::report_dashboard())), cx);
        });
        gate.open(Ok(None));
        cx.run_until_parked();
        assert!(!card_meta(cx, "version 1"));
    }

    /// The way back from the detail that stored the number starts no new history read.
    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn the_way_back_from_a_detail_that_stored_the_number_reads_no_history(
        cx: &mut gpui::TestAppContext,
    ) {
        let mut rules = samples::rules_checked();
        let signed = samples::manifest_card().hash().clone();
        rules.signed_hash = signed.clone();
        if let open_pact_client::History::Checked {
            enforced,
            enforced_version,
            ..
        } = &mut rules.history
        {
            *enforced = signed.clone();
            *enforced_version = Some(1);
        }
        let (view, cx) = check_window(cx, samples::report_dashboard());
        let (gate, starts) = gated_reads(&view, cx);
        view.update_in(cx, |view, _, cx| {
            view.on_reply(Ok(Outcome::Status(samples::report_dashboard())), cx);
        });
        gate.open(Ok(Some((signed.clone(), 1))));
        cx.run_until_parked();
        assert_eq!(starts.get(), 1);
        view.update_in(cx, |view, _, cx| {
            view.reset_rules_view(&rules);
            view.on_reply(Ok(Outcome::Status(samples::report_dashboard())), cx);
        });
        assert_eq!(starts.get(), 1, "no new history read");
        assert!(card_meta(cx, "version 1"));
    }

    /// A card read is held while the detail stores its number: the held answer does not overwrite it.
    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn a_number_from_the_detail_is_not_overwritten_by_an_older_card_read(
        cx: &mut gpui::TestAppContext,
    ) {
        let mut rules = samples::rules_checked();
        let signed = samples::manifest_card().hash().clone();
        rules.signed_hash = signed.clone();
        if let open_pact_client::History::Checked {
            enforced,
            enforced_version,
            ..
        } = &mut rules.history
        {
            *enforced = signed.clone();
            *enforced_version = Some(1);
        }
        let (view, cx) = check_window(cx, samples::report_dashboard());
        let (gate, _) = gated_reads(&view, cx);
        view.update_in(cx, |view, _, cx| {
            view.on_reply(Ok(Outcome::Status(samples::report_dashboard())), cx);
            view.reset_rules_view(&rules);
            assert_eq!(view.signed_version, Some((signed.clone(), 1)));
        });
        gate.open(Ok(Some((signed.clone(), 2))));
        cx.run_until_parked();
        assert_eq!(
            view.read_with(cx, |view, _| view.signed_version.clone()),
            Some((signed, 1))
        );
    }

    /// A history cut at its limit can hide a second row: an older gateway gives no number then.
    #[cfg(feature = "snapshot")]
    #[test]
    fn an_incomplete_history_without_a_number_from_the_gateway_names_no_version() {
        let mut rules = samples::rules_checked();
        let signed = rules.signed_hash.clone();
        if let open_pact_client::History::Checked {
            versions,
            more,
            enforced_version,
            ..
        } = &mut rules.history
        {
            *enforced_version = None;
            *more = false;
            let held = versions
                .iter()
                .filter(|row| {
                    row.manifest_hash == signed
                        && row.check == open_pact_client::VersionCheck::SignedHere
                })
                .count();
            assert_eq!(held, 1, "the sample has one row for the signed hash");
        }
        assert!(rules_view::signed_version(&rules).is_some());
        if let open_pact_client::History::Checked { more, .. } = &mut rules.history {
            *more = true;
        }
        assert_eq!(rules_view::signed_version(&rules), None);
    }

    /// One read runs for one status: the same status again, a failed other operation and a revoked
    /// device start no second read.
    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn the_history_is_read_once_for_a_status_that_can_show_a_number(cx: &mut gpui::TestAppContext) {
        let (view, cx) = check_window(cx, samples::report_dashboard());
        let (gate, starts) = gated_reads(&view, cx);
        view.update_in(cx, |view, _, cx| {
            view.on_reply(Ok(Outcome::Status(samples::report_dashboard())), cx);
            assert_eq!(starts.get(), 1);
            // The same status again, not from a refresh, while the read runs uses that read.
            let active = view.active.clone();
            view.on_reply(
                Ok(Outcome::Scheduled(samples::report_dashboard(), active)),
                cx,
            );
            assert_eq!(starts.get(), 1);
            // Another operation failed: nothing new was accepted.
            view.on_reply(Err("the step failed".to_owned()), cx);
            assert_eq!(starts.get(), 1);
        });
        gate.open(Ok(None));
        cx.run_until_parked();
        // A revoked device shows no number: it reads none.
        let mut revoked = samples::report_dashboard();
        revoked.approval.state = Some(open_pact_core::DeviceStatus::Revoked);
        let (view, cx) = check_window(cx, samples::report_dashboard());
        let (_, starts) = gated_reads(&view, cx);
        view.update_in(cx, |view, _, cx| {
            view.on_reply(Ok(Outcome::Status(revoked)), cx);
        });
        assert_eq!(starts.get(), 0);
    }

    /// A read that finds no number or fails tells the view, so that the Details for IT show how it
    /// ended, in the shown language.
    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn a_read_without_a_number_notifies_the_view_and_its_log_is_translated(
        cx: &mut gpui::TestAppContext,
    ) {
        for answer in [Ok(None), Err("the company is not reachable".to_owned())] {
            let (view, cx) = check_window(cx, samples::report_dashboard());
            let (gate, _) = gated_reads(&view, cx);
            view.update_in(cx, |view, _, cx| {
                view.on_reply(Ok(Outcome::Status(samples::report_dashboard())), cx);
            });
            let notified = std::rc::Rc::new(std::cell::Cell::new(0));
            let seen = notified.clone();
            cx.update(|_, cx| {
                cx.observe(&view, move |_, _| seen.set(seen.get() + 1))
                    .detach();
            });
            gate.open(answer);
            cx.run_until_parked();
            assert!(notified.get() > 0, "the end of the read redraws the view");
        }
        let words = &runner::words::CS;
        assert_ne!(
            runner::words::translate(words.chrome.operations, "Company rules version"),
            "Company rules version"
        );
        assert_eq!(
            crate::version_summary(&None, words),
            words.status.rules_version_unknown
        );
        assert_eq!(
            crate::version_summary(&Some((samples::hash("99"), 4)), words),
            (words.status.rules_version_name)(4)
        );
        assert_ne!(
            crate::version_summary(&None, words),
            crate::version_summary(&None, &runner::words::EN)
        );
    }

    /// Opening the Company rules with a history that names no number for the signed rules drops
    /// the number that the status screen had.
    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn a_history_without_a_number_drops_the_number_of_the_card(cx: &mut gpui::TestAppContext) {
        let rules = samples::rules_unavailable();
        let (view, cx) = check_window(cx, samples::report_dashboard());
        view.update_in(cx, |view, _, _| {
            let hash = rules.signed_hash.clone();
            view.version_key = Some((hash.clone(), Some(hash.clone())));
            view.signed_version = Some((hash, 4));
            view.reset_rules_view(&rules);
            assert_eq!(view.signed_version, None);
        });
    }

    /// A read for the signed rules is running when the Company rules open with a history that names
    /// no number: the late reply brings no number to the card.
    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn a_read_in_flight_does_not_bring_back_a_number_that_the_opened_history_lacks(
        cx: &mut gpui::TestAppContext,
    ) {
        let signed = samples::manifest_card().hash().clone();
        let (view, cx) = check_window(cx, samples::report_dashboard());
        let (gate, starts) = gated_reads(&view, cx);
        view.update_in(cx, |view, _, cx| {
            view.on_reply(Ok(Outcome::Status(samples::report_dashboard())), cx);
            assert_eq!(starts.get(), 1);
            // No number is stored yet; the detail opens with a history without one.
            assert_eq!(view.signed_version, None);
            view.reset_rules_view(&samples::rules_unavailable());
        });
        gate.open(Ok(Some((signed, 4))));
        cx.run_until_parked();
        assert_eq!(
            view.read_with(cx, |view, _| view.signed_version.clone()),
            None
        );
        assert!(!card_meta(cx, "version 4"));
    }

    /// The rules card is a button for a screen reader: it has a name and a click action. Its
    /// activation opens the Company rules once the reply arrives.
    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn the_rules_card_is_a_named_button_with_a_click_action_that_opens_the_rules(
        cx: &mut gpui::TestAppContext,
    ) {
        use gpui::Element as _;
        let (view, cx) = check_window(cx, samples::report_dashboard());
        draw(cx);
        // The test platform never turns the accessibility tree on, so the test reads what the
        // card writes into its node, as the tree builder does.
        let row = view.update_in(cx, |view, _, cx| {
            view.rules_row(&runner::words::EN, cx, String::new(), false)
        });
        assert_eq!(row.a11y_role(), Some(gpui::Role::Button));
        let mut node = gpui::accesskit::Node::new(gpui::Role::Button);
        row.write_a11y_info(&mut node);
        assert_eq!(node.label(), Some(runner::words::EN.status.company_rules));
        assert!(node.supports_action(gpui::accesskit::Action::Click));
        // Enter on the focused card starts the Company rules, and the reply opens them.
        let card = view
            .read_with(cx, |view, _| {
                view.rules_handles.borrow().get("rules-card").cloned()
            })
            .expect("the card keeps a focus handle");
        cx.update(|window, cx| window.focus(&card, cx));
        draw(cx);
        cx.update(|window, cx| {
            window.dispatch_keystroke(gpui::Keystroke::parse("enter").unwrap(), cx);
            window.dispatch_event(
                gpui::PlatformInput::KeyUp(gpui::KeyUpEvent {
                    keystroke: gpui::Keystroke::parse("enter").unwrap(),
                }),
                cx,
            );
        });
        view.update_in(cx, |view, _, cx| {
            assert!(view.busy);
            assert_eq!(
                view.last_started,
                Some(std::mem::discriminant(&crate::Operation::Rules))
            );
            view.on_reply(Ok(Outcome::Rules(samples::rules_checked())), cx);
            assert!(matches!(view.screen, Screen::Rules(_)));
        });
    }

    /// The company rules card is a tab stop, and Enter and Space open the rules.
    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn the_rules_card_is_a_tab_stop_and_enter_and_space_open_the_rules(
        cx: &mut gpui::TestAppContext,
    ) {
        use gpui::{KeyUpEvent, Keystroke, PlatformInput};
        for key in ["enter", "space"] {
            let (view, cx) = check_window(cx, samples::report_dashboard());
            draw(cx);
            let card = view
                .read_with(cx, |view, _| {
                    view.rules_handles.borrow().get("rules-card").cloned()
                })
                .expect("the card keeps a focus handle");
            assert!(tab_stops(cx).contains(&card), "Tab reaches the card");
            cx.update(|window, cx| window.focus(&card, cx));
            draw(cx);
            assert!(view.read_with(cx, |view, _| !view.busy));
            cx.update(|window, cx| {
                window.dispatch_keystroke(Keystroke::parse(key).unwrap(), cx);
                window.dispatch_event(
                    PlatformInput::KeyUp(KeyUpEvent {
                        keystroke: Keystroke::parse(key).unwrap(),
                    }),
                    cx,
                );
            });
            draw(cx);
            assert!(
                view.read_with(cx, |view, _| view.busy),
                "{key} opens the Company rules"
            );
        }
    }

    /// A device key that is a file on Windows is named on the status screen, in each language, and
    /// stays named after a redraw. A key in the TPM leaves the card as it was.
    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn the_status_names_the_key_file_while_the_device_key_is_one(cx: &mut gpui::TestAppContext) {
        let path = PathBuf::from(r"C:\ProgramData\open-pact\device-key.pem");
        let (view, cx) = check_window(cx, samples::report_card_good());
        draw(cx);
        assert!(
            cx.debug_bounds("key-file").is_none(),
            "no key file, no line"
        );
        view.update_in(cx, |view, _, cx| {
            view.key_file = Some(path.clone());
            view.key_reason = Some("no_usable_tpm".to_owned());
            cx.notify();
        });
        draw(cx);
        assert!(cx.debug_bounds("key-file").is_some());
        draw(cx);
        assert!(cx.debug_bounds("key-file").is_some(), "the line stays");
        let shown = path.display().to_string();
        assert_eq!(
            (EN.engine.device_key_file)(&shown, Some("no_usable_tpm")),
            format!(
                "The device key is stored in the file {shown}. The reason: no usable TPM was found."
            )
        );
        assert_eq!(
            (CS.engine.device_key_file)(&shown, Some("no_usable_tpm")),
            format!(
                "Klíč počítače je uložený v souboru {shown}. Důvod: nebyl nalezen použitelný TPM."
            )
        );
        assert_eq!(
            (CS.engine.device_key_file)(&shown, None),
            format!("Klíč počítače je uložený v souboru {shown}.")
        );
    }

    /// A folder of the temp directory that holds a tool path and a home with this key file name.
    fn app_with_key_file(name: &str, key: bool) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("open-pact-key-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("home")).unwrap();
        if key {
            std::fs::write(root.join("home").join("device-dev.pem"), b"key").unwrap();
        }
        root.join("open-pact-client")
    }

    #[test]
    fn the_key_file_is_read_from_the_home_of_the_session() {
        let with = app_with_key_file("read-with", true);
        let without = app_with_key_file("read-without", false);
        assert_eq!(
            crate::key_file_of(&with, true),
            Some(with.with_file_name("home").join("device-dev.pem"))
        );
        assert_eq!(crate::key_file_of(&without, true), None);
        assert_eq!(
            crate::key_file_of(&with, false),
            None,
            "only Windows names it"
        );
        let _ = std::fs::remove_dir_all(with.parent().unwrap());
        let _ = std::fs::remove_dir_all(without.parent().unwrap());
    }

    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn the_status_card_reads_the_key_file_from_the_home_when_it_opens(
        cx: &mut gpui::TestAppContext,
    ) {
        let installed = app_with_key_file("open", true);
        let file = installed.with_file_name("home").join("device-dev.pem");
        let (view, cx) = check_window(cx, samples::report_card_good());
        view.update_in(cx, |view, _, cx| {
            view.installed = installed.clone();
            assert_eq!(view.key_file, None);
            view.show_status(samples::report_card_good());
            cx.notify();
        });
        draw(cx);
        view.read_with(cx, |view, _| assert_eq!(view.key_file, Some(file)));
        assert!(
            cx.debug_bounds("key-file").is_some(),
            "the card names the file"
        );
        let _ = std::fs::remove_dir_all(installed.parent().unwrap());
    }

    #[cfg(feature = "snapshot")]
    #[test]
    fn the_review_starts_the_join_with_the_key_store_that_it_showed() {
        let mut preview = samples::preview();
        preview.plan = vec![open_pact_client::JoinAction::CreateDeviceKey {
            store: open_pact_client::KeyStore::Tpm,
            path: PathBuf::from("device-tpm.key"),
        }];
        match crate::join_operation(&preview, "opi1:fictional") {
            crate::Operation::Join(invitation, Some(hash), None, store, reuse) => {
                assert_eq!(invitation, "opi1:fictional");
                assert_eq!(hash, preview.manifest_hash);
                assert_eq!(store, Some(open_pact_client::KeyStore::Tpm));
                assert!(!reuse);
            }
            _ => panic!("the review starts a join of its invitation"),
        }
        preview.plan.clear();
        assert!(matches!(
            crate::join_operation(&preview, "opi1:fictional"),
            crate::Operation::Join(_, _, _, None, true)
        ));
    }

    #[test]
    fn the_key_file_is_named_on_windows_only_and_the_reason_comes_from_step_three() {
        assert_eq!(crate::key_file_of(&crate::test_tool(), false), None);
        let step = |step: u8, detail: Option<serde_json::Value>| open_pact_client::JoinStep {
            step,
            title: String::new(),
            state: open_pact_client::StepState::Done,
            detail,
        };
        let steps = [
            step(2, Some(serde_json::json!({ "key_file_reason": "other" }))),
            step(
                3,
                Some(
                    serde_json::json!({ "key_file": "k", "key_file_reason": "software_key_asked" }),
                ),
            ),
        ];
        assert_eq!(
            crate::key_reason_of(&steps).as_deref(),
            Some("software_key_asked")
        );
        let tpm = [step(
            3,
            Some(serde_json::json!({ "key_file_reason": null })),
        )];
        assert_eq!(crate::key_reason_of(&tpm), None);
        assert_eq!(crate::key_reason_of(&[step(3, None)]), None);
    }

    /// A revoked device reads no more, but it can still open the rules that it holds.
    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn a_revoked_device_can_still_open_its_rules(cx: &mut gpui::TestAppContext) {
        cx.update(runner::desktop::init);
        let mut report = samples::report_good();
        report.approval.state = Some(open_pact_core::DeviceStatus::Revoked);
        let (view, cx) = check_window(cx, report);
        view.update_in(cx, |view, _, _| view.removable = true);
        draw(cx);
        // Both actions sit in the card that holds them.
        let card = cx
            .debug_bounds("revoked-actions")
            .expect("the actions card");
        for button in ["rules-from-revoked", "uninstall-from-revoked"] {
            let at = cx.debug_bounds(button).expect("the button");
            assert!(card.contains(&at.center()), "{button} sits in its card");
        }
    }

    /// `CompanyRules` has no `Clone`: the same sample again.
    #[cfg(feature = "snapshot")]
    fn rules_copy(rules: &open_pact_client::CompanyRules) -> open_pact_client::CompanyRules {
        match &rules.history {
            open_pact_client::History::Checked { .. } => samples::rules_checked(),
            open_pact_client::History::Unavailable => samples::rules_unavailable(),
            _ => samples::rules_alarm(),
        }
    }

    /// Tab and Shift+Tab move the focus through every control of the status screen. In a window of
    /// the smallest size each control that gets the focus must lie in the view of the page, so the
    /// page scrolls down and up. GPUI records no bounds when `debug_assertions` are off.
    #[cfg(all(feature = "snapshot", debug_assertions))]
    #[gpui::test]
    fn tab_and_shift_tab_keep_the_focused_control_in_view_in_the_smallest_window(
        cx: &mut gpui::TestAppContext,
    ) {
        use super::{MIN_HEIGHT, MIN_WIDTH};
        cx.update(runner::desktop::init);
        let (view, cx) = cx.add_window_view(|window, cx| {
            let mut app = AppView::new(
                Screen::Status(std::sync::Arc::new(samples::report_good())),
                Engine::start(&runner::words::EN).expect("the background runtime"),
                Runner::default(),
                "open-pact-client".into(),
                "open-pact-client".into(),
                window,
                cx,
            );
            app.lang = Lang::En;
            app
        });
        cx.simulate_resize(gpui::size(gpui::px(MIN_WIDTH), gpui::px(MIN_HEIGHT)));
        let draw = |cx: &mut gpui::VisualTestContext| {
            for _ in 0..3 {
                cx.update(|window, cx| {
                    window.draw(cx).clear(cx);
                });
            }
        };
        // The set-up draws by hand. The steps below do not: a key press moves the focus, and the
        // frames that GPUI itself asks for must show the control in view.
        draw(cx);
        let shown = |cx: &mut gpui::VisualTestContext, id: &'static str| {
            cx.debug_bounds(id)
                .is_some_and(|b| b.top() >= gpui::px(0.) && b.bottom() <= gpui::px(MIN_HEIGHT))
        };
        assert!(
            !shown(cx, "check"),
            "the test needs the button below the fold at first"
        );
        cx.update(|window, _| window.activate_window());
        cx.run_until_parked();
        draw(cx);
        // What a running app does after a key press: no input comes, only the frames that the page
        // asks for. A test window has no frame loop, so each requested frame is delivered here; no
        // draw is forced, and a page that asks for no frame stays where the key press left it.
        let settle = |cx: &mut gpui::VisualTestContext| {
            cx.run_until_parked();
            for _ in 0..4 {
                if cx.update(|window, cx| window.simulate_next_frame(cx)) == 0 {
                    break;
                }
                cx.run_until_parked();
            }
        };
        // The controls that hold the focus and the window that the page shows, after each step.
        let in_view = |cx: &mut gpui::VisualTestContext| -> Option<bool> {
            let zones: Vec<_> = view.read_with(cx, |view, _| {
                view.zones
                    .borrow()
                    .iter()
                    .map(|(name, zone)| (name.clone(), zone.handle.clone(), zone.bounds.get()))
                    .collect()
            });
            let page = view.read_with(cx, |view, _| view.page_scroll.bounds());
            zones
                .into_iter()
                .find(|(_, handle, _)| cx.update(|window, cx| handle.contains_focused(window, cx)))
                .map(|(name, _, at)| {
                    let inside = at.top() >= page.top() && at.bottom() <= page.bottom();
                    if !inside {
                        eprintln!("{name} lies at {at:?}, the page shows {page:?}");
                    }
                    inside
                })
        };
        // The zone that holds the focus, by name: the focus handle is the identity of a control.
        let focused = |cx: &mut gpui::VisualTestContext| -> Option<String> {
            let zones: Vec<_> = view.read_with(cx, |view, _| {
                view.zones
                    .borrow()
                    .iter()
                    .map(|(name, zone)| (name.clone(), zone.handle.clone()))
                    .collect()
            });
            zones
                .into_iter()
                .find(|(_, handle)| cx.update(|window, cx| handle.contains_focused(window, cx)))
                .map(|(name, _)| name.to_string())
        };
        let mut seen = Vec::new();
        let mut reached = std::collections::BTreeSet::new();
        for _ in 0..40 {
            cx.update(|window, cx| window.focus_next(cx));
            settle(cx);
            if let Some(inside) = in_view(cx) {
                seen.push(inside);
            }
            if let Some(name) = focused(cx) {
                if name == "check" {
                    assert!(
                        shown(cx, "check") || shown(cx, "checks"),
                        "the footer is in view while the focus is on Check now"
                    );
                }
                reached.insert(name);
            }
        }
        assert!(seen.len() >= 3, "Tab reaches the controls of the page");
        assert!(
            seen.iter().all(|inside| *inside),
            "Tab keeps the control in view"
        );
        for name in ["check", "sent-data"] {
            assert!(
                reached.contains(name),
                "Tab reaches {name}; it reached {reached:?}"
            );
        }
        // The switches are fixed above the page: still in view with the page scrolled to its end.
        assert!(
            shown(cx, "switches"),
            "the theme and language switches stay in view while the page is scrolled"
        );
        let mut seen = Vec::new();
        for _ in 0..40 {
            cx.update(|window, cx| window.focus_prev(cx));
            settle(cx);
            if let Some(inside) = in_view(cx) {
                seen.push(inside);
            }
        }
        assert!(
            seen.len() >= 3,
            "Shift+Tab reaches the controls of the page"
        );
        assert!(
            seen.iter().all(|inside| *inside),
            "Shift+Tab keeps the control in view"
        );
    }

    /// A click on an action button during a step is not lost: the button is not disabled, its
    /// handler shows the busy note and starts nothing.
    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn a_click_on_an_action_button_during_a_step_shows_the_busy_note_and_starts_nothing(
        cx: &mut gpui::TestAppContext,
    ) {
        cx.update(runner::desktop::init);
        let (view, cx) = cx.add_window_view(|window, cx| {
            let mut app = AppView::new(
                Screen::Status(std::sync::Arc::new(samples::report_good())),
                Engine::start(&runner::words::EN).expect("the background runtime"),
                Runner::default(),
                crate::test_tool(),
                crate::test_tool(),
                window,
                cx,
            );
            app.lang = Lang::En;
            app.busy = true;
            app
        });
        cx.update(|window, cx| {
            window.draw(cx).clear(cx);
        });
        let bounds = cx
            .debug_bounds("check")
            .expect("the Check now button is drawn while a step runs");
        let operation = view.read_with(cx, |view, _| view.operation);
        cx.simulate_click(bounds.center(), gpui::Modifiers::none());
        view.read_with(cx, |view, _| {
            assert_eq!(
                view.error,
                Some(Notice::Busy),
                "the click shows the busy note"
            );
            assert_eq!(view.operation, operation, "no operation started");
            assert!(matches!(view.screen, Screen::Status(_)));
        });
        assert!(view.read_with(cx, |view, _| view.engine.log.entries().is_empty()));
    }

    /// The busy note must not replace the note of another kind: the end of the step clears the busy
    /// note, and a changed-manifest note would go with it.
    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn a_click_during_a_step_leaves_a_note_of_another_kind_in_place(cx: &mut gpui::TestAppContext) {
        cx.update(runner::desktop::init);
        let (view, cx) = cx.add_window_view(|window, cx| {
            let mut app = AppView::new(
                Screen::Status(std::sync::Arc::new(samples::report_good())),
                Engine::start(&runner::words::EN).expect("the background runtime"),
                Runner::default(),
                crate::test_tool(),
                crate::test_tool(),
                window,
                cx,
            );
            app.lang = Lang::En;
            app.busy = true;
            app.error = Some(Notice::Text("The manifest changed.".into()));
            app
        });
        cx.update(|window, cx| {
            window.draw(cx).clear(cx);
        });
        let bounds = cx
            .debug_bounds("check")
            .expect("the Check now button is drawn while a step runs");
        cx.simulate_click(bounds.center(), gpui::Modifiers::none());
        view.read_with(cx, |view, _| {
            assert_eq!(
                view.error,
                Some(Notice::Text("The manifest changed.".into())),
                "the other note stays"
            );
        });
    }

    #[test]
    fn check_now_asks_the_system_job_only_where_the_job_measures_and_sends() {
        use super::{CheckLine, CheckRoute, Operation, check_line_text, route_of};
        use runner::samples;
        let route = |report: open_pact_client::status::Report| {
            route_of(report.schedule.measures_in_system_job())
        };
        assert_eq!(
            route(samples::report_system_job_works()),
            CheckRoute::SystemJob
        );
        // A job that is missing, not ours, or not chosen measures nothing: the app checks itself.
        assert_eq!(
            route(samples::report_system_job_not_ours()),
            CheckRoute::Claim
        );
        assert_eq!(route(samples::report_good()), CheckRoute::Claim);
        let mut missing = samples::report_system_job_works();
        missing.schedule.job_status = Some(open_pact_client::JobStatus::Missing);
        assert_eq!(route(missing), CheckRoute::Claim);
        let mut pending = samples::report_system_job_works();
        pending.schedule.system_job_pending = true;
        assert_eq!(route(pending), CheckRoute::Claim);
        // Both ends in a check: on a device whose job measures, neither Check now nor the accept of
        // new rules goes the window's way. Any other operation stays with the window.
        let shown = samples::hash("a");
        for operation in [Operation::Check, Operation::Accept(shown.clone())] {
            assert!(super::job_handles(&operation, CheckRoute::SystemJob));
            assert!(!super::job_handles(&operation, CheckRoute::Claim));
        }
        assert!(!super::job_handles(
            &Operation::Status,
            CheckRoute::SystemJob
        ));
        // The line of the job gives its last check, in each language, and never an "ask IT" text.
        let done = CheckLine::SystemJobDone("2026-11-16T14:30:00Z".into());
        let (english, good) = check_line_text(&EN, &done);
        assert!(good && english.starts_with("The background job runs as the system. Last check: "));
        let (czech, good) = check_line_text(&CS, &done);
        assert!(good && czech.starts_with("Úloha na pozadí běží jako systém. Poslední kontrola: "));
        assert!(!english.contains("IT") && !czech.contains("IT"));
        let (late, good) = check_line_text(&CS, &CheckLine::SystemJobLate(String::new()));
        assert!(!good && late.contains("zatím kontrolu nedokončila"));
    }

    #[test]
    fn a_check_result_line_says_what_the_company_decided_in_each_language() {
        use super::{CheckFailure, CheckLine, check_line_text};
        let accepted = CheckLine::Accepted("14:32".into());
        let rejected = CheckLine::Rejected("09:05".into());
        let failed = CheckLine::Failed(CheckFailure::Unknown);
        let busy = CheckLine::Failed(CheckFailure::HomeBusy);
        assert_eq!(
            check_line_text(&EN, &accepted),
            (
                "Checked at 14:32. Your company accepted the result.".to_owned(),
                true
            )
        );
        assert_eq!(
            check_line_text(&EN, &rejected),
            (
                "Checked at 09:05. Your company did not accept the result; see the items on this screen."
                    .to_owned(),
                false
            )
        );
        assert_eq!(
            check_line_text(&EN, &failed),
            ("The check did not finish.".to_owned(), false)
        );
        assert_eq!(
            check_line_text(&EN, &busy),
            (
                "The check did not finish. Another task of the app is still running.".to_owned(),
                false
            )
        );
        assert_eq!(
            check_line_text(&CS, &busy),
            (
                "Kontrola neskončila. Jiná úloha aplikace ještě běží.".to_owned(),
                false
            )
        );
        assert_eq!(
            check_line_text(&CS, &accepted),
            (
                "Zkontrolováno v 14:32. Firma výsledek přijala.".to_owned(),
                true
            )
        );
        assert_eq!(
            check_line_text(&CS, &rejected),
            (
                "Zkontrolováno v 09:05. Firma výsledek nepřijala, viz položky na této obrazovce."
                    .to_owned(),
                false
            )
        );
        assert_eq!(
            check_line_text(&CS, &failed),
            ("Kontrola neskončila.".to_owned(), false)
        );
    }

    #[test]
    fn only_the_home_lock_timeout_is_named_and_every_other_error_stays_unnamed() {
        use super::{CheckFailure, check_failure};
        assert_eq!(
            check_failure(
                "Another open-pact command (join, check, accept, schedule or the job) has held this home for 30 s. Nothing was changed. Run the command again when it is over."
            ),
            CheckFailure::HomeBusy
        );
        assert_eq!(
            check_failure("The gateway did not answer."),
            CheckFailure::Unknown
        );
    }

    #[test]
    fn the_time_of_day_has_two_digits_for_the_hour_and_the_minute() {
        use super::time_of_day;
        use time::macros::datetime;
        assert_eq!(time_of_day(datetime!(2026-11-16 09:05 +1)), "09:05");
        assert_eq!(time_of_day(datetime!(2026-11-16 23:59 UTC)), "23:59");
    }

    #[test]
    fn the_check_button_loads_and_says_checking_only_while_a_check_runs() {
        use super::{CheckButton, check_button};
        assert_eq!(
            check_button(&EN, false),
            CheckButton {
                label: "Check now",
                loading: false
            }
        );
        assert_eq!(
            check_button(&EN, true),
            CheckButton {
                label: "Checking…",
                loading: true
            }
        );
        assert_eq!(
            check_button(&CS, true),
            CheckButton {
                label: "Kontroluji…",
                loading: true
            }
        );
        assert_eq!(
            check_button(&CS, false),
            CheckButton {
                label: "Zkontrolovat teď",
                loading: false
            }
        );
    }

    /// While the check runs, the button takes no click: no busy note, no second operation.
    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn the_check_button_takes_no_click_while_a_check_runs(cx: &mut gpui::TestAppContext) {
        cx.update(runner::desktop::init);
        let (view, cx) = cx.add_window_view(|window, cx| {
            let mut app = AppView::new(
                Screen::Status(std::sync::Arc::new(samples::report_good())),
                Engine::start(&runner::words::EN).expect("the background runtime"),
                Runner::default(),
                crate::test_tool(),
                crate::test_tool(),
                window,
                cx,
            );
            app.lang = Lang::En;
            app.busy = true;
            app.running_check = true;
            app
        });
        cx.update(|window, cx| {
            window.draw(cx).clear(cx);
        });
        let bounds = cx
            .debug_bounds("check")
            .expect("the Check now button is drawn while the check runs");
        let operation = view.read_with(cx, |view, _| view.operation);
        cx.simulate_click(bounds.center(), gpui::Modifiers::none());
        view.read_with(cx, |view, _| {
            assert_eq!(view.error, None, "no busy note: the button is loading");
            assert_eq!(view.operation, operation, "no operation started");
        });
    }

    /// The line under the button shows while a result is kept, and not before.
    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn the_result_line_shows_under_the_button_once_a_check_ended(cx: &mut gpui::TestAppContext) {
        use super::CheckLine;
        cx.update(runner::desktop::init);
        let (view, cx) = cx.add_window_view(|window, cx| {
            let mut app = AppView::new(
                Screen::Status(std::sync::Arc::new(samples::report_good())),
                Engine::start(&runner::words::EN).expect("the background runtime"),
                Runner::default(),
                crate::test_tool(),
                crate::test_tool(),
                window,
                cx,
            );
            app.lang = Lang::En;
            app
        });
        cx.update(|window, cx| {
            window.draw(cx).clear(cx);
        });
        assert!(cx.debug_bounds("check-result").is_none());
        view.update_in(cx, |view, _, cx| {
            view.check_line = Some(CheckLine::Accepted("14:32".into()));
            cx.notify();
        });
        cx.update(|window, cx| {
            window.draw(cx).clear(cx);
        });
        let line = cx
            .debug_bounds("check-result")
            .expect("the result line is drawn");
        let button = cx.debug_bounds("check").expect("the button is drawn");
        assert!(
            line.top() >= button.bottom(),
            "the line is under the button"
        );
    }

    #[cfg(feature = "snapshot")]
    fn leak(id: String) -> &'static str {
        Box::leak(id.into_boxed_str())
    }

    /// The Check now button of an issue row loads like the status button and takes no click.
    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn the_issue_row_check_button_takes_no_click_while_a_check_runs(cx: &mut gpui::TestAppContext) {
        cx.update(runner::desktop::init);
        let (view, cx) = cx.add_window_view(|window, cx| {
            let mut app = AppView::new(
                Screen::Status(std::sync::Arc::new(samples::report_current_state())),
                Engine::start(&runner::words::EN).expect("the background runtime"),
                Runner::default(),
                crate::test_tool(),
                crate::test_tool(),
                window,
                cx,
            );
            app.lang = Lang::En;
            app.last_check = Some(samples::current_state_check());
            app.manifest = Some(samples::manifest());
            app.busy = true;
            app.running_check = true;
            app
        });
        cx.update(|window, cx| {
            window.draw(cx).clear(cx);
        });
        let row = (0..4)
            .find(|i| cx.debug_bounds(leak(format!("issue-action-{i}"))).is_some())
            .expect("a fixed item shows a Check now button");
        let bounds = cx
            .debug_bounds(leak(format!("issue-action-{row}")))
            .expect("the row button is drawn while the check runs");
        let operation = view.read_with(cx, |view, _| view.operation);
        cx.simulate_click(bounds.center(), gpui::Modifiers::none());
        view.read_with(cx, |view, _| {
            assert_eq!(view.error, None, "no busy note: the button is loading");
            assert_eq!(view.operation, operation, "no operation started");
        });
    }

    /// The result line shows only under the status button, whichever button started the check.
    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn an_issue_row_never_shows_the_result_line(cx: &mut gpui::TestAppContext) {
        use super::CheckLine;
        cx.update(runner::desktop::init);
        let (_view, cx) = cx.add_window_view(|window, cx| {
            let mut app = AppView::new(
                Screen::Status(std::sync::Arc::new(samples::report_current_state())),
                Engine::start(&runner::words::EN).expect("the background runtime"),
                Runner::default(),
                crate::test_tool(),
                crate::test_tool(),
                window,
                cx,
            );
            app.lang = Lang::En;
            app.last_check = Some(samples::current_state_check());
            app.manifest = Some(samples::manifest());
            app.check_line = Some(CheckLine::Accepted("14:32".into()));
            app
        });
        cx.update(|window, cx| {
            window.draw(cx).clear(cx);
        });
        let row = (0..4)
            .find(|i| cx.debug_bounds(leak(format!("issue-action-{i}"))).is_some())
            .expect("a fixed item shows a Check now button");
        for i in 0..4 {
            assert!(
                cx.debug_bounds(leak(format!("check-result-{i}"))).is_none(),
                "row {i} shows no result line"
            );
        }
        let line = cx
            .debug_bounds("check-result")
            .expect("the status line is drawn");
        let button = cx.debug_bounds("check").expect("the button is drawn");
        assert!(
            line.top() >= button.bottom(),
            "the line is under the status button, not under row {row}"
        );
    }

    #[cfg(feature = "snapshot")]
    fn check_window(
        cx: &mut gpui::TestAppContext,
        report: crate::Report,
    ) -> (gpui::Entity<AppView>, &mut gpui::VisualTestContext) {
        cx.update(runner::desktop::init);
        cx.add_window_view(|window, cx| {
            let mut app = AppView::new(
                Screen::Status(std::sync::Arc::new(report)),
                Engine::start(&runner::words::EN).expect("the background runtime"),
                Runner::default(),
                crate::test_tool(),
                crate::test_tool(),
                window,
                cx,
            );
            app.lang = Lang::En;
            app.last_check = Some(samples::current_state_check());
            app.manifest = Some(samples::manifest());
            app
        })
    }

    #[cfg(feature = "snapshot")]
    fn draw(cx: &mut gpui::VisualTestContext) {
        cx.update(|window, cx| {
            window.draw(cx).clear(cx);
        });
    }

    /// The tab stops of the window, in order.
    #[cfg(feature = "snapshot")]
    fn tab_stops(cx: &mut gpui::VisualTestContext) -> Vec<gpui::FocusHandle> {
        let mut handles = Vec::new();
        cx.update(|window, cx| {
            for _ in 0..40 {
                window.focus_next(cx);
                window.draw(cx).clear(cx);
                let Some(handle) = window.focused(cx) else {
                    break;
                };
                if handles.contains(&handle) {
                    break;
                }
                handles.push(handle);
            }
        });
        handles
    }

    /// A mouse click on the Check now button of an issue row focuses that button.
    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn a_click_on_an_issue_row_check_button_focuses_it(cx: &mut gpui::TestAppContext) {
        let (_view, cx) = check_window(cx, samples::report_current_state());
        draw(cx);
        let stops = tab_stops(cx);
        let row = (0..4)
            .find(|i| cx.debug_bounds(leak(format!("issue-action-{i}"))).is_some())
            .expect("a fixed item shows a Check now button");
        let bounds = cx
            .debug_bounds(leak(format!("issue-action-{row}")))
            .expect("the row button is drawn");
        let first = stops[0].clone();
        cx.update(|window, cx| window.focus(&first, cx));
        cx.simulate_click(bounds.center(), gpui::Modifiers::none());
        draw(cx);
        let focused = cx
            .update(|window, cx| window.focused(cx))
            .expect("the click focuses a control");
        assert!(stops.contains(&focused));
        assert_ne!(focused, first, "the focus left the other control");
    }

    /// A second Check now click while the check runs starts nothing and shows no busy note, even
    /// when it reaches a handler of an earlier draw.
    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn a_second_check_while_one_runs_does_nothing_and_says_nothing(cx: &mut gpui::TestAppContext) {
        let (view, cx) = check_window(cx, samples::report_good());
        draw(cx);
        view.update_in(cx, |view, _, cx| {
            view.busy = true;
            view.running_check = true;
            let operation = view.operation;
            view.run(crate::Operation::Check, cx);
            assert_eq!(view.error, None, "no busy note");
            assert_eq!(view.operation, operation, "no second check");
            // Another kind of click during the check still gets the busy note.
            view.run(crate::Operation::Status, cx);
            assert_eq!(view.error, Some(Notice::Busy));
        });
    }

    #[cfg(feature = "snapshot")]
    #[test]
    fn a_failed_join_with_a_known_state_shows_that_state_and_the_reason() {
        let joined = samples::report_good();
        let outcome = failed_join_as(
            Err("the gateway said no".into()),
            Vec::new(),
            false,
            Ok(Outcome::Status(joined)),
            Some("no_usable_tpm".into()),
        );
        assert!(matches!(
            outcome,
            Ok(Outcome::JoinFailed(_, why, _, _, Some(reason)))
                if why == "the gateway said no" && reason == "no_usable_tpm"
        ));
    }

    #[cfg(feature = "snapshot")]
    #[test]
    fn the_screen_follows_the_one_read_and_never_a_second_guess() {
        let joined = samples::report_good();
        let mut empty = samples::report_good();
        empty.approval.state = None;
        empty.manifest = None;
        assert!(super::is_enrolled(&joined));
        assert!(!super::is_enrolled(&empty));
        // The read and the report agree: the status is shown.
        assert!(matches!(
            status_after_read(&Enrolment::Enrolled, samples::report_good()),
            Outcome::Status(_)
        ));
        assert!(matches!(
            status_after_read(&Enrolment::NotEnrolled, empty),
            Outcome::Status(_)
        ));
        // The read said joined, and the report shows nothing (a second read failed): that is
        // unknown, not an invitation screen that hides the error.
        let mut hidden = samples::report_good();
        hidden.approval.state = None;
        hidden.manifest = None;
        assert!(matches!(
            status_after_read(&Enrolment::Enrolled, hidden),
            Outcome::Unreadable(_)
        ));
        assert!(matches!(
            status_after_read(&Enrolment::NotEnrolled, samples::report_good()),
            Outcome::Unreadable(_)
        ));
        assert!(matches!(
            status_after_read(&unread(), samples::report_good()),
            Outcome::Unreadable(unreadable) if unreadable.text(&EN).contains("enrolment.json is damaged")
        ));
    }

    #[test]
    fn an_approval_that_is_missing_and_a_changed_manifest_map_to_their_screens() {
        let identity = open_pact_client::SetupIdentity {
            manifest: open_pact_core::ManifestHash::of(b"fictional manifest"),
            job: None,
        };
        let needed = anyhow::Error::new(open_pact_client::ApprovalNeeded {
            steps: vec!["Turn on automatic sending".into()],
            auto_send: true,
            identity: identity.clone(),
        })
        .context("join");
        match join_failure(&needed, "opi1:fictional") {
            Ok(Outcome::ApprovalNeeded(approved, _)) => {
                assert_eq!(approved.steps, ["Turn on automatic sending"]);
                assert!(approved.auto_send);
                // The confirmation carries what the steps are for: the button sends it back whole.
                assert_eq!(approved.identity, identity);
            }
            _ => panic!("the steps wait for approval"),
        }
        // A list that changed after it was shown shows the new list the same way.
        let changed = anyhow::Error::new(open_pact_client::PlanChanged {
            steps: vec!["Stop the job that runs now".into()],
            auto_send: false,
            identity,
        });
        match join_failure(&changed, "opi1:fictional") {
            Ok(Outcome::ApprovalNeeded(approved, _)) => {
                assert_eq!(approved.steps, ["Stop the job that runs now"]);
                assert!(!approved.auto_send);
            }
            _ => panic!("a new preview follows a changed list"),
        }
        let hash = |text: &[u8]| open_pact_core::ManifestHash::of(text);
        let changed = anyhow::Error::new(open_pact_client::ManifestChanged {
            approved: hash(b"one"),
            now: hash(b"two"),
        });
        match join_failure(&changed, "opi1:fictional") {
            Ok(Outcome::ManifestChanged(text, invitation)) => {
                assert!(text.contains("changed the manifest"), "{text}");
                assert_eq!(invitation, "opi1:fictional");
            }
            _ => panic!("a new review follows"),
        }
    }

    /// Runs a future that needs no reactor: the removal waits for nothing but the disk.
    fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        let mut future = std::pin::pin!(future);
        loop {
            if let std::task::Poll::Ready(value) = future.as_mut().poll(&mut context) {
                return value;
            }
            std::thread::yield_now();
        }
    }

    #[test]
    fn the_result_of_a_removal_names_the_lock_file_that_stays_and_the_device_of_the_list() {
        open_pact_client::stub_out_launchd();
        // A folder of its own, so that the lock file next to the home is removed with it.
        let base = std::env::temp_dir().join(format!(
            "open-pact-app-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let home = base.join("client");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(home.join("claims.jsonl"), "x").unwrap();
        let session = open_pact_client::Session::open(
            Some(home.clone()),
            PathBuf::from("/fictional/open-pact-client"),
        )
        .unwrap();
        let mut plan = session.uninstall_plan().unwrap();
        assert!(!plan.steps.is_empty());
        plan.gateway = Some(open_pact_client::Enrolled {
            gateway: "https://gateway.example.invalid".into(),
            device: "pseudonym:7bfd0e4453f4".into(),
        });

        let removed = match block_on(remove_everything(
            &session,
            &plan,
            &[],
            std::path::Path::new("/fictional/open-pact-client"),
            None,
        )) {
            Ok(Outcome::Uninstalled(removed)) => removed,
            Ok(other) => panic!("the removal ran, but the outcome is {}", other.summary(&EN)),
            Err(error) => panic!("the removal ran, but it failed: {error}"),
        };

        // The home is gone and the lock file next to it is not: the screen says so before it says
        // that open-pact is removed.
        assert!(!home.exists());
        assert!(
            removed.verified && removed.left.is_empty(),
            "{:?}",
            removed.left
        );
        assert_eq!(removed_title(&removed, &EN), "open-pact is removed.");
        let lock = removed
            .notes
            .iter()
            .map(|note| note.text(&EN))
            .find(|note| note.contains(".open-pact-home-"))
            .expect("a note names the lock file");
        assert!(lock.contains("stays"), "{lock}");
        assert!(
            removed
                .notes
                .iter()
                .any(|note| note.text(&EN).contains("7bfd0e4453f4")),
            "{:?}",
            removed.notes
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn the_client_program_is_typed_with_its_full_path() {
        assert_eq!(
            client_command_text(std::path::Path::new("/opt/open-pact/open-pact-client")),
            "/opt/open-pact/open-pact-client"
        );
        let spaced = client_command_text(std::path::Path::new("/Program Files/open-pact-client"));
        assert!(
            spaced.contains("'/Program Files/open-pact-client'"),
            "{spaced}"
        );
        // `$` and `&` stay literal inside single quotes, and a quote inside is doubled or closed.
        let odd = client_command_text(std::path::Path::new("/Users/A&B$x/open-pact-client"));
        assert!(odd.contains("'/Users/A&B$x/open-pact-client'"), "{odd}");
    }

    #[test]
    fn the_uninstall_names_the_bundled_client_when_no_installed_copy_exists() {
        let dir = std::env::temp_dir().join(format!("open-pact-app-prog-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let installed = dir.join("open-pact-client");
        let bundled = dir.join("Open Pact.app/Contents/MacOS/open-pact-client");
        assert_eq!(uninstall_program(&installed, &bundled), bundled);
        std::fs::write(&installed, "x").unwrap();
        assert_eq!(uninstall_program(&installed, &bundled), installed);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_removal_step_names_the_full_client_path_and_keeps_the_retry() {
        open_pact_client::stub_out_launchd();
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!(
            "open-pact-app-fail-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let home = base.join("client");
        let locked = home.join("vpn/111-22");
        std::fs::create_dir_all(&locked).unwrap();
        std::fs::write(home.join("claims.jsonl"), "x").unwrap();
        std::fs::write(locked.join("ca.pem"), "x").unwrap();
        let session = open_pact_client::Session::open(
            Some(home.clone()),
            PathBuf::from("/fictional/open-pact-client"),
        )
        .unwrap();
        let plan = session.uninstall_plan().unwrap();
        // A file in a folder that cannot be written is a step that fails.
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o555)).unwrap();
        // No installed copy: the app ran the bundled one, and the next step names that path.
        let program = uninstall_program(
            std::path::Path::new("/fictional/installed/open-pact-client"),
            std::path::Path::new("/fictional/Open Pact.app/Contents/MacOS/open-pact-client"),
        );
        let outcome = block_on(remove_everything(&session, &plan, &[], &program, None));
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        let removed = match outcome {
            Ok(Outcome::Uninstalled(removed)) => removed,
            Ok(other) => panic!("outcome {}", other.summary(&EN)),
            Err(error) => panic!("failed: {error}"),
        };
        let _ = std::fs::remove_dir_all(&base);

        assert!(removed.failed, "the screen keeps the retry button");
        let notes: Vec<String> = removed.notes.iter().map(|note| note.text(&EN)).collect();
        assert!(
            notes.iter().any(|note| note
                .contains("'/fictional/Open Pact.app/Contents/MacOS/open-pact-client' uninstall")),
            "{notes:?}"
        );
        assert!(
            notes
                .iter()
                .all(|note| !note.contains("`open-pact-client uninstall`")
                    && !note.contains("/fictional/open-pact-client")),
            "{notes:?}"
        );
    }

    #[test]
    fn a_kept_tpm_key_never_shows_that_open_pact_is_removed() {
        let removed = |verified, left: &[&str], key_kept| Removed {
            left: left.iter().map(|step| step.to_string()).collect(),
            verified,
            key_kept,
            ..Removed::default()
        };
        assert_eq!(
            removed_title(&removed(true, &[], false), &EN),
            "open-pact is removed."
        );
        assert_eq!(
            removed_title(&removed(true, &[], true), &EN),
            "Some of open-pact is still here."
        );
        assert_eq!(
            removed_title(&removed(true, &["Delete the empty folder"], false), &EN),
            "Some of open-pact is still here."
        );
        assert_eq!(
            removed_title(&removed(false, &[], false), &EN),
            "Removing ran, but the app cannot confirm the result."
        );
        // Every title has its Czech wording, so a switch changes it.
        assert_eq!(
            removed_title(&removed(true, &[], false), &CS),
            "open-pact je odebrán."
        );
        assert_ne!(
            removed_title(&removed(true, &[], true), &EN),
            removed_title(&removed(true, &[], true), &CS)
        );
    }

    #[test]
    fn a_removal_that_stopped_gives_a_new_list_or_no_run_button_at_all() {
        let plan = open_pact_client::UninstallPlan {
            steps: vec![open_pact_client::UninstallStep::RemoveHome {
                home: "/fictional/open-pact".into(),
            }],
            kept: Vec::new(),
            key_note: None,
            gateway: None,
            system_job: None,
            package: None,
            lock_file: None,
            identity: Default::default(),
        };
        match after_failed_removal("it stopped".into(), Ok(plan), Vec::new()) {
            Outcome::UninstallFailed(error, plan, _) => {
                assert_eq!(error, "it stopped");
                assert!(!plan.steps.is_empty());
            }
            _ => panic!("a new list replaces the old one"),
        }
        match after_failed_removal("it stopped".into(), Err("no list".into()), Vec::new()) {
            Outcome::UninstallLost(text) => assert_eq!(text, "it stopped no list"),
            _ => panic!("no list, nothing to run"),
        }
    }

    #[test]
    fn any_other_failure_stays_a_text() {
        let other = anyhow::anyhow!("fictional failure");
        match join_failure(&other, "opi1:fictional") {
            Err(text) => assert_eq!(text, "fictional failure"),
            Ok(_) => panic!("a plain failure must not open the administrator step"),
        }
    }
    #[test]
    fn the_schedule_of_a_vpn_device_reads_in_czech_on_the_status_row_and_the_setup_note() {
        use crate::schedule_text;
        use open_pact_core::Schedule;
        let schedule: Schedule = serde_json::from_value(serde_json::json!({
            "mode": "vpn",
            "vpn_probe": "192.0.2.1:443",
            "vpn_probe_name": "vpn.example.test",
            "interval": "55m"
        }))
        .expect("a fictional schedule");
        assert_eq!(
            schedule_text(&CS, &schedule),
            "Každých 55 minut, dokud jste ve firemní VPN (vpn.example.test na 192.0.2.1:443), a ihned, když se výsledek zhorší nebo když pravidlo, které nevyhovovalo, znovu vyhovuje."
        );
        assert_eq!(
            schedule_text(&EN, &schedule),
            "Every 55 min while you are on the company VPN (vpn.example.test at 192.0.2.1:443), and at once when a result gets worse or a failing rule passes again."
        );
    }

    #[cfg(feature = "snapshot")]
    #[test]
    fn the_status_row_of_a_vpn_device_shows_its_schedule_in_czech() {
        use runner::words::policy_text;
        let sample = samples::report(open_pact_client::status::Verdict::ActionNeeded, 2);
        assert_eq!(
            policy_text(&CS, &sample.schedule.policy),
            "každých 55 minut, dokud jste ve firemní VPN (vpn.example.test na 192.0.2.1:443), a ihned, když se výsledek zhorší nebo když pravidlo, které nevyhovovalo, znovu vyhovuje"
        );
        assert_eq!(
            policy_text(&EN, &sample.schedule.policy),
            "every 55 min while you are on the company VPN (vpn.example.test at 192.0.2.1:443), and at once when a result gets worse or a failing rule passes again"
        );
    }

    /// A PowerShell script for IT never reaches the main screen of a Windows device, whatever made it:
    /// not in the status, not in the error of a join. The cause and a plain next step stay, and the
    /// script waits in the Details for IT.
    mod scripts_for_it {
        use super::super::{AppView, Notice, Outcome, Screen};
        use gpui::TestAppContext;
        use open_pact_client::ItText;
        use open_pact_client::machine::MachineState;
        use open_pact_client::status::{Issue, Urgency};
        use runner::{Runner, engine::Engine, lang::Lang, samples};

        const BLOCK: &str = "& {\nif ($PSVersionTable.PSEdition -eq 'Core') { throw 'x' }\n$ErrorActionPreference = 'Stop'\n}";

        fn missing_client_fix() -> ItText {
            ItText::say("The machine client is not installed at C:\\Fictional\\open-pact-client.exe.")
                .then_script(
                    " Install it from an elevated Windows PowerShell 5.1 prompt (powershell.exe, not pwsh):",
                    BLOCK,
                )
        }

        fn missing_client_report() -> crate::Report {
            let fix = missing_client_fix();
            let mut report = samples::report_good();
            report.schedule.system_job = true;
            report.schedule.machine_client = Some(MachineState::Missing);
            report.schedule.machine_fix = Some(fix.clone());
            report.issues = vec![Issue {
                urgency: Urgency::Action,
                message: "The machine client is not installed.".into(),
                fix: Some(fix),
                command: None,
                stop_job_command: None,
                deadline: "Before the next automatic claim can run.".into(),
            }];
            report
        }

        fn window(
            cx: &mut TestAppContext,
        ) -> (gpui::Entity<AppView>, &mut gpui::VisualTestContext, Runner) {
            cx.update(runner::desktop::init);
            let runner = Runner::default();
            let shared = runner.clone();
            let (view, cx) = cx.add_window_view(|window, cx| {
                let mut app = AppView::new(
                    Screen::Install,
                    Engine::start(&runner::words::EN).expect("the background runtime"),
                    runner,
                    crate::test_tool(),
                    crate::test_tool(),
                    window,
                    cx,
                );
                app.lang = Lang::En;
                app.windows = true;
                app
            });
            (view, cx, shared)
        }

        fn issue_fixes(app: &AppView) -> Vec<ItText> {
            match &app.screen {
                Screen::Status(status) => status
                    .issues
                    .iter()
                    .filter_map(|issue| issue.fix.clone())
                    .chain(status.schedule.machine_fix.clone())
                    .chain(status.schedule.job_fix.clone())
                    .collect(),
                _ => panic!("the status screen"),
            }
        }

        /// An MSI install has the tool on the PATH of the computer: the Install screen offers no
        /// second entry, and Install never asks for it, whatever the box held before.
        #[gpui::test]
        fn an_msi_install_does_not_offer_the_terminal_option(cx: &mut TestAppContext) {
            for (msi, offered, wanted) in [(false, true, true), (true, false, false)] {
                let (view, cx, _) = window(cx);
                view.update(cx, |app, _| {
                    app.msi = msi;
                    app.also_terminal = true;
                    assert_eq!(app.terminal_offered(), offered);
                    assert_eq!(app.terminal_wanted(), wanted);
                    app.also_terminal = false;
                    assert!(!app.terminal_wanted());
                });
            }
        }

        /// An app that is no MSI app offers the release MSI through the button; an MSI app updates
        /// through the installer.
        #[gpui::test]
        fn a_missing_client_shows_a_plain_line_and_keeps_its_script_for_it(
            cx: &mut TestAppContext,
        ) {
            for msi in [false, true] {
                let (view, cx, runner) = window(cx);
                view.update(cx, |app, _| {
                    app.msi = msi;
                    app.show_status(missing_client_report());
                    let fixes = issue_fixes(app);
                    assert_eq!(fixes.len(), 1, "{fixes:?}");
                    assert!(!fixes[0].has_script(), "{fixes:?}");
                    if msi {
                        assert!(fixes[0].contains("through the installer"), "{fixes:?}");
                        assert!(!app.machine_msi);
                    } else {
                        assert!(
                            fixes[0].contains("Install for the whole computer"),
                            "{fixes:?}"
                        );
                        assert!(app.machine_msi, "the button installs the release MSI");
                    }
                });
                // The script is in the Details for IT, once, however often the status is read.
                view.update(cx, |app, _| app.show_status(missing_client_report()));
                let notes: Vec<_> = runner
                    .logs()
                    .into_iter()
                    .filter(|log| log.program == "Script for IT")
                    .collect();
                assert_eq!(notes.len(), 1);
                assert!(notes[0].stderr.contains("PSVersionTable"));
            }
        }

        /// A refused change of the SYSTEM task shows its cause alone, also in an app that comes from
        /// the installer: the update advice is for a missing or stale helper program.
        #[gpui::test]
        fn a_refused_system_task_change_shows_its_cause_without_the_update_advice(
            cx: &mut TestAppContext,
        ) {
            for lang in [runner::lang::Lang::En, runner::lang::Lang::Cs] {
                let (view, cx, _runner) = window(cx);
                let cause = "Turning off the computer-wide task needs administrator rights.";
                view.update(cx, |app, cx| {
                    app.lang = lang;
                    app.msi = true;
                    app.finish(
                        Ok(Outcome::JoinFailed(
                            missing_client_report(),
                            cause.to_owned(),
                            missing_client_fix().scripts(),
                            true,
                            None,
                        )),
                        cx,
                    );
                    let Some(Notice::Text(text)) = &app.error else {
                        panic!("an error text");
                    };
                    assert_eq!(text, cause);
                });
            }
        }

        /// A stop of the install for the whole computer keeps the notice to restart Windows, when
        /// that restart is due, and refreshes the status so the install button reflects the MSI. The
        /// steps of the install give the outcome: no ready `ComputerInstalled` starts the test.
        #[gpui::test]
        fn a_failed_install_for_the_computer_keeps_the_restart_notice_and_the_status(
            cx: &mut TestAppContext,
        ) {
            let (view, cx, _runner) = window(cx);
            view.update(cx, |app, cx| {
                // The MSI ended with 3010, then the task step was refused: the install is in place.
                let outcome = crate::computer_install_outcome(
                    true,
                    Some("The task change was refused.".into()),
                    Ok(missing_client_report()),
                );
                app.finish(outcome, cx);
                assert!(restart_notice(app), "the notice stays after a failure");
                assert!(
                    matches!(app.screen, Screen::Status(_)),
                    "the status is refreshed"
                );
                let Some(Notice::Text(text)) = &app.error else {
                    panic!("the cause");
                };
                assert_eq!(text, "The task change was refused.");
            });
            // The status read after the install fails: the restart notice is set before the read,
            // so it shows whatever the read says.
            let (view, cx, _runner) = window(cx);
            view.update(cx, |app, cx| {
                let outcome = crate::computer_install_outcome(true, None, Err("no answer".into()));
                app.finish(outcome, cx);
                assert!(restart_notice(app));
                let Some(Notice::Text(text)) = &app.error else {
                    panic!("the cause");
                };
                assert_eq!(text, "no answer");
            });
            // A clean install is the ready outcome as before, and a failure without a restart
            // sets no notice.
            assert!(matches!(
                crate::computer_install_outcome(false, None, Ok(missing_client_report())),
                Ok(Outcome::ComputerInstalled(_, false))
            ));
            let (view, cx, _runner) = window(cx);
            view.update(cx, |app, cx| {
                app.finish(
                    crate::computer_install_outcome(false, Some("stopped".into()), Err("x".into())),
                    cx,
                );
                assert!(!restart_notice(app));
            });
        }

        fn restart_notice(app: &AppView) -> bool {
            matches!(app.update, crate::UpdateState::RestartWindows(_))
        }

        /// The restart notice has one owner, the update state, and the window draws only that
        /// banner: a restart that the install reports twice (the result of the operation, then the
        /// outcome file that stays) makes one notice, not a second one next to the update bar.
        #[gpui::test]
        fn a_restart_of_windows_is_one_notice_owned_by_the_update_state(cx: &mut TestAppContext) {
            let (view, cx, _runner) = window(cx);
            view.update(cx, |app, cx| {
                app.update = crate::UpdateState::Available("0.1.1".into());
                app.finish(
                    Ok(Outcome::ComputerInstalled(missing_client_report(), true)),
                    cx,
                );
                let first = app.update.clone();
                assert!(matches!(first, crate::UpdateState::RestartWindows(_)));
                // The outcome file that stays says the same: nothing changes, and no second field
                // holds the notice.
                app.reread_update(crate::UpdateState::RestartWindows("0.1.1".into()));
                assert_eq!(app.update, first);
                assert!(app.update.text(app.lang.words()).is_some());
            });
        }

        /// A failed install for the whole computer is the plain failure with its cause: the update
        /// bar offers no retry (the task row is the one place that installs for the computer), and a
        /// release check does not turn it into another kind of update (verify8 A-P2-3, A-P2-4).
        #[gpui::test]
        fn a_failed_install_for_the_computer_is_a_plain_failure_without_a_retry(
            cx: &mut TestAppContext,
        ) {
            let (view, cx, _runner) = window(cx);
            view.update(cx, |app, _| {
                let current = runner::update::CURRENT;
                let words = app.lang.words();
                app.update = crate::UpdateState::Failed(current.into(), "No".into());
                assert_eq!(app.update.button(words), None, "no retry button");
                assert_eq!(app.update.startable(), None, "no update starts from it");
                let text = app.update.text(words).expect("the notice");
                assert!(text.contains("No"), "{text}");
            });
        }

        /// The SYSTEM task step waits for a restart of Windows that is due: a click on the task row
        /// or on the switch shows the restart text and starts nothing (verify8 C-P2-2).
        #[gpui::test]
        fn a_click_on_the_task_step_shows_the_restart_while_one_is_due(cx: &mut TestAppContext) {
            for installs in [false, true] {
                let (view, cx, _runner) = window(cx);
                view.update(cx, |app, cx| {
                    app.system_route = true;
                    app.update = crate::UpdateState::RestartWindows("0.1.0".into());
                    let operation = if installs {
                        crate::Operation::InstallForComputer
                    } else {
                        crate::Operation::Schedule(true)
                    };
                    assert!(!app.start(operation, cx));
                    assert!(!app.busy, "nothing started");
                    assert!(app.last_started.is_none());
                    // The restart bar says it: the refused click adds no second copy of the text
                    // in the error box (verify9 A-P3-9).
                    assert_eq!(app.error_text(), None);
                    let words = app.lang.words();
                    assert!(
                        app.update
                            .text(words)
                            .is_some_and(|bar| bar == (words.update.restart_windows)("0.1.0"))
                    );
                    assert!(matches!(app.update, crate::UpdateState::RestartWindows(_)));
                });
            }
            // Without a restart due, the same click passes the restart rule and stops at the next one,
            // the elevation rule. A step that really starts here would still run on the engine's
            // threads when the test ends, and its reply would drop a task of the test scheduler on
            // a thread that did not spawn it: the test binary aborts.
            // The task step is refused for an elevated app on Windows only; the install is on every system.
            for operation in [
                crate::Operation::InstallForComputer,
                crate::Operation::Schedule(true),
            ] {
                if matches!(operation, crate::Operation::Schedule(_)) && !cfg!(windows) {
                    continue;
                }
                let (view, cx, _runner) = window(cx);
                view.update(cx, |app, cx| {
                    app.system_route = true;
                    app.elevated = true;
                    assert!(!app.start(operation, cx));
                    assert!(!app.busy, "nothing started");
                    assert_eq!(
                        app.error,
                        Some(Notice::Text(runner::engine::ELEVATED_REFUSAL.to_owned())),
                        "the click got past the restart rule"
                    );
                    assert!(matches!(app.update, crate::UpdateState::None));
                });
            }
        }

        /// A user task that is out of date is fixed by `Schedule on` as on main, with no administrator
        /// prompt and no MSI: the row and the card both name the schedule call. The computer-wide
        /// task is offered only for a task of the user that is current (verify8 B-P2-1).
        #[gpui::test]
        fn an_outdated_user_task_is_fixed_without_the_computer_wide_step(cx: &mut TestAppContext) {
            let report = |status| {
                let mut report = missing_client_report();
                report.schedule.system_job = false;
                report.schedule.system_job_pending = false;
                report.schedule.machine_client = None;
                report.schedule.job_status = Some(status);
                report
            };
            for present in [false, true] {
                let (view, cx, _runner) = window(cx);
                view.update(cx, |app, _| {
                    app.windows = true;
                    app.msi = false;
                    app.machine_msi_present = present;
                    app.show_status(report(open_pact_client::JobStatus::Outdated));
                    assert!(
                        !app.machine_msi,
                        "no MSI for a task that only needs its fix"
                    );
                    assert!(!app.system_route, "no SYSTEM route: no administrator step");
                });
            }
            let (view, cx, _runner) = window(cx);
            view.update(cx, |app, _| {
                app.windows = true;
                app.msi = false;
                app.machine_msi_present = false;
                app.show_status(report(open_pact_client::JobStatus::Current));
                assert!(app.machine_msi, "a current task can move to the computer");
            });
        }

        /// The item hides itself from its own menu, in another process: every status refresh reads
        /// the file again, so the switch follows it.
        #[gpui::test]
        fn a_status_refresh_reads_the_menu_bar_choice_from_the_file(cx: &mut TestAppContext) {
            let (view, cx, _runner) = window(cx);
            let folder =
                std::env::temp_dir().join(format!("open-pact-menu-bar-{}", std::process::id()));
            std::fs::create_dir_all(&folder).unwrap();
            let settings = folder.join("settings.json");
            view.update(cx, |app, _| {
                app.menu_bar_settings = Some(settings.clone());
                app.menu_bar = runner::lang::MenuBar::Shown;
                std::fs::write(&settings, r#"{"menu_bar":"hidden"}"#).unwrap();
                app.show_status(missing_client_report());
                assert_eq!(app.menu_bar, runner::lang::MenuBar::Hidden);
            });
            std::fs::remove_dir_all(&folder).ok();
        }

        /// The window shows the file again when it comes to the front, and leaves a switch in
        /// flight alone.
        #[gpui::test]
        fn the_window_reads_the_menu_bar_choice_when_it_is_activated(cx: &mut TestAppContext) {
            let (view, cx, _runner) = window(cx);
            let folder = std::env::temp_dir()
                .join(format!("open-pact-menu-bar-read-{}", std::process::id()));
            std::fs::create_dir_all(&folder).unwrap();
            let settings = folder.join("settings.json");
            view.update(cx, |app, _| {
                app.menu_bar_settings = Some(settings.clone());
                app.menu_bar = runner::lang::MenuBar::Shown;
                std::fs::write(&settings, r#"{"menu_bar":"hidden"}"#).unwrap();
                app.menu_bar_busy = true;
                assert!(!app.read_menu_bar(), "a switch in flight keeps its choice");
                assert_eq!(app.menu_bar, runner::lang::MenuBar::Shown);
                app.menu_bar_busy = false;
                assert!(app.read_menu_bar());
                assert_eq!(app.menu_bar, runner::lang::MenuBar::Hidden);
                assert!(!app.read_menu_bar(), "no change, no redraw");
            });
            std::fs::remove_dir_all(&folder).ok();
        }

        /// The second administrator prompt was cancelled after the MSI went in: the status of the
        /// device holds no state for the computer-wide client, but the registry says the MSI is
        /// there, so the button does the SYSTEM task step and does not install the MSI again.
        #[gpui::test]
        fn a_cancelled_second_prompt_offers_the_task_step_not_a_new_msi(cx: &mut TestAppContext) {
            let (view, cx, _runner) = window(cx);
            view.update(cx, |app, cx| {
                let user_task = || {
                    let mut report = missing_client_report();
                    report.schedule.system_job = false;
                    report.schedule.system_job_pending = false;
                    report.schedule.machine_client = None;
                    report.schedule.job_status = Some(open_pact_client::JobStatus::Current);
                    report
                };
                // Before: no MSI is known, so the button installs it.
                app.show_status(user_task());
                assert!(app.machine_msi);
                // The MSI went in; the registry says so; the task step was refused.
                app.machine_msi_present = true;
                app.finish(
                    crate::computer_install_outcome(
                        false,
                        Some(runner::update::CAUSE_UAC_CANCELLED_TASK.into()),
                        Ok(user_task()),
                    ),
                    cx,
                );
                assert!(!app.machine_msi, "the MSI is not installed a second time");
                assert!(app.install_button, "the task step stays on offer");
            });
        }

        /// A cancelled administrator prompt of the task row shows its sentence, in both languages,
        /// and not the code of the script.
        #[gpui::test]
        fn a_cancelled_prompt_in_the_task_row_shows_words_not_the_code(cx: &mut TestAppContext) {
            for lang in [runner::lang::Lang::En, runner::lang::Lang::Cs] {
                let (view, cx, _runner) = window(cx);
                view.update(cx, |app, cx| {
                    app.lang = lang;
                    app.finish(
                        crate::computer_install_outcome(
                            false,
                            Some(runner::update::CAUSE_UAC_CANCELLED_TASK.into()),
                            Err("no status".into()),
                        ),
                        cx,
                    );
                    let words = lang.words();
                    let shown = app.error_text().expect("a notice");
                    assert_eq!(shown, words.update.uac_cancelled_task, "{lang:?}");
                    assert!(!shown.contains("nothing was installed"), "{shown}");
                    assert!(!shown.contains("nic se tedy nenainstalovalo"), "{shown}");
                    assert!(!shown.contains("uac-cancelled"));
                });
            }
        }

        /// An outcome that a script wrote after the app started shows after the next read: a failure
        /// of the same version replaces the offer.
        #[gpui::test]
        fn an_outcome_written_after_the_start_shows_after_the_next_read(cx: &mut TestAppContext) {
            let (view, cx, _runner) = window(cx);
            view.update(cx, |app, _| {
                app.update = crate::UpdateState::Available("0.1.1".into());
                let folder = std::env::temp_dir().join(format!("open-pact-late-{}", std::process::id()));
                std::fs::create_dir_all(&folder).unwrap();
                let path = folder.join("update-outcome-client.12345-7.json");
                std::fs::write(
                    &path,
                    r#"{"outcome":"failed","version":"0.1.1","error":"the installer stopped","kind":"msi"}"#,
                )
                .unwrap();
                app.reread_update(crate::update::pending_state_at(
                    &folder,
                    Some(&folder.join("restart-pending-client.json")),
                    runner::update::App::Client,
                    "0.1.0",
                    runner::update::Boot::default(),
                    &|_| false,
                ));
                assert_eq!(
                    app.update,
                    crate::UpdateState::Failed("0.1.1".into(), "the installer stopped".into())
                );
                let _ = std::fs::remove_dir_all(&folder);
            });
        }

        /// A failure that arrives while a newer offer is shown is not dropped: the offer stays and
        /// the cause is a notice (verify9 A-P3-6).
        #[gpui::test]
        fn a_failure_that_arrives_beside_a_newer_offer_shows_its_cause_as_a_notice(
            cx: &mut TestAppContext,
        ) {
            let (view, cx, _runner) = window(cx);
            view.update(cx, |app, _| {
                app.update = crate::UpdateState::Available("0.1.2".into());
                app.reread_update(crate::UpdateState::Failed(
                    "0.1.1".into(),
                    "the installer stopped".into(),
                ));
                assert_eq!(app.update, crate::UpdateState::Available("0.1.2".into()));
                let shown = app.error_text().expect("the cause");
                assert!(shown.contains("the installer stopped"), "{shown}");
                // A notice that is shown already is not replaced by a later failure: the later
                // cause goes beside it.
                app.reread_update(crate::UpdateState::Failed("0.1.0".into(), "other".into()));
                let shown = app.error_text().expect("the first cause stays");
                assert!(shown.contains("the installer stopped"), "{shown}");
                assert!(shown.contains("other"), "{shown}");
            });
        }

        /// A failure that arrives while another notice is shown keeps its cause: the notice stays,
        /// and the cause is added (verify10 A-P3-8).
        #[gpui::test]
        fn a_failure_beside_a_newer_offer_and_another_notice_keeps_its_cause(
            cx: &mut TestAppContext,
        ) {
            let (view, cx, _runner) = window(cx);
            view.update(cx, |app, _| {
                app.update = crate::UpdateState::Available("0.1.2".into());
                app.error = Some(Notice::Text("another error".into()));
                app.reread_update(crate::UpdateState::Failed(
                    "0.1.1".into(),
                    "the installer stopped".into(),
                ));
                assert_eq!(app.update, crate::UpdateState::Available("0.1.2".into()));
                let shown = app.error_text().expect("both");
                assert!(shown.contains("another error"), "{shown}");
                assert!(shown.contains("the installer stopped"), "{shown}");
            });
        }

        /// The update bar goes through the busy rule of the window like any other click: while an
        /// operation runs it starts nothing and says so; and the install for the whole computer does
        /// not start beside a running update of the app (verify9 A-P3-2).
        #[gpui::test]
        fn the_update_bar_and_the_computer_install_never_run_beside_another_operation(
            cx: &mut TestAppContext,
        ) {
            let (view, cx, _runner) = window(cx);
            view.update(cx, |app, cx| {
                app.update = crate::UpdateState::Available("0.1.1".into());
                app.busy = true;
                app.start_app_update(cx);
                assert_eq!(
                    app.update,
                    crate::UpdateState::Available("0.1.1".into()),
                    "no update starts during an operation"
                );
                assert_eq!(app.error, Some(Notice::Busy));
            });
            let (view, cx, _runner) = window(cx);
            view.update(cx, |app, cx| {
                app.system_route = true;
                app.elevated = false;
                app.update = crate::UpdateState::Running("0.1.1".into());
                assert!(!app.start(crate::Operation::InstallForComputer, cx));
                assert!(!app.busy, "nothing started");
                assert!(app.last_started.is_none());
                assert_eq!(app.error, Some(Notice::Busy));
            });
        }

        /// While an installer still runs after the wait, a read, a check and a setting stay usable; only
        /// the steps that install, update, remove or set the task up for the computer are refused.
        #[test]
        fn a_running_installer_blocks_only_the_steps_that_change_the_install() {
            use crate::Operation as Op;
            for blocked in [
                (Op::Install(true), false),
                (Op::InstallForComputer, false),
                (Op::UpdateCli("0.1.1".into()), false),
                (Op::Restart(None), false),
                (Op::Schedule(true), true),
            ] {
                assert!(crate::changes_the_install(&blocked.0, blocked.1));
            }
            for open in [
                (Op::Open, false),
                (Op::Status, false),
                (Op::Check, false),
                (Op::Changes, false),
                (Op::Rules, false),
                (Op::SentData(10), false),
                (Op::Schedule(true), false),
                (Op::Schedule(false), true),
            ] {
                assert!(!crate::changes_the_install(&open.0, open.1));
            }
        }

        /// While an update of the app runs, no other step of the window starts: not the task step
        /// (which would run the SYSTEM install beside the script) and not a check (verify10 A-P3-1).
        #[gpui::test]
        fn no_step_starts_beside_a_running_update(cx: &mut TestAppContext) {
            for which in 0..3 {
                let (view, cx, _runner) = window(cx);
                view.update(cx, |app, cx| {
                    app.system_route = true;
                    app.elevated = false;
                    app.update = crate::UpdateState::Running("0.1.1".into());
                    let operation = match which {
                        0 => crate::Operation::Schedule(true),
                        1 => crate::Operation::Schedule(false),
                        _ => crate::Operation::Check,
                    };
                    assert!(!app.start(operation, cx), "operation {which}");
                    assert!(!app.busy, "nothing started");
                    assert!(app.last_started.is_none(), "operation {which}");
                });
            }
        }

        /// An installer for the whole computer that still runs after the wait is no failure: the window
        /// keeps the state of a running install (no notice of a failure, no second attempt, no task
        /// step beside it), refreshes the status, and the poll then ends it by how the script ended.
        #[gpui::test]
        fn an_installer_for_the_computer_that_still_runs_is_no_failure(cx: &mut TestAppContext) {
            let (view, cx, _runner) = window(cx);
            view.update(cx, |app, cx| {
                app.system_route = true;
                app.elevated = false;
                let still = Outcome::ComputerInstallRunning(
                    Some(missing_client_report()),
                    crate::update::Attempt::NONE,
                );
                assert_eq!(still.failure(), None, "it is no failure of the operation");
                let w = app.lang.words();
                assert_eq!(
                    still.summary(w),
                    (w.update.still_running)(crate::update::CURRENT)
                );
                app.finish(Ok(still), cx);
                assert_eq!(
                    app.update,
                    crate::UpdateState::StillRunning(
                        crate::update::CURRENT.into(),
                        crate::update::Attempt::NONE
                    )
                );
                assert!(app.update.running(), "it counts as a running install");
                assert_eq!(app.error, None, "no failure text");
                assert!(
                    matches!(app.screen, Screen::Status(_)),
                    "the status is refreshed"
                );
                for operation in [
                    crate::Operation::InstallForComputer,
                    crate::Operation::Schedule(true),
                ] {
                    assert!(!app.start(operation, cx), "no step starts beside it");
                    assert!(!app.busy, "nothing started");
                    assert!(app.last_started.is_none());
                    assert_eq!(app.error, Some(Notice::Busy));
                    app.error = None;
                }
                app.start_app_update(cx);
                assert_eq!(
                    app.error,
                    Some(Notice::Busy),
                    "the update bar starts nothing"
                );
                app.error = None;
                // A check beside it is safe: it runs, and the state of the installer stays.
                assert!(app.start(crate::Operation::Check, cx), "a check runs");
                assert!(app.busy);
                assert_eq!(
                    app.last_started,
                    Some(std::mem::discriminant(&crate::Operation::Check))
                );
                app.on_reply(Ok(Outcome::Status(missing_client_report())), cx);
                assert!(
                    matches!(app.update, crate::UpdateState::StillRunning(..)),
                    "the check leaves the running install as it is"
                );
                app.last_started = None;
                // The status read can fail: the state is still kept.
                app.update = crate::UpdateState::None;
                app.finish(
                    Ok(Outcome::ComputerInstallRunning(
                        None,
                        crate::update::Attempt::NONE,
                    )),
                    cx,
                );
                assert!(app.update.running());
            });
        }

        /// An install for the whole computer that ends without a failure after the wait reads the
        /// status again. The install button keeps its refusal until that read ends, and then names
        /// the task, because the MSI is in place.
        #[gpui::test]
        fn a_late_computer_install_that_succeeds_reads_the_status_again(cx: &mut TestAppContext) {
            let (view, cx, _runner) = window(cx);
            view.update(cx, |app, cx| {
                app.system_route = true;
                app.elevated = false;
                app.show_status(missing_client_report());
                assert!(app.machine_msi, "the button installs the MSI first");
                app.finish(
                    Ok(Outcome::ComputerInstallRunning(
                        None,
                        crate::update::Attempt::NONE,
                    )),
                    cx,
                );
                assert!(matches!(app.update, crate::UpdateState::StillRunning(..)));
                // The installer ends without a failure: the poll sets the state to None, and the
                // window reads the status again.
                app.update = crate::UpdateState::None;
                app.last_started = None;
                app.late_install_ended(cx);
                assert_eq!(
                    app.last_started,
                    Some(std::mem::discriminant(&crate::Operation::Status))
                );
                assert!(app.busy, "the status read runs");
                // The install button starts nothing while the read runs.
                app.last_started = None;
                assert!(!app.start(crate::Operation::InstallForComputer, cx));
                assert!(app.last_started.is_none(), "nothing started");
                assert_eq!(app.error, Some(Notice::Busy));
                app.error = None;
                // The read ends with the client in place: the flag follows the status.
                let mut present = samples::report_good();
                present.schedule.system_job = true;
                present.schedule.machine_client = Some(MachineState::Current);
                app.on_reply(Ok(Outcome::Status(present)), cx);
                assert!(!app.busy, "the status read ended");
                assert!(
                    !app.machine_msi,
                    "the MSI is in place, so the button does not install it again"
                );
                assert_eq!(app.update, crate::UpdateState::None);
            });
        }

        /// The notice to restart Windows stays through every later operation, because no operation
        /// clears it (each clears `error`).
        #[gpui::test]
        fn the_restart_notice_survives_a_status_refresh(cx: &mut TestAppContext) {
            let (view, cx, _runner) = window(cx);
            view.update(cx, |app, cx| {
                app.finish(
                    Ok(Outcome::ComputerInstalled(missing_client_report(), true)),
                    cx,
                );
                assert!(restart_notice(app));
                app.finish(Ok(Outcome::Status(missing_client_report())), cx);
                assert!(restart_notice(app), "a refresh keeps the notice");
                app.error = None;
                app.finish(
                    Ok(Outcome::ComputerInstalled(missing_client_report(), false)),
                    cx,
                );
                assert!(
                    restart_notice(app),
                    "a later install without a restart keeps it"
                );
            });
        }

        #[gpui::test]
        fn a_refused_invitation_shows_its_advice_alone(cx: &mut TestAppContext) {
            let (view, cx, _runner) = window(cx);
            let answer =
                "Gateway answer (403 Forbidden): {\"reasons\":[\"invalid or used invitation\"]}";
            view.update(cx, |app, cx| {
                app.finish(
                    Ok(Outcome::JoinFailed(
                        missing_client_report(),
                        open_pact_client::INVITATION_REFUSED.to_owned(),
                        vec![answer.to_owned()],
                        true,
                        None,
                    )),
                    cx,
                );
                let Some(Notice::Text(text)) = &app.error else {
                    panic!("an error text");
                };
                assert_eq!(text, open_pact_client::INVITATION_REFUSED);
            });
        }

        #[gpui::test]
        fn a_failed_join_shows_its_cause_without_the_script(cx: &mut TestAppContext) {
            let (view, cx, runner) = window(cx);
            let why = "The job was not installed: The machine client is not installed at C:\\Fictional\\open-pact-client.exe. What you approved stays. Status shows what is left to fix.".to_owned();
            view.update(cx, |app, cx| {
                app.finish(
                    Ok(Outcome::JoinFailed(
                        missing_client_report(),
                        why.clone(),
                        missing_client_fix().scripts(),
                        false,
                        None,
                    )),
                    cx,
                );
                let Some(Notice::Text(text)) = &app.error else {
                    panic!("an error text");
                };
                assert!(
                    text.starts_with(
                        "The job was not installed: The machine client is not installed"
                    )
                );
                assert!(text.contains("What you approved stays."));
                assert!(text.contains("Install for the whole computer"), "{text}");
                assert!(!text.contains("PSVersionTable"), "{text}");
            });
            // The script waits in the Details for IT, once, with the one the status held.
            let notes: Vec<_> = runner
                .logs()
                .into_iter()
                .filter(|log| log.program == "Script for IT")
                .collect();
            assert_eq!(notes.len(), 1);
            assert!(notes[0].stderr.contains("PSVersionTable"));
        }

        /// A failed schedule change shows its cause on the main screen, and its script only in the
        /// Details for IT, as a failed join does.
        #[test]
        fn a_failed_schedule_change_gives_its_cause_and_its_script_apart() {
            let held = missing_client_fix().into_error();
            let (cause, scripts) = super::super::schedule_failure(&held);
            assert_eq!(scripts, missing_client_fix().scripts());
            assert!(!cause.is_empty());
            for script in &scripts {
                assert!(!cause.contains(script.as_str()), "{cause}");
            }
            assert!(!cause.contains("PSVersionTable"), "{cause}");
            let plain = anyhow::anyhow!("Task Scheduler said no");
            let (cause, scripts) = super::super::schedule_failure(&plain);
            assert_eq!(cause, "Task Scheduler said no");
            assert!(scripts.is_empty());
        }

        /// An app that runs as administrator starts neither the MSI install nor the SYSTEM task.
        #[test]
        fn an_elevated_app_refuses_the_computer_wide_steps() {
            use super::super::{Operation, refused_while_elevated};
            assert!(refused_while_elevated(
                &Operation::InstallForComputer,
                false,
                true
            ));
            assert!(!refused_while_elevated(
                &Operation::InstallForComputer,
                false,
                false
            ));
            assert_eq!(
                refused_while_elevated(&Operation::Schedule(true), true, true),
                cfg!(windows)
            );
            assert!(!refused_while_elevated(
                &Operation::Schedule(true),
                false,
                true
            ));
            assert!(!refused_while_elevated(
                &Operation::Schedule(false),
                true,
                true
            ));
            assert!(!refused_while_elevated(&Operation::Check, true, true));
        }

        #[test]
        fn a_failed_setup_step_gives_its_scripts_apart_from_its_text() {
            let failed = anyhow::Error::new(open_pact_client::SetupFailed(
                "The job was not installed.".into(),
                missing_client_fix().scripts(),
            ))
            .context("Step 5");
            assert_eq!(
                super::super::join_scripts(&failed),
                missing_client_fix().scripts()
            );
            let plain = anyhow::anyhow!("the gateway said no");
            assert!(super::super::join_scripts(&plain).is_empty());
            let held = missing_client_fix().into_error();
            assert_eq!(
                super::super::join_scripts(&held),
                missing_client_fix().scripts()
            );
        }
    }

    /// The status period: a tick reads the status on the status screen, and a tick during an
    /// operation starts nothing and says nothing.
    mod status_tick {
        use super::super::{AppView, Screen};
        use gpui::{TestAppContext, VisualTestContext};
        use runner::{Runner, engine::Engine, lang::Lang, samples};

        fn window(cx: &mut TestAppContext) -> (gpui::Entity<AppView>, &mut VisualTestContext) {
            cx.update(runner::desktop::init);
            cx.add_window_view(|window, cx| {
                let mut app = AppView::new(
                    Screen::Status(std::sync::Arc::new(samples::report_good())),
                    Engine::start(&runner::words::EN).expect("the background runtime"),
                    Runner::default(),
                    crate::test_tool(),
                    crate::test_tool(),
                    window,
                    cx,
                );
                app.lang = Lang::En;
                app
            })
        }

        #[gpui::test]
        fn a_tick_on_the_status_screen_starts_a_status_read(cx: &mut TestAppContext) {
            let (view, cx) = window(cx);
            view.update_in(cx, |app, _, cx| {
                app.last_started = None;
                app.status_tick(cx);
                assert_eq!(
                    app.last_started,
                    Some(std::mem::discriminant(&crate::Operation::Status))
                );
                assert!(app.busy, "the status read runs");
            });
        }

        #[gpui::test]
        fn a_tick_while_an_operation_runs_starts_nothing_and_says_nothing(cx: &mut TestAppContext) {
            let (view, cx) = window(cx);
            view.update_in(cx, |app, _, cx| {
                app.busy = true;
                app.last_started = None;
                let operation = app.operation;
                app.status_tick(cx);
                assert!(app.last_started.is_none(), "nothing started");
                assert_eq!(app.operation, operation, "no operation counted up");
                assert_eq!(app.error, None, "no busy note");
            });
        }

        #[gpui::test]
        fn a_tick_while_the_installer_still_runs_starts_nothing(cx: &mut TestAppContext) {
            let (view, cx) = window(cx);
            view.update_in(cx, |app, _, cx| {
                app.update =
                    crate::UpdateState::StillRunning("0.1.1".into(), crate::update::Attempt::NONE);
                app.busy = false;
                app.last_started = None;
                app.status_tick(cx);
                assert!(app.last_started.is_none(), "nothing started");
                assert!(!app.busy, "no status read runs beside the installer");
                assert_eq!(app.error, None, "no busy note");
            });
        }
    }

    /// Tests of the Check now button that run in a normal `cargo test`: the dev-dependencies of this
    /// crate switch the test support of the window library on.
    mod check_button {
        use super::super::{AppView, CheckLine, Notice, Outcome, Screen};
        use gpui::{Modifiers, TestAppContext, VisualTestContext, px, size};
        use runner::{Runner, engine::Engine, lang::Lang, samples};

        fn window(
            cx: &mut TestAppContext,
            report: crate::Report,
        ) -> (gpui::Entity<AppView>, &mut VisualTestContext) {
            cx.update(runner::desktop::init);
            cx.add_window_view(|window, cx| {
                let mut app = AppView::new(
                    Screen::Status(std::sync::Arc::new(report)),
                    Engine::start(&runner::words::EN).expect("the background runtime"),
                    Runner::default(),
                    crate::test_tool(),
                    crate::test_tool(),
                    window,
                    cx,
                );
                app.lang = Lang::En;
                app.last_check = Some(samples::current_state_check());
                app.manifest = Some(samples::manifest());
                app
            })
        }

        fn draw(cx: &mut VisualTestContext) {
            cx.update(|window, cx| {
                window.draw(cx).clear(cx);
            });
        }

        fn leak(id: String) -> &'static str {
            Box::leak(id.into_boxed_str())
        }

        /// The tab stops of the window, in order.
        fn tab_stops(cx: &mut VisualTestContext) -> Vec<gpui::FocusHandle> {
            let mut handles = Vec::new();
            cx.update(|window, cx| {
                for _ in 0..40 {
                    window.focus_next(cx);
                    window.draw(cx).clear(cx);
                    let Some(handle) = window.focused(cx) else {
                        break;
                    };
                    if handles.contains(&handle) {
                        break;
                    }
                    handles.push(handle);
                }
            });
            handles
        }

        #[cfg(debug_assertions)]
        fn row_button(cx: &mut VisualTestContext) -> gpui::Bounds<gpui::Pixels> {
            let row = (0..4)
                .find(|i| cx.debug_bounds(leak(format!("issue-action-{i}"))).is_some())
                .expect("a fixed item shows a Check now button");
            cx.debug_bounds(leak(format!("issue-action-{row}")))
                .expect("the row button is drawn")
        }

        /// The screen lock item, drawn in the real window with the measured parts of the lock time.
        #[cfg(debug_assertions)]
        fn lock_window(
            cx: &mut TestAppContext,
            report: crate::Report,
        ) -> (gpui::Entity<AppView>, &mut VisualTestContext) {
            use runner::status_text::{LockBreakdown, LockFirst, LockOutcome, LockSource, LockWay};
            let control = samples::manifest_control(
                "screen_lock",
                "{ integer = { min = 0, max = 1440 } }",
                "{ max = 5 }",
            )
            .replace("screen_lock@1", "screen_lock@2");
            let manifest =
                open_pact_core::Manifest::parse(samples::manifest_text(&control).as_bytes())
                    .expect("a fictional manifest");
            cx.update(runner::desktop::init);
            cx.add_window_view(|window, cx| {
                let mut app = AppView::new(
                    Screen::Status(std::sync::Arc::new(report)),
                    Engine::start(&runner::words::EN).expect("the background runtime"),
                    Runner::default(),
                    crate::test_tool(),
                    crate::test_tool(),
                    window,
                    cx,
                );
                app.lang = Lang::En;
                app.manifest = Some(manifest);
                app.lock.value = Some(LockBreakdown::from_outcomes(&[
                    (LockSource::Battery, LockOutcome::Never),
                    (
                        LockSource::Adapter,
                        LockOutcome::Locks(LockWay {
                            first: LockFirst::Display,
                            after_secs: 300,
                            password_secs: 0,
                        }),
                    ),
                ]));
                app
            })
        }

        /// The window draws the lock breakdown line of an item with a value, and the settings line
        /// of an item with none. Each line is its own check: removing either one fails the test.
        #[cfg(debug_assertions)]
        #[gpui::test]
        fn the_window_draws_the_lock_lines_of_the_card(cx: &mut TestAppContext) {
            let mut with_value = samples::report_screen_lock();
            with_value
                .last_claim
                .as_mut()
                .expect("claim")
                .results
                .insert(
                    "screen_lock".into(),
                    open_pact_core::ControlValue::Integer(10),
                );
            let (_view, cx) = lock_window(cx, with_value);
            draw(cx);
            assert!(
                cx.debug_bounds("lock-sum-0").is_some(),
                "the card draws the breakdown of the lock time"
            );
            assert!(cx.debug_bounds("lock-now-0").is_none());
            let mut without = samples::report_screen_lock();
            without.last_claim.as_mut().expect("claim").results.clear();
            without.issues[0].message =
                "Gateway at 2026-11-16T10:00:00Z: screen_lock missing, required on macos".into();
            let (_view, cx) = lock_window(cx, without);
            draw(cx);
            assert!(
                cx.debug_bounds("lock-now-0").is_some(),
                "the card draws the settings line when the item has no value"
            );
            assert!(cx.debug_bounds("lock-sum-0").is_none());
        }

        /// A fresh local reading of the rule makes the card say "read now" in the window, not the
        /// time of the last check. Reverting the note of the value to the check time fails this test.
        #[cfg(debug_assertions)]
        #[gpui::test]
        fn the_card_says_read_now_after_a_fresh_local_reading(cx: &mut TestAppContext) {
            let mut only_password = samples::report_current_state();
            only_password
                .issues
                .retain(|issue| issue.message.contains("password_min_length"));
            let (view, cx) = window(cx, only_password);
            view.update_in(cx, |view, _, _| {
                view.policy_read_now = Some((10, time::OffsetDateTime::now_utc()));
            });
            draw(cx);
            let note = format!("now-note-0:{}", runner::words::EN.issue.read_now_note);
            assert!(
                cx.debug_bounds(leak(note)).is_some(),
                "the card says read now after a fresh reading"
            );
        }

        /// The answer of a check that reached the real handler of replies.
        fn answer(
            view: &gpui::Entity<AppView>,
            cx: &mut VisualTestContext,
            outcome: Result<Outcome, String>,
        ) {
            view.update_in(cx, |view, _, cx| {
                view.busy = true;
                view.running_check = true;
                view.on_reply(outcome, cx);
            });
        }

        fn current_state_answer() -> Result<Outcome, String> {
            Ok(Outcome::Check(
                samples::current_state_check(),
                samples::report_current_state(),
            ))
        }

        /// A mouse click on the status Check now button focuses a control that Tab reaches (so the
        /// button keeps its focus handle under the id that the library uses), and when a check
        /// ends the focus comes back to it from any other control, so Enter repeats the check.
        #[cfg(debug_assertions)]
        #[gpui::test]
        fn the_focus_goes_to_the_status_check_button_on_a_click_and_when_a_check_ends(
            cx: &mut TestAppContext,
        ) {
            let (view, cx) = window(cx, samples::report_good());
            draw(cx);
            let stops = tab_stops(cx);
            assert!(stops.len() > 1);
            let bounds = cx.debug_bounds("check").expect("the button is drawn");
            cx.simulate_click(bounds.center(), Modifiers::none());
            draw(cx);
            let check = cx
                .update(|window, cx| window.focused(cx))
                .expect("the click focuses the button");
            assert!(stops.contains(&check), "it is a tab stop");
            let other = stops
                .iter()
                .find(|h| **h != check)
                .expect("another stop")
                .clone();
            // The click started a check; another control has the focus when its answer arrives.
            cx.update(|window, cx| window.focus(&other, cx));
            answer(
                &view,
                cx,
                Ok(Outcome::Check(
                    samples::current_state_check(),
                    samples::report_good(),
                )),
            );
            draw(cx);
            draw(cx);
            cx.update(|window, cx| {
                assert_eq!(
                    window.focused(cx),
                    Some(check.clone()),
                    "the focus is on the Check now button"
                );
            });
            // The flag is spent: a later draw leaves the focus where the user put it.
            cx.update(|window, cx| window.focus(&other, cx));
            draw(cx);
            cx.update(|window, cx| assert_eq!(window.focused(cx), Some(other.clone())));
        }

        /// On a device whose SYSTEM job measures and sends, Check now goes the job's way: the window
        /// holds no claim of its own after it, and its line is the job's last check.
        #[cfg(debug_assertions)]
        #[gpui::test]
        fn check_now_on_a_system_job_device_asks_the_job_and_keeps_no_claim(
            cx: &mut TestAppContext,
        ) {
            let (view, cx) = window(cx, samples::report_system_job_works());
            draw(cx);
            view.update_in(cx, |view, _, _| {
                view.last_check = None;
                view.system_measures = true;
                assert_eq!(view.check_route(), crate::CheckRoute::SystemJob);
            });
            let finished = open_pact_client::SystemCheck {
                finished: true,
                last_check: Some("2026-11-16T14:35:00Z".into()),
            };
            answer(
                &view,
                cx,
                Ok(Outcome::SystemCheck(
                    samples::report_system_job_works(),
                    finished,
                )),
            );
            view.update_in(cx, |view, _, _| {
                assert_eq!(
                    view.check_line,
                    Some(CheckLine::SystemJobDone("2026-11-16T14:35:00Z".into()))
                );
                assert!(view.last_check.is_none(), "no claim was made here");
            });
            let late = open_pact_client::SystemCheck {
                finished: false,
                last_check: None,
            };
            answer(
                &view,
                cx,
                Ok(Outcome::SystemCheck(
                    samples::report_system_job_works(),
                    late,
                )),
            );
            view.update_in(cx, |view, _, _| {
                assert_eq!(
                    view.check_line,
                    Some(CheckLine::SystemJobLate(String::new()))
                );
                assert!(view.last_check.is_none());
            });
        }

        /// The check after a fix command is a check like Check now: its answer replaces the line of
        /// an older check, also when the command ended with a note, and the click clears nothing
        /// before that answer.
        #[cfg(debug_assertions)]
        #[gpui::test]
        fn the_check_after_a_fix_command_replaces_the_line_of_an_older_failed_check(
            cx: &mut TestAppContext,
        ) {
            let (view, cx) = window(cx, samples::report_good());
            draw(cx);
            let fix =
                || crate::Operation::RunFix(vec![open_pact_client::FixCommand::ScriptBlockLogging]);
            view.update_in(cx, |view, _, cx| {
                view.check_line = Some(CheckLine::Failed(crate::CheckFailure::Unknown));
                assert!(view.start(fix(), cx));
                assert!(
                    !view.running_check,
                    "the button says Checking when the check runs, not while the prompt waits"
                );
                assert!(view.busy, "no second operation starts meanwhile");
                assert_eq!(
                    view.check_line,
                    Some(CheckLine::Failed(crate::CheckFailure::Unknown)),
                    "kept until the check answers"
                );
                let checked =
                    Outcome::Check(samples::current_state_check(), samples::report_good());
                view.on_reply(
                    Ok(Outcome::Noted(
                        Box::new(checked),
                        crate::Notice::FixFailed(3),
                    )),
                    cx,
                );
                assert!(
                    matches!(
                        view.check_line,
                        Some(CheckLine::Accepted(_) | CheckLine::Rejected(_))
                    ),
                    "{:?}",
                    view.check_line
                );
            });
            let (_, _, line) = shown(&view, cx);
            assert!(!matches!(line, Some(CheckLine::Failed(_))), "{line:?}");
        }

        /// The administrator prompt of a fix command waits: the Check now button stays as it was
        /// (not loading), and a click on it is refused as busy.
        #[cfg(debug_assertions)]
        #[gpui::test]
        fn the_check_button_stays_as_it_was_while_the_fix_prompt_waits(cx: &mut TestAppContext) {
            let (view, cx) = window(cx, samples::report_good());
            draw(cx);
            view.update_in(cx, |view, _, cx| {
                assert!(view.start(
                    crate::Operation::RunFix(vec![
                        open_pact_client::FixCommand::ScriptBlockLogging
                    ]),
                    cx
                ));
                let words = &runner::words::EN;
                assert_eq!(
                    crate::check_button(words, view.running_check),
                    crate::CheckButton {
                        label: words.status.check_now,
                        loading: false
                    }
                );
                assert!(!view.start(crate::Operation::Check, cx));
            });
        }

        /// Presses and releases a key on the focused element: Enter on a focused button clicks it.
        fn press(cx: &mut VisualTestContext, key: &'static str) {
            use gpui::{KeyUpEvent, Keystroke, PlatformInput};
            let (down, up) = (
                Keystroke::parse(key).unwrap(),
                Keystroke::parse(key).unwrap(),
            );
            cx.update(|window, cx| {
                window.dispatch_keystroke(down, cx);
                window.dispatch_event(PlatformInput::KeyUp(KeyUpEvent { keystroke: up }), cx);
            });
        }

        /// The card of the startup PIN: the first click of the run button starts nothing and opens
        /// the question of the recovery key. "Not yet" starts nothing and gives the focus back to
        /// the run button. Only "Yes, it is saved" starts the run, once.
        #[cfg(debug_assertions)]
        #[gpui::test]
        fn the_startup_pin_button_asks_about_the_recovery_key_before_it_runs(
            cx: &mut TestAppContext,
        ) {
            let (view, cx) = window(cx, samples::report_why_pin());
            view.update(cx, |view, _| {
                view.manifest = Some(samples::manifest_why());
                view.last_check = Some(samples::why_pin_check());
            });
            // A tall window, so that the buttons of the card are inside it and take the clicks.
            cx.simulate_resize(size(px(520.), px(2400.)));
            draw(cx);
            let started = |view: &AppView| view.last_started;
            let run = cx
                .debug_bounds("run-command-0")
                .expect("the card has the run button");
            assert!(cx.debug_bounds("recovery-question-0").is_none());
            // The first click starts no operation.
            cx.simulate_click(run.center(), Modifiers::none());
            view.read_with(cx, |view, _| {
                assert!(view.recovery_asked, "no question after the click itself");
            });
            draw(cx);
            view.read_with(cx, |view, _| {
                assert!(
                    view.recovery_asked && !view.busy,
                    "asked {} busy {} error {:?}",
                    view.recovery_asked,
                    view.busy,
                    view.error
                );
                assert_eq!(started(view), None);
            });
            assert!(cx.debug_bounds("recovery-question-0").is_some());
            assert!(cx.debug_bounds("recovery-saved-0").is_some());
            assert!(cx.debug_bounds("recovery-not-yet-0").is_some());
            assert!(
                cx.debug_bounds("run-command-0").is_none(),
                "the question stands in place of the run button"
            );
            // The safe answer has the focus, so a stray Enter answers "Not yet" and runs nothing.
            draw(cx);
            let focused = cx.update(|window, cx| window.focused(cx).is_some());
            assert!(focused, "the question takes the focus");
            press(cx, "enter");
            draw(cx);
            view.read_with(cx, |view, _| {
                assert!(!view.recovery_asked && !view.busy);
                assert_eq!(started(view), None);
            });
            assert!(cx.debug_bounds("recovery-question-0").is_none());
            // The focus is back on the run button: Enter asks again.
            press(cx, "enter");
            draw(cx);
            view.read_with(cx, |view, _| assert!(view.recovery_asked));
            // "Yes" starts the run once, and the question is gone.
            let saved = cx
                .debug_bounds("recovery-saved-0")
                .expect("the question has its yes");
            cx.simulate_click(saved.center(), Modifiers::none());
            view.read_with(cx, |view, _| {
                assert!(!view.recovery_asked && view.busy);
                assert_eq!(
                    started(view),
                    Some(std::mem::discriminant(
                        &crate::Operation::RunFix(Vec::new())
                    ))
                );
            });
        }

        /// A status refresh leaves the question open; a check closes it.
        #[cfg(debug_assertions)]
        #[gpui::test]
        fn a_status_refresh_keeps_the_recovery_question_and_a_check_closes_it(
            cx: &mut TestAppContext,
        ) {
            let (view, cx) = window(cx, samples::report_why_pin());
            view.update_in(cx, |view, _, cx| {
                view.manifest = Some(samples::manifest_why());
                view.last_check = Some(samples::why_pin_check());
                assert!(view.ask_recovery(cx));
                assert!(view.start(crate::Operation::Status, cx));
                assert!(view.recovery_asked, "a refresh is no answer");
            });
            view.update_in(cx, |view, _, cx| {
                view.busy = false;
                assert!(view.start(crate::Operation::Check, cx));
                assert!(!view.recovery_asked, "a new check closes the question");
            });
        }

        /// A "Yes" that the busy app refuses starts nothing and leaves the question open, so the
        /// owner answers it again when the refresh has ended. "Not yet" closes it also while busy.
        #[cfg(debug_assertions)]
        #[gpui::test]
        fn a_yes_that_the_busy_app_refuses_leaves_the_recovery_question_open(
            cx: &mut TestAppContext,
        ) {
            let (view, cx) = window(cx, samples::report_why_pin());
            view.update_in(cx, |view, _, cx| {
                view.manifest = Some(samples::manifest_why());
                view.last_check = Some(samples::why_pin_check());
                assert!(view.ask_recovery(cx));
                assert!(view.start(crate::Operation::Status, cx));
                assert!(view.busy);
                let started = view.last_started;
                let command = open_pact_client::FixCommand::AllowStartupPin;
                assert!(!view.answer_recovery(Some(vec![command]), cx));
                assert!(
                    view.recovery_asked,
                    "a refused click must not close the question"
                );
                assert_eq!(
                    view.last_started, started,
                    "the refused click started nothing"
                );
                // The refresh ends: the same answer now starts the run and closes the question.
                view.busy = false;
                assert!(view.answer_recovery(Some(vec![command]), cx));
                assert!(!view.recovery_asked && view.busy);
            });
            view.update_in(cx, |view, _, cx| {
                view.busy = false;
                assert!(view.ask_recovery(cx));
                view.busy = true;
                assert!(view.answer_recovery(None, cx));
                assert!(!view.recovery_asked, "Not yet closes the question");
            });
        }

        /// The command has ended and its check runs: the button says Checking and takes no click,
        /// and the line of the older check is gone, as when the check starts from the button.
        #[cfg(debug_assertions)]
        #[gpui::test]
        fn the_check_after_a_fix_command_shows_checking_from_the_moment_it_starts(
            cx: &mut TestAppContext,
        ) {
            let (view, cx) = window(cx, samples::report_good());
            draw(cx);
            view.update_in(cx, |view, _, cx| {
                view.check_line = Some(CheckLine::Rejected("14:30".into()));
                assert!(view.start(
                    crate::Operation::RunFix(vec![
                        open_pact_client::FixCommand::ScriptBlockLogging
                    ]),
                    cx
                ));
                view.note_recheck_started();
                let words = &runner::words::EN;
                assert_eq!(
                    crate::check_button(words, view.running_check),
                    crate::CheckButton {
                        label: words.status.checking,
                        loading: true
                    }
                );
                assert_eq!(view.check_line, None);
                assert!(!view.start(crate::Operation::Check, cx));
                let checked =
                    Outcome::Check(samples::current_state_check(), samples::report_good());
                view.on_reply(Ok(checked), cx);
                assert!(!view.running_check && !view.busy);
                assert!(matches!(
                    view.check_line,
                    Some(CheckLine::Accepted(_) | CheckLine::Rejected(_))
                ));
            });
        }

        /// A check that fails after the password step leaves the line of the older check and the
        /// focus as they were: the notice alone says it, as on main.
        #[cfg(debug_assertions)]
        #[gpui::test]
        fn a_failed_check_after_the_password_step_leaves_the_line_and_the_focus(
            cx: &mut TestAppContext,
        ) {
            let (view, cx) = window(cx, samples::report_good());
            draw(cx);
            view.update_in(cx, |view, _, cx| {
                view.check_line = Some(CheckLine::Rejected("14:30".into()));
                assert!(view.start(crate::Operation::SetMinLength(14), cx));
                view.on_reply(
                    Ok(Outcome::RecheckFailed(
                        None,
                        "The gateway did not answer.".into(),
                        None,
                    )),
                    cx,
                );
                assert_eq!(view.check_line, Some(CheckLine::Rejected("14:30".into())));
                assert!(!view.refocus_check);
                let text = view.error_text().expect("a notice");
                assert!(text.contains("The gateway did not answer."), "{text}");
            });
        }

        /// An error before the fix command ran (the session did not open, the reply was lost) is
        /// the notice of the operation, and the line of the older check stays.
        #[cfg(debug_assertions)]
        #[gpui::test]
        fn an_error_before_a_fix_command_ran_shows_a_notice_and_keeps_the_line(
            cx: &mut TestAppContext,
        ) {
            let (view, cx) = window(cx, samples::report_good());
            draw(cx);
            view.update_in(cx, |view, _, cx| {
                view.check_line = Some(CheckLine::Rejected("14:30".into()));
                assert!(view.start(
                    crate::Operation::RunFix(vec![
                        open_pact_client::FixCommand::ScriptBlockLogging
                    ]),
                    cx
                ));
                view.on_reply(Err("USERPROFILE is not set".into()), cx);
                assert_eq!(view.check_line, Some(CheckLine::Rejected("14:30".into())));
                let text = view.error_text().expect("a notice");
                assert!(text.contains("USERPROFILE is not set"), "{text}");
            });
        }

        /// A check that failed after a fix command that ran cleanly shows the failure in the line,
        /// as Check now does, and the notice does not repeat it.
        #[cfg(debug_assertions)]
        #[gpui::test]
        fn a_failed_check_after_a_clean_fix_command_shows_the_failure_in_the_line_only(
            cx: &mut TestAppContext,
        ) {
            let (view, cx) = window(cx, samples::report_good());
            draw(cx);
            view.update_in(cx, |view, _, cx| {
                assert!(view.start(
                    crate::Operation::RunFix(vec![
                        open_pact_client::FixCommand::ScriptBlockLogging
                    ]),
                    cx
                ));
                view.on_reply(
                    crate::after_fix(Err("The gateway did not answer.".into()), None),
                    cx,
                );
                assert_eq!(
                    view.check_line,
                    Some(CheckLine::Failed(crate::CheckFailure::Unknown))
                );
                assert_eq!(view.error_text(), None);
            });
        }

        /// A fix command that never ran leaves the line of the older check as it was.
        #[cfg(debug_assertions)]
        #[gpui::test]
        fn a_fix_command_that_never_ran_leaves_the_line_of_the_check(cx: &mut TestAppContext) {
            let (view, cx) = window(cx, samples::report_good());
            draw(cx);
            view.update_in(cx, |view, _, cx| {
                view.check_line = Some(CheckLine::Failed(crate::CheckFailure::Unknown));
                assert!(view.start(
                    crate::Operation::RunFix(vec![
                        open_pact_client::FixCommand::ScriptBlockLogging
                    ]),
                    cx
                ));
                view.on_reply(Ok(Outcome::Refused(crate::Notice::NotChanged)), cx);
                assert_eq!(
                    view.check_line,
                    Some(CheckLine::Failed(crate::CheckFailure::Unknown))
                );
            });
        }

        /// The SYSTEM job that took the check after a fix command did not finish it in time: the
        /// window says so, as Check now does.
        #[cfg(debug_assertions)]
        #[gpui::test]
        fn a_late_system_job_check_after_a_fix_command_shows_the_late_line(
            cx: &mut TestAppContext,
        ) {
            let (view, cx) = window(cx, samples::report_system_job_works());
            draw(cx);
            let late = open_pact_client::SystemCheck {
                finished: false,
                last_check: Some("2026-11-16T14:30:00Z".into()),
            };
            view.update_in(cx, |view, _, cx| {
                assert!(view.start(
                    crate::Operation::RunFix(vec![
                        open_pact_client::FixCommand::ScriptBlockLogging
                    ]),
                    cx
                ));
                let checked = Outcome::SystemCheck(samples::report_system_job_works(), late);
                view.on_reply(
                    Ok(Outcome::Noted(Box::new(checked), crate::Notice::FixUnknown)),
                    cx,
                );
                assert_eq!(
                    view.check_line,
                    Some(CheckLine::SystemJobLate("2026-11-16T14:30:00Z".into()))
                );
            });
        }

        /// A check that failed before it measured after a fix command shows the failure and keeps
        /// the note of the command, and neither says that the check ran.
        #[cfg(debug_assertions)]
        #[gpui::test]
        fn a_failed_check_after_a_fix_command_shows_the_failure_and_the_note(
            cx: &mut TestAppContext,
        ) {
            let (view, cx) = window(cx, samples::report_good());
            draw(cx);
            view.update_in(cx, |view, _, cx| {
                assert!(view.start(
                    crate::Operation::RunFix(vec![
                        open_pact_client::FixCommand::ScriptBlockLogging
                    ]),
                    cx
                ));
                view.on_reply(
                    Ok(Outcome::FixRecheckFailed(
                        Some(crate::Notice::FixFailed(5)),
                        "The gateway did not answer.".into(),
                    )),
                    cx,
                );
                assert_eq!(
                    view.check_line,
                    Some(CheckLine::Failed(crate::CheckFailure::Unknown))
                );
                let text = view.error_text().expect("a notice");
                assert!(text.contains("exit code 5"), "{text}");
                assert!(text.contains("The gateway did not answer."), "{text}");
                assert!(!text.contains("check ran"), "{text}");
            });
        }

        /// What the window shows of a check, as the test reads it.
        fn shown(
            view: &gpui::Entity<AppView>,
            cx: &mut VisualTestContext,
        ) -> (Option<String>, bool, Option<CheckLine>) {
            view.read_with(cx, |view, _| {
                let Screen::Status(status) = &view.screen else {
                    panic!("the status screen");
                };
                let shown = crate::status_view::shown_check(
                    status,
                    view.last_check.as_ref(),
                    view.check_line.as_ref(),
                );
                (
                    shown.local.map(|check| check.sent_at.clone()),
                    shown.job_results,
                    shown.line,
                )
            })
        }

        /// A status of a device whose SYSTEM job last checked at `job_at` and holds one result.
        fn job_status(job_at: &str) -> crate::Report {
            let mut status = samples::report_system_job_works();
            status.schedule.system_job_last_check = Some(job_at.into());
            status
                .schedule
                .system_job_results
                .insert("disk_encryption".into(), "on".into());
            status
        }

        /// The SYSTEM job sends a claim of its own run a few seconds after it writes its time: one
        /// measurement, shown with the job's time in the list, the footer and under the button.
        #[test]
        fn a_claim_of_the_job_run_is_not_a_second_measurement() {
            let mut status = job_status("2026-11-16T14:00:58Z");
            let mut claim = status.last_claim.take().expect("the sample has a claim");
            claim.sent_at = Some("2026-11-16T14:01:02Z".into());
            claim.results = status.schedule.system_job_results.clone();
            status.last_claim = Some(claim);
            let shown = crate::status_view::shown_check(&status, None, None);
            assert!(shown.job_results);
            assert_eq!(shown.checked_at, Some("2026-11-16T14:00:58Z"));
            assert_eq!(
                shown.line,
                Some(CheckLine::SystemJobDone("2026-11-16T14:00:58Z".into()))
            );
        }

        /// The window decides alone what it shows: a refresh, the answer of the schedule switch
        /// and a check of the job only store their data, and the newest measurement wins.
        #[cfg(debug_assertions)]
        #[gpui::test]
        fn the_open_window_shows_the_newest_measurement_of_a_system_job_device(
            cx: &mut TestAppContext,
        ) {
            let (view, cx) = window(cx, samples::report_good());
            draw(cx);
            // A local check at 14:30, rejected, and its line, from before the job took over.
            view.update_in(cx, |view, _, _| {
                let mut check = samples::current_state_check();
                check.sent_at = "2026-11-16T14:00:00Z".into();
                view.last_check = Some(check);
                view.check_line = Some(CheckLine::Rejected("2026-11-16T14:00:00Z".into()));
            });
            // The schedule switch answers; the job measured later, without a claim.
            view.update_in(cx, |view, _, cx| {
                view.busy = true;
                view.on_reply(
                    Ok(Outcome::Scheduled(job_status("2026-11-16T14:15:00Z"), None)),
                    cx,
                );
                assert!(view.system_measures);
                assert!(view.last_check.is_some(), "the outcome only stores");
            });
            let job_line = CheckLine::SystemJobDone("2026-11-16T14:15:00Z".into());
            assert_eq!(shown(&view, cx), (None, true, Some(job_line.clone())));
            // A refresh gives the same, and neither clears the stored line.
            view.update_in(cx, |view, _, cx| {
                view.busy = true;
                view.on_reply(Ok(Outcome::Status(job_status("2026-11-16T14:15:00Z"))), cx);
                assert!(view.check_line.is_some() && view.last_check.is_some());
            });
            assert_eq!(shown(&view, cx), (None, true, Some(job_line)));
            // A newer check of this window wins over the job: the list and the line are its own.
            view.update_in(cx, |view, _, _| {
                let mut check = samples::current_state_check();
                check.sent_at = "2026-11-16T14:20:00Z".into();
                view.last_check = Some(check);
                view.check_line = Some(CheckLine::Rejected("2026-11-16T14:20:00Z".into()));
            });
            assert_eq!(
                shown(&view, cx),
                (
                    Some("2026-11-16T14:20:00Z".into()),
                    false,
                    Some(CheckLine::Rejected("2026-11-16T14:20:00Z".into()))
                )
            );
            // At the same time the job wins the tie.
            view.update_in(cx, |view, _, cx| {
                view.busy = true;
                view.on_reply(Ok(Outcome::Status(job_status("2026-11-16T14:20:00Z"))), cx);
            });
            assert_eq!(
                shown(&view, cx),
                (
                    None,
                    true,
                    Some(CheckLine::SystemJobDone("2026-11-16T14:20:00Z".into()))
                )
            );
            // A device without a job that measures keeps the check of its own window.
            view.update_in(cx, |view, _, cx| {
                view.busy = true;
                view.on_reply(Ok(Outcome::Status(samples::report_good())), cx);
                assert!(!view.system_measures);
            });
            let (local, job_results, line) = shown(&view, cx);
            assert_eq!(local.as_deref(), Some("2026-11-16T14:20:00Z"));
            assert!(!job_results);
            assert_eq!(
                line,
                Some(CheckLine::Rejected("2026-11-16T14:20:00Z".into()))
            );
        }

        /// An accept on a device whose job measures made no claim here: no claim, no failure note.
        #[cfg(debug_assertions)]
        #[gpui::test]
        fn an_accept_on_a_system_job_device_shows_no_claim_of_the_window(cx: &mut TestAppContext) {
            let (view, cx) = window(cx, samples::report_system_job_works());
            draw(cx);
            view.update_in(cx, |view, _, _| view.last_check = None);
            answer(
                &view,
                cx,
                Ok(Outcome::Accepted {
                    status: samples::report_system_job_works(),
                    warning: None,
                    check: None,
                }),
            );
            view.read_with(cx, |view, _| {
                assert!(view.last_check.is_none(), "the window made no claim");
                assert_eq!(view.error, None);
            });
        }

        /// The line of a click that waited for the job gives way to a newer time of the job that a
        /// refresh reads, and it stays while the job has no newer check.
        #[cfg(debug_assertions)]
        #[gpui::test]
        fn a_refresh_replaces_the_late_line_of_a_system_job_check(cx: &mut TestAppContext) {
            let (view, cx) = window(cx, samples::report_system_job_works());
            draw(cx);
            let late = open_pact_client::SystemCheck {
                finished: false,
                last_check: Some("2026-11-16T14:30:00Z".into()),
            };
            answer(
                &view,
                cx,
                Ok(Outcome::SystemCheck(
                    samples::report_system_job_works(),
                    late,
                )),
            );
            let late_line = CheckLine::SystemJobLate("2026-11-16T14:30:00Z".into());
            view.update_in(cx, |view, _, _| {
                assert_eq!(view.check_line, Some(late_line.clone()));
            });
            assert_eq!(shown(&view, cx).2, Some(late_line.clone()));
            view.update_in(cx, |view, _, cx| {
                view.busy = true;
                let mut fresh = samples::report_system_job_works();
                fresh.schedule.system_job_last_check = Some("2026-11-16T14:40:00Z".into());
                view.on_reply(Ok(Outcome::Status(fresh)), cx);
                assert_eq!(view.check_line, Some(late_line), "stored, not cleared");
            });
            assert_eq!(
                shown(&view, cx).2,
                Some(CheckLine::SystemJobDone("2026-11-16T14:40:00Z".into())),
                "the footer reads the new time"
            );
        }

        /// An accept that signed the manifest shows the claim of the check that ran at once.
        #[cfg(debug_assertions)]
        #[gpui::test]
        fn an_accept_shows_the_claim_of_the_check_that_ran_at_once(cx: &mut TestAppContext) {
            let (view, cx) = window(cx, samples::report_good());
            draw(cx);
            answer(
                &view,
                cx,
                Ok(Outcome::Accepted {
                    status: samples::report_good(),
                    warning: None,
                    check: Some(Ok(samples::denied_check())),
                }),
            );
            draw(cx);
            view.read_with(cx, |view, _| {
                assert!(view.all_controls, "a denied claim shows every control");
                assert_eq!(view.last_check.as_ref().map(|c| c.accepted), Some(false));
                assert_eq!(view.error, None);
            });
        }

        /// When the accept signed but the check failed, the screen shows both notes.
        #[cfg(debug_assertions)]
        #[gpui::test]
        fn an_accept_with_a_warning_and_a_failed_check_shows_both(cx: &mut TestAppContext) {
            let (view, cx) = window(cx, samples::report_good());
            draw(cx);
            answer(
                &view,
                cx,
                Ok(Outcome::Accepted {
                    status: samples::report_good(),
                    warning: Some("sending is off".into()),
                    check: Some(Err("check failed".into())),
                }),
            );
            draw(cx);
            view.read_with(cx, |view, _| {
                assert_eq!(
                    view.error,
                    Some(Notice::Both(
                        Box::new(Notice::SendingNotOn("sending is off".into())),
                        Box::new(Notice::Text("check failed".into())),
                    ))
                );
            });
        }

        /// An accept with an accepted claim and no warning shows no error.
        #[cfg(debug_assertions)]
        #[gpui::test]
        fn an_accept_with_an_accepted_claim_and_no_warning_shows_no_error(cx: &mut TestAppContext) {
            let (view, cx) = window(cx, samples::report_good());
            draw(cx);
            answer(
                &view,
                cx,
                Ok(Outcome::Accepted {
                    status: samples::report_good(),
                    warning: None,
                    check: Some(Ok(samples::current_state_check())),
                }),
            );
            draw(cx);
            view.read_with(cx, |view, _| {
                assert_eq!(view.error, None);
                assert_eq!(view.last_check.as_ref().map(|c| c.accepted), Some(true));
                assert!(!view.all_controls);
            });
        }

        /// A click that the app refuses (a check runs) leaves the focus where it was.
        #[cfg(debug_assertions)]
        #[gpui::test]
        fn a_refused_click_leaves_the_focus_where_it_was(cx: &mut TestAppContext) {
            let (view, cx) = window(cx, samples::report_current_state());
            draw(cx);
            let stops = tab_stops(cx);
            let main = cx.debug_bounds("check").expect("the button is drawn");
            let row = row_button(cx);
            let other = stops[0].clone();
            view.update_in(cx, |view, _, _| {
                view.busy = true;
                view.running_check = true;
            });
            for bounds in [main, row] {
                cx.update(|window, cx| window.focus(&other, cx));
                cx.simulate_click(bounds.center(), Modifiers::none());
                draw(cx);
                cx.update(|window, cx| {
                    assert_eq!(window.focused(cx), Some(other.clone()), "the focus stays");
                });
            }
        }

        /// The check ended from a row button, with the page scrolled to the top and a short
        /// window: the page scrolls to the status button and its line.
        #[cfg(debug_assertions)]
        #[gpui::test]
        fn the_page_scrolls_to_the_button_and_the_line_when_a_check_ends(cx: &mut TestAppContext) {
            let (view, cx) = window(cx, samples::report_current_state());
            cx.simulate_resize(size(px(420.), px(420.)));
            draw(cx);
            let before = cx.debug_bounds("check").expect("the button is drawn");
            assert!(
                before.bottom() > px(420.),
                "the button is below the window at the top of the page"
            );
            answer(&view, cx, current_state_answer());
            // The first draw asks for the scroll, and the frames after it move the page. The number
            // of callbacks is not the contract: the button and the line must end in the visible area.
            draw(cx);
            for _ in 0..4 {
                cx.update(|window, cx| {
                    window.simulate_next_frame(cx);
                });
                draw(cx);
            }
            let button = cx.debug_bounds("check").expect("the button is drawn");
            let line = cx.debug_bounds("check-result").expect("the line is drawn");
            assert!(
                button.top() >= px(0.) && button.bottom() <= px(420.),
                "the button is in view: {button:?}"
            );
            assert!(
                line.top() >= px(0.) && line.bottom() <= px(420.),
                "the line is in view: {line:?}"
            );
        }

        /// The ring counts the items that wait for the company check from the same device as the
        /// cards: a fresh local reading that meets the rule makes the item fixed in both.
        #[gpui::test]
        fn the_ring_count_follows_the_fresh_reading_like_the_card(cx: &mut TestAppContext) {
            let only_password = || {
                let mut status = samples::report_current_state();
                status
                    .issues
                    .retain(|issue| issue.message.contains("password_min_length"));
                status
            };
            let status2 = only_password();
            let (view, cx) = window(cx, only_password());
            view.update_in(cx, |view, _, _| {
                view.last_check = None;
                assert_eq!(view.fixed_items(&status2), 0);
                view.policy_read_now = Some((10, time::OffsetDateTime::now_utc()));
                assert_eq!(
                    view.fixed_items(&status2),
                    1,
                    "the card shows the rule as fixed"
                );
            });
        }

        /// The deferred scroll after a check must not take a button that holds the keyboard focus
        /// out of view: focus wins.
        #[cfg(debug_assertions)]
        #[gpui::test]
        fn the_deferred_scroll_leaves_a_focused_button_in_view(cx: &mut TestAppContext) {
            let (view, cx) = window(cx, samples::report_current_state());
            cx.simulate_resize(size(px(420.), px(420.)));
            view.update_in(cx, |view, _, _| view.all_controls = true);
            draw(cx);
            // Many results, so the refresh button sits a page below the check area.
            let mut check = samples::current_state_check();
            let control = check.controls[0].clone();
            for _ in 0..30 {
                check.controls.push(control.clone());
            }
            answer(
                &view,
                cx,
                Ok(Outcome::Check(check, samples::report_current_state())),
            );
            draw(cx);
            // The first frame asks for the scroll.
            cx.update(|window, cx| window.simulate_next_frame(cx));
            // Before the scroll lands the user tabs to the refresh button, far below the check area.
            let refresh = view.read_with(cx, |view, _| {
                view.zones
                    .borrow()
                    .get("refresh")
                    .expect("the refresh zone")
                    .handle
                    .clone()
            });
            cx.update(|window, cx| window.focus(&refresh, cx));
            draw(cx);
            cx.update(|window, cx| window.simulate_next_frame(cx));
            draw(cx);
            cx.update(|window, cx| window.simulate_next_frame(cx));
            draw(cx);
            let bounds = view.read_with(cx, |view, _| {
                view.zones
                    .borrow()
                    .get("refresh")
                    .expect("zone")
                    .bounds
                    .get()
            });
            cx.update(|window, cx| {
                assert!(refresh.is_focused(window), "the focus stays");
                let _ = cx;
            });
            assert!(
                bounds.top() >= px(0.) && bounds.bottom() <= px(420.),
                "the focused button is in view: {bounds:?}"
            );
        }

        /// The page is shared by every screen: a scroll that waits for a frame is dropped when
        /// another screen is shown by then, so that screen keeps its own place.
        #[cfg(debug_assertions)]
        #[gpui::test]
        fn a_pending_scroll_is_dropped_when_another_screen_is_shown(cx: &mut TestAppContext) {
            let (view, cx) = window(cx, samples::report_current_state());
            cx.simulate_resize(size(px(420.), px(420.)));
            draw(cx);
            answer(&view, cx, current_state_answer());
            draw(cx);
            // The focus that enters the button scrolls the page in this draw; that is not the
            // pending scroll of the next frames. The other screen starts at the top.
            view.update_in(cx, |view, _, _| {
                view.screen = Screen::Install;
                view.page_scroll.set_offset(gpui::point(px(0.), px(0.)));
            });
            for _ in 0..3 {
                cx.update(|window, cx| window.simulate_next_frame(cx));
            }
            view.read_with(cx, |view, _| {
                assert_eq!(view.page_scroll.offset(), gpui::point(px(0.), px(0.)));
            });
        }

        /// The same drop after the first deferred call, with the focus cleared: the scroll that the
        /// first call started must not move the other screen.
        #[cfg(debug_assertions)]
        #[gpui::test]
        fn a_pending_scroll_leaves_another_screen_in_place_when_focus_is_cleared(
            cx: &mut TestAppContext,
        ) {
            let (view, cx) = window(cx, samples::report_current_state());
            cx.simulate_resize(size(px(420.), px(420.)));
            draw(cx);
            answer(&view, cx, current_state_answer());
            draw(cx);
            cx.update(|window, cx| window.simulate_next_frame(cx));
            cx.update(|window, cx| window.blur(cx));
            view.update_in(cx, |view, _, _| {
                view.screen = Screen::Install;
                view.page_scroll.set_offset(gpui::point(px(0.), px(0.)));
            });
            for _ in 0..3 {
                cx.update(|window, cx| window.simulate_next_frame(cx));
            }
            view.read_with(cx, |view, _| {
                assert_eq!(view.page_scroll.offset(), gpui::point(px(0.), px(0.)));
            });
        }

        /// A refresh keeps the line; a new check clears it; the failure line replaces the full
        /// error in the notice; the time is the time of that check, never the one of a later claim
        /// in the status that came with the reply.
        #[gpui::test]
        fn the_line_follows_the_real_handler_of_replies(cx: &mut TestAppContext) {
            let (view, cx) = window(cx, samples::report_current_state());
            draw(cx);
            let status = || {
                let mut status = samples::report_current_state();
                status
                    .last_claim
                    .as_mut()
                    .expect("a last claim")
                    .response_at = "2026-11-16T14:33:00Z".into();
                status
            };
            answer(
                &view,
                cx,
                Ok(Outcome::Check(samples::current_state_check(), status())),
            );
            let at = "2026-11-16T14:30:00Z".to_owned();
            view.update_in(cx, |view, _, _| {
                assert_eq!(view.check_line, Some(CheckLine::Accepted(at.clone())));
            });
            // Refresh status on the same screen keeps the line.
            view.update_in(cx, |view, _, cx| {
                view.busy = true;
                view.on_reply(Ok(Outcome::Status(status())), cx);
                assert_eq!(view.check_line, Some(CheckLine::Accepted(at.clone())));
            });
            // The failure shows as the line only, not as the full error under the content.
            answer(
                &view,
                cx,
                Err("Another open-pact command (pid 1) holds the home".into()),
            );
            view.update_in(cx, |view, _, _| {
                assert!(matches!(view.check_line, Some(CheckLine::Failed(_))));
                assert_eq!(view.error, None::<Notice>);
            });
        }
    }

    #[test]
    fn two_notices_read_one_after_the_other_in_both_languages() {
        let both = Notice::Both(
            Box::new(Notice::ResultUnknown),
            Box::new(Notice::Text("The gateway did not answer.".into())),
        );
        assert_eq!(
            both.text(&EN),
            format!("{} The gateway did not answer.", EN.issue.result_unknown)
        );
        assert!(both.text(&CS).starts_with(CS.issue.result_unknown));
        assert!(
            EN.issue
                .result_unknown
                .contains("could not tell whether the rule changed")
        );
        assert!(EN.issue.result_unknown.contains("Check now"));
        assert!(CS.issue.result_unknown.contains("Zkontrolovat teď"));
    }

    /// The root script and the app must agree on the last line.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_app_reads_the_marker_that_the_library_script_prints() {
        use open_pact_client::password_policy as library;
        use runner::password_policy::{Set, parse_result};
        let line = |result: &str| format!("noise\n{}{result}\n", library::RESULT_PREFIX);
        assert_eq!(parse_result(&line(library::RESULT_OK)), Set::Done);
        assert_eq!(
            parse_result(&line(library::RESULT_POLICY_CHANGED)),
            Set::PolicyChanged
        );
        assert_eq!(parse_result(&line(library::RESULT_BUSY)), Set::Busy);
        assert_eq!(parse_result(&line(library::FAILED_WRITE)), Set::Unknown);
        assert_eq!(parse_result(&line(library::FAILED_UNKNOWN)), Set::Unknown);
        assert_eq!(
            parse_result(&line(&format!("{}scratch", library::RESULT_FAILED))),
            Set::Failed("scratch".into())
        );
    }

    /// The reading of the password policy runs a process. It once ran through a Tokio call from the
    /// window thread, which panics there, and it ran on every status screen with the item.
    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn the_policy_reading_runs_off_the_window_thread_and_a_status_with_the_item_does_not_panic(
        cx: &mut gpui::TestAppContext,
    ) {
        cx.update(runner::desktop::init);
        // The measured length is 4 and the manifest requires 10 (the sample of the screenshots).
        *super::FAKE_POLICY_READING.lock().unwrap() = Some(4);
        let (view, cx) = cx.add_window_view(|window, cx| {
            let mut app = AppView::new(
                Screen::Status(std::sync::Arc::new(samples::report_current_state())),
                Engine::start(&runner::words::EN).expect("the background runtime"),
                Runner::default(),
                "open-pact-client".into(),
                "open-pact-client".into(),
                window,
                cx,
            );
            app.lang = Lang::En;
            app.manifest = Some(samples::manifest());
            app
        });
        view.update_in(cx, |view, _, cx| view.refresh_policy_length(None, cx));
        cx.run_until_parked();
        cx.update(|window, cx| {
            window.draw(cx).clear(cx);
        });
        let reading = view.read_with(cx, |view, _| view.policy_length);
        *super::FAKE_POLICY_READING.lock().unwrap() = None;
        // Only a Mac offers the step, so only a Mac reads the policy.
        assert_eq!(reading, cfg!(target_os = "macos").then_some(4));
    }

    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn an_older_policy_reading_never_replaces_a_newer_one(cx: &mut gpui::TestAppContext) {
        cx.update(runner::desktop::init);
        let (view, cx) = cx.add_window_view(|window, cx| {
            AppView::new(
                Screen::Install,
                Engine::start(&runner::words::EN).expect("the background runtime"),
                Runner::default(),
                "open-pact-client".into(),
                "open-pact-client".into(),
                window,
                cx,
            )
        });
        view.update(cx, |view, _| {
            // The first reading (4) is held back while the second one (10) runs: its result is stale
            // even though no newer result was applied yet.
            view.policy_started = 2;
            assert!(!view.apply_policy_reading(1, Some(4)));
            assert_eq!(view.policy_length, None);
            assert!(view.apply_policy_reading(2, Some(10)));
            assert_eq!(view.policy_length, Some(10));
            // Once the newest one is applied, the late result of the older one is dropped too.
            assert!(!view.apply_policy_reading(1, Some(4)));
            assert_eq!(view.policy_length, Some(10));
        });
    }

    /// The read after the step showed 10, and the check after it failed: the screen shows 10 at
    /// once, not the 4 that the screen held before the step.
    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn the_length_that_the_read_after_the_step_showed_replaces_the_old_number(
        cx: &mut gpui::TestAppContext,
    ) {
        cx.update(runner::desktop::init);
        let (view, cx) = cx.add_window_view(|window, cx| {
            let mut app = AppView::new(
                Screen::Status(std::sync::Arc::new(samples::report_current_state())),
                Engine::start(&runner::words::EN).expect("the background runtime"),
                Runner::default(),
                "open-pact-client".into(),
                "open-pact-client".into(),
                window,
                cx,
            );
            app.manifest = Some(samples::manifest());
            app.policy_length = Some(4);
            app
        });
        view.update_in(cx, |view, _, cx| {
            // The same path as the step: no note, the check fails, the read after the write showed 10.
            let result = after_recheck(
                Err("The gateway did not answer.".into()),
                None,
                Some((10, time::OffsetDateTime::now_utc())),
            );
            view.finish(result, cx)
        });
        let text = view
            .read_with(cx, |view, _| view.error_text())
            .expect("the failure of the check is shown");
        assert!(text.contains("The gateway did not answer."), "{text}");
        // The dry run of the re-read policy has not finished: no button yet, but the row shows 10.
        let (button, row) = view.read_with(cx, |view, _| {
            let status = samples::report_current_state();
            let issue = status
                .issues
                .iter()
                .find(|issue| issue.message.contains("password_min_length"))
                .expect("the sample has the item");
            let device = view.device(&status);
            let shown = runner::status_text::issue_view_local(&EN, issue, None, None, &device);
            (view.policy_length, shown.rows.map(|rows| rows.now))
        });
        assert_eq!(button, None);
        if cfg!(target_os = "macos") {
            let row = row.expect("the device value row");
            assert!(row.contains("10") && row.contains("(read now)"), "{row}");
        }
    }

    /// The read after the step showed 10 a while ago; a later read shows 4. The row shows 4: the
    /// reading of the step keeps the time of its read, not the time the check finished.
    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn a_later_reading_wins_over_the_read_after_the_step(cx: &mut gpui::TestAppContext) {
        cx.update(runner::desktop::init);
        let (view, cx) = cx.add_window_view(|window, cx| {
            let mut app = AppView::new(
                Screen::Status(std::sync::Arc::new(samples::report_current_state())),
                Engine::start(&runner::words::EN).expect("the background runtime"),
                Runner::default(),
                "open-pact-client".into(),
                "open-pact-client".into(),
                window,
                cx,
            );
            app.manifest = Some(samples::manifest());
            app
        });
        let read_at = time::OffsetDateTime::now_utc() - time::Duration::minutes(2);
        view.update_in(cx, |view, _, cx| {
            let result = after_recheck(
                Err("The gateway did not answer.".into()),
                None,
                Some((10, read_at)),
            );
            view.finish(result, cx);
            assert_eq!(view.policy_read_now, Some((10, read_at)));
            let started = view.policy_started;
            assert!(view.apply_policy_reading(started, Some(4)));
        });
        let row = view.read_with(cx, |view, _| {
            let status = samples::report_current_state();
            let issue = status
                .issues
                .iter()
                .find(|issue| issue.message.contains("password_min_length"))
                .expect("the sample has the item");
            let device = view.device(&status);
            runner::status_text::issue_view_local(&EN, issue, None, None, &device)
                .rows
                .map(|rows| rows.now)
        });
        if cfg!(target_os = "macos") {
            let row = row.expect("the device value row");
            assert!(row.contains('4') && !row.contains("10"), "{row}");
        }
    }

    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn a_failed_check_after_an_unconfirmed_step_shows_both_notices(cx: &mut gpui::TestAppContext) {
        cx.update(runner::desktop::init);
        let (view, cx) = cx.add_window_view(|window, cx| {
            let mut app = AppView::new(
                Screen::Install,
                Engine::start(&runner::words::EN).expect("the background runtime"),
                Runner::default(),
                "open-pact-client".into(),
                "open-pact-client".into(),
                window,
                cx,
            );
            app.lang = Lang::En;
            app
        });
        view.update_in(cx, |view, _, cx| {
            view.finish(
                Ok(Outcome::RecheckFailed(
                    Some(Notice::ResultUnknown),
                    "The gateway did not answer.".into(),
                    None,
                )),
                cx,
            )
        });
        let text = view
            .read_with(cx, |view, _| view.error_text())
            .expect("a notice");
        assert!(text.contains(EN.issue.result_unknown), "{text}");
        assert!(text.contains("The gateway did not answer."), "{text}");
    }

    #[test]
    fn a_closed_prompt_or_a_start_that_failed_runs_no_check_and_any_other_end_does() {
        use crate::fix_outcome;
        use runner::fix_run::Ran;
        assert!(matches!(
            fix_outcome(Ran::Cancelled, false),
            Err(Notice::NotChanged)
        ));
        assert!(matches!(
            fix_outcome(Ran::NotStarted("no file".into()), false),
            Err(Notice::Text(text)) if text == "no file"
        ));
        assert!(matches!(fix_outcome(Ran::Done, false), Ok(None)));
        assert!(matches!(
            fix_outcome(Ran::Done, true),
            Ok(Some(Notice::FixRestart))
        ));
        assert!(matches!(
            fix_outcome(Ran::Cancelled, true),
            Err(Notice::NotChanged)
        ));
        // A script that wrote nothing needs no restart, also for a command that would ask for one.
        assert!(matches!(
            fix_outcome(Ran::NothingWritten, true),
            Ok(Some(Notice::FixNotNeeded))
        ));
        // A script that could not read its value wrote nothing: the check runs and says the value.
        assert!(matches!(
            fix_outcome(Ran::CouldNotRead, true),
            Ok(Some(Notice::FixCouldNotRead))
        ));
        assert!(matches!(
            fix_outcome(Ran::Failed(3), false),
            Ok(Some(Notice::FixFailed(3)))
        ));
        assert!(matches!(
            fix_outcome(Ran::Unknown, false),
            Ok(Some(Notice::FixUnknown))
        ));
    }

    #[test]
    fn a_run_that_wrote_opens_the_page_and_says_what_is_left_and_any_other_end_does_not() {
        use crate::{fix_outcome, with_page_opened};
        use runner::fix_run::Ran;
        // The page opens only after a run that wrote: the check below is then the only other step.
        assert_eq!(
            with_page_opened(None, Some(Ok(()))),
            Some(Notice::ContinueInBitLocker)
        );
        assert_eq!(with_page_opened(None, None), None);
        assert_eq!(
            with_page_opened(Some(Notice::FixNotNeeded), None),
            Some(Notice::FixNotNeeded)
        );
        // A page that did not open says why, and the note of the run stays.
        assert_eq!(
            with_page_opened(None, Some(Err("no page".into()))),
            Some(Notice::Both(
                Box::new(Notice::ContinueInBitLocker),
                Box::new(Notice::Text("no page".into()))
            ))
        );
        assert_eq!(
            with_page_opened(Some(Notice::FixRestart), Some(Ok(()))),
            Some(Notice::Both(
                Box::new(Notice::FixRestart),
                Box::new(Notice::ContinueInBitLocker)
            ))
        );
        // The ends that wrote nothing or failed give no page: the notices are their own.
        for ran in [
            Ran::NothingWritten,
            Ran::CouldNotRead,
            Ran::Failed(3),
            Ran::Unknown,
        ] {
            assert!(
                !matches!(
                    fix_outcome(ran, false),
                    Ok(Some(Notice::ContinueInBitLocker))
                ),
                "only the caller adds the page"
            );
        }
        assert!(Notice::ContinueInBitLocker.is_note());
        assert!(
            EN.issue
                .continue_in_bitlocker
                .contains("If you have not set it yet")
        );
        assert_ne!(
            Notice::ContinueInBitLocker.text(&EN),
            Notice::ContinueInBitLocker.text(&CS)
        );
    }

    #[test]
    fn the_restart_note_and_the_not_needed_note_are_warnings_also_beside_another_notice() {
        assert!(Notice::FixRestart.is_note());
        assert!(Notice::FixNotNeeded.is_note());
        let beside = Notice::Both(
            Box::new(Notice::FixRestart),
            Box::new(Notice::Text("The gateway did not answer.".into())),
        );
        assert!(beside.is_note());
        // A failure first is a failure, also with a note behind it.
        let failed = Notice::Both(Box::new(Notice::FixFailed(3)), Box::new(Notice::FixRestart));
        assert!(!failed.is_note());
        assert!(!Notice::FixUnknown.is_note());
        // The words say that the limit applies after a restart, not that it may.
        assert!(EN.issue.run_restart.contains("applies after a restart"));
        assert!(CS.issue.run_restart.contains("platí až po restartu"));
        assert_ne!(Notice::FixNotNeeded.text(&EN), Notice::FixRestart.text(&EN));
    }

    #[test]
    fn the_note_of_a_command_stays_beside_the_check_and_beside_its_failure() {
        use crate::after_fix;
        let checked = Outcome::Check(
            runner::samples::why_pslog_check(),
            runner::samples::report_why_pslog(),
        );
        assert!(matches!(
            after_fix(Ok(checked), None),
            Ok(Outcome::Check(..))
        ));
        let checked = Outcome::Check(
            runner::samples::why_pslog_check(),
            runner::samples::report_why_pslog(),
        );
        assert!(matches!(
            after_fix(Ok(checked), Some(Notice::FixFailed(5))),
            Ok(Outcome::Noted(inner, Notice::FixFailed(5))) if matches!(*inner, Outcome::Check(..))
        ));
        assert!(matches!(
            after_fix(Err("no answer".into()), Some(Notice::FixFailed(5))),
            Ok(Outcome::FixRecheckFailed(Some(Notice::FixFailed(5)), error)) if error == "no answer"
        ));
        assert!(matches!(
            after_fix(Err("no answer".into()), None),
            Ok(Outcome::FixRecheckFailed(None, error)) if error == "no answer"
        ));
        assert_eq!(
            Notice::FixFailed(5).text(&EN),
            "The command ended with exit code 5."
        );
        assert_eq!(
            Notice::FixFailed(5).text(&runner::words::CS),
            "Příkaz skončil s kódem 5."
        );
    }

    #[cfg(feature = "snapshot")]
    #[gpui::test]
    fn the_check_after_a_failed_command_shows_the_state_and_the_note(
        cx: &mut gpui::TestAppContext,
    ) {
        use crate::after_fix;
        cx.update(runner::desktop::init);
        let (view, cx) = cx.add_window_view(|window, cx| {
            let mut app = AppView::new(
                Screen::Install,
                Engine::start(&runner::words::EN).expect("the background runtime"),
                Runner::default(),
                crate::test_tool(),
                crate::test_tool(),
                window,
                cx,
            );
            app.lang = Lang::En;
            app
        });
        view.update_in(cx, |view, _, cx| {
            let checked = Outcome::Check(
                runner::samples::why_pslog_check(),
                runner::samples::report_why_pslog(),
            );
            view.finish(after_fix(Ok(checked), Some(Notice::FixFailed(5))), cx)
        });
        let (text, shown, kept) = view.read_with(cx, |view, _| {
            (
                view.error_text().expect("a note"),
                matches!(view.screen, Screen::Status(_)),
                view.last_check.is_some(),
            )
        });
        assert!(text.contains("exit code 5"), "{text}");
        assert!(shown && kept);
    }

    #[test]
    fn only_a_system_job_of_this_install_asks_for_administrator_rights() {
        use super::{UninstallPlan, elevated_removal_needed};
        let mut plan = UninstallPlan::default();
        assert!(!elevated_removal_needed(&plan));
        plan.system_job = Some(
            "A SYSTEM job (org.open-pact.report.0123456789abcdef) runs for this device. It stays."
                .into(),
        );
        assert!(elevated_removal_needed(&plan));
    }

    #[test]
    fn a_refused_run_keeps_the_administrator_failure_and_its_command() {
        use super::{refused_removal_text, system_job_failure};
        let error = "uac-cancelled-task. Run this exact command from an elevated PowerShell prompt: & 'C:\\Program Files\\open-pact-client\\open-pact-client.exe' --home 'C:\\Users\\Fictional\\.config\\open-pact' schedule off";
        let failure = system_job_failure(Err(error.into()));
        let text = refused_removal_text("The run was refused.".into(), failure);
        assert!(text.starts_with("The run was refused."), "{text}");
        assert!(text.contains("uac-cancelled-task"), "{text}");
        assert!(text.contains("schedule off"), "{text}");
        assert_eq!(
            refused_removal_text("The run was refused.".into(), None),
            "The run was refused."
        );
    }

    #[test]
    fn a_cancelled_administrator_removal_is_one_failed_step_with_the_command() {
        use super::{UninstallStep, system_job_failure};
        let command = "& 'C:\\Program Files\\open-pact-client\\open-pact-client.exe' --home 'C:\\Users\\Fictional\\.config\\open-pact' schedule off";
        let error = format!(
            "uac-cancelled-task. Run this exact command from an elevated PowerShell prompt: {command}"
        );
        let failure = system_job_failure(Err(error.clone())).expect("one failed step");
        assert_eq!(failure.error, error);
        assert!(failure.error.contains(command));
        assert!(matches!(failure.left, UninstallStep::StopJob { .. }));
        assert!(system_job_failure(Ok(())).is_none());
    }

    /// The running app decides the install: its own program folder, not the client copy that the
    /// app keeps in LOCALAPPDATA, which a ZIP install has too.
    #[test]
    fn the_running_app_decides_the_install_not_the_helper_copy() {
        use crate::update::{WindowsInstall, windows_install};
        let msi = [r"C:\Program Files\open-pact-client".to_owned()];
        assert_eq!(
            windows_install(r"C:\Program Files\open-pact-client\open-pact.exe", &msi),
            WindowsInstall::Msi
        );
        assert_eq!(
            windows_install(
                r"C:\Users\Fictional\AppData\Local\open-pact\open-pact-client.exe",
                &msi
            ),
            WindowsInstall::Zip
        );
    }

    #[test]
    fn an_msi_install_removes_its_program_in_one_elevated_script() {
        use super::{UninstallPlan, UninstallRoute, uninstall_route};
        use crate::update::WindowsInstall;
        let mut plan = UninstallPlan::default();
        assert_eq!(
            uninstall_route(WindowsInstall::Msi, &plan),
            UninstallRoute::MsiScript
        );
        assert_eq!(
            uninstall_route(WindowsInstall::Zip, &plan),
            UninstallRoute::PerUser
        );
        plan.system_job = Some(
            "A SYSTEM job (org.open-pact.report.0123456789abcdef) runs for this device. It stays."
                .into(),
        );
        assert_eq!(
            uninstall_route(WindowsInstall::Msi, &plan),
            UninstallRoute::MsiScript
        );
        assert_eq!(
            uninstall_route(WindowsInstall::Zip, &plan),
            UninstallRoute::SystemJob
        );
        assert_eq!(
            uninstall_route(WindowsInstall::Scoop, &plan),
            UninstallRoute::SystemJob
        );
    }

    #[test]
    fn an_msi_removal_that_did_not_start_keeps_the_program_and_lists_it() {
        use super::{Removed, program_not_removed};
        let removed = program_not_removed(
            Removed::default(),
            "uac-cancelled-task. Run these exact commands from an elevated PowerShell prompt: msiexec.exe /x '{E1B7C572-13D3-4628-AFF3-453C870603F6}' /passive /norestart".into(),
            "Remove the program (MSI)",
        );
        assert!(removed.failed);
        assert_eq!(removed.left, vec!["Remove the program (MSI)".to_owned()]);
        assert_eq!(removed.notes.len(), 1);
    }
}
