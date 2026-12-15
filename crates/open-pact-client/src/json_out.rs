//! JSON output for the desktop apps. A command that runs under [`scope`] prints JSON on stdout and
//! nothing else: the text it would have printed goes to a small note buffer, so a failure can still
//! name its last message. Warnings on stderr stay as they are.

use std::collections::BTreeMap;
use std::future::Future;
use std::io::Write;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use open_pact_core::ControlValue;
use serde::Serialize;
use serde_json::{Value, json};

/// The wizard step titles, for steps that never start.
const TITLES: [&str; 6] = [
    "Check the invitation",
    "Review and sign the manifest",
    "Enrol this device",
    "Wait for IT approval",
    "Set up this device",
    "First check and claim",
];

/// What the owner would have typed in step 5 of the wizard.
#[derive(Clone, Debug, Default)]
pub(crate) struct Answers {
    pub(crate) auto_send: bool,
    /// The manifest the owner read. A join refuses to sign another one.
    pub(crate) manifest: Option<open_pact_core::ManifestHash>,
    /// What the caller approved of the steps after the enrolment. Without it, a resumed join that
    /// holds no saved approval stops with `ApprovalNeeded`.
    pub(crate) approved: Approval,
    /// The manifest hash that the caller confirms the first send for (step 6), after a
    /// `join` that stopped with `ApprovalNeeded` for it. The send goes on only while this is the
    /// manifest the device has signed now.
    pub(crate) first_send: Option<open_pact_core::ManifestHash>,
    /// The device key store of the plan that the caller showed and the owner approved. The join
    /// makes a new key there and asks the TPM nothing.
    pub(crate) key_store: Option<crate::KeyStore>,
    /// The caller showed a plan without a new key, because the home held one.
    pub(crate) key_reuse: bool,
}

/// How a caller of a resumed join approved the steps that come after the enrolment.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum Approval {
    /// Not at all: a join without a saved approval asks first.
    #[default]
    No,
    /// By its own flags: `--auto-send` is the owner's explicit answer for sending.
    Flags,
    /// By the list that an app showed: step 5 does it only when it is still the list that the
    /// device would do now, else it asks again with `PlanChanged`.
    Shown(crate::ApprovedSetup),
}

/// Where a wizard step stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum StepState {
    Started,
    Done,
    Waiting,
    Skipped,
}

/// One step event of `join --json`, and what an app's step callback receives. `step` is 1 to 6,
/// or 0 for an event outside the wizard, such as the wait for the scheduled job.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct JoinStep {
    pub step: u8,
    pub title: String,
    pub state: StepState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<Value>,
}

/// The title of the event that says a command waits for the scheduled job.
pub const WAITING_FOR_JOB: &str = "Waiting for the scheduled job";

#[derive(Serialize)]
struct ErrorDocument<'a> {
    error: &'a str,
    /// A fixed word for a failure that an app acts on, such as [`NEEDS_ELEVATION_CODE`].
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<&'a str>,
}

/// One control of a sent claim: what the device reported and whether the manifest requires and
/// accepts it. `ok` is null for a control the manifest does not require on this system.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ControlReport {
    pub id: String,
    pub value: ControlValue,
    pub ok: Option<bool>,
    /// What the check found behind a value that fails. Only the device holds it: the claim does not.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub causes: Vec<crate::checks::Cause>,
}

/// The facts of a claim the gateway answered.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ClaimReport {
    pub sent_at: String,
    pub accepted: bool,
    pub warnings: Vec<String>,
    pub reasons: Vec<String>,
    pub controls: Vec<ControlReport>,
}

impl ClaimReport {
    pub(crate) fn new(
        sent_at: String,
        accepted: bool,
        warnings: Vec<String>,
        reasons: Vec<String>,
        results: &BTreeMap<String, ControlValue>,
        causes: &BTreeMap<String, Vec<crate::checks::Cause>>,
        compliance: &BTreeMap<String, bool>,
    ) -> Self {
        ClaimReport {
            sent_at,
            accepted,
            warnings,
            reasons,
            controls: results
                .iter()
                .map(|(id, value)| ControlReport {
                    id: id.clone(),
                    value: value.clone(),
                    ok: compliance.get(id).copied(),
                    causes: causes.get(id).cloned().unwrap_or_default(),
                })
                .collect(),
        }
    }
}

#[derive(Default)]
struct State {
    open: Option<(u8, String)>,
    /// The open step waits for someone else, so the run ending does not finish it.
    waiting: bool,
    claim: Option<ClaimReport>,
    notes: Vec<String>,
    /// Lines that an app gives to the details for IT, not to the owner.
    for_it: Vec<String>,
    partial: String,
    /// A warning that the command printed and that a caller shows apart from the notes.
    warning: Option<String>,
    /// The first line that could not be written. The command fails when its output was lost.
    write_error: Option<String>,
}

type StepObserver = Box<dyn FnMut(JoinStep) + Send>;

/// Where one command's output goes: JSON lines to a writer (the CLI), step events to a callback
/// (an app), or both. With no writer the command is silent: it also keeps its warnings off stderr.
pub(crate) struct Json {
    out: Option<Mutex<Box<dyn Write + Send>>>,
    observer: Option<Mutex<StepObserver>>,
    state: Mutex<State>,
    pub(crate) answers: Answers,
}

tokio::task_local! {
    static JSON: Arc<Json>;
}

const MAX_NOTES: usize = 20;

impl Json {
    pub(crate) fn new(out: impl Write + Send + 'static, answers: Answers) -> Arc<Json> {
        Arc::new(Json {
            out: Some(Mutex::new(Box::new(out))),
            observer: None,
            state: Mutex::new(State::default()),
            answers,
        })
    }

    /// A silent command whose step events go to `observer`.
    pub(crate) fn observed(
        answers: Answers,
        observer: impl FnMut(JoinStep) + Send + 'static,
    ) -> Arc<Json> {
        Arc::new(Json {
            out: None,
            observer: Some(Mutex::new(Box::new(observer))),
            state: Mutex::new(State::default()),
            answers,
        })
    }

    fn line(&self, value: &impl Serialize, pretty: bool) {
        if self.out.is_none() {
            return;
        }
        if let Err(error) = self.write_line(value, pretty) {
            self.state.lock().unwrap().write_error.get_or_insert(error);
        }
    }

    fn write_line(&self, value: &impl Serialize, pretty: bool) -> Result<(), String> {
        let Some(out) = &self.out else {
            return Ok(());
        };
        let text = if pretty {
            serde_json::to_string_pretty(value)
        } else {
            serde_json::to_string(value)
        }
        .map_err(|error| format!("could not serialize the output: {error}"))?;
        let mut out = out.lock().unwrap();
        writeln!(out, "{text}")
            .and_then(|()| out.flush())
            .map_err(|error| format!("could not write the output: {error}"))
    }

    fn step_event(&self, step: u8, title: &str, state: StepState, detail: Option<Value>) {
        let event = JoinStep {
            step,
            title: title.to_owned(),
            state,
            detail,
        };
        self.line(&event, false);
        if let Some(observer) = &self.observer {
            (observer.lock().unwrap())(event);
        }
    }

    fn close_open(&self, detail: Option<Value>) {
        let open = {
            let mut state = self.state.lock().unwrap();
            state.waiting = false;
            state.open.take()
        };
        if let Some((step, title)) = open {
            self.step_event(step, &title, StepState::Done, detail);
        }
    }
}

fn with<R>(f: impl FnOnce(&Json) -> R) -> Option<R> {
    JSON.try_with(|json| f(json)).ok()
}

/// Runs `future` with JSON output on.
pub(crate) async fn scope<F: Future>(json: Arc<Json>, future: F) -> F::Output {
    // On the heap, for the reason given at `host::with_host`.
    JSON.scope(json, Box::pin(future)).await
}

/// A command runs under [`scope`]: its text output is not printed.
pub(crate) fn active() -> bool {
    with(|_| ()).is_some()
}

/// The answers a `join --json` run was given, when it runs.
pub(crate) fn answers() -> Option<Answers> {
    with(|json| json.answers.clone())
}

/// Whether the caller is an app that shows the cause of a failure and keeps the scripts for IT
/// apart: a session that hears the steps. The command line keeps the whole text.
pub(crate) fn keeps_scripts_aside() -> bool {
    with(|json| json.observer.is_some()).unwrap_or(false)
}

/// What a `println!` would have printed.
pub(crate) fn note_line(text: String) {
    with(|json| {
        let mut state = json.state.lock().unwrap();
        let line = std::mem::take(&mut state.partial) + &text;
        state.notes.push(line);
        if state.notes.len() > MAX_NOTES {
            state.notes.remove(0);
        }
    });
}

/// A warning that a session caller gets back next to the command's success.
pub(crate) fn set_warning(text: String) {
    with(|json| json.state.lock().unwrap().warning = Some(text));
}

/// The warning that the command set, if any.
pub(crate) fn take_warning() -> Option<String> {
    with(|json| json.state.lock().unwrap().warning.take()).flatten()
}

/// What a `print!` would have printed.
pub(crate) fn note_partial(text: String) {
    with(|json| json.state.lock().unwrap().partial.push_str(&text));
}

/// The last message the command would have printed, for a failure that has no error of its own.
pub(crate) fn last_note() -> Option<String> {
    with(|json| {
        let state = json.state.lock().unwrap();
        state
            .notes
            .iter()
            .rev()
            .flat_map(|note| note.lines().rev())
            .map(str::trim)
            .find(|line| !line.is_empty())
            .map(str::to_owned)
    })
    .flatten()
}

/// Keeps a line that only IT reads: an app gives it to the details for IT.
pub(crate) fn keep_for_it(text: String) {
    with(|json| json.state.lock().unwrap().for_it.push(text));
}

/// The lines that were kept for IT, oldest first.
pub(crate) fn take_for_it() -> Vec<String> {
    with(|json| std::mem::take(&mut json.state.lock().unwrap().for_it)).unwrap_or_default()
}

/// Why a line of output was lost, if one was. A command that lost its output did not deliver its
/// result, so it must not exit with success.
pub(crate) fn write_failure() -> Option<String> {
    with(|json| json.state.lock().unwrap().write_error.clone()).flatten()
}

/// The exit code of a command that ran under [`scope`]: failure when its output was lost.
pub(crate) fn settle(code: ExitCode) -> ExitCode {
    match write_failure() {
        Some(error) => {
            let _ = writeln!(std::io::stderr(), "error: {error}");
            ExitCode::FAILURE
        }
        None => code,
    }
}

/// Prints one JSON document.
pub(crate) fn document(value: &impl Serialize) {
    with(|json| json.line(value, true));
}

/// Prints `{"error": ...}`.
pub(crate) fn error(text: &str) {
    with(|json| {
        json.line(
            &ErrorDocument {
                error: text,
                code: None,
            },
            false,
        )
    });
}

/// Step `step` starts. The step that is still open ends first.
pub(crate) fn step_started(step: u8, title: &str) {
    with(|json| {
        json.close_open(None);
        json.state.lock().unwrap().open = Some((step, title.to_owned()));
        json.step_event(step, title, StepState::Started, None);
    });
}

/// The open step waits for someone else; `detail` says for what.
pub(crate) fn step_waiting(detail: Value) {
    with(|json| {
        let open = {
            let mut state = json.state.lock().unwrap();
            state.waiting = state.open.is_some();
            state.open.clone()
        };
        if let Some((step, title)) = open {
            json.step_event(step, &title, StepState::Waiting, Some(detail));
        }
    });
}

/// Step `step` ends, if it is the open one.
pub(crate) fn step_done(step: u8, detail: Option<Value>) {
    with(|json| {
        let is_open = json
            .state
            .lock()
            .unwrap()
            .open
            .as_ref()
            .is_some_and(|(open, _)| *open == step);
        if is_open {
            json.close_open(detail);
        }
    });
}

/// These steps do not run, for example because the device is enrolled already.
pub(crate) fn steps_skipped(steps: &[u8]) {
    for &step in steps {
        step_skipped(step, None);
    }
}

/// Step `step` does not run, and `detail` says what it would have told.
pub(crate) fn step_skipped(step: u8, detail: Option<Value>) {
    with(|json| {
        json.step_event(
            step,
            TITLES[usize::from(step) - 1],
            StepState::Skipped,
            detail,
        );
    });
}

pub(crate) fn set_claim(report: ClaimReport) {
    with(|json| json.state.lock().unwrap().claim = Some(report));
}

pub(crate) fn claim() -> Option<ClaimReport> {
    with(|json| json.state.lock().unwrap().claim.clone()).flatten()
}

/// Ends the open step, unless it waits for someone else, and prints the last line of a
/// `join --json`.
pub(crate) fn finish(result: &crate::JoinResult) {
    with(|json| {
        if json.state.lock().unwrap().waiting {
            json.state.lock().unwrap().open = None;
        } else {
            json.close_open(None);
        }
        json.line(result, false);
    });
}

/// The error of a command that failed: the line, and a failure exit code.
pub(crate) fn failed(error_text: &str) -> ExitCode {
    error(error_text);
    ExitCode::FAILURE
}

/// The error of a command that failed with `error`: the line, and a failure exit code. A refusal
/// that an app acts on carries its fixed `code` next to the text.
pub(crate) fn failed_error(error: &anyhow::Error) -> ExitCode {
    let text = format!("{error:#}");
    let code = error
        .is::<crate::NeedsElevation>()
        .then_some(crate::NEEDS_ELEVATION_CODE)
        .or_else(|| {
            error
                .is::<crate::ApprovalNeeded>()
                .then_some(crate::APPROVAL_NEEDED_CODE)
        })
        .or_else(|| {
            error
                .is::<crate::PlanChanged>()
                .then_some(crate::PLAN_CHANGED_CODE)
        })
        .or_else(|| {
            error
                .is::<crate::SetupFailed>()
                .then_some(crate::SETUP_FAILED_CODE)
        })
        .or_else(|| {
            error
                .is::<crate::ManifestChanged>()
                .then_some(crate::MANIFEST_CHANGED_CODE)
        });
    with(|json| json.line(&ErrorDocument { error: &text, code }, false));
    ExitCode::FAILURE
}

/// A claim the gateway did not receive: the `detail` of step 6.
pub(crate) fn not_sent_detail(reason: &str) -> Value {
    json!({ "sent": false, "reason": reason })
}

/// The command waits for another one, usually the scheduled job. An app that asked for step events
/// gets one and `true`: the command stays silent. Otherwise the caller prints its own line.
pub(crate) fn waiting_for_job() -> bool {
    with(|json| {
        let Some(observer) = &json.observer else {
            return false;
        };
        (observer.lock().unwrap())(JoinStep {
            step: 0,
            title: WAITING_FOR_JOB.to_owned(),
            state: StepState::Waiting,
            detail: None,
        });
        true
    })
    .unwrap_or(false)
}

/// The wait for the scheduled job is over and the command holds the lock. An app that got the
/// wait's event gets the matching end event.
pub(crate) fn job_done() {
    with(|json| {
        let Some(observer) = &json.observer else {
            return;
        };
        (observer.lock().unwrap())(JoinStep {
            step: 0,
            title: WAITING_FOR_JOB.to_owned(),
            state: StepState::Done,
            detail: None,
        });
    });
}

/// Whether warnings may go to stderr: not for a command that runs silent for an app.
pub(crate) fn stderr_allowed() -> bool {
    with(|json| json.out.is_some()).unwrap_or(true)
}

#[cfg(test)]
pub(crate) mod testing {
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    /// A writer whose bytes a test reads back.
    #[derive(Clone, Default)]
    pub(crate) struct Capture(pub(crate) Arc<Mutex<Vec<u8>>>);

    impl Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Capture {
        pub(crate) fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }

        /// Every line as a JSON value.
        pub(crate) fn lines(&self) -> Vec<serde_json::Value> {
            self.text()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        }
    }
}

#[cfg(test)]
mod cause_tests {
    use super::*;
    use crate::checks::Cause;

    #[test]
    fn a_control_report_prints_its_causes_only_when_it_has_some() {
        let results = BTreeMap::from([
            ("screen_lock".to_owned(), ControlValue::from("none")),
            ("firewall".to_owned(), ControlValue::from("on")),
        ]);
        let causes = BTreeMap::from([("screen_lock".to_owned(), vec![Cause::SaverNone])]);
        let report = ClaimReport::new(
            "2026-12-15T10:00:00Z".into(),
            false,
            Vec::new(),
            Vec::new(),
            &results,
            &causes,
            &BTreeMap::new(),
        );
        let json = serde_json::to_value(&report).unwrap();
        let controls = json["controls"].as_array().unwrap();
        let lock = controls.iter().find(|c| c["id"] == "screen_lock").unwrap();
        assert_eq!(lock["causes"], serde_json::json!([{"kind": "saver_none"}]));
        let firewall = controls.iter().find(|c| c["id"] == "firewall").unwrap();
        assert!(firewall.get("causes").is_none(), "{firewall}");
    }
}
