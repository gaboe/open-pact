//! The engine of the client app. It owns one tokio runtime, runs each call of the client library on
//! it, and keeps the log of what the app asked the library to do. A call never runs on the GPUI
//! thread, so a claim lock that a call holds never blocks the window.

use crate::client::JobProgram;
use crate::lang::{self, Lang, MenuBar};
use crate::ownership::{self, Consent, JobScope, OtherCopy};
use crate::update;
use crate::words::{OpenStep, Words};
use crate::{Runner, args, client, find_on_path, tool_path};
use open_pact_client::Session;
use open_pact_client::status::Report;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::oneshot;

/// The CLI builds its runtime on a thread with 8 MiB, because the debug futures of the client
/// overflow the 1 MiB main stack of Windows. Every thread of the app's runtime gets the same.
pub const STACK_BYTES: usize = 8 * 1024 * 1024;

/// The progress loop of operation `mine` may write while that operation is the current one and
/// still runs. An older loop that finds a newer operation stops without writing.
pub fn owns_progress(current: u64, mine: u64, busy: bool) -> bool {
    busy && current == mine
}

/// How long a process that the app starts at launch may run before the app stops it.
const STARTUP_TIMEOUT: Duration = Duration::from_secs(30);

/// Tells the window which step of the start runs now.
pub type Progress = Arc<dyn Fn(OpenStep) + Send + Sync>;

/// A progress sink for a caller that shows no steps.
pub fn silent() -> Progress {
    Arc::new(|_| {})
}

/// The result of an operation that went well, worded in every language of the app. A text that
/// the words of one language make (a count with its Czech plural) cannot be made from the English
/// one, so each language has its text, and the Terminal strip picks the one of the shown language
/// when it draws. A language switch then changes a result that is already in the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Said(Vec<(Lang, String)>);

impl Said {
    /// The text that each language's words make.
    pub fn of(say: impl Fn(&Words) -> String) -> Self {
        Self(
            Lang::ALL
                .into_iter()
                .map(|lang| (lang, say(lang.words())))
                .collect(),
        )
    }

    /// The text in the words of `w`.
    pub fn text(&self, w: &Words) -> &str {
        self.0
            .iter()
            .find_map(|(lang, text)| (*lang == w.lang).then_some(text.as_str()))
            .unwrap_or_default()
    }
}

/// A text that reads the same in every language: a path, a version, a command's output.
impl From<String> for Said {
    fn from(text: String) -> Self {
        Self(
            Lang::ALL
                .into_iter()
                .map(|lang| (lang, text.clone()))
                .collect(),
        )
    }
}

impl From<&str> for Said {
    fn from(text: &str) -> Self {
        text.to_owned().into()
    }
}

/// One call of the library, as the Terminal strip shows it. `result` is `None` while it runs. An
/// error is the English text of the call: the words of the shown language say it when it is drawn.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationEntry {
    pub operation: String,
    pub at: String,
    pub result: Option<Result<Said, String>>,
}

/// What the app asked the library to do, in order: the operation, its time and its result.
#[derive(Clone, Debug, Default)]
pub struct OperationLog(Arc<Mutex<Vec<OperationEntry>>>);

impl OperationLog {
    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<OperationEntry>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn entries(&self) -> Vec<OperationEntry> {
        self.lock().clone()
    }

    /// Starts an entry and gives its place, for `finish`.
    #[allow(
        clippy::expect_used,
        reason = "the format is a constant and a time of day always has every part of it"
    )]
    pub fn begin(&self, operation: &str) -> usize {
        let mut entries = self.lock();
        entries.push(OperationEntry {
            operation: operation.to_owned(),
            at: crate::zone::to_local(time::OffsetDateTime::now_utc())
                .format(time::macros::format_description!(
                    "[hour]:[minute]:[second]"
                ))
                .expect("a time of day has this form"),
            result: None,
        });
        entries.len() - 1
    }

    pub fn finish(&self, place: usize, result: Result<impl Into<Said>, String>) {
        if let Some(entry) = self.lock().get_mut(place) {
            entry.result = Some(result.map(Into::into));
        }
    }

    /// An operation that is over already.
    pub fn record(&self, operation: &str, result: Result<impl Into<Said>, String>) {
        let place = self.begin(operation);
        self.finish(place, result);
    }
}

/// The result of a call that runs on the runtime. The GPUI executor awaits it. A call that the
/// runtime dropped, such as one in flight when the app quits, is an error.
#[derive(Debug)]
pub struct Reply<T>(oneshot::Receiver<Result<T, String>>, &'static str);

impl<T> Future for Reply<T> {
    type Output = Result<T, String>;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        std::pin::Pin::new(&mut self.0).poll(cx).map(|received| {
            let stopped = self.1;
            received.unwrap_or_else(|_| Err(stopped.into()))
        })
    }
}

/// The runtime, which stops without waiting. A runtime that is dropped waits for every blocking
/// call, such as a process, and the last engine is dropped on the GPUI thread when the window
/// closes. This one hands its threads off instead, and the process exit ends what still runs.
struct Background(Option<tokio::runtime::Runtime>);

impl std::ops::Deref for Background {
    type Target = tokio::runtime::Runtime;

    #[allow(
        clippy::expect_used,
        reason = "only `drop` empties the option, and nothing reads the runtime after it"
    )]
    fn deref(&self) -> &Self::Target {
        self.0
            .as_ref()
            .expect("the runtime lives until it is dropped")
    }
}

impl Drop for Background {
    fn drop(&mut self) {
        if let Some(runtime) = self.0.take() {
            runtime.shutdown_background();
        }
    }
}

#[derive(Clone)]
pub struct Engine {
    runtime: Arc<Background>,
    pub log: OperationLog,
    /// The words of the texts that a call writes into its result and its errors.
    words: &'static Words,
}

/// The runtime and the words hold nothing worth printing, so the log is all that shows.
impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine")
            .field("log", &self.log)
            .finish_non_exhaustive()
    }
}

impl Engine {
    pub fn start(words: &'static Words) -> Result<Self, String> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_stack_size(STACK_BYTES)
            .enable_all()
            .build()
            .map_err(|error| (words.chrome.runtime_failed)(&error.to_string()))?;
        Ok(Self {
            runtime: Arc::new(Background(Some(runtime))),
            log: OperationLog::default(),
            words,
        })
    }

    /// The same engine and log, with the words of the language that the window shows now.
    pub fn with_words(&self, words: &'static Words) -> Self {
        Self {
            words,
            ..self.clone()
        }
    }

    /// Runs `work` on the runtime and gives its result back through a oneshot channel that the GPUI
    /// executor can await. The log shows `operation` while it runs and `summary` of its value
    /// when it ends.
    pub fn call<T, F>(
        &self,
        operation: &str,
        summary: impl Fn(&T, &Words) -> String + Send + 'static,
        work: F,
    ) -> Reply<T>
    where
        T: Send + 'static,
        F: Future<Output = Result<T, String>> + Send + 'static,
    {
        self.call_marking(operation, summary, |_| None, work)
    }

    /// Like `call`, and `failure` can say that a value the call gave back is a failure of the
    /// operation too: the log then shows that error, not the summary.
    pub fn call_marking<T, F>(
        &self,
        operation: &str,
        summary: impl Fn(&T, &Words) -> String + Send + 'static,
        failure: impl Fn(&T) -> Option<String> + Send + 'static,
        work: F,
    ) -> Reply<T>
    where
        T: Send + 'static,
        F: Future<Output = Result<T, String>> + Send + 'static,
    {
        let log = self.log.clone();
        let words = self.words;
        let place = log.begin(operation);
        let (sender, receiver) = oneshot::channel();
        self.runtime.spawn(async move {
            let result = work.await;
            log.finish(
                place,
                match &result {
                    Ok(value) => match failure(value) {
                        Some(error) => Err(error),
                        None => Ok(Said::of(|w| summary(value, w))),
                    },
                    Err(error) => Err(error.clone()),
                },
            );
            // The caller stopped waiting for the reply.
            sender.send(result).ok();
        });
        Reply(receiver, words.chrome.background_stopped)
    }
}

/// The session of this device. The library resolves the default home the way the command line
/// tool does, so the app and the OS job read and write the same files. `installed` is the
/// executable of the OS job.
pub fn session(installed: &Path) -> Result<Session, String> {
    Session::open(None, installed.to_path_buf()).map_err(|error| format!("{error:#}"))
}

/// Runs a blocking call, such as a process, on a thread that is not a runtime worker.
pub async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|error| error.to_string())?
}

/// What the app found when it opened: the device status, the other copies of the command line
/// tool, and a warning when something it tried did not work.
#[derive(Debug)]
pub struct Opened {
    pub status: Report,
    pub others: Vec<OtherCopy>,
    /// The executable that the user job records and still runs after the open: never removed.
    pub active: Option<PathBuf>,
    pub warning: Option<String>,
    /// The client uninstall has a step to do on this computer.
    pub removable: bool,
    /// Why the menu bar item could not be turned on at this open. The switch on the status card
    /// shows it.
    pub tray_error: Option<String>,
}

impl Opened {
    /// The join continues when this device still has steps open, whether the app found the device
    /// on start or installed its command line tool first. The owner approved those steps when they
    /// signed, so the resume carries no choice.
    pub fn resume_join(&self) -> Option<()> {
        crate::status_text::resume_join(&self.status)
    }
}

/// Whether the installed copy exists and matches the bundled one.
#[derive(Debug, PartialEq, Eq)]
pub enum Installed {
    /// There is no installed copy: the app asks before it installs one.
    Missing,
    Current,
    /// The installed copy was another version, and the app replaced it with the bundled one.
    Replaced,
}

/// The app owns the command line tool that the OS job runs, so the installed copy is always the
/// bundled one. A copy of another version is replaced; a missing one waits for the user's click.
pub fn refresh_installed(
    runner: &Runner,
    log: &OperationLog,
    bundled: &Path,
    installed: &Path,
) -> Result<Installed, String> {
    refresh_installed_with(
        runner,
        log,
        bundled,
        installed,
        JobProgram::of_this_system(),
    )
}

/// `refresh_installed`, with `job_program` saying whether the job program belongs to the install
/// (Windows). Both files must match the bundle: a start after an install that stopped between them
/// puts the missing or old one in place.
fn refresh_installed_with(
    runner: &Runner,
    log: &OperationLog,
    bundled: &Path,
    installed: &Path,
    job_program: JobProgram,
) -> Result<Installed, String> {
    // A version check that hangs must not keep the app from ever showing its first screen.
    let runner = &runner.with_timeout(STARTUP_TIMEOUT);
    if !installed.is_file() {
        // The install screen names the version of the bundled copy, from this run. A package app
        // has the bundled copy as its installed one, so there is nothing else to ask.
        if bundled != installed {
            // The run is what the screen reads; its answer is not used here.
            client::version(runner, bundled).ok();
        }
        return Ok(Installed::Missing);
    }
    let wanted = client::version(runner, bundled)?;
    if client::version(runner, installed).is_ok_and(|found| found == wanted)
        && client::job_current(runner, bundled, installed, job_program)
    {
        return Ok(Installed::Current);
    }
    let place = log.begin("Replace the installed command line tool");
    let result = client::install_with(runner, bundled, installed, job_program);
    log.finish(
        place,
        result.clone().map(|()| {
            let path = installed.display().to_string();
            Said::of(|w| (w.engine.tool_replaced)(&path, &wanted))
        }),
    );
    result.map(|()| Installed::Replaced)
}

/// `refresh_installed_with`, then `retarget` once the client pair is in place or verified: the task
/// of the job runs the copy that the app has just put there, so this is where it moves from the
/// console client to the job program (Windows). A copy that is not there leaves the task alone. A
/// failure is logged and never stops the start.
fn refresh_and_retarget(
    runner: &Runner,
    log: &OperationLog,
    bundled: &Path,
    installed: &Path,
    job_program: JobProgram,
    retarget: impl FnOnce() -> Result<open_pact_client::Retarget, String>,
) -> Result<Installed, String> {
    let state = refresh_installed_with(runner, log, bundled, installed, job_program)?;
    if job_program == JobProgram::Included && state != Installed::Missing {
        let place = log.begin("Move the scheduled task to the job program");
        log.finish(
            place,
            retarget().map(|done| Said::of(|w| (w.engine.retarget_done)(done))),
        );
    }
    Ok(state)
}

/// The version that the bundled tool printed in this run. A check that failed, or that printed
/// nothing, leaves it unknown.
pub fn bundled_version(logs: &[crate::CommandLog]) -> Option<String> {
    let entry = logs.iter().find(|entry| entry.args == ["--version"])?;
    let version = entry.stdout.trim();
    // A check that the runner stopped failed, whatever exit code the process had reported.
    (entry.end != crate::End::Killed && entry.exit == Some(0) && !version.is_empty())
        .then(|| version.to_owned())
}

/// Every other command line tool on PATH. Homebrew is asked where it keeps the package, because
/// its links in `bin` point into its Cellar.
pub fn find_other_copies(runner: &Runner, installed: &Path, bundled: &Path) -> Vec<OtherCopy> {
    let mut roots = Vec::new();
    if find_on_path("brew").is_some()
        && let Ok(log) = runner
            .with_timeout(STARTUP_TIMEOUT)
            .run(Path::new("brew"), &args(&["--prefix", "open-pact"]))
    {
        let prefix = PathBuf::from(log.stdout.trim());
        if !prefix.as_os_str().is_empty() {
            roots.push(std::fs::canonicalize(&prefix).unwrap_or(prefix));
        }
    }
    let machine = open_pact_client::machine::machine_executable().ok();
    ownership::other_copies(
        tool_path(),
        client::cli_name(),
        &[installed.to_path_buf(), bundled.to_path_buf()],
        &roots,
        machine.as_deref(),
    )
}

/// The executable that the user job records now, read from its live receipt. `None` when the job
/// is gone or its receipt cannot be read.
pub fn live_active(installed: &Path) -> Option<PathBuf> {
    session(installed).ok()?.job_executable().ok().flatten()
}

/// Runs the removal command of `copy` and gives what it printed. Only the user's click calls it.
/// `read_active` reads the live receipt of the user job at this moment: a job that changed since
/// the window opened changes what is protected.
pub fn remove_copy(
    runner: &Runner,
    copy: &OtherCopy,
    read_active: impl FnOnce() -> Option<PathBuf>,
) -> Result<String, String> {
    if ownership::is_active(copy, read_active().as_deref()) {
        return Err(format!(
            "{} is the copy that the scheduled job runs, so it is not removed.",
            copy.path.display()
        ));
    }
    let removal =
        ownership::removal(copy, crate::update::Platform::current()).ok_or_else(|| {
            "The machine client is managed by an administrator and is not removed here.".to_owned()
        })?;
    let log = runner
        .with_timeout(Duration::from_secs(300))
        .with_env(&removal.call.env)
        .run(Path::new(&removal.call.program), &removal.call.args)?;
    let output = format!("{}\n{}", log.stdout.trim(), log.stderr.trim());
    let output = output.trim();
    Ok(if output.is_empty() {
        "Done.".to_owned()
    } else {
        output.to_owned()
    })
}

/// Installs the release MSI for the whole computer, for an app that runs from a zip or Scoop. It is
/// the call of the MSI update (`update::machine_msi_invocation`): the script of the release tag
/// downloads the MSI, checks it against `SHA256SUMS` and runs `msiexec` through one UAC prompt. The
/// MSI holds the helper program that the computer-wide task runs, in Program Files, protected like
/// any MSI install. The app that runs stays where it is. The result says whether Windows has to
/// restart before the install is in place (`restart_windows`), or that the installer still runs after
/// the wait (`still_running`): that is no failure and no success, and the app keeps the state of a
/// running install until the script says how it ended (see `update::UpdateState::StillRunning`).
pub fn install_for_computer(
    runner: &Runner,
    log: &OperationLog,
) -> Result<update::Finished, String> {
    install_for_computer_as(runner, log, update::running_elevated(), || {
        update::machine_msi_invocation(update::CURRENT)
    })
}

/// The text of the refusal of an app that runs as administrator: it starts no installer and no
/// task, like an update (`desktop::begin_update`). The window shows the same sentence in its own
/// language before the call comes here.
pub const ELEVATED_REFUSAL: &str = "This app runs as administrator, so it does not install anything for the whole computer. Close it and open it again without administrator rights.";

/// `install_for_computer` for an app that runs elevated or not. An elevated app builds and runs no
/// call: the script would start in the account of whoever approved the prompt.
pub fn install_for_computer_as(
    runner: &Runner,
    log: &OperationLog,
    elevated: bool,
    call: impl FnOnce() -> update::Invocation,
) -> Result<update::Finished, String> {
    if elevated {
        return Err(ELEVATED_REFUSAL.to_owned());
    }
    let place = log.begin("Install open-pact for the whole computer (administrator)");
    let call = call();
    let result = update::run(runner, &call);
    log.finish(
        place,
        result.clone().map(|finished| {
            let (restart, running) = (finished.restart_windows, finished.still_running);
            Said::of(move |w| {
                if running {
                    (w.update.still_running)(update::CURRENT)
                } else if restart {
                    w.engine.computer_install_restart.to_owned()
                } else {
                    w.engine.computer_installed.to_owned()
                }
            })
        }),
    );
    result
}

/// Starts the machine client elevated to install the SYSTEM job. The library cannot elevate, so
/// this is the one place where the app runs the command line tool as a process. It runs the machine
/// client of Program Files, which the MSI installed. It replaces the task of the user: the client
/// deletes an old task of the same name before it creates the SYSTEM task, and puts it back when
/// the SYSTEM task cannot be created.
pub fn install_system_job(runner: &Runner, log: &OperationLog, home: &Path) -> Result<(), String> {
    let place = log.begin("Schedule on --system (administrator)");
    let result = system_job_call(
        update::running_elevated(),
        || {
            open_pact_client::machine::usable_machine_executable()
                .map_err(|error| format!("{error:#}"))
        },
        || system_profile(open_pact_client::machine::default_user_home()),
        home,
    )
    .and_then(|call| {
        runner
            .with_timeout(Duration::from_secs(300))
            .run(Path::new(&call.program), &call.args)
            .map(|_| ())
    });
    log.finish(
        place,
        result
            .clone()
            .map(|()| Said::of(|w| w.engine.system_job_finished.to_owned())),
    );
    result
}

/// Removes the SYSTEM job of `home` through the UAC prompt, before the uninstall removes the rest.
/// The machine client removes only the job of this home. The exact command for IT is named only
/// after the machine client passed its check; otherwise the error names the Windows-tools procedure.
pub fn remove_system_job(runner: &Runner, home: &Path) -> Result<(), String> {
    let machine = open_pact_client::machine::usable_machine_executable()
        .map_err(|error| system_job_by_hand(&format!("{error:#}"), None))?;
    let command = ownership::system_off_command_text(&machine, home);
    let call = ownership::elevated_system_off(&machine, home);
    let log = runner
        .with_timeout(Duration::from_secs(300))
        .stream_any(Path::new(&call.program), &call.args, |_| {})
        .map_err(|error| system_job_by_hand(&error, Some(&command)))?;
    system_job_result(&log, &command)
}

/// The outcome of the elevated `schedule off --system`. Exit 0 removed the job. Exit 3 means the
/// client found no SYSTEM job of this home to remove, because the task changed while the prompt
/// waited: nothing was removed, so the IT command is not named (it would refuse again).
fn system_job_result(log: &crate::CommandLog, command: &str) -> Result<(), String> {
    match log.exit {
        Some(0) => Ok(()),
        Some(3) => Err(SYSTEM_JOB_CHANGED.to_owned()),
        _ => Err(system_job_by_hand(
            &crate::command_error(log),
            Some(command),
        )),
    }
}

pub const SYSTEM_JOB_CHANGED: &str =
    "The task changed while waiting for administrator approval; nothing was removed.";

/// The error of a SYSTEM job that was not removed. `command` is the exact command for IT, and it is
/// given only when the machine client passed its check. Without it the error names the procedure.
fn system_job_by_hand(cause: &str, command: Option<&str>) -> String {
    match command {
        Some(command) => {
            format!("{cause}. Run this exact command from an elevated PowerShell prompt: {command}")
        }
        None => format!(
            "{cause}. Remove the SYSTEM job with the Windows tools, as docs/windows-machine-install.md (Remove a task without the package) describes."
        ),
    }
}

/// Removes the MSI program of this computer through one UAC prompt. The elevated script runs `schedule
/// off` for `home` when a SYSTEM job exists, waits for this app to exit, and then runs `msiexec /x`.
/// The app does not wait for the script: it quits after the start. A cancelled prompt or a failed start
/// names the exact commands for IT.
pub fn remove_msi_program(
    runner: &Runner,
    home: &Path,
    system_job: bool,
    product_code: &str,
) -> Result<(), String> {
    let machine = open_pact_client::machine::usable_machine_executable()
        .map_err(|error| format!("{error:#}"))?;
    let scope = JobScope::from(system_job);
    let script =
        ownership::msi_removal_script(&machine, home, scope, std::process::id(), product_code);
    let commands = ownership::msi_removal_commands_text(&machine, home, scope, product_code);
    let call = ownership::elevated_msi_removal(&script);
    runner
        .with_timeout(Duration::from_secs(300))
        .run(Path::new(&call.program), &call.args)
        .map(|_| ())
        .map_err(|error| {
            format!(
                "{error}. Run these exact commands from an elevated PowerShell prompt: {commands}"
            )
        })
}

/// The call that starts the machine client as administrator, or why it must not start. An elevated
/// app starts nothing. Before the call exists, `checked_machine` runs the protection check on the
/// client and its folders (Program Files, the folder, the file); a client that is missing, writable
/// by a user or unreadable stops here with its reason, because the elevated process would run
/// whatever file stands there.
pub fn system_job_call(
    elevated: bool,
    checked_machine: impl FnOnce() -> Result<PathBuf, String>,
    profile: impl FnOnce() -> Result<PathBuf, String>,
    home: &Path,
) -> Result<update::Invocation, String> {
    if elevated {
        return Err(ELEVATED_REFUSAL.to_owned());
    }
    let machine = checked_machine()?;
    let profile = profile()?;
    Ok(ownership::elevated_system_schedule(
        &machine, home, &profile,
    ))
}

/// Starts this app again through the UAC prompt, for a join that needs administrator rights. The
/// caller quits this instance when it gets `Ok`. A cancelled prompt is an error with a plain text.
/// `link` is the join link that the new process opens with, when the join started from one.
pub fn restart_elevated(runner: &Runner, exe: &Path, link: Option<&str>) -> Result<(), String> {
    let call = ownership::elevated_restart(exe, link);
    // The log, and the Terminal strip that shows it, get the command without the invitation.
    let shown = ownership::elevated_restart_shown(exe, link);
    runner
        .with_timeout(Duration::from_secs(300))
        .with_shown_args(shown.args)
        .run(Path::new(&call.program), &call.args)
        .map(|_| ())
        .map_err(|error| {
            format!("The restart as administrator was cancelled or did not start: {error}")
        })
}

/// The profile that the SYSTEM job reads its `~` paths from: the one of the user who runs the app, from
/// the profile of the token's user in Windows, never from `USERPROFILE`, which a user can point at
/// another account.
fn system_profile(profile: Option<PathBuf>) -> Result<PathBuf, String> {
    profile.filter(|profile| !profile.as_os_str().is_empty()).ok_or_else(|| {
        "The profile of the user who runs this app was not found, so the SYSTEM job cannot know whose profile to use."
            .to_owned()
    })
}

/// Whether the open of the app moves the OS job to the installed copy. A pending SYSTEM choice
/// counts as a SYSTEM job: the rewrite is a user install, and it would clear the choice.
fn rewrite_wanted(
    job: Option<&Path>,
    installed: &Path,
    schedule: &open_pact_client::status::ScheduleEvidence,
) -> bool {
    let consent = if schedule.owner_consented == Some(true) {
        Consent::Given
    } else {
        Consent::NotGiven
    };
    let scope = JobScope::from(schedule.system_job || schedule.system_job_pending);
    ownership::job_needs_rewrite(job, installed, consent, scope)
}

/// The status of a device, and the two things the app does for the device it owns: it moves the
/// OS job to the installed copy, and it looks for other copies. `installed` is what the library
/// gets as the job executable.
pub async fn inspect(
    runner: Runner,
    log: OperationLog,
    bundled: PathBuf,
    installed: PathBuf,
    progress: Progress,
) -> Result<Opened, String> {
    let session = session(&installed)?;
    let mut warning = None;
    let mut moved = false;
    progress(OpenStep::Gateway);
    let mut status = session.status(true).await.map_err(|e| format!("{e:#}"))?;
    let job = session.job_executable().ok().flatten();
    if rewrite_wanted(job.as_deref(), &installed, &status.schedule) {
        let was = job
            .as_deref()
            .map(|job| job.display().to_string())
            .unwrap_or_default();
        let place = log.begin("Move the scheduled job to the installed command line tool");
        progress(OpenStep::Job);
        match session.schedule(true).await {
            Ok(()) => {
                log.finish(place, Ok(format!("{was} -> {}", installed.display())));
                moved = true;
                status = session.status(true).await.map_err(|e| format!("{e:#}"))?;
            }
            Err(error) => {
                let text = format!("{error:#}");
                log.finish(place, Err::<Said, _>(text.clone()));
                warning = Some(format!(
                    "The scheduled job still runs {was}, not the installed command line tool: {text}"
                ));
            }
        }
    }
    // Something of this user's client is left to remove: a job, a key, or client data. The
    // invitation screen offers the removal only then. A list that could not be made is no proof
    // that nothing is left, so the entry stays: the screen it opens makes the list again, and the
    // run button exists only for a list that was made.
    let removable = session
        .uninstall_plan()
        .map_or(true, |plan| plan.has_work());
    let tray_error = keep_tray(&installed).await.err();
    progress(OpenStep::Copies);
    let others =
        tokio::task::spawn_blocking(move || find_other_copies(&runner, &installed, &bundled))
            .await
            .map_err(|e| e.to_string())?;
    Ok(Opened {
        status,
        others,
        active: job.filter(|_| !moved),
        warning,
        removable,
        tray_error,
    })
}

/// The menu bar item of the app that holds `exe`: the executable of its helper app,
/// `Contents/Helpers/open-pact-tray.app/Contents/MacOS/open-pact-tray`.
/// `None` off macOS, and for a program that no bundle holds, such as a test binary.
pub fn tray_path(exe: &Path) -> Option<PathBuf> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    let tray = exe
        .parent()?
        .parent()?
        .join("Helpers/open-pact-tray.app/Contents/MacOS/open-pact-tray");
    tray.is_file().then_some(tray)
}

/// The menu bar item of this app, when it has one.
pub fn own_tray() -> Option<PathBuf> {
    std::env::current_exe().ok().and_then(|exe| tray_path(&exe))
}

/// Turns the menu bar item of this device on, as the owner saved it: nothing happens for an app
/// with no item, a device that has not joined (the library checks the enrolment under its lock),
/// or an owner who hid the item. The calls that run `launchctl` go through `blocking`, as the
/// rest of the open does.
pub async fn keep_tray(installed: &Path) -> Result<(), String> {
    let Some(tray) = own_tray() else {
        return Ok(());
    };
    if lang::start_menu_bar(lang::settings_path().as_deref()) == MenuBar::Hidden {
        return Ok(());
    }
    let installed = installed.to_path_buf();
    blocking(move || real_menu_bar_agent(&installed, &tray, MenuBar::Shown)).await
}

/// What puts the menu bar item agent in place (`Shown`) or takes it away (`Hidden`), given the
/// installed command line tool and the item. A GUI check gives another one, so it never reaches the
/// launchd of the person who runs it. It runs on a thread of `blocking`.
pub type MenuBarAgent = fn(&Path, &Path, MenuBar) -> Result<(), String>;

/// The agent of the user's launchd.
pub fn real_menu_bar_agent(installed: &Path, tray: &Path, choice: MenuBar) -> Result<(), String> {
    let session = session(installed)?;
    match choice {
        MenuBar::Shown => tokio::runtime::Handle::current()
            .block_on(session.ensure_tray(tray))
            .map(drop),
        MenuBar::Hidden => session.remove_tray().map(drop),
    }
    .map_err(|error| format!("{error:#}"))
}

/// What the switch of the menu bar item did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct MenuBarChange {
    /// The choice is in the settings file. When it is not, nothing else ran.
    pub saved: bool,
    /// Why the save or the agent failed, in the words that the window shows.
    pub error: Option<String>,
}

/// Saves `choice`, and only then puts the agent in place or removes it, so an agent never outlives
/// a hide that was not saved. A failed agent leaves the saved choice: the item reads it at its next
/// start, and hides itself when the choice is Hidden. The file is the one source: after the agent
/// call it reads the file again, and when another switch or the item changed it meanwhile, the
/// agent follows the file, so the two end equal.
pub fn change_menu_bar(
    settings: Option<&Path>,
    installed: &Path,
    tray: &Path,
    choice: MenuBar,
    agent: MenuBarAgent,
    words: &Words,
) -> MenuBarChange {
    if let Some(failure) = lang::save_menu_bar(settings, choice) {
        return MenuBarChange {
            saved: false,
            error: Some(failure.text(words)),
        };
    }
    let mut error = agent(installed, tray, choice).err();
    let now = lang::start_menu_bar(settings);
    if now != choice {
        error = agent(installed, tray, now).err();
    }
    MenuBarChange { saved: true, error }
}

/// What the app does at start: the installed copy matches the bundled one, then `inspect`.
/// `None` means there is no installed copy yet.
pub async fn open(
    runner: Runner,
    log: OperationLog,
    bundled: PathBuf,
    installed: PathBuf,
    progress: Progress,
) -> Result<Option<Opened>, String> {
    progress(OpenStep::Tool);
    let (r, l, b, i) = (
        runner.clone(),
        log.clone(),
        bundled.clone(),
        installed.clone(),
    );
    let state = tokio::task::spawn_blocking(move || {
        refresh_and_retarget(&r, &l, &b, &i, JobProgram::of_this_system(), || {
            let session = session(&i)?;
            session
                .retarget_user_job()
                .map_err(|error| format!("{error:#}"))
        })
    })
    .await
    .map_err(|e| e.to_string())??;
    if state == Installed::Missing {
        return Ok(None);
    }
    inspect(runner, log, bundled, installed, progress)
        .await
        .map(Some)
}

/// Copies the bundled tool to `installed`, and puts its folder on PATH when `also_terminal`. Its
/// version checks stop after `timeout`, so a tool that hangs cannot keep the window busy for
/// ever. A text is the warning that the PATH step failed.
pub fn install_tool(
    runner: &Runner,
    log: &OperationLog,
    bundled: &Path,
    installed: &Path,
    also_terminal: bool,
    timeout: Duration,
) -> Result<Option<String>, String> {
    let place = log.begin("Install the command line tool");
    let result = client::install(&runner.with_timeout(timeout), bundled, installed);
    log.finish(
        place,
        result.clone().map(|()| installed.display().to_string()),
    );
    result?;
    Ok(if also_terminal {
        client::enable_terminal(installed).err().map(|error| {
            let folder = installed
                .parent()
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            format!(
                "The tool is installed, but Terminal setup failed: {error}. Add {folder} to your PATH by hand."
            )
        })
    } else {
        None
    })
}

/// Installs the bundled copy, optionally puts its folder on PATH, then `inspect`.
pub async fn install(
    runner: Runner,
    log: OperationLog,
    bundled: PathBuf,
    installed: PathBuf,
    also_terminal: bool,
    progress: Progress,
) -> Result<Opened, String> {
    let (r, l, b, i) = (
        runner.clone(),
        log.clone(),
        bundled.clone(),
        installed.clone(),
    );
    let terminal = tokio::task::spawn_blocking(move || {
        install_tool(&r, &l, &b, &i, also_terminal, STARTUP_TIMEOUT)
    })
    .await
    .map_err(|e| e.to_string())??;
    let mut opened = inspect(runner, log, bundled, installed, progress).await?;
    opened.warning = terminal.or(opened.warning);
    Ok(opened)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status_text::verdict_word;

    #[test]
    fn a_scoped_system_off_exit_3_is_the_refusal_and_any_other_failure_stays_a_failure() {
        let log = |exit: Option<i32>| crate::CommandLog {
            stderr: "some failure\n".into(),
            exit,
            ..crate::CommandLog::default()
        };
        assert_eq!(system_job_result(&log(Some(0)), "cmd"), Ok(()));
        assert_eq!(
            system_job_result(&log(Some(3)), "cmd"),
            Err(SYSTEM_JOB_CHANGED.to_owned())
        );
        let other = system_job_result(&log(Some(1)), "cmd").unwrap_err();
        assert!(!other.contains(SYSTEM_JOB_CHANGED), "{other}");
        assert!(other.contains("Run this exact command"), "{other}");
        assert!(other.contains("cmd"), "{other}");
    }

    #[test]
    fn the_bundled_version_is_known_only_from_a_check_that_succeeded_and_printed_one() {
        let log = |exit: Option<i32>, stdout: &str| crate::CommandLog {
            args: vec!["--version".into()],
            stdout: stdout.into(),
            exit,
            ..crate::CommandLog::default()
        };
        assert_eq!(
            bundled_version(&[log(Some(0), "open-pact-client 1.2.3\n")]).as_deref(),
            Some("open-pact-client 1.2.3")
        );
        assert_eq!(bundled_version(&[log(Some(1), "wrong output\n")]), None);
        assert_eq!(bundled_version(&[log(None, "partial")]), None);
        // A check that the runner stopped is no answer, even with an exit code and a version.
        let stopped = crate::CommandLog {
            end: crate::End::Killed,
            ..log(Some(0), "open-pact-client 1.2.3\n")
        };
        assert_eq!(bundled_version(&[stopped]), None);
        assert_eq!(bundled_version(&[log(Some(0), "  \n")]), None);
        assert_eq!(bundled_version(&[]), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_runner_with_shown_arguments_logs_them_and_runs_the_real_ones() {
        let runner = Runner::default();
        let real: Vec<String> = ["-c", "printf %s \"$0\"", "fictional-secret"]
            .map(String::from)
            .to_vec();
        let shown: Vec<String> = ["-c", "printf %s \"$0\"", "<hidden>"]
            .map(String::from)
            .to_vec();
        let ran = runner
            .with_shown_args(shown.clone())
            .with_timeout(Duration::from_secs(10))
            .run(Path::new("sh"), &real)
            .unwrap();
        assert_eq!(
            ran.stdout, "fictional-secret",
            "the process got the real argument"
        );
        let logs = runner.logs();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].args, shown);
        assert!(!logs[0].display().contains("fictional-secret"));
        assert!(!ran.display().contains("fictional-secret"));
        // A runner without shown arguments logs the real ones.
        let plain = Runner::default();
        plain.run(Path::new("sh"), &real).unwrap();
        assert_eq!(plain.logs()[0].args, real);
    }

    #[test]
    fn a_call_runs_on_the_runtime_and_the_log_shows_what_it_did() {
        let engine = Engine::start(&crate::words::EN).unwrap();
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("home");
        let cli = temp.path().join("open-pact-client");
        let reply = engine.call(
            "Status",
            |report: &Report, _: &Words| verdict_word(report.verdict).to_owned(),
            async move {
                let session = Session::open(Some(home), cli).map_err(|e| format!("{e:#}"))?;
                session.status(false).await.map_err(|e| format!("{e:#}"))
            },
        );
        let report = engine.runtime.block_on(reply).unwrap();
        let entries = engine.log.entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].operation, "Status");
        assert_eq!(
            entries[0].result,
            Some(Ok(verdict_word(report.verdict).to_owned().into()))
        );
    }

    #[test]
    fn a_failed_call_is_an_error_in_the_reply_and_in_the_log() {
        let engine = Engine::start(&crate::words::EN).unwrap();
        let reply = engine.call("Check", |_: &(), _: &Words| String::new(), async {
            Err::<(), _>("The gateway did not answer.".to_owned())
        });
        assert_eq!(
            engine.runtime.block_on(reply),
            Err("The gateway did not answer.".to_owned())
        );
        assert_eq!(
            engine.log.entries()[0].result,
            Some(Err("The gateway did not answer.".to_owned()))
        );
    }

    /// The debug futures of the client overflow the 1 MiB main stack of Windows, so a call runs on
    /// a thread with 8 MiB.
    #[test]
    fn a_call_has_a_stack_of_eight_mebibytes() {
        fn deep() -> u8 {
            let array = [7u8; 3 * 1024 * 1024];
            std::hint::black_box(&array)[array.len() - 1]
        }
        let engine = Engine::start(&crate::words::EN).unwrap();
        let reply = engine.call("Deep", |_: &u8, _: &Words| String::new(), async {
            Ok(deep())
        });
        assert_eq!(engine.runtime.block_on(reply), Ok(7));
    }

    /// Closing the window drops the last engine on the GPUI thread. A process that still runs
    /// on the runtime must not hold that thread.
    #[test]
    fn dropping_the_engine_does_not_wait_for_a_running_blocking_call() {
        let engine = Engine::start(&crate::words::EN).unwrap();
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let (started, running) = std::sync::mpsc::channel::<()>();
        engine.runtime.spawn_blocking(move || {
            // The test thread may be gone already.
            started.send(()).ok();
            // The test ends this wait; a timeout is fine.
            wait.recv_timeout(Duration::from_secs(10)).ok();
        });
        running.recv_timeout(Duration::from_secs(5)).unwrap();
        let before = std::time::Instant::now();
        drop(engine);
        let waited = before.elapsed();
        // The blocked task may be gone already.
        release.send(()).ok();
        assert!(
            waited < Duration::from_secs(3),
            "the drop waited {waited:?}"
        );
    }

    /// Open finishes and starts Resume join in one update, so `busy` is never false between
    /// them. Only the operation number tells the old progress loop that it is over.
    #[test]
    fn a_progress_loop_stops_when_its_operation_has_a_successor() {
        assert!(owns_progress(1, 1, true));
        assert!(!owns_progress(2, 1, true));
        assert!(owns_progress(2, 2, true));
        assert!(!owns_progress(2, 2, false));
    }

    #[test]
    fn a_pending_system_choice_keeps_its_user_job_at_open() {
        let installed = Path::new("/home/fictional/.local/bin/open-pact-client");
        let other = Path::new("/opt/fictional/bin/open-pact-client");
        let mut schedule = crate::samples::report_good().schedule;
        schedule.owner_consented = Some(true);
        schedule.system_job = false;
        schedule.system_job_pending = false;
        assert!(rewrite_wanted(Some(other), installed, &schedule));
        // The wizard saved a SYSTEM choice that is not installed yet: a rewrite would install a
        // user job and clear the choice.
        schedule.system_job_pending = true;
        assert!(!rewrite_wanted(Some(other), installed, &schedule));
        schedule.system_job_pending = false;
        schedule.system_job = true;
        assert!(!rewrite_wanted(Some(other), installed, &schedule));
    }

    #[test]
    fn removing_the_active_user_job_copy_is_refused_before_any_command_runs() {
        let active = Path::new("/opt/fictional/bin/open-pact-client");
        let copy = OtherCopy::new(active.to_path_buf(), ownership::Source::Other);
        let error =
            remove_copy(&Runner::default(), &copy, || Some(active.to_path_buf())).unwrap_err();
        assert!(error.contains("/opt/fictional/bin/open-pact-client"));
        assert!(error.contains("scheduled job runs"));
    }

    #[test]
    fn the_removal_guard_reads_the_active_path_when_it_runs() {
        let path = Path::new("/opt/fictional/bin/open-pact-client");
        // The machine client has no removal command, so nothing runs past the guard.
        let copy = OtherCopy::new(path.to_path_buf(), ownership::Source::MachineClient);
        // The job was rewritten or removed after the window opened: no copy is protected now.
        let read = std::cell::Cell::new(false);
        let outcome = remove_copy(&Runner::default(), &copy, || {
            read.set(true);
            None
        });
        assert!(read.get());
        assert!(outcome.unwrap_err().contains("managed by an administrator"));
    }

    #[test]
    fn the_system_profile_is_the_profile_of_the_app_user_and_never_a_guess() {
        assert_eq!(
            system_profile(Some(PathBuf::from(r"C:\Users\Fictional"))),
            Ok(PathBuf::from(r"C:\Users\Fictional"))
        );
        assert!(system_profile(None).is_err());
        assert!(system_profile(Some(PathBuf::new())).is_err());
    }

    /// An install of the command line tool continues the join of a device that is still open,
    /// as an open of the app does.
    #[test]
    fn an_opened_device_with_a_pending_approval_resumes_its_join() {
        use crate::samples;
        let mut status = samples::report(open_pact_client::status::Verdict::ActionNeeded, 0);
        status.approval.state = Some(open_pact_core::DeviceStatus::Pending);
        let opened = Opened {
            status,
            others: Vec::new(),
            active: None,
            warning: None,
            removable: false,
            tray_error: None,
        };
        assert_eq!(opened.resume_join(), Some(()));
        let settled = Opened {
            status: samples::report_good(),
            others: Vec::new(),
            active: None,
            warning: None,
            removable: false,
            tray_error: None,
        };
        assert_eq!(settled.resume_join(), None);
    }

    #[test]
    fn the_menu_bar_item_is_the_helper_of_the_bundle_that_holds_the_app() {
        let temp = tempfile::tempdir().unwrap();
        let app = temp.path().join("Example.app/Contents/MacOS/example");
        assert_eq!(tray_path(&app), None);
        let helper = temp
            .path()
            .join("Example.app/Contents/Helpers/open-pact-tray.app/Contents/MacOS");
        std::fs::create_dir_all(&helper).unwrap();
        std::fs::write(helper.join("open-pact-tray"), "").unwrap();
        assert_eq!(
            tray_path(&app),
            cfg!(target_os = "macos").then(|| helper.join("open-pact-tray"))
        );
    }

    fn stub_agent_ok(_: &Path, _: &Path, _: MenuBar) -> Result<(), String> {
        AGENT_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }

    fn stub_agent_fails(_: &Path, _: &Path, _: MenuBar) -> Result<(), String> {
        AGENT_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Err("launchd said no".into())
    }

    static AGENT_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    /// The settings file that `stub_agent_races` changes, and the choices it was asked for.
    static RACE: std::sync::Mutex<(Option<PathBuf>, Vec<MenuBar>)> =
        std::sync::Mutex::new((None, Vec::new()));

    /// An agent during which another window saves Shown, as a second switch does.
    fn stub_agent_races(_: &Path, _: &Path, choice: MenuBar) -> Result<(), String> {
        let mut race = RACE.lock().unwrap();
        race.1.push(choice);
        if race.1.len() == 1 {
            let path = race.0.clone();
            assert_eq!(lang::save_menu_bar(path.as_deref(), MenuBar::Shown), None);
        }
        Ok(())
    }

    #[test]
    fn the_agent_follows_the_file_when_a_second_switch_saved_during_the_call() {
        let temp = tempfile::tempdir().unwrap();
        let settings = temp.path().join("settings.json");
        RACE.lock().unwrap().0 = Some(settings.clone());
        let change = change_menu_bar(
            Some(&settings),
            &temp.path().join("open-pact-client"),
            &temp.path().join("open-pact-tray"),
            MenuBar::Hidden,
            stub_agent_races,
            &crate::words::EN,
        );
        assert_eq!(
            change,
            MenuBarChange {
                saved: true,
                error: None
            }
        );
        assert_eq!(lang::start_menu_bar(Some(&settings)), MenuBar::Shown);
        assert_eq!(
            RACE.lock().unwrap().1,
            [MenuBar::Hidden, MenuBar::Shown],
            "the agent ends where the file is"
        );
    }

    #[test]
    fn the_switch_saves_the_choice_before_it_runs_the_agent() {
        use std::sync::atomic::Ordering::SeqCst;
        let temp = tempfile::tempdir().unwrap();
        let settings = temp.path().join("settings.json");
        let tool = temp.path().join("open-pact-client");
        let tray = temp.path().join("open-pact-tray");
        let words = &crate::words::EN;
        let calls = || AGENT_CALLS.load(SeqCst);
        let before = calls();
        let hidden = change_menu_bar(
            Some(&settings),
            &tool,
            &tray,
            MenuBar::Hidden,
            stub_agent_ok,
            words,
        );
        assert_eq!(
            hidden,
            MenuBarChange {
                saved: true,
                error: None
            }
        );
        assert_eq!(calls(), before + 1);
        assert_eq!(lang::start_menu_bar(Some(&settings)), MenuBar::Hidden);
        // The agent fails after the save: the choice stays, and the reason is shown.
        let failed = change_menu_bar(
            Some(&settings),
            &tool,
            &tray,
            MenuBar::Shown,
            stub_agent_fails,
            words,
        );
        assert_eq!(
            failed,
            MenuBarChange {
                saved: true,
                error: Some("launchd said no".into())
            }
        );
        assert_eq!(lang::start_menu_bar(Some(&settings)), MenuBar::Shown);
        // A save that fails stops before the agent: a hide that is not saved removes nothing.
        let before = calls();
        let unsaved = change_menu_bar(None, &tool, &tray, MenuBar::Hidden, stub_agent_ok, words);
        assert!(!unsaved.saved);
        assert!(unsaved.error.is_some());
        assert_eq!(calls(), before);
    }

    #[test]
    fn a_value_that_is_a_failure_reaches_the_log_as_an_error() {
        let engine = Engine::start(&crate::words::EN).expect("the background runtime");
        drop(engine.call_marking(
            "Step",
            |_: &i32, _| "done".to_owned(),
            |value| (*value == 1).then(|| "The gateway did not answer.".to_owned()),
            async { Ok(1) },
        ));
        drop(engine.call_marking(
            "Other",
            |_: &i32, _| "done".to_owned(),
            |value| (*value == 1).then(|| "no".to_owned()),
            async { Ok(2) },
        ));
        for _ in 0..200 {
            if engine.log.entries().iter().all(|e| e.result.is_some()) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let entries = engine.log.entries();
        assert_eq!(
            entries[0].result,
            Some(Err("The gateway did not answer.".to_owned()))
        );
        assert_eq!(entries[1].result, Some(Ok("done".into())));
    }

    #[test]
    fn the_log_keeps_a_running_entry_until_it_finishes() {
        let log = OperationLog::default();
        let place = log.begin("Join");
        assert_eq!(log.entries()[0].result, None);
        log.finish(place, Ok::<Said, String>("done".into()));
        assert_eq!(log.entries()[0].result, Some(Ok("done".into())));
    }

    /// A bundled tool that never answers must not keep the install busy for ever: its version
    /// check stops at the timeout, and nothing is installed.
    #[cfg(unix)]
    #[test]
    fn an_install_stops_when_the_bundled_tool_hangs() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let bundled = temp.path().join("open-pact-client");
        std::fs::write(&bundled, "#!/bin/sh\nexec sleep 30\n").unwrap();
        std::fs::set_permissions(&bundled, std::fs::Permissions::from_mode(0o755)).unwrap();
        let installed = temp.path().join("bin").join("open-pact-client");
        let log = OperationLog::default();
        let before = std::time::Instant::now();
        let error = install_tool(
            &Runner::default(),
            &log,
            &bundled,
            &installed,
            false,
            Duration::from_millis(300),
        )
        .unwrap_err();
        assert!(
            before.elapsed() < Duration::from_secs(10),
            "the install waited {:?}",
            before.elapsed()
        );
        assert!(error.contains("did not finish"), "{error}");
        assert!(!installed.exists());
        assert_eq!(log.entries()[0].operation, "Install the command line tool");
        assert_eq!(log.entries()[0].result, Some(Err(error)));
    }

    /// A tool that starts a background process (a shell that does not `exec`) keeps the pipes of
    /// its version check open through that process. The timeout ends the whole group, and the
    /// install does not wait for the pipes.
    #[cfg(unix)]
    #[test]
    fn an_install_stops_when_the_bundled_tool_hangs_in_a_process_that_it_started() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let bundled = temp.path().join("open-pact-client");
        std::fs::write(&bundled, "#!/bin/sh\n/bin/sleep 602 &\nwait\n").unwrap();
        std::fs::set_permissions(&bundled, std::fs::Permissions::from_mode(0o755)).unwrap();
        let installed = temp.path().join("bin").join("open-pact-client");
        let timeout = Duration::from_millis(300);
        let before = std::time::Instant::now();
        let error = install_tool(
            &Runner::default(),
            &OperationLog::default(),
            &bundled,
            &installed,
            false,
            timeout,
        )
        .unwrap_err();
        assert!(
            before.elapsed() < timeout + Duration::from_secs(5),
            "the install waited {:?}",
            before.elapsed()
        );
        assert!(error.contains("did not finish"), "{error}");
        assert!(!installed.exists());
    }

    /// The install screen names the bundled version, so the open asks for it even when no copy is
    /// installed yet. A package app, whose installed copy is the bundled one, asks for nothing.
    #[cfg(unix)]
    #[test]
    fn the_open_asks_the_bundled_tool_for_its_version_when_no_copy_is_installed() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let bundled = temp.path().join("open-pact-client");
        std::fs::write(&bundled, "#!/bin/sh\necho 'open-pact-client 9.9.9'\n").unwrap();
        std::fs::set_permissions(&bundled, std::fs::Permissions::from_mode(0o755)).unwrap();
        let installed = temp.path().join("bin").join("open-pact-client");
        let runner = Runner::default();
        let state =
            refresh_installed(&runner, &OperationLog::default(), &bundled, &installed).unwrap();
        assert_eq!(state, Installed::Missing);
        let logs = runner.logs();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].args, ["--version"]);
        assert_eq!(logs[0].stdout.trim(), "open-pact-client 9.9.9");
        // A package app: the installed copy is the bundled one, and it is not there.
        let package = Runner::default();
        refresh_installed(&package, &OperationLog::default(), &installed, &installed).unwrap();
        assert!(package.logs().is_empty());
    }

    /// An install that stopped between the two Windows files leaves the new tool beside an old or
    /// missing job program. The next start looks at both and puts the pair right.
    #[cfg(unix)]
    #[test]
    fn the_start_repairs_a_pair_with_a_missing_or_old_job_program() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let script = |path: &Path, version: &str| {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(
                path,
                format!("#!/bin/sh\necho 'open-pact-client {version}'\n"),
            )
            .unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        let bundled = temp.path().join("bundle/open-pact-client");
        let bundled_job = temp.path().join("bundle/open-pact-client-job.exe");
        script(&bundled, "2.0.0");
        script(&bundled_job, "2.0.0");
        let installed = temp.path().join("bin/open-pact-client");
        let installed_job = temp.path().join("bin/open-pact-client-job.exe");
        let start = |job_program| {
            refresh_installed_with(
                &Runner::default(),
                &OperationLog::default(),
                &bundled,
                &installed,
                job_program,
            )
            .unwrap()
        };
        let version_of = |path: &Path| client::version(&Runner::default(), path).unwrap();
        // The tool is new and the job program is missing.
        script(&installed, "2.0.0");
        assert_eq!(
            start(JobProgram::Excluded),
            Installed::Current,
            "no job program on this OS"
        );
        assert_eq!(start(JobProgram::Included), Installed::Replaced);
        assert_eq!(version_of(&installed_job), "open-pact-client 2.0.0");
        assert_eq!(start(JobProgram::Included), Installed::Current);
        // The job program is old.
        script(&installed_job, "1.0.0");
        assert_eq!(start(JobProgram::Included), Installed::Replaced);
        assert_eq!(version_of(&installed_job), "open-pact-client 2.0.0");
        assert_eq!(start(JobProgram::Included), Installed::Current);
        // A bundle of an older release has no job program: nothing to keep in step.
        std::fs::remove_file(&bundled_job).unwrap();
        std::fs::remove_file(&installed_job).unwrap();
        assert_eq!(start(JobProgram::Included), Installed::Current);
    }

    /// The task moves only after the install step: the job program is in place when the call comes,
    /// and a start with no installed copy never calls it.
    #[cfg(unix)]
    #[test]
    fn the_start_moves_the_task_after_the_client_pair_is_in_place() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let script = |path: &Path| {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "#!/bin/sh\necho 'open-pact-client 2.0.0'\n").unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        let bundled = temp.path().join("bundle/open-pact-client");
        let installed = temp.path().join("bin/open-pact-client");
        let installed_job = temp.path().join("bin/open-pact-client-job.exe");
        script(&bundled);
        script(&temp.path().join("bundle/open-pact-client-job.exe"));
        let calls = std::cell::RefCell::new(Vec::new());
        let start = |job_program| {
            refresh_and_retarget(
                &Runner::default(),
                &OperationLog::default(),
                &bundled,
                &installed,
                job_program,
                || {
                    calls.borrow_mut().push(installed_job.is_file());
                    Ok(open_pact_client::Retarget::Changed)
                },
            )
            .unwrap()
        };
        assert_eq!(start(JobProgram::Included), Installed::Missing);
        assert!(calls.borrow().is_empty(), "no installed copy, no call");
        script(&installed);
        assert_eq!(start(JobProgram::Included), Installed::Replaced);
        assert_eq!(
            *calls.borrow(),
            [true],
            "called after the pair was put in place"
        );
        assert_eq!(start(JobProgram::Included), Installed::Current);
        assert_eq!(
            calls.borrow().len(),
            2,
            "also when the pair was already current"
        );
        assert_eq!(start(JobProgram::Excluded), Installed::Current);
        assert_eq!(calls.borrow().len(), 2, "no job program on this OS");
    }

    #[test]
    fn a_result_is_worded_in_the_language_that_is_shown_when_it_is_read() {
        let said = Said::of(|w| (w.engine.changes)(3));
        assert_eq!(said.text(&crate::words::EN), "3 changes");
        assert_eq!(said.text(&crate::words::CS), "3 změny");
        let same: Said = "/opt/fictional/bin".to_owned().into();
        assert_eq!(same.text(&crate::words::CS), "/opt/fictional/bin");
    }

    /// An app that runs as administrator installs nothing for the whole computer: no call is built
    /// and no command runs, for the MSI install and for the SYSTEM task.
    #[test]
    fn an_elevated_app_builds_and_runs_nothing_for_the_whole_computer() {
        let built = std::cell::Cell::new(false);
        let log = OperationLog::default();
        let error = install_for_computer_as(&Runner::default(), &log, true, || {
            built.set(true);
            update::machine_msi_invocation(update::CURRENT)
        })
        .unwrap_err();
        assert_eq!(error, ELEVATED_REFUSAL);
        assert!(!built.get(), "no invocation is built");
        assert!(log.entries().is_empty(), "nothing is logged as run");
        let checked = std::cell::Cell::new(false);
        let error = system_job_call(
            true,
            || {
                checked.set(true);
                Ok(PathBuf::from(r"C:\Fictional\open-pact-client.exe"))
            },
            || Ok(PathBuf::from(r"C:\Users\Fictional")),
            Path::new(r"C:\Users\Fictional\.open-pact"),
        )
        .unwrap_err();
        assert_eq!(error, ELEVATED_REFUSAL);
        assert!(!checked.get(), "the client is not even read");
        // Both languages say the refusal.
        use crate::words::{CS, EN, library_text};
        assert_ne!(library_text(&EN, ELEVATED_REFUSAL), ELEVATED_REFUSAL);
        assert!(library_text(&CS, ELEVATED_REFUSAL).starts_with("Tato aplikace běží jako správce"));
    }

    /// The protection check of the machine client comes before the call that starts it as
    /// administrator. A client that fails it is the error and no call exists.
    #[test]
    fn the_machine_client_is_checked_before_it_is_started_as_administrator() {
        let home = Path::new(r"C:\Users\Fictional\.open-pact");
        let profile = || Ok(PathBuf::from(r"C:\Users\Fictional"));
        let order = std::cell::RefCell::new(Vec::new());
        let call = system_job_call(
            false,
            || {
                order.borrow_mut().push("check");
                Ok(PathBuf::from(
                    r"C:\Program Files\open-pact-client\open-pact-client.exe",
                ))
            },
            || {
                order.borrow_mut().push("profile");
                profile()
            },
            home,
        )
        .unwrap();
        assert_eq!(*order.borrow(), ["check", "profile"]);
        assert!(call.args.last().unwrap().contains("$info.Verb = 'runas'"));
        assert!(call.args.last().unwrap().contains("open-pact-client.exe"));
        // A client that fails the check ends it: no call, and the profile is not read.
        let read = std::cell::Cell::new(false);
        let error = system_job_call(
            false,
            || Err("The machine client at C:\\x is not protected against changes (users can write).".into()),
            || {
                read.set(true);
                profile()
            },
            home,
        )
        .unwrap_err();
        assert!(error.contains("not protected"), "{error}");
        assert!(!read.get());
    }

    /// The error of an operation is stored in English. Each language's words say it when it is
    /// shown, so a switch changes it.
    #[test]
    fn the_engine_errors_are_english_and_the_czech_words_say_them() {
        use crate::words::library_text;
        let active = Path::new("/opt/fictional/bin/open-pact-client");
        let copy = OtherCopy::new(active.to_path_buf(), ownership::Source::Other);
        let error =
            remove_copy(&Runner::default(), &copy, || Some(active.to_path_buf())).unwrap_err();
        assert_eq!(
            library_text(&crate::words::EN, &error),
            "/opt/fictional/bin/open-pact-client is the copy that the background task uses, so it stays."
        );
        assert_eq!(
            library_text(&crate::words::CS, &error),
            "/opt/fictional/bin/open-pact-client je kopie, kterou používá úloha na pozadí, proto zůstane."
        );
        let restart = "The restart as administrator was cancelled or did not start: The operation was canceled by the user. (os error 1223)";
        let czech = library_text(&crate::words::CS, restart);
        assert!(czech.starts_with("Aplikace se nerestartovala jako správce: "));
        assert_ne!(czech, restart);
        let terminal = "The tool is installed, but Terminal setup failed: cannot write. Try again. Add /home/fictional/.local/bin to your PATH by hand.";
        assert_eq!(
            library_text(&crate::words::CS, terminal),
            "Nástroj je nainstalován, ale nastavení Terminálu selhalo: cannot write. Try again. Přidejte /home/fictional/.local/bin do PATH ručně."
        );
        assert_eq!(library_text(&crate::words::CS, "Done."), "Hotovo.");
    }

    #[test]
    fn a_failed_check_names_the_windows_tools_and_no_command() {
        let error = system_job_by_hand(
            "The machine client at C:\\Program Files was not installed.",
            None,
        );
        assert!(error.contains("docs/windows-machine-install.md"), "{error}");
        assert!(!error.contains("schedule off"), "{error}");
        let command = r"& 'C:\Program Files\open-pact-client\open-pact-client.exe' --home 'C:\Users\Fictional\.config\open-pact' schedule off";
        let error = system_job_by_hand("The run stopped.", Some(command));
        assert!(
            error.ends_with(&format!(
                "Run this exact command from an elevated PowerShell prompt: {command}"
            )),
            "{error}"
        );
    }
}
