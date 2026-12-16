#![cfg_attr(
    dylint_lib = "gmac_lints",
    allow(large_file, reason = "split pending; tracked by the 800-line cap")
)]
#![deny(
    clippy::print_stderr,
    clippy::print_stdout,
    clippy::undocumented_unsafe_blocks,
    clippy::unwrap_used
)]

pub mod admin;
#[cfg(feature = "desktop")]
pub mod choice;
pub mod client;
#[cfg(feature = "desktop")]
pub mod desktop;
#[cfg(feature = "client")]
pub mod engine;
pub mod file_lock;
#[cfg(feature = "client")]
pub mod fix_run;
pub mod fleet;
pub mod lang;
pub mod link;
pub mod manifest;
pub mod ownership;
#[cfg(feature = "client")]
pub mod password_policy;
#[cfg(feature = "client")]
pub mod rejection;
pub mod restart;
pub mod results;
#[cfg(all(feature = "client", any(test, feature = "snapshot")))]
pub mod samples;
pub mod single_window;
#[cfg(feature = "client")]
pub mod status_text;
pub mod text;
pub mod theme;
pub mod update;
pub mod whats_new;
pub mod words;
pub mod zone;

use serde::de::DeserializeOwned;
use std::ffi::{OsStr, OsString};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

static TOOL_PATH: OnceLock<OsString> = OnceLock::new();

/// The PATH every child process gets. A macOS app started from Finder has only the launchd PATH,
/// so on macOS and Linux this reads the login shell PATH once.
pub fn tool_path() -> &'static OsString {
    TOOL_PATH.get_or_init(|| {
        let current = std::env::var_os("PATH");
        if cfg!(windows) {
            return current.unwrap_or_default();
        }
        let login = std::env::var_os("SHELL")
            .filter(|shell| !shell.is_empty())
            .and_then(|shell| login_path(Path::new(&shell), Duration::from_secs(5)));
        compose_path(login, current)
    })
}

/// Runs `$SHELL -lc 'printf %s "$PATH"'` and returns its last output line.
pub fn login_path(shell: &Path, timeout: Duration) -> Option<OsString> {
    let mut child = Command::new(shell)
        .args(["-lc", "printf %s \"$PATH\""])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let (sender, receiver) = channel();
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        // The reader left after its timeout.
        sender
            .send(stdout.read_to_end(&mut bytes).map(|_| bytes))
            .ok();
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            _ => {
                // The child may have ended already.
                child.kill().ok();
                // Reaping only; the exit status is of no use.
                child.wait().ok();
                break None;
            }
        }
    };
    // A background process started by a shell profile can keep the pipe open, so do not wait
    // for the end of the stream for long.
    if !status?.success() {
        return None;
    }
    let bytes = receiver.recv_timeout(Duration::from_secs(1)).ok()?.ok()?;
    let text = String::from_utf8_lossy(&bytes);
    let line = text
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| !line.is_empty())?;
    Some(line.into())
}

/// Login shell directories first, then the app's own PATH, then the two usual Homebrew and
/// Docker Desktop directories when they are missing. A login shell that skips `.zshrc` does not
/// see tools that a user added there.
pub fn compose_path(login: Option<OsString>, current: Option<OsString>) -> OsString {
    let mut directories: Vec<PathBuf> = Vec::new();
    for source in [login, current].into_iter().flatten() {
        directories.extend(std::env::split_paths(&source));
    }
    directories.extend(["/opt/homebrew/bin", "/usr/local/bin"].map(PathBuf::from));
    let mut unique: Vec<PathBuf> = Vec::new();
    for directory in directories {
        if !directory.as_os_str().is_empty() && !unique.contains(&directory) {
            unique.push(directory);
        }
    }
    std::env::join_paths(unique).unwrap_or_default()
}

fn find_in(path: &OsStr, name: &str) -> Option<PathBuf> {
    std::env::split_paths(path)
        .map(|dir| dir.join(name))
        .find(|path| path.is_file())
}

pub fn find_on_path(name: &str) -> Option<PathBuf> {
    find_in(tool_path(), name)
}

/// The program that a command starts: a bare name is looked up in `path`, a path with folders is
/// started as it is.
fn resolve_program(path: &OsStr, program: &Path) -> PathBuf {
    match program.to_str() {
        Some(name) if program.components().count() == 1 => {
            find_in(path, name).unwrap_or_else(|| program.to_path_buf())
        }
        _ => program.to_path_buf(),
    }
}

/// A child process with the tool PATH and, on Windows, no console window.
pub fn command(program: &Path) -> Command {
    let path = tool_path();
    let mut command = Command::new(resolve_program(path, program));
    command.env("PATH", path);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
    }
    command
}

/// Opens a folder in the file manager (`open`, `explorer` or `xdg-open`) and does not wait for
/// it. The folder is created first, because the file manager cannot open a missing one.
pub fn open_folder(folder: &Path) -> Result<(), String> {
    std::fs::create_dir_all(folder).map_err(|e| e.to_string())?;
    let program = if cfg!(windows) {
        "explorer"
    } else if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    let mut child = command(Path::new(program))
        .arg(folder)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("{program}: {e}"))?;
    // Reap the child; explorer exits with code 1 even when it opened the folder.
    std::thread::spawn(move || {
        // Reaping only; the exit status is of no use.
        child.wait().ok();
    });
    Ok(())
}

/// The program and the arguments that open `pane`, with `system_folder` as the folder of the
/// Windows system programs (on macOS the program is `/usr/bin/open`). The program is a full path: a
/// bare name would start the first file of that name on `PATH`. A page of the settings opens through
/// `explorer.exe` (in the Windows folder, the parent of the system folder) with its `ms-settings:`
/// link, a page of Windows Security with its `windowsdefender:` link, and the event log console
/// `mmc.exe` takes the full path of its `eventvwr.msc` in the system folder. This table is the only
/// place that maps a page to a command: the app starts nothing that a result, a file or a cause
/// carries.
#[cfg(feature = "client")]
pub fn pane_launch_in(
    pane: open_pact_client::Pane,
    system_folder: &Path,
) -> (PathBuf, Vec<OsString>) {
    use open_pact_client::Pane;
    // System Settings opens each macOS page by its address. The addresses are not yet proven on
    // every macOS release (see the proof list of the change).
    let open = || PathBuf::from("/usr/bin/open");
    let words = |args: &[&str]| args.iter().map(OsString::from).collect::<Vec<_>>();
    let explorer = || {
        system_folder
            .parent()
            .unwrap_or(system_folder)
            .join("explorer.exe")
    };
    match pane {
        // The classic screen saver dialog. It reads the same keys as the check.
        Pane::WindowsScreenSaver => (
            system_folder.join("control.exe"),
            words(&["desk.cpl,,@screensaver"]),
        ),
        Pane::MacFileVault => (
            open(),
            words(&[
                "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?FileVaultSection",
            ]),
        ),
        Pane::MacFirewall => (
            open(),
            words(&[
                "x-apple.systempreferences:com.apple.Network-Settings.extension?FirewallSection",
            ]),
        ),
        Pane::MacSoftwareUpdate => (
            open(),
            words(&["x-apple.systempreferences:com.apple.Software-Update-Settings.extension"]),
        ),
        Pane::MacUsers => (
            open(),
            words(&["x-apple.systempreferences:com.apple.Users-Groups-Settings.extension"]),
        ),
        Pane::MacLockScreen => (
            open(),
            words(&["x-apple.systempreferences:com.apple.Lock-Screen-Settings.extension"]),
        ),
        Pane::WindowsUpdate => (explorer(), words(&["ms-settings:windowsupdate"])),
        Pane::WindowsSecurityVirus => (explorer(), words(&["windowsdefender://threat"])),
        Pane::WindowsFirewall => (explorer(), words(&["windowsdefender://network"])),
        Pane::WindowsAppBrowser => (explorer(), words(&["windowsdefender://appbrowser"])),
        Pane::BitLocker => (
            system_folder.join("control.exe"),
            words(&["/name", "Microsoft.BitLockerDriveEncryption"]),
        ),
        // Device encryption, the page of Windows Home. Only a device that supports it has the page.
        Pane::DeviceEncryption => (explorer(), words(&["ms-settings:deviceencryption"])),
        Pane::EventViewer => (
            system_folder.join("mmc.exe"),
            vec![system_folder.join("eventvwr.msc").into_os_string()],
        ),
        Pane::WindowsRecovery => (explorer(), words(&["ms-settings:recovery"])),
        Pane::WindowsOtherUsers => (explorer(), words(&["ms-settings:otherusers"])),
        // The Linux program has a fixed full path, so `system_folder` does not apply to it.
        Pane::KdeScreenLocking => (
            PathBuf::from("/usr/bin/systemsettings"),
            words(&["kcm_screenlocker"]),
        ),
    }
}

/// `pane_launch_in` with the system folder that Windows names. `None` when this system has no
/// such page (a Windows page off Windows, a Linux page off Linux).
#[cfg(feature = "client")]
pub fn pane_launch(pane: open_pact_client::Pane) -> Option<(PathBuf, Vec<OsString>)> {
    use open_pact_client::Pane;
    let on_this_system = match pane {
        Pane::WindowsScreenSaver
        | Pane::WindowsUpdate
        | Pane::WindowsSecurityVirus
        | Pane::WindowsFirewall
        | Pane::WindowsAppBrowser
        | Pane::BitLocker
        | Pane::DeviceEncryption
        | Pane::EventViewer
        | Pane::WindowsRecovery
        | Pane::WindowsOtherUsers => cfg!(windows),
        Pane::MacFileVault
        | Pane::MacFirewall
        | Pane::MacSoftwareUpdate
        | Pane::MacUsers
        | Pane::MacLockScreen => cfg!(target_os = "macos"),
        Pane::KdeScreenLocking => cfg!(target_os = "linux"),
    };
    on_this_system.then(|| pane_launch_in(pane, &open_pact_client::machine::system_folder()))
}

/// Opens a page of the system settings and does not wait for it.
#[cfg(feature = "client")]
pub fn open_pane(pane: open_pact_client::Pane) -> Result<(), String> {
    let (program, args) =
        pane_launch(pane).ok_or_else(|| "this page does not exist on this system".to_owned())?;
    let mut child = command(&program)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("{}: {e}", program.display()))?;
    // Reap the child; the exit status of a settings program says nothing about the page.
    std::thread::spawn(move || {
        child.wait().ok();
    });
    Ok(())
}

/// Quotes one word for a POSIX shell, so a shown command can be pasted back safely.
pub fn shell_quote(word: &str) -> String {
    let plain = !word.is_empty()
        && word
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_@%+=:,./-".contains(&byte));
    if plain {
        word.into()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

pub fn shell_line<S: AsRef<str>>(words: &[S]) -> String {
    words
        .iter()
        .map(|word| shell_quote(word.as_ref()))
        .collect::<Vec<_>>()
        .join(" ")
}

#[derive(Clone, Debug, Default)]
pub struct CommandLog {
    pub program: String,
    pub args: Vec<String>,
    pub stdout: String,
    pub stderr: String,
    pub exit: Option<i32>,
    pub end: End,
    pub stdin: Option<String>,
    /// The place of this call in the log of its runner.
    pub index: usize,
}

/// How a command ended, for the Terminal.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum End {
    /// It has not ended: it runs, or it was read before its end.
    #[default]
    Running,
    /// The process never started: the program is missing.
    NotStarted,
    /// It ended by itself: with an exit code, or without one when a signal ended it.
    Ended,
    /// The runner stopped it: the time was up, or its output could not be read.
    Killed,
}

impl CommandLog {
    pub fn display(&self) -> String {
        let words: Vec<&str> = std::iter::once(&self.program)
            .chain(self.args.iter())
            .map(String::as_str)
            .collect();
        shell_line(&words)
    }
}

/// The most bytes of each output stream that the log of a command that outlived its deadline keeps
/// for its late end: the exit code is what ends it, and the tail of the output is the cause that
/// is shown when it failed.
pub const LATE_TAIL: usize = 8 * 1024;

/// The last `max` bytes of `text`, cut at a character boundary.
pub fn tail_of(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    let mut start = text.len() - max;
    while !text.is_char_boundary(start) {
        start += 1;
    }
    text[start..].to_owned()
}

/// A callback for the end of a command that outlived its deadline, with its log as it ends. The
/// log holds the exit code and the last [`LATE_TAIL`] bytes of each stream.
type LateEnd = Arc<dyn Fn(&CommandLog) + Send + Sync>;

#[derive(Clone, Default)]
pub struct Runner {
    log: Arc<Mutex<Vec<CommandLog>>>,
    timeout: Option<Duration>,
    env: Vec<(String, String)>,
    /// The command gets no variable of this process, only `env`.
    clean_env: bool,
    /// A command that is still running at the deadline is left running, not stopped: the call
    /// returns its log with [`End::Running`], and the command's own record says how it ended later.
    keep_running: bool,
    /// What runs when a command that was left running at the deadline ends later (see
    /// [`Runner::reporting_late_end`]).
    late_end: Option<LateEnd>,
    /// The arguments that the log records in place of the real ones, for a command whose
    /// arguments hold a secret. The process still gets the real arguments.
    shown_args: Option<Vec<String>>,
}

/// The environment and the shown arguments can hold a secret, so only the settings of the runner
/// show.
impl std::fmt::Debug for Runner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Runner")
            .field("timeout", &self.timeout)
            .field("clean_env", &self.clean_env)
            .field("keep_running", &self.keep_running)
            .finish_non_exhaustive()
    }
}

/// How long a stopped command gets to be reaped, and how long its output may still arrive after a
/// read failure, before the call stops waiting.
const PIPE_GRACE: Duration = Duration::from_secs(1);

/// The most bytes that the runner keeps of one output stream. A stray process that writes without
/// end (`yes`) adds hundreds of MiB in 2 s, and copying them after the deadline held the call back
/// for seconds under load. The rest of the stream is read and dropped, so the writer never blocks.
const CAPTURE_LIMIT: usize = 16 * 1024 * 1024;

/// What the runner keeps of one output stream of a command: its first `CAPTURE_LIMIT` bytes, until
/// the call returns. A frozen capture keeps nothing more: a process that outlives the call may
/// still write to its pipe.
#[derive(Default)]
struct Capture {
    bytes: Vec<u8>,
    frozen: bool,
}

impl Capture {
    /// Keeps the data. True when the capture changed.
    fn add(&mut self, data: &[u8]) -> bool {
        if self.frozen || data.is_empty() {
            return false;
        }
        let room = CAPTURE_LIMIT.saturating_sub(self.bytes.len());
        if room == 0 {
            return false;
        }
        self.bytes.extend_from_slice(&data[..data.len().min(room)]);
        true
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.bytes).into_owned()
    }

    /// The text so far. Nothing is kept after it.
    fn freeze(&mut self) -> String {
        self.frozen = true;
        self.text()
    }
}

/// How often the read loop looks at the clock when no output arrives.
const TICK: Duration = Duration::from_millis(20);

/// A row of stdout is handed over in pieces of at most this many bytes, so output with no line end
/// does not wait for its end.
const ROW_PIECE: u64 = 64 * 1024;

/// Ends the command and every process in its group.
#[allow(unsafe_code, reason = "kill(2) on the process group of a command")]
fn kill_tree(child: &mut Child) {
    #[cfg(unix)]
    if let Ok(group) = i32::try_from(child.id()) {
        // SAFETY: kill(2) takes plain integers. The child leads its own group (process_group(0)),
        // and its pid stays taken while any process of the group lives.
        unsafe {
            libc::kill(-group, libc::SIGKILL);
        }
    }
    // The child may have ended already.
    child.kill().ok();
}

impl Runner {
    /// A runner that shares this one's log and stops each command after `timeout`.
    pub fn with_timeout(&self, timeout: Duration) -> Self {
        Self {
            timeout: Some(timeout),
            ..self.clone()
        }
    }

    /// A runner that shares this one's log and leaves a command that is still running at the
    /// deadline running (see [`End::Running`]) instead of stopping it. The call returns at the deadline
    /// and no longer reads the output.
    pub fn keeping_running(&self) -> Self {
        Self {
            keep_running: true,
            ..self.clone()
        }
    }

    /// A runner of a kept command (see [`Self::keeping_running`]) that calls `on_end` when a command
    /// that was left running at the deadline ends later, with its log: the exit code is in it, and
    /// each stream is cut to its last [`LATE_TAIL`] bytes. The call runs on the thread that reaps the
    /// command. It does not run for a command that ended in time.
    pub fn reporting_late_end(&self, on_end: impl Fn(&CommandLog) + Send + Sync + 'static) -> Self {
        Self {
            late_end: Some(Arc::new(on_end)),
            ..self.clone()
        }
    }

    /// A runner that shares this one's log and records `shown` as the arguments of each command,
    /// in place of the real ones.
    pub fn with_shown_args(&self, shown: Vec<String>) -> Self {
        Self {
            shown_args: Some(shown),
            ..self.clone()
        }
    }

    /// A runner that shares this one's log and adds `env` to each command.
    pub fn with_env(&self, env: &[(String, String)]) -> Self {
        Self {
            env: self.env.iter().chain(env.iter()).cloned().collect(),
            ..self.clone()
        }
    }

    /// A runner that shares this one's log and starts each command with exactly `env` and no
    /// variable of this process: for a command that runs a script as an administrator, which must
    /// not read what a user can put in the environment of the app.
    pub fn with_clean_env(&self, env: &[(String, String)]) -> Self {
        Self {
            env: env.to_vec(),
            clean_env: true,
            ..self.clone()
        }
    }

    /// A line in the log for a failure that no command made, such as a failed system call: `title`
    /// stands where the command would, and `text` is its error.
    pub fn note(&self, title: &str, text: &str) {
        self.log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(CommandLog {
                program: title.to_owned(),
                stderr: text.to_owned(),
                exit: Some(1),
                end: End::Ended,
                ..Default::default()
            });
    }

    /// Starts a command that outlives this app and does not wait for it: its output goes nowhere,
    /// and no console window shows. The log holds the command, with no result.
    pub fn start_detached(&self, program: &Path, args: &[String]) -> Result<(), String> {
        let mut command = command(program);
        command
            .args(args)
            .envs(self.env.iter().map(|(key, value)| (key, value)))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // A new process group, so that nothing that ends this app's group ends the command.
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x0800_0000 | 0x0000_0200);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        let child = command
            .spawn()
            .map_err(|e| format!("{}: {e}. Install the command and retry.", program.display()))?;
        self.log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(CommandLog {
                program: program.display().to_string(),
                args: self.shown_args.clone().unwrap_or_else(|| args.to_vec()),
                ..Default::default()
            });
        // Reap it if it ends while this app still runs.
        std::thread::spawn(move || {
            let mut child = child;
            // Reaping only; the exit status is of no use.
            child.wait().ok();
        });
        Ok(())
    }

    /// Replaces what the log keeps of the output of one call, the one whose `CommandLog::index`
    /// is `index`, for a command whose whole output is no use to the reader. Calls with the same
    /// program and arguments that overlap in time keep their own entries.
    pub fn replace_stdout(&self, index: usize, stdout: String) {
        let mut log = self.log.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = log.get_mut(index) {
            entry.stdout = stdout;
        }
    }

    pub fn logs(&self) -> Vec<CommandLog> {
        self.log.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn run(&self, program: &Path, args: &[String]) -> Result<CommandLog, String> {
        self.stream(program, args, |_| {})
    }

    /// Like `run`, and it gives the index of the log entry of the call, also when the call fails.
    pub fn run_logged(
        &self,
        program: &Path,
        args: &[String],
    ) -> (usize, Result<CommandLog, String>) {
        let (index, outcome) = self.execute_indexed(program, args, None, |_| {});
        (index, outcome.and_then(strict))
    }

    /// Like `stream_any`, and it gives the index of the log entry of the call, also when the call
    /// fails.
    pub fn stream_any_logged(
        &self,
        program: &Path,
        args: &[String],
        line: impl FnMut(&str),
    ) -> (usize, Result<CommandLog, String>) {
        self.execute_indexed(program, args, None, line)
    }

    pub fn stream(
        &self,
        program: &Path,
        args: &[String],
        line: impl FnMut(&str),
    ) -> Result<CommandLog, String> {
        strict(self.execute(program, args, None, line)?)
    }

    /// Like `stream`, but a command that ran and exited with a nonzero code is not an error.
    pub fn stream_any(
        &self,
        program: &Path,
        args: &[String],
        line: impl FnMut(&str),
    ) -> Result<CommandLog, String> {
        self.execute(program, args, None, line)
    }

    pub fn input(
        &self,
        program: &Path,
        args: &[String],
        input: &str,
    ) -> Result<CommandLog, String> {
        strict(self.execute(program, args, Some(input.to_owned()), |_| {})?)
    }

    /// Like `input`, but a command that ran and exited with a nonzero code is not an error.
    pub fn input_any(
        &self,
        program: &Path,
        args: &[String],
        input: &str,
    ) -> Result<CommandLog, String> {
        self.execute(program, args, Some(input.to_owned()), |_| {})
    }

    fn execute(
        &self,
        program: &Path,
        args: &[String],
        input: Option<String>,
        line: impl FnMut(&str),
    ) -> Result<CommandLog, String> {
        self.execute_indexed(program, args, input, line).1
    }

    /// Like `execute`, and it gives the index of the log entry of the call, also when the call fails.
    fn execute_indexed(
        &self,
        program: &Path,
        args: &[String],
        input: Option<String>,
        mut line: impl FnMut(&str),
    ) -> (usize, Result<CommandLog, String>) {
        let mut entry = CommandLog {
            program: program.display().to_string(),
            args: self.shown_args.clone().unwrap_or_else(|| args.to_vec()),
            stdin: input.clone(),
            ..Default::default()
        };
        let index = {
            let mut log = self.log.lock().unwrap_or_else(|e| e.into_inner());
            let index = log.len();
            entry.index = index;
            log.push(entry.clone());
            index
        };
        // One deadline for the whole call: the start, the input, the output and the end.
        let deadline = self.timeout.map(|timeout| Instant::now() + timeout);
        let result = (|| {
            let mut command = command(program);
            if self.clean_env {
                command.env_clear();
            }
            command
                .args(args)
                .envs(self.env.iter().map(|(key, value)| (key, value)))
                .stdin(if input.is_some() {
                    Stdio::piped()
                } else {
                    Stdio::null()
                })
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            // The command leads its own process group, so a timeout can end the processes that it
            // started too. One of them would keep the output pipes open, and the read would never end.
            #[cfg(unix)]
            {
                use std::os::unix::process::CommandExt;
                command.process_group(0);
            }
            let mut child = command.spawn().map_err(|e| {
                entry.end = End::NotStarted;
                format!("{}: {e}. Install the command and retry.", program.display())
            })?;
            let stderr = child.stderr.take().ok_or("Missing command stderr")?;
            let stdout = child.stdout.take().ok_or("Missing command stdout")?;
            let stdin = child.stdin.take();
            let writer = input.map(|input| {
                std::thread::spawn(move || {
                    stdin
                        .ok_or_else(|| std::io::Error::other("Missing command stdin"))?
                        .write_all(input.as_bytes())
                })
            });
            // The pipes are read on threads of their own: after the deadline this function stops
            // waiting for them, and returns what was read so far.
            let errors = Arc::new(Mutex::new(Capture::default()));
            let reader = {
                let errors = errors.clone();
                std::thread::spawn(move || {
                    let mut stderr = stderr;
                    let mut chunk = [0u8; 4096];
                    loop {
                        let read = stderr.read(&mut chunk)?;
                        if read == 0 {
                            return Ok::<_, std::io::Error>(());
                        }
                        errors
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .add(&chunk[..read]);
                    }
                })
            };
            let (rows, incoming) = channel::<std::io::Result<Vec<u8>>>();
            // A kept command goes on after the call returns and still writes: its output is read and
            // dropped, so a write of the command never meets a closed pipe and fails.
            let keep_reading = self.keep_running;
            std::thread::spawn(move || {
                let mut stdout = BufReader::new(stdout);
                loop {
                    let mut row = Vec::new();
                    let sent = match stdout.by_ref().take(ROW_PIECE).read_until(b'\n', &mut row) {
                        Ok(0) => return,
                        Ok(_) => rows.send(Ok(row)),
                        Err(error) => {
                            // The reader left; nobody is left to tell.
                            rows.send(Err(error)).ok();
                            return;
                        }
                    };
                    if sent.is_err() && !keep_reading {
                        return;
                    }
                }
            });
            // The deadline is checked on every pass, so that output which never stops cannot hold
            // the call past it.
            let mut timed_out = false;
            let mut stdout = Capture::default();
            let read_result = loop {
                let wait = match deadline {
                    Some(deadline) => {
                        let left = deadline.saturating_duration_since(Instant::now());
                        if left.is_zero() {
                            timed_out = true;
                            break Ok::<_, String>(());
                        }
                        left.min(TICK)
                    }
                    None => TICK,
                };
                match incoming.recv_timeout(wait) {
                    Ok(Ok(row)) => {
                        if stdout.add(&row) {
                            line(String::from_utf8_lossy(&row).trim_end_matches(['\n', '\r']));
                            entry.stdout = stdout.text();
                            self.log.lock().unwrap_or_else(|e| e.into_inner())[index] =
                                entry.clone();
                        }
                    }
                    Ok(Err(error)) => break Err(error.to_string()),
                    Err(RecvTimeoutError::Disconnected) => break Ok(()),
                    Err(RecvTimeoutError::Timeout) => {}
                }
            };
            if (timed_out && !self.keep_running) || read_result.is_err() {
                kill_tree(&mut child);
            }
            // The output is complete, but the process, the stderr reader and the stdin writer can
            // still be busy: a background process of the command holds the pipes. They get until
            // the same deadline. A stopped command gets a moment to be reaped.
            let mut wait_end = if timed_out {
                Some(Instant::now() + PIPE_GRACE)
            } else if read_result.is_err() {
                let grace = Instant::now() + PIPE_GRACE;
                Some(deadline.map_or(grace, |deadline| deadline.min(grace)))
            } else {
                deadline
            };
            let mut status = None;
            loop {
                if status.is_none() {
                    status = child.try_wait().map_err(|e| e.to_string())?;
                }
                let drained = reader.is_finished()
                    && writer.as_ref().is_none_or(|writer| writer.is_finished());
                if status.is_some() && (drained || timed_out) {
                    break;
                }
                // A kept command is left alone at the deadline: no grace, no kill.
                if timed_out && self.keep_running {
                    break;
                }
                if wait_end.is_some_and(|end| Instant::now() >= end) {
                    if timed_out || read_result.is_err() {
                        break;
                    }
                    timed_out = true;
                    if !self.keep_running {
                        kill_tree(&mut child);
                    }
                    wait_end = Some(Instant::now() + PIPE_GRACE);
                    continue;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            entry.exit = status.and_then(|status| status.code());
            // A kept command that is still running at the deadline is not stopped: its process goes
            // on, and a thread reaps it when it ends.
            let left_running =
                timed_out && self.keep_running && status.is_none() && read_result.is_ok();
            let stopped = (timed_out && !self.keep_running) || read_result.is_err();
            entry.end = if stopped {
                End::Killed
            } else if left_running {
                End::Running
            } else {
                End::Ended
            };
            // The pipes may still be open in a process that left the group: take what the reader
            // has so far and leave it behind.
            entry.stderr = errors.lock().unwrap_or_else(|e| e.into_inner()).freeze();
            if left_running {
                let late_end = self.late_end.clone();
                // The thread that waits for the command lives as long as the command, so it keeps no
                // more than the bounded tail of each stream (see [`LATE_TAIL`]), not the capture.
                let mut ended = CommandLog {
                    program: entry.program.clone(),
                    args: entry.args.clone(),
                    stdout: tail_of(&entry.stdout, LATE_TAIL),
                    stderr: tail_of(&entry.stderr, LATE_TAIL),
                    exit: entry.exit,
                    end: entry.end,
                    stdin: None,
                    index: entry.index,
                };
                std::thread::spawn(move || {
                    let mut child = child;
                    let status = child.wait();
                    if let Some(late_end) = late_end {
                        ended.exit = status.ok().and_then(|status| status.code());
                        ended.end = End::Ended;
                        late_end(&ended);
                    }
                });
                return Ok(());
            }
            if stopped && timed_out {
                return Err(format!(
                    "{} did not finish within {} seconds and was stopped.",
                    program.display(),
                    self.timeout.unwrap_or_default().as_secs()
                ));
            }
            if reader.is_finished() {
                reader
                    .join()
                    .map_err(|_| "stderr reader stopped")?
                    .map_err(|e| e.to_string())?;
            }
            let write_result = writer
                .filter(|writer| writer.is_finished())
                .map(|writer| {
                    writer
                        .join()
                        .map_err(|_| "stdin writer stopped".to_owned())
                        .and_then(|result| result.map_err(|e| e.to_string()))
                })
                .transpose();
            read_result?;
            if status.is_some_and(|status| status.success()) {
                write_result?;
            }
            Ok(())
        })();
        if let Err(error) = &result
            && entry.stderr.is_empty()
            && entry.stdout.is_empty()
        {
            entry.stderr = error.clone();
        }
        self.log.lock().unwrap_or_else(|e| e.into_inner())[index] = entry.clone();
        (index, result.map(|()| entry))
    }

    pub fn json<T: DeserializeOwned>(&self, program: &Path, args: &[String]) -> Result<T, String> {
        let output = self.run(program, args)?;
        serde_json::from_str(&output.stdout)
            .map_err(|e| format!("Invalid JSON from {}: {e}", program.display()))
    }

    /// For commands whose complete report can come with a nonzero exit code. A document that
    /// parses is the answer at any exit code; otherwise the command's own error is shown.
    pub fn report<T: DeserializeOwned>(
        &self,
        program: &Path,
        args: &[String],
    ) -> Result<T, String> {
        let log = self.execute(program, args, None, |_| {})?;
        match serde_json::from_str(&log.stdout) {
            Ok(report) => Ok(report),
            Err(error) if log.exit == Some(0) => {
                Err(format!("Invalid JSON from {}: {error}", program.display()))
            }
            Err(_) => Err(command_error(&log)),
        }
    }
}

fn strict(log: CommandLog) -> Result<CommandLog, String> {
    if log.exit == Some(0) {
        Ok(log)
    } else {
        Err(command_error(&log))
    }
}

pub fn args(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| (*word).into()).collect()
}

fn error_text(text: &str) -> Option<String> {
    let value = serde_json::from_str::<serde_json::Value>(text).ok()?;
    value.get("error")?.as_str().map(str::to_owned)
}

/// The message of a failed command: its JSON `error` (the whole output, or its last line, as
/// NDJSON commands end with it), then stderr, then the raw output.
pub fn command_error(log: &CommandLog) -> String {
    if let Some(error) = error_text(&log.stdout).or_else(|| {
        log.stdout
            .lines()
            .rev()
            .find(|row| !row.trim().is_empty())
            .and_then(error_text)
    }) {
        return error;
    }
    if !log.stderr.trim().is_empty() {
        log.stderr.trim().into()
    } else {
        format!("Command exited {:?}: {}", log.exit, log.stdout.trim())
    }
}

#[cfg(all(test, feature = "client"))]
mod pane_tests {
    use super::*;
    use open_pact_client::Pane;

    /// Two folders hold a `control.exe`, and the one that `PATH` names first is not the system's.
    #[test]
    fn a_pane_starts_the_system_program_and_never_the_first_one_on_path() {
        let system = tempfile::tempdir().unwrap();
        let planted = tempfile::tempdir().unwrap();
        for folder in [&system, &planted] {
            std::fs::write(folder.path().join("control.exe"), "").unwrap();
        }
        let path = std::env::join_paths([planted.path(), system.path()]).unwrap();
        // The bare name finds the planted file: this is what the pane must not do.
        assert_eq!(
            resolve_program(&path, Path::new("control.exe")),
            planted.path().join("control.exe")
        );
        let (program, args) = pane_launch_in(Pane::WindowsScreenSaver, system.path());
        assert_eq!(program, system.path().join("control.exe"));
        assert_eq!(args, [OsString::from("desk.cpl,,@screensaver")]);
        assert_eq!(resolve_program(&path, &program), program);
    }

    /// A new page does not compile until this match names it, and `PANES` lists it.
    fn place(pane: Pane) -> usize {
        match pane {
            Pane::WindowsScreenSaver => 0,
            Pane::WindowsUpdate => 1,
            Pane::WindowsSecurityVirus => 2,
            Pane::WindowsFirewall => 3,
            Pane::WindowsAppBrowser => 4,
            Pane::BitLocker => 5,
            Pane::EventViewer => 6,
            Pane::WindowsRecovery => 7,
            Pane::WindowsOtherUsers => 8,
            Pane::DeviceEncryption => 9,
            Pane::MacFileVault => 10,
            Pane::MacFirewall => 11,
            Pane::MacSoftwareUpdate => 12,
            Pane::MacUsers => 13,
            Pane::MacLockScreen => 14,
            Pane::KdeScreenLocking => 15,
        }
    }

    const MAC_PANES: [Pane; 5] = [
        Pane::MacFileVault,
        Pane::MacFirewall,
        Pane::MacSoftwareUpdate,
        Pane::MacUsers,
        Pane::MacLockScreen,
    ];

    const LINUX_PANES: [Pane; 1] = [Pane::KdeScreenLocking];

    const PANES: [Pane; 10] = [
        Pane::WindowsScreenSaver,
        Pane::WindowsUpdate,
        Pane::WindowsSecurityVirus,
        Pane::WindowsFirewall,
        Pane::WindowsAppBrowser,
        Pane::BitLocker,
        Pane::EventViewer,
        Pane::WindowsRecovery,
        Pane::WindowsOtherUsers,
        Pane::DeviceEncryption,
    ];

    #[test]
    fn every_page_is_listed_once() {
        let places: Vec<usize> = PANES
            .iter()
            .chain(&MAC_PANES)
            .chain(&LINUX_PANES)
            .copied()
            .map(place)
            .collect();
        assert_eq!(
            places,
            (0..PANES.len() + MAC_PANES.len() + LINUX_PANES.len()).collect::<Vec<_>>()
        );
    }

    #[test]
    fn every_page_of_macos_starts_open_by_its_full_path_with_a_fixed_address() {
        for pane in MAC_PANES {
            let (program, args) = pane_launch_in(pane, Path::new("/unused"));
            assert_eq!(program, PathBuf::from("/usr/bin/open"), "{pane:?}");
            assert_eq!(args.len(), 1, "{pane:?}");
            assert!(
                args[0]
                    .to_string_lossy()
                    .starts_with("x-apple.systempreferences:"),
                "{pane:?}: {args:?}"
            );
        }
    }

    #[test]
    fn a_page_of_macos_opens_only_on_macos() {
        for pane in MAC_PANES {
            assert_eq!(
                pane_launch(pane).is_some(),
                cfg!(target_os = "macos"),
                "{pane:?}"
            );
        }
    }

    #[test]
    fn every_page_of_windows_starts_one_known_program_by_its_full_path_with_a_fixed_link() {
        let windows = tempfile::tempdir().unwrap();
        let system = windows.path().join("System32");
        for pane in PANES {
            let (program, args) = pane_launch_in(pane, &system);
            assert!(program.is_absolute(), "{pane:?}: {program:?}");
            let name = program.file_name().and_then(|name| name.to_str()).unwrap();
            assert!(
                ["control.exe", "explorer.exe", "mmc.exe"].contains(&name),
                "{pane:?}: {program:?}"
            );
            // explorer.exe lives in the Windows folder; the other two in the system folder.
            let folder = if name == "explorer.exe" {
                windows.path()
            } else {
                system.as_path()
            };
            assert_eq!(program, folder.join(name), "{pane:?}");
            assert!(!args.is_empty(), "{pane:?}");
            // The console that mmc.exe opens is a file of the system folder, by its full path.
            if name == "mmc.exe" {
                assert_eq!(
                    args,
                    [system.join("eventvwr.msc").into_os_string()],
                    "{pane:?}"
                );
                continue;
            }
            let args: Vec<String> = args
                .iter()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect();
            for arg in &args {
                assert!(!arg.contains(['&', '|', ';', '"', '%']), "{pane:?}: {arg}");
            }
            if name == "explorer.exe" {
                assert!(
                    args[0].starts_with("ms-settings:")
                        || args[0].starts_with("windowsdefender://"),
                    "{pane:?}: {args:?}"
                );
            }
        }
    }

    #[test]
    fn a_page_of_windows_opens_only_on_windows() {
        for pane in PANES {
            assert_eq!(pane_launch(pane).is_some(), cfg!(windows), "{pane:?}");
        }
    }

    #[test]
    fn a_page_of_linux_opens_only_on_linux() {
        for pane in LINUX_PANES {
            assert_eq!(
                pane_launch(pane).is_some(),
                cfg!(target_os = "linux"),
                "{pane:?}"
            );
        }
    }

    /// The KDE pane starts a full path.
    #[test]
    fn the_linux_pane_opens_its_page_by_full_path() {
        let folder = Path::new("/nowhere");
        let (program, args) = pane_launch_in(Pane::KdeScreenLocking, folder);
        assert_eq!(program, Path::new("/usr/bin/systemsettings"));
        assert_eq!(args, ["kcm_screenlocker"]);
    }
}

#[cfg(test)]
mod capture_tests {
    use super::Capture;

    #[test]
    fn a_capture_keeps_all_of_it_until_it_is_frozen_and_nothing_after() {
        let mut capture = Capture::default();
        assert!(!capture.add(b""));
        assert!(capture.add(b"first\n"));
        let big = vec![b'x'; 3 * 1024 * 1024];
        assert!(capture.add(&big));
        assert_eq!(capture.text().len(), 6 + big.len());
        let frozen = capture.freeze();
        assert_eq!(frozen.len(), 6 + big.len());
        assert!(!capture.add(b"more"), "a frozen capture keeps nothing");
        assert_eq!(capture.text().len(), 6 + big.len());
    }

    #[test]
    fn a_character_split_between_two_pieces_comes_back_whole() {
        let mut capture = Capture::default();
        let bytes = "ř".as_bytes();
        capture.add(&bytes[..1]);
        capture.add(&bytes[1..]);
        assert_eq!(capture.text(), "ř");
    }
}
