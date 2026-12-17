//! The native reads of the Windows checks. One thread enters a COM apartment and runs the sections
//! one after the other. Each section hands its `key`/value pairs to the caller as it ends, so a
//! section that still runs at the deadline loses only its own keys.
//!
//! Every section emits the exact strings that windows.ps1 emitted, and every error ends in the
//! fallback value that the PowerShell `catch` gave. The parsers in windows.rs stay as they are.

mod bitlocker;
mod browsers;
mod com;
mod defender;
mod dism;
mod error;
mod eventlog;
mod firewall;
mod localtime;
mod power;
mod registry;
mod registry_sections;
mod security_sections;
mod token;
mod updates;
mod user_file;
mod user_hives;
mod win32_sections;
mod wmi;

use std::cell::OnceCell;
use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};

use super::logic::defender::Status;
use error::ReadError;

/// What a section may need to know about the machine and the caller.
struct Ctx {
    /// The token has BUILTIN\Administrators enabled: an elevated token or SYSTEM.
    admin: bool,
    /// The token user is SYSTEM.
    system: bool,
    /// `%SystemDrive%`, such as `C:`.
    system_drive: String,
    /// `%windir%`, such as `C:\Windows`.
    windir: String,
    /// The time of the batch, in Unix seconds.
    now: i64,
    /// `Get-MpComputerStatus`, read once for every section that needs it.
    defender: OnceCell<Result<Status, ReadError>>,
}

impl Ctx {
    fn defender(&self) -> &Result<Status, ReadError> {
        self.defender.get_or_init(defender::status)
    }
}

/// What one section produced: its `key`/value pairs, and the errors that made it fall back.
#[derive(Default)]
struct Output {
    pairs: Vec<(&'static str, String)>,
    errors: Vec<String>,
}

impl Output {
    fn emit(&mut self, key: &'static str, value: impl Into<String>) {
        self.pairs.push((key, value.into()));
    }

    /// Records why a read fell back. The fallback value itself goes out through `emit`.
    fn note(&mut self, what: &str, error: &ReadError) {
        self.errors.push(format!("{what}: {error}"));
    }
}

/// UTF-16 text with the terminating NUL that a Win32 function reads.
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

type Section = (&'static str, fn(&Ctx) -> Output);

/// The sections in run order.
const SECTIONS: &[Section] = &[
    ("bitlocker", bitlocker::read),
    ("firewall", firewall::read),
    ("antimalware", security_sections::antimalware),
    ("preboot", security_sections::preboot),
    ("fve_startup", registry_sections::fve_startup),
    ("defender_ages", security_sections::defender_ages),
    ("defender_state", security_sections::defender_state),
    ("uptime", security_sections::uptime),
    ("security_cleared", eventlog::security_cleared),
    ("logs", eventlog::logs),
    ("desktop", registry_sections::desktop),
    ("power_lock", power::read),
    ("os", registry_sections::os),
    ("process_audit", win32_sections::process_audit),
    ("powershell_logging", registry_sections::powershell_logging),
    ("password_min_length", win32_sections::password_min_length),
    ("work_account", win32_sections::work_account),
    ("os_auto_updates", updates::auto_updates),
    ("patch_date", updates::patch_date),
    ("browsers", browsers::read),
];

enum Message {
    Section {
        name: &'static str,
        output: Output,
        elapsed: Duration,
    },
    Done,
}

/// The values of one batch, and how the run went.
pub(super) struct Collected {
    pub(super) values: BTreeMap<String, String>,
    pub(super) diagnostics: String,
    pub(super) completed: bool,
}

/// A collector thread that runs.
pub(super) struct Running {
    receiver: mpsc::Receiver<Message>,
    started: Instant,
    spawn_error: Option<String>,
}

/// Starts the collector thread and returns at once.
pub(super) fn start() -> Running {
    let (sender, receiver) = mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name("windows-reads".to_owned())
        .spawn(move || worker(&sender));
    Running {
        receiver,
        started: Instant::now(),
        spawn_error: spawned.err().map(|error| error.to_string()),
    }
}

fn worker(sender: &mpsc::Sender<Message>) {
    let _apartment = com::Apartment::enter(com::Kind::Multi);
    let (ctx, context_errors, admin_read) = context();
    let context_sent = Message::Section {
        name: "context",
        output: Output {
            // Whether this run had the administrator right: the checks that it gates say so when
            // they have no value. A token that cannot be read says nothing, so no check claims
            // that it ran without the right.
            pairs: if admin_read {
                vec![("admin", String::from(if ctx.admin { "1" } else { "0" }))]
            } else {
                Vec::new()
            },
            errors: context_errors,
        },
        elapsed: Duration::ZERO,
    };
    if sender.send(context_sent).is_err() {
        return;
    }
    for (name, section) in SECTIONS {
        let begin = Instant::now();
        let output = catch_unwind(AssertUnwindSafe(|| section(&ctx))).unwrap_or_else(|_| Output {
            pairs: Vec::new(),
            errors: vec![format!("{name}: the section panicked")],
        });
        let message = Message::Section {
            name,
            output,
            elapsed: begin.elapsed(),
        };
        if sender.send(message).is_err() {
            return;
        }
    }
    sender.send(Message::Done).ok();
}

/// Who runs the check and where, and whether the administrator right could be read at all. A token
/// that cannot be read counts as a standard user for the checks, and says nothing in the batch.
fn context() -> (Ctx, Vec<String>, bool) {
    let mut errors = Vec::new();
    let mut flag = |what: &str, answer: Result<bool, ReadError>| {
        answer.unwrap_or_else(|error| {
            errors.push(format!("{what}: {error}"));
            false
        })
    };
    let administrator = token::is_administrator();
    let admin_read = administrator.is_ok();
    let admin = flag("administrator", administrator);
    let system = flag("SYSTEM", token::is_system());
    let ctx = Ctx {
        admin,
        system,
        system_drive: std::env::var("SystemDrive").unwrap_or_default(),
        windir: std::env::var("windir").unwrap_or_default(),
        now: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
            .unwrap_or_default(),
        defender: OnceCell::new(),
    };
    (ctx, errors, admin_read)
}

impl Running {
    /// Takes what the thread has produced until it ends or `timeout` after the start has passed.
    /// A section that is still running then leaves its keys out and the batch is not complete.
    pub(super) fn finish(self, timeout: Duration) -> Collected {
        let deadline = self.started + timeout;
        let mut values = BTreeMap::new();
        let mut timings = Vec::new();
        let mut errors = Vec::new();
        let mut completed = false;
        if let Some(error) = &self.spawn_error {
            errors.push(format!("could not start the thread: {error}"));
        }
        while self.spawn_error.is_none() {
            match self
                .receiver
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            {
                Ok(Message::Section {
                    name,
                    output,
                    elapsed,
                }) => {
                    timings.push(format!("{name} {}ms", elapsed.as_millis()));
                    errors.extend(output.errors);
                    values.extend(output.pairs.into_iter().map(|(k, v)| (k.to_owned(), v)));
                }
                Ok(Message::Done) => {
                    completed = true;
                    break;
                }
                Err(RecvTimeoutError::Timeout) => {
                    errors.push(format!("timed out after {timeout:?}"));
                    break;
                }
                Err(RecvTimeoutError::Disconnected) => {
                    errors.push("the thread ended early".to_owned());
                    break;
                }
            }
        }
        let diagnostics = format!(
            "native reads: completed={completed}, elapsed={:?}, sections=[{}], errors=[{}]",
            self.started.elapsed(),
            timings.join(", "),
            errors.join("; ")
        );
        Collected {
            values,
            diagnostics,
            completed,
        }
    }
}
