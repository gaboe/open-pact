//! One window per app and install per Windows session. The client and the admin app each create a
//! named mutex (`Local\open-pact-<app>-<install>-window`) at start; `<install>` is a hash of the
//! path of the exe, so the exe of another install (a Scoop copy beside an MSI copy) is another app
//! and opens its own window. A process that finds the mutex already there brings the window of the
//! first one to the front and ends with the exit code 0, before it opens a window or reads any
//! outcome file.
//!
//! A second process that was given a join link hands it to the open window with a message, never
//! through a file. The open window owns a hidden window of its own class (`open-pact-<app>-<install>-links`).
//! The second process looks for it among the windows of its own desktop, so a link never reaches
//! another session, and sends a link only to a window that a process of its own exe owns: a class
//! name is no proof, any process may register one. It sends the link with `WM_COPYDATA`
//! (`SendMessageTimeoutW`). The send is synchronous: the window has taken the link, or refused it,
//! when the call returns, so a link that was answered arrives once, and links arrive in the order
//! they were sent. The window refuses a link when its queue is full, so no link is accepted and then
//! dropped. The window lets no message of a process of a lower integrity level through (Windows
//! blocks it), so an app that runs as administrator takes no link from a normal process: the
//! sender shows the link in a message box.
//! Two windows of one app are the premise of most races between the readers of the update outcome
//! and of the restart: with one window no second reader exists.
#![cfg_attr(
    dylint_lib = "gmac_lints",
    allow(large_file, reason = "split pending; tracked by the 800-line cap")
)]

use std::path::Path;

use crate::link::SCHEME;
use crate::update::App;

/// What a starting process does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Start {
    /// No window of this app exists in the session: open one.
    Open,
    /// A window exists: bring it to the front and end.
    HandOver,
}

/// What the creation of the mutex said.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Claim {
    /// The mutex is new: this process holds the window of the app.
    Created,
    /// Another process of this session holds it.
    Existed,
    /// Windows refused the access to a mutex that is there: another account of this session holds it
    /// (its rights do not let this account open it).
    Denied,
    /// The mutex could not be created for another reason.
    Failed,
}

/// The decision for a process by what the mutex said. A mutex that Windows keeps from this account
/// is a mutex that exists. Only a failure that says nothing about a first window opens one.
pub fn decide(claim: Claim) -> Start {
    match claim {
        Claim::Existed | Claim::Denied => Start::HandOver,
        Claim::Created | Claim::Failed => Start::Open,
    }
}

/// The exe as one name for one file: written in full when the file exists (the 8.3 form and the
/// long form of a path are the same file), without the `\\?\` prefix, in lower case, with `\` only.
fn exe_identity(exe: &Path) -> ExeIdentity {
    let (full, canonical) = match std::fs::canonicalize(exe) {
        Ok(full) => (full.clone(), Some(full)),
        Err(_) => (exe.to_path_buf(), None),
    };
    let text = full.to_string_lossy().replace('/', "\\");
    ExeIdentity {
        text: text.strip_prefix(r"\\?\").unwrap_or(&text).to_owned(),
        exact: canonical.is_some(),
        canonical,
    }
}

/// The name of one exe file. `text` keeps the case that the system gave: a folder that tells
/// `A` from `a` holds two files under two names. When the system could not write the path in full
/// (`exact` is false), the case of the text is not known to be the file's, and a comparison with
/// it ignores case.
#[derive(Clone, Debug)]
struct ExeIdentity {
    text: String,
    exact: bool,
    /// The path that `canonicalize` returned, unchanged; None when it failed.
    canonical: Option<std::path::PathBuf>,
}

impl ExeIdentity {
    /// Whether both names stand for the same exe.
    #[cfg_attr(
        not(any(windows, test)),
        allow(dead_code, reason = "only the Windows start and the tests use it")
    )]
    fn matches(&self, other: &ExeIdentity) -> bool {
        if self.exact && other.exact {
            self.text == other.text
        } else {
            self.text.eq_ignore_ascii_case(&other.text)
        }
    }

    /// Whether both names are written in full and are the same exe, compared literally. The link handoff needs proof of
    /// the same file: a name the system could not write in full is no proof.
    #[cfg_attr(
        not(any(windows, test)),
        allow(dead_code, reason = "only the Windows start and the tests use it")
    )]
    fn is_exactly(&self, other: &ExeIdentity) -> bool {
        match (&self.canonical, &other.canonical) {
            (Some(a), Some(b)) => a.as_os_str() == b.as_os_str(),
            _ => false,
        }
    }
}

/// A short name of the install that `exe` belongs to: the hash (FNV-1a, 64 bit) of its path.
pub fn install_key(exe: &Path) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in exe_identity(exe).text.to_ascii_lowercase().bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{hash:016x}")
}

/// The argument that tells a process which process started it and is about to end (the restart as
/// administrator gives it). The next argument is the process id.
pub const AFTER_PID: &str = "--after-pid";

/// The most a start waits for the process of `--after-pid` to end.
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only the Windows start uses it")
)]
const PARENT_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// The start step before the single-window claim: waits for the process that `--after-pid` names,
/// through `wait` (the real wait on Windows, a recorder in tests). Returns the pid it waited for.
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only the Windows start uses it")
)]
fn wait_for_starter(
    arguments: impl IntoIterator<Item = String>,
    own: u32,
    wait: impl FnOnce(u32),
) -> Option<u32> {
    let pid = parent_to_wait_for(arguments, own)?;
    wait(pid);
    Some(pid)
}

/// The process id that `--after-pid` names in `arguments`, unless it is missing, is no number, is 0,
/// or is the id of this process (`own`): a process never waits for itself.
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only the Windows start uses it")
)]
fn parent_to_wait_for(arguments: impl IntoIterator<Item = String>, own: u32) -> Option<u32> {
    let mut arguments = arguments.into_iter();
    while let Some(argument) = arguments.next() {
        if argument == AFTER_PID {
            return arguments
                .next()
                .and_then(|pid| pid.parse::<u32>().ok())
                .filter(|pid| *pid != 0 && *pid != own);
        }
    }
    None
}

/// The name of the mutex of `app` for the install `key`. A `Local` name is the same for every
/// process of a session and is not seen by another session.
pub fn mutex_name(app: App, key: &str) -> String {
    format!("Local\\open-pact-{}-{key}-window", app.name())
}

/// Claims the window of `app` for this process. When another process of this session holds it for
/// this exe, the window with `title` comes to the front, the join links of the command line go to
/// it (see the module text), and this process ends with the exit code 0. A window that does not
/// show up in a few seconds (the first process is still starting, or is gone) is no reason to end:
/// this process opens its own, with its own link. A link that could not be handed over is shown in
/// a message box, never written to a file. Off Windows nothing is claimed: macOS hands a link to the
/// running app itself (see `Application::on_open_urls`), and Linux is not supported.
#[allow(
    clippy::print_stderr,
    reason = "the text is the answer of a console start, and the message box is for the others"
)]
pub fn claim_or_exit(app: App, title: &str) {
    #[cfg(windows)]
    {
        // A restart as administrator starts this process while the old one still closes and holds
        // the mutex: wait for it, or this process would hand its start to a window that is going.
        wait_for_starter(std::env::args().skip(1), std::process::id(), |pid| {
            windows::wait_for_exit(pid, PARENT_WAIT)
        });
        if refuse_while_updating(windows::update_lock(crate::update::SCOOP_UPDATE_LOCK)) {
            windows::message(title, UPDATE_RUNNING_TEXT);
            std::process::exit(0);
        }
        let exe = std::env::current_exe().unwrap_or_default();
        let key = install_key(&exe);
        if decide(windows::claim(&mutex_name(app, &key))) != Start::HandOver {
            if let Some(folder) = crate::update::outcome_dir() {
                remove_legacy_link_files(&folder, app, &key, std::time::SystemTime::now());
            }
            return;
        }
        let identity = exe_identity(&exe);
        let class = link_window_class(app, &key);
        let started = std::time::Instant::now();
        if !wait_for_window(
            || windows::bring_to_front(title, &identity),
            || windows::find_link_window(&class, &identity).is_some(),
            || windows::owner_state(&identity),
            || started.elapsed(),
            || std::thread::sleep(std::time::Duration::from_millis(100)),
        ) {
            return;
        }
        let links = link_arguments();
        if !links.is_empty() {
            let failed = hand_links(
                &links,
                || windows::find_link_window(&class, &identity),
                |window, payload| windows::send_link(*window, payload),
                || windows::owner_state(&identity),
                || started.elapsed(),
                || std::thread::sleep(std::time::Duration::from_millis(100)),
            );
            if !failed.is_empty() {
                let text = not_handed_text(&failed);
                eprintln!("{text}");
                windows::message(title, &text);
            }
        }
        std::process::exit(0);
    }
    #[cfg(not(windows))]
    {
        let _ = (app, title);
    }
}

/// Opens the hidden window that takes the join links of second processes into `queue`, where a link
/// given at start goes too, so both start the same flow. The window lives on a thread of its own
/// until the process ends. It takes a link only when the queue has a free slot, so the sender
/// learns of a link that would be dropped. Call it once, in the process that holds the window of
/// `app`.
#[cfg(windows)]
pub fn receive_links(app: App, queue: crate::link::LinkQueue) -> Result<String, String> {
    let key = install_key(&std::env::current_exe().unwrap_or_default());
    let class = link_window_class(app, &key);
    receive_links_in(&class, queue)?;
    Ok(format!(
        "A second start hands its link to this window ({class})"
    ))
}

#[cfg(windows)]
fn receive_links_in(class: &str, queue: crate::link::LinkQueue) -> Result<isize, String> {
    windows::open_link_window(class, Box::new(move |link| queue.try_push(link)))
}

/// What a look at the mutex of the Scoop update said.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateLock {
    /// No update script runs.
    Free,
    /// An update script holds it.
    Held,
    /// Windows refused the access to a mutex that is there: another account's script holds it.
    Denied,
}

/// An app that starts while the Scoop update script runs does not open: Scoop would see its process
/// and skip the update, and the script would open the old version again.
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only the Windows start uses it")
)]
pub fn refuse_while_updating(lock: UpdateLock) -> bool {
    lock != UpdateLock::Free
}

#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only the Windows start uses it")
)]
const UPDATE_RUNNING_TEXT: &str = "open-pact is being updated. It opens again when the update ends. Open it again in a minute if it does not.";

/// How long a second process looks for the window of the first one without asking whether that
/// process still runs.
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only the Windows start uses it")
)]
const WINDOW_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// The longest a second process waits for the window of a first one that is still there.
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only the Windows start uses it")
)]
const WINDOW_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// Whether a process of the exe that holds the mutex still runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    /// A process of the exe runs.
    Alive,
    /// No process of the exe runs.
    Gone,
    /// This account may not ask about some process (access denied): the owner may be one of them.
    Unknown,
}

/// Whether a second process goes on waiting for the window after `waited`. Within the grace time it
/// does without a question. After it, it waits while the owner of the mutex runs or cannot be
/// checked, up to the longest wait; then it opens a window of its own. `owner` is asked only when
/// its answer decides.
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only the Windows start uses it")
)]
pub fn keep_waiting(waited: std::time::Duration, owner: impl FnOnce() -> Owner) -> bool {
    if waited >= WINDOW_WAIT {
        false
    } else if waited < WINDOW_GRACE {
        true
    } else {
        owner() != Owner::Gone
    }
}

/// Waits until the window of the first process is in front (`front`) or its hidden window of links
/// is there (`receiver`, already checked for its owner): the hidden window comes first at start,
/// and a link needs only it. Stops when `keep_waiting` says to. The clock and the pause are given,
/// so a test needs no real time.
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only the Windows start uses it")
)]
fn wait_for_window(
    mut front: impl FnMut() -> bool,
    mut receiver: impl FnMut() -> bool,
    mut owner: impl FnMut() -> Owner,
    mut elapsed: impl FnMut() -> std::time::Duration,
    mut pause: impl FnMut(),
) -> bool {
    loop {
        if front() || receiver() {
            return true;
        }
        if !keep_waiting(elapsed(), &mut owner) {
            return false;
        }
        pause();
    }
}

/// The join links given on the command line: the same arguments the client reads at its start.
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only the Windows start uses it")
)]
pub fn link_arguments() -> Vec<String> {
    let prefix = format!("{SCHEME}:");
    std::env::args()
        .skip(1)
        .filter(|argument| argument.to_ascii_lowercase().starts_with(&prefix))
        .collect()
}

/// The class name of the hidden window that the open window of `app` of the install `key` owns. It
/// holds the same key as the mutex, so a second process finds the window of its own install only.
pub fn link_window_class(app: App, key: &str) -> String {
    format!("open-pact-{}-{key}-links", app.name())
}

/// `dwData` of the `WM_COPYDATA` message that carries one join link (the bytes "oplk"). A message
/// with another value is not a link.
pub const LINK_MESSAGE: usize = 0x6f70_6c6b;

/// The most bytes of one payload that the window reads. A link longer than the limit of the link
/// reader (`link::invitation`) is still taken, so the window can say "The link is too long."; a
/// payload longer than this is not a link.
pub const PAYLOAD_MAX: usize = 64 * 1024;

/// The link in a `WM_COPYDATA` payload, or `None` when the window refuses it. The payload is UTF-8
/// text without a terminator, of 1 to `PAYLOAD_MAX` bytes, with no control character, and it
/// starts with the scheme `open-pact:` (any case). What else is wrong with a link, the window of
/// the app says in its own error line, as it does for a link from the system.
pub fn accept_payload(message: usize, bytes: &[u8]) -> Option<String> {
    if message != LINK_MESSAGE || bytes.is_empty() || bytes.len() > PAYLOAD_MAX {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    if text.chars().any(char::is_control) {
        return None;
    }
    let (scheme, _) = text.split_once(':')?;
    scheme.eq_ignore_ascii_case(SCHEME).then(|| text.to_owned())
}

/// What the window said to one link, or what the send call said when the window said nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    /// The window took the link (it returned 1).
    Accepted,
    /// The window refused the link (it is not a link, or its queue is full), or Windows refused
    /// the message (a window of a higher integrity level).
    Rejected,
    /// The call timed out, or the window hangs. The window may still take the message later, so
    /// the sender never sends it again.
    TimedOut,
    /// The window is gone: it took nothing, so the sender looks for it again.
    WindowGone,
}

/// Why a link did not reach the window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotHanded {
    /// No window of the install showed up while the sender waited.
    NotFound,
    /// The window or Windows refused the link.
    Rejected,
    /// The window did not answer in time: it may still have taken the link.
    TimedOut,
    /// Not sent, because the link before it was not confirmed.
    NotSent,
}

impl NotHanded {
    fn why(self) -> &'static str {
        match self {
            NotHanded::NotFound => "the open window did not answer to links",
            NotHanded::Rejected => {
                "the open window refused it (its queue may be full, or it runs with higher rights)"
            }
            NotHanded::TimedOut => "the open window did not confirm it in time",
            NotHanded::NotSent => "it was not sent, because the link before it was not confirmed",
        }
    }
}

/// Sends `links` to the window in the order they are given, one message each, and returns the links
/// that did not arrive, each with its reason. `find` looks for the window and `send` sends one
/// payload to it; both are given, so a test needs no window. A link is sent only after the one
/// before it was answered, so the order is kept. When no window is found, or it is gone, `find`
/// is asked again while `keep_waiting` allows (the first process is still starting). A refusal is
/// final for that link. A timeout is final for it, and no message is sent again, because the window
/// may still take it: a link is never taken twice. Every link after it is `NotSent`, so none
/// overtakes it and none is blamed for a timeout it did not have.
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only the Windows start uses it")
)]
pub fn hand_links<W>(
    links: &[String],
    mut find: impl FnMut() -> Option<W>,
    mut send: impl FnMut(&W, &[u8]) -> Delivery,
    mut owner: impl FnMut() -> Owner,
    mut elapsed: impl FnMut() -> std::time::Duration,
    mut pause: impl FnMut(),
) -> Vec<(String, NotHanded)> {
    let mut failed = Vec::new();
    let mut timed_out = false;
    for link in links {
        if timed_out {
            failed.push((link.clone(), NotHanded::NotSent));
            continue;
        }
        let result = loop {
            if let Some(window) = find() {
                match send(&window, link.as_bytes()) {
                    Delivery::Accepted => break None,
                    Delivery::Rejected => break Some(NotHanded::Rejected),
                    Delivery::TimedOut => {
                        timed_out = true;
                        break Some(NotHanded::TimedOut);
                    }
                    Delivery::WindowGone => {}
                }
            }
            if !keep_waiting(elapsed(), &mut owner) {
                break Some(NotHanded::NotFound);
            }
            pause();
        };
        if let Some(why) = result {
            failed.push((link.clone(), why));
        }
    }
    failed
}

/// What a second process says when a link did not reach the open window: the link is in the text,
/// so the owner can open it again. A link that was not confirmed may be open in the window already,
/// and the text says to look there first.
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only the Windows start uses it")
)]
pub fn not_handed_text(failed: &[(String, NotHanded)]) -> String {
    let mut text =
        "open-pact is open already, and an invitation link could not be handed to it.".to_owned();
    if failed.iter().any(|(_, why)| *why == NotHanded::TimedOut) {
        text.push_str(
            " The window may have taken a link that was not confirmed: look there first.",
        );
    }
    text.push_str(
        " Open the link again, or paste it into the open window. Each link has its own reason:",
    );
    for (link, why) in failed {
        text.push('\n');
        text.push_str(link);
        text.push_str("\n    (");
        text.push_str(why.why());
        text.push(')');
    }
    text
}

/// A leftover file younger than this may belong to a version that still runs.
const LEGACY_LINK_AGE: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// Whether `name` is a file of the versions before the message handoff for `app` of the install
/// `key`: `pending-link-<app>-<key>` and then `.` or `-` (a pending link, its temp, `.taking` and
/// `.done` forms, and the `.seq` counter). The key ends the match, so no other install matches.
fn is_legacy_link_file(name: &str, app: App, key: &str) -> bool {
    name.strip_prefix(&format!("pending-link-{}-{key}", app.name()))
        .is_some_and(|rest| rest.starts_with(['.', '-']))
}

/// Deletes the files that the versions before the message handoff left in `folder` for `app` of
/// the install `key`, when they were last written more than an hour before `now`: a younger file
/// may be a link that an older version of this install still reads. A file of another app or of
/// another install is never touched, because its version may still run. It is best effort: a file
/// that cannot be deleted stays. Returns how many files it deleted.
pub fn remove_legacy_link_files(
    folder: &Path,
    app: App,
    key: &str,
    now: std::time::SystemTime,
) -> usize {
    let Ok(entries) = std::fs::read_dir(folder) else {
        return 0;
    };
    entries
        .flatten()
        .filter(|entry| {
            is_legacy_link_file(&entry.file_name().to_string_lossy(), app, key)
                && entry.metadata().is_ok_and(|meta| {
                    meta.is_file()
                        && meta
                            .modified()
                            .ok()
                            .and_then(|written| now.duration_since(written).ok())
                            .is_some_and(|age| age >= LEGACY_LINK_AGE)
                })
        })
        .filter(|entry| std::fs::remove_file(entry.path()).is_ok())
        .count()
}

#[cfg(windows)]
#[allow(unsafe_code, reason = "Win32 FFI")]
mod windows {
    use std::os::windows::ffi::OsStrExt;

    const ERROR_ACCESS_DENIED: u32 = 5;
    const ERROR_ALREADY_EXISTS: u32 = 183;
    const SW_RESTORE: i32 = 9;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const MB_ICONWARNING: u32 = 0x30;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateMutexW(attributes: *const u8, initial_owner: i32, name: *const u16) -> isize;
        fn GetLastError() -> u32;
        fn OpenMutexW(access: u32, inherit: i32, name: *const u16) -> isize;
        fn K32EnumProcesses(pids: *mut u32, size: u32, needed: *mut u32) -> i32;
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
        fn WaitForSingleObject(handle: isize, milliseconds: u32) -> u32;
        fn CloseHandle(handle: isize) -> i32;
        fn QueryFullProcessImageNameW(
            process: isize,
            flags: u32,
            name: *mut u16,
            size: *mut u32,
        ) -> i32;
    }
    #[link(name = "user32")]
    unsafe extern "system" {
        fn FindWindowExW(
            parent: isize,
            after: isize,
            class: *const u16,
            title: *const u16,
        ) -> isize;
        fn GetWindowThreadProcessId(window: isize, pid: *mut u32) -> u32;
        fn SetForegroundWindow(window: isize) -> i32;
        fn IsIconic(window: isize) -> i32;
        fn ShowWindowAsync(window: isize, command: i32) -> i32;
        fn MessageBoxW(owner: isize, text: *const u16, caption: *const u16, kind: u32) -> i32;
    }

    fn wide(text: &str) -> Vec<u16> {
        std::ffi::OsStr::new(text)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    /// Whether the mutex `name` exists. It is only opened, so this process never creates it.
    pub fn update_lock(name: &str) -> super::UpdateLock {
        const SYNCHRONIZE: u32 = 0x0010_0000;
        let name = wide(name);
        // SAFETY: `name` ends with a zero; an opened handle is closed once.
        unsafe {
            let handle = OpenMutexW(SYNCHRONIZE, 0, name.as_ptr());
            if handle != 0 {
                CloseHandle(handle);
                super::UpdateLock::Held
            } else if GetLastError() == ERROR_ACCESS_DENIED {
                super::UpdateLock::Denied
            } else {
                super::UpdateLock::Free
            }
        }
    }

    /// Creates the mutex `name` and keeps its handle until the process ends.
    pub fn claim(name: &str) -> super::Claim {
        let name = wide(name);
        // SAFETY: `name` ends with a zero, and a null security descriptor is allowed. The handle
        // is never closed: the mutex lives as long as this process.
        unsafe {
            let handle = CreateMutexW(std::ptr::null::<u8>(), 0, name.as_ptr());
            let error = GetLastError();
            if handle == 0 {
                if error == ERROR_ACCESS_DENIED {
                    super::Claim::Denied
                } else {
                    super::Claim::Failed
                }
            } else if error == ERROR_ALREADY_EXISTS {
                super::Claim::Existed
            } else {
                super::Claim::Created
            }
        }
    }

    /// What a look at the process `pid` gave.
    enum Image {
        /// The exe that it runs, in the form of `exe_identity`.
        Path(super::ExeIdentity),
        /// Windows refused the question.
        Denied,
        /// The process is gone, or its path cannot be read.
        Unknown,
    }

    fn image_identity(pid: u32) -> Option<super::ExeIdentity> {
        match image_of(pid) {
            Image::Path(path) => Some(path),
            _ => None,
        }
    }

    /// Whether a process of the exe `identity` other than this one runs.
    pub fn owner_state(identity: &super::ExeIdentity) -> super::Owner {
        let mut pids = vec![0u32; 8192];
        let mut needed = 0u32;
        // SAFETY: the buffer length in bytes is passed, and Windows sets `needed` to the bytes written.
        let listed =
            unsafe { K32EnumProcesses(pids.as_mut_ptr(), (pids.len() * 4) as u32, &mut needed) };
        if listed == 0 {
            return super::Owner::Unknown;
        }
        let mut denied = false;
        for &pid in &pids[..(needed as usize / 4).min(pids.len())] {
            if pid == 0 || pid == 4 || pid == std::process::id() {
                continue;
            }
            match image_of(pid) {
                Image::Path(path) if path.matches(identity) => return super::Owner::Alive,
                Image::Denied => denied = true,
                _ => {}
            }
        }
        if denied {
            super::Owner::Unknown
        } else {
            super::Owner::Gone
        }
    }

    /// Waits until the process `pid` ends, at most `max`. A process that is gone, or that this one may
    /// not wait for, ends the wait at once: the start goes on as it does without the argument.
    pub fn wait_for_exit(pid: u32, max: std::time::Duration) {
        const SYNCHRONIZE: u32 = 0x0010_0000;
        // SAFETY: the handle is opened for synchronization, waited on, and closed once.
        unsafe {
            let handle = OpenProcess(SYNCHRONIZE, 0, pid);
            if handle == 0 {
                return;
            }
            let milliseconds = u32::try_from(max.as_millis()).unwrap_or(u32::MAX);
            WaitForSingleObject(handle, milliseconds);
            CloseHandle(handle);
        }
    }

    /// The full path of the exe that the process `pid` runs.
    fn image_of(pid: u32) -> Image {
        // SAFETY: the handle is opened for query and closed once; the buffer length is passed in
        // `size`, which Windows sets to the length written.
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle == 0 {
                return if GetLastError() == ERROR_ACCESS_DENIED {
                    Image::Denied
                } else {
                    Image::Unknown
                };
            }
            let mut buffer = vec![0u16; 1024];
            let mut size = buffer.len() as u32;
            let read = QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut size);
            CloseHandle(handle);
            if read == 0 {
                return Image::Unknown;
            }
            use std::os::windows::ffi::OsStringExt;
            let path = std::ffi::OsString::from_wide(&buffer[..size as usize]);
            Image::Path(super::exe_identity(std::path::Path::new(&path)))
        }
    }

    /// The window with `title` that a process of the exe `identity` owns, to the front. False when
    /// none is there now: the title alone is no proof, an open older version may have the same title.
    pub fn bring_to_front(title: &str, identity: &super::ExeIdentity) -> bool {
        let title = wide(title);
        {
            // SAFETY: `title` ends with a zero; every window handle is only passed back to Windows.
            unsafe {
                let mut window = 0;
                loop {
                    window = FindWindowExW(0, window, std::ptr::null(), title.as_ptr());
                    if window == 0 {
                        break;
                    }
                    let mut pid = 0u32;
                    GetWindowThreadProcessId(window, &mut pid);
                    if pid != std::process::id()
                        && image_identity(pid).is_some_and(|image| image.matches(identity))
                    {
                        // Async: a restore that waits for a window that does not answer would
                        // stop the handover before its own time limit starts.
                        if IsIconic(window) != 0 {
                            ShowWindowAsync(window, SW_RESTORE);
                        }
                        SetForegroundWindow(window);
                        return true;
                    }
                }
            }
            false
        }
    }

    const WM_COPYDATA: u32 = 0x004a;
    const WM_CLOSE: u32 = 0x0010;
    const WM_DESTROY: u32 = 0x0002;
    const WM_NCDESTROY: u32 = 0x0082;
    const WS_POPUP: u32 = 0x8000_0000;
    const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
    const GWLP_USERDATA: i32 = -21;
    const SMTO_BLOCK: u32 = 0x1;
    const SMTO_ABORTIFHUNG: u32 = 0x2;
    const ERROR_INVALID_WINDOW_HANDLE: u32 = 1400;
    const ERROR_CLASS_ALREADY_EXISTS: u32 = 1410;
    const ERROR_TIMEOUT: u32 = 1460;
    /// How long a send waits for the window to answer one link.
    const SEND_TIMEOUT_MS: u32 = 10_000;

    type WindowProc = unsafe extern "system" fn(isize, u32, usize, isize) -> isize;

    #[repr(C)]
    struct WindowClass {
        style: u32,
        window_proc: WindowProc,
        class_extra: i32,
        window_extra: i32,
        instance: isize,
        icon: isize,
        cursor: isize,
        background: isize,
        menu_name: *const u16,
        class_name: *const u16,
    }

    #[repr(C)]
    struct Point {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    struct Message {
        window: isize,
        message: u32,
        wparam: usize,
        lparam: isize,
        time: u32,
        point: Point,
    }

    /// `COPYDATASTRUCT`.
    #[repr(C)]
    struct CopyData {
        message: usize,
        size: u32,
        data: *const u8,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetModuleHandleW(name: *const u16) -> isize;
        fn SetLastError(code: u32);
    }
    #[link(name = "user32")]
    unsafe extern "system" {
        fn RegisterClassW(class: *const WindowClass) -> u16;
        fn CreateWindowExW(
            ex_style: u32,
            class: *const u16,
            title: *const u16,
            style: u32,
            x: i32,
            y: i32,
            width: i32,
            height: i32,
            parent: isize,
            menu: isize,
            instance: isize,
            param: *const u8,
        ) -> isize;
        fn DefWindowProcW(window: isize, message: u32, wparam: usize, lparam: isize) -> isize;
        fn GetMessageW(message: *mut Message, window: isize, min: u32, max: u32) -> i32;
        fn DispatchMessageW(message: *const Message) -> isize;
        fn PostQuitMessage(code: i32);
        fn SetWindowLongPtrW(window: isize, index: i32, value: isize) -> isize;
        fn GetWindowLongPtrW(window: isize, index: i32) -> isize;
        fn SendMessageTimeoutW(
            window: isize,
            message: u32,
            wparam: usize,
            lparam: isize,
            flags: u32,
            timeout: u32,
            result: *mut usize,
        ) -> isize;
    }

    /// What the hidden window does with a link that passed `accept_payload`: true when it took it.
    pub type LinkSink = Box<dyn Fn(String) -> bool + Send>;

    /// The window procedure of the hidden window. Only `WM_COPYDATA` does work: it returns 1 when the
    /// sink took the link, and 0 for a payload that is not a link. The sink sits behind the user
    /// data of the window and is freed with it.
    unsafe extern "system" fn link_proc(
        window: isize,
        message: u32,
        wparam: usize,
        lparam: isize,
    ) -> isize {
        match message {
            WM_COPYDATA => {
                // SAFETY: Windows passes a `COPYDATASTRUCT` in `lparam` of `WM_COPYDATA`, valid
                // while this call runs; the user data is the sink that `open_link_window` stored.
                unsafe {
                    let sink = GetWindowLongPtrW(window, GWLP_USERDATA) as *const LinkSink;
                    if sink.is_null() || lparam == 0 {
                        return 0;
                    }
                    let data = &*(lparam as *const CopyData);
                    if data.data.is_null() || data.size as usize > super::PAYLOAD_MAX {
                        return 0;
                    }
                    let bytes = std::slice::from_raw_parts(data.data, data.size as usize);
                    match super::accept_payload(data.message, bytes) {
                        Some(link) => isize::from((*sink)(link)),
                        None => 0,
                    }
                }
            }
            // The window lives as long as the process: a request to close it (from any process of
            // the account) must not destroy it, or the receiver would end while the app runs.
            WM_CLOSE => 0,
            WM_DESTROY => {
                // SAFETY: ends the message loop of the thread that owns the window.
                unsafe { PostQuitMessage(0) };
                0
            }
            WM_NCDESTROY => {
                // SAFETY: the user data is the box that `open_link_window` leaked, freed once.
                unsafe {
                    let sink = SetWindowLongPtrW(window, GWLP_USERDATA, 0) as *mut LinkSink;
                    if !sink.is_null() {
                        drop(Box::from_raw(sink));
                    }
                    DefWindowProcW(window, message, wparam, lparam)
                }
            }
            // SAFETY: the default procedure takes the arguments as Windows gave them.
            _ => unsafe { DefWindowProcW(window, message, wparam, lparam) },
        }
    }

    /// Creates the hidden window of class `class` on a thread of its own, which runs its message
    /// loop until the window is destroyed (that is, until the process ends). The window is a top-level
    /// window that is never shown, because `FindWindowExW` does not see message-only windows. It
    /// takes no `WM_COPYDATA` from a process of a lower integrity level: Windows blocks it, and
    /// this code does not lift the block. It ignores `WM_CLOSE`. Returns the window handle.
    pub fn open_link_window(class: &str, sink: LinkSink) -> Result<isize, String> {
        let class = wide(class);
        let (done, answer) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("open-pact-links".to_owned())
            .spawn(move || {
                // SAFETY: `class` ends with a zero and outlives the calls; the class struct holds
                // only what Windows copies; the sink is leaked into the window and freed by it.
                unsafe {
                    let instance = GetModuleHandleW(std::ptr::null());
                    let kind = WindowClass {
                        style: 0,
                        window_proc: link_proc,
                        class_extra: 0,
                        window_extra: 0,
                        instance,
                        icon: 0,
                        cursor: 0,
                        background: 0,
                        menu_name: std::ptr::null(),
                        class_name: class.as_ptr(),
                    };
                    SetLastError(0);
                    if RegisterClassW(&kind) == 0 {
                        let error = GetLastError();
                        if error != ERROR_CLASS_ALREADY_EXISTS {
                            // The caller stopped waiting.
                            done.send(Err(format!("RegisterClassW failed ({error})")))
                                .ok();
                            return;
                        }
                    }
                    let window = CreateWindowExW(
                        WS_EX_TOOLWINDOW,
                        class.as_ptr(),
                        std::ptr::null(),
                        WS_POPUP,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        instance,
                        std::ptr::null(),
                    );
                    if window == 0 {
                        // The caller stopped waiting.
                        done.send(Err(format!("CreateWindowExW failed ({})", GetLastError())))
                            .ok();
                        return;
                    }
                    SetWindowLongPtrW(
                        window,
                        GWLP_USERDATA,
                        Box::into_raw(Box::new(sink)) as isize,
                    );
                    // The caller stopped waiting.
                    done.send(Ok(window)).ok();
                    let mut message: Message = std::mem::zeroed();
                    while GetMessageW(&mut message, 0, 0, 0) > 0 {
                        DispatchMessageW(&message);
                    }
                }
            })
            .map_err(|error| error.to_string())?;
        answer
            .recv()
            .map_err(|_| "the window thread ended before it made the window".to_owned())?
    }

    /// Whether a process of the exe `identity` owns `window`.
    fn owned_by(window: isize, identity: &super::ExeIdentity) -> bool {
        let mut pid = 0u32;
        // SAFETY: `pid` is written once; the handle is only passed back to Windows.
        unsafe { GetWindowThreadProcessId(window, &mut pid) };
        pid != 0 && image_identity(pid).is_some_and(|image| image.is_exactly(identity))
    }

    /// The hidden window of class `class` of this desktop that a process of the exe `identity`
    /// owns, if one is open. A window of the class that another process owns is skipped: any process
    /// may register the name, so the name alone proves neither the install nor the process.
    pub fn find_link_window(class: &str, identity: &super::ExeIdentity) -> Option<isize> {
        let class = wide(class);
        let mut window = 0;
        loop {
            // SAFETY: `class` ends with a zero; the handle is only passed back to Windows.
            window = unsafe { FindWindowExW(0, window, class.as_ptr(), std::ptr::null()) };
            if window == 0 {
                return None;
            }
            if owned_by(window, identity) {
                return Some(window);
            }
        }
    }

    /// Asks `window` to close, as another process may. True when the call returned.
    #[cfg(test)]
    pub fn request_close(window: isize) -> bool {
        let mut result = 0usize;
        // SAFETY: no data is passed; `result` is written once.
        unsafe {
            SendMessageTimeoutW(
                window,
                WM_CLOSE,
                0,
                0,
                SMTO_ABORTIFHUNG | SMTO_BLOCK,
                SEND_TIMEOUT_MS,
                &mut result,
            ) != 0
        }
    }

    /// Sends one link to `window` and waits for its answer, up to 10 seconds. The call is
    /// synchronous: when it returns 1, the window has the link.
    pub fn send_link(window: isize, payload: &[u8]) -> super::Delivery {
        let data = CopyData {
            message: super::LINK_MESSAGE,
            size: payload.len() as u32,
            data: payload.as_ptr(),
        };
        let mut result = 0usize;
        // SAFETY: `data` and the payload live until the call returns; the call is synchronous, so
        // the window reads them before that. `result` is written once.
        let sent = unsafe {
            SetLastError(0);
            SendMessageTimeoutW(
                window,
                WM_COPYDATA,
                0,
                &data as *const CopyData as isize,
                SMTO_ABORTIFHUNG | SMTO_BLOCK,
                SEND_TIMEOUT_MS,
                &mut result,
            )
        };
        if sent != 0 {
            return if result == 1 {
                super::Delivery::Accepted
            } else {
                super::Delivery::Rejected
            };
        }
        // SAFETY: reads the error of the call above.
        match unsafe { GetLastError() } {
            ERROR_INVALID_WINDOW_HANDLE => super::Delivery::WindowGone,
            ERROR_TIMEOUT | 0 => super::Delivery::TimedOut,
            _ => super::Delivery::Rejected,
        }
    }

    /// A message box with `text`. It returns when the owner closes it.
    pub fn message(title: &str, text: &str) {
        let (title, text) = (wide(title), wide(text));
        // SAFETY: both texts end with a zero, and the box has no owner window.
        unsafe {
            MessageBoxW(0, text.as_ptr(), title.as_ptr(), MB_ICONWARNING);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::time::Duration;

    fn words(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    #[test]
    fn the_start_waits_for_the_named_process_before_it_claims_the_window() {
        let waited = Cell::new(None);
        let got = wait_for_starter(
            words(&["open-pact://join?x=1", "--after-pid", "77"]),
            50,
            |pid| waited.set(Some(pid)),
        );
        assert_eq!((got, waited.get()), (Some(77), Some(77)));
        let never = Cell::new(false);
        wait_for_starter(words(&["open-pact://join?x=1"]), 50, |_| never.set(true));
        assert!(!never.get());
    }

    #[test]
    fn a_restart_waits_for_the_process_it_names_and_for_no_other() {
        let waits = |items: &[&str]| parent_to_wait_for(words(items), 50);
        assert_eq!(waits(&["--after-pid", "1234"]), Some(1234));
        assert_eq!(
            waits(&[
                "--after-pid",
                "1234",
                "open-pact://join?invitation=opi1%3Afictional"
            ]),
            Some(1234)
        );
        assert_eq!(
            waits(&["open-pact://join?x=1", "--after-pid", "77"]),
            Some(77)
        );
        assert_eq!(waits(&[]), None);
        assert_eq!(waits(&["--after-pid"]), None);
        assert_eq!(waits(&["--after-pid", "soon"]), None);
        assert_eq!(waits(&["--after-pid", "0"]), None);
        assert_eq!(waits(&["--after-pid", "50"]), None, "never wait for itself");
    }

    const KEY: &str = "0123456789abcdef";

    /// A second start waits for the first window while its owner runs or cannot be checked, up to 30
    /// seconds, and opens its own window at once when no owner runs (verify11 P3-4). Time and owner
    /// are injected.
    #[test]
    fn a_second_start_waits_for_a_first_window_that_is_still_starting() {
        use std::time::Duration;
        let s = Duration::from_secs;
        let asked = std::cell::Cell::new(0);
        let owner = |state| {
            asked.set(asked.get() + 1);
            state
        };
        // Within the grace time nobody is asked.
        assert!(keep_waiting(s(4), || owner(Owner::Gone)));
        assert_eq!(asked.get(), 0);
        // The window that takes ten seconds is still waited for.
        assert!(keep_waiting(s(10), || owner(Owner::Alive)));
        assert!(keep_waiting(s(29), || owner(Owner::Alive)));
        // An owner that cannot be checked is waited for the same time.
        assert!(keep_waiting(s(10), || owner(Owner::Unknown)));
        assert!(keep_waiting(s(29), || owner(Owner::Unknown)));
        // At 30 seconds it opens its own window, owner or not.
        assert!(!keep_waiting(s(30), || owner(Owner::Alive)));
        assert!(!keep_waiting(s(30), || owner(Owner::Unknown)));
        // An owner that is gone ends the wait once the grace time is over.
        assert!(!keep_waiting(s(6), || owner(Owner::Gone)));
    }

    #[test]
    fn the_wait_ends_with_the_window_or_with_the_end_of_the_wait() {
        use std::cell::Cell;
        use std::time::Duration;
        let clock = Cell::new(Duration::ZERO);
        let pause = || clock.set(clock.get() + Duration::from_millis(100));
        // The window shows up after twelve seconds.
        let found = wait_for_window(
            || clock.get() >= Duration::from_secs(12),
            || false,
            || Owner::Alive,
            || clock.get(),
            pause,
        );
        assert!(found);
        // No window ever: it ends at 30 seconds, not at 5.
        clock.set(Duration::ZERO);
        let found = wait_for_window(|| false, || false, || Owner::Unknown, || clock.get(), pause);
        assert!(!found);
        assert_eq!(clock.get(), Duration::from_secs(30));
    }

    /// The hidden window of links comes before the main window: a second start hands its link over
    /// as soon as it is there, and never opens a window of its own while the first one starts.
    #[test]
    fn the_wait_ends_when_the_window_of_links_is_there_before_the_main_window() {
        use std::cell::Cell;
        use std::time::Duration;
        let clock = Cell::new(Duration::ZERO);
        let pause = || clock.set(clock.get() + Duration::from_millis(100));
        let found = wait_for_window(
            || false,
            || clock.get() >= Duration::from_secs(20),
            || Owner::Alive,
            || clock.get(),
            pause,
        );
        assert!(found);
        assert!(clock.get() < Duration::from_secs(21));
    }

    /// An app does not open while the Scoop update script holds its mutex (verify11 P3-5).
    #[test]
    fn an_app_does_not_open_while_a_scoop_update_runs() {
        assert!(refuse_while_updating(UpdateLock::Held));
        assert!(refuse_while_updating(UpdateLock::Denied));
        assert!(!refuse_while_updating(UpdateLock::Free));
    }

    #[test]
    fn a_process_that_finds_the_mutex_hands_over_and_any_other_opens() {
        assert_eq!(decide(Claim::Existed), Start::HandOver);
        assert_eq!(decide(Claim::Created), Start::Open);
        assert_eq!(decide(Claim::Failed), Start::Open);
    }

    /// A mutex that Windows keeps from this account is a mutex that exists (verify10 A-P3-4).
    #[test]
    fn a_mutex_that_windows_refuses_access_to_counts_as_there() {
        assert_eq!(decide(Claim::Denied), Start::HandOver);
    }

    /// A name the system wrote in full: it has a canonical path.
    fn full_identity(text: &str) -> ExeIdentity {
        ExeIdentity {
            text: text.to_owned(),
            exact: true,
            canonical: Some(std::path::PathBuf::from(text)),
        }
    }

    /// A name the system could not write in full: it has no canonical path.
    fn raw_identity(text: &str) -> ExeIdentity {
        ExeIdentity {
            text: text.to_owned(),
            exact: false,
            canonical: None,
        }
    }

    /// Two installs that differ only by case are two exes when the system wrote both paths in full:
    /// a folder that tells the case apart holds two files.
    #[test]
    fn two_full_paths_that_differ_by_case_are_not_one_exe() {
        let a = full_identity(r"c:\apps\Pact\open-pact.exe");
        let b = full_identity(r"c:\apps\pact\open-pact.exe");
        assert!(a.matches(&a.clone()));
        assert!(!a.matches(&b));
    }

    /// A path that could not be written in full is compared without regard to case.
    #[test]
    fn a_path_that_could_not_be_written_in_full_is_compared_without_case() {
        let full = full_identity(r"c:\apps\Pact\open-pact.exe");
        let raw = raw_identity(r"C:\Apps\PACT\open-pact.exe");
        assert!(full.matches(&raw) && raw.matches(&full));
        assert!(!full.matches(&raw_identity(r"c:\apps\other\open-pact.exe")));
    }

    #[test]
    fn two_exact_identities_with_equal_text_are_exactly_the_same() {
        let a = full_identity(r"c:\apps\pact\open-pact.exe");
        let b = full_identity(r"c:\apps\pact\open-pact.exe");
        assert!(a.is_exactly(&b));
    }

    /// A raw path that matches only without regard to case is no proof of the link's install.
    #[test]
    fn an_exact_and_a_raw_identity_that_differ_only_by_case_are_not_exactly_the_same() {
        let full = full_identity(r"c:\apps\Pact\open-pact.exe");
        let raw = raw_identity(r"C:\Apps\PACT\open-pact.exe");
        assert!(full.matches(&raw));
        assert!(!full.is_exactly(&raw));
        assert!(!raw.is_exactly(&full));
    }

    #[test]
    fn two_raw_identities_with_equal_text_are_not_exactly_the_same() {
        let a = raw_identity(r"c:\apps\pact\open-pact.exe");
        let b = raw_identity(r"c:\apps\pact\open-pact.exe");
        assert!(a.matches(&b));
        assert!(!a.is_exactly(&b));
    }

    #[test]
    fn the_install_key_ignores_case_as_before() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("Open-Pact.exe");
        std::fs::write(&exe, b"").unwrap();
        let key = install_key(&exe);
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for byte in exe_identity(&exe).text.to_ascii_lowercase().bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        assert_eq!(key, format!("{hash:016x}"));
        assert!(exe_identity(&exe).exact);
        assert!(exe_identity(&exe).text.contains("Open-Pact.exe"));
    }

    const LINK_A: &str = "open-pact://join?invitation=opi1-a";
    const LINK_B: &str = "open-pact://join?invitation=opi1-b";

    fn links(texts: &[&str]) -> Vec<String> {
        texts.iter().map(|text| (*text).to_owned()).collect()
    }

    /// A fake clock and pause, so a test needs no real time: each pause is 100 ms.
    struct Clock(Cell<Duration>);

    impl Clock {
        fn new() -> Self {
            Self(Cell::new(Duration::ZERO))
        }
        fn now(&self) -> Duration {
            self.0.get()
        }
        fn pause(&self) {
            self.0.set(self.0.get() + Duration::from_millis(100));
        }
    }

    #[test]
    fn a_payload_is_taken_only_as_an_open_pact_link_of_bounded_length() {
        let take = |bytes: &[u8]| accept_payload(LINK_MESSAGE, bytes);
        assert_eq!(take(LINK_A.as_bytes()).as_deref(), Some(LINK_A));
        // The scheme is compared without regard to case.
        assert!(take(b"OPEN-PACT://join?invitation=x").is_some());
        // A link that the reader of links refuses is still taken: the window says why.
        assert!(take(b"open-pact://other").is_some());
        let long = format!("open-pact://join?invitation={}", "a".repeat(5000));
        assert!(take(long.as_bytes()).is_some());
        // Not a link: another message, empty, too long, other scheme, no scheme, not UTF-8, control characters.
        assert!(accept_payload(LINK_MESSAGE + 1, LINK_A.as_bytes()).is_none());
        assert!(take(b"").is_none());
        let huge = format!("open-pact:{}", "a".repeat(PAYLOAD_MAX));
        assert!(take(huge.as_bytes()).is_none());
        assert!(take(b"https://example.test/join").is_none());
        assert!(take(b"join?invitation=x").is_none());
        assert!(
            take(&[
                b'o', b'p', b'e', b'n', b'-', b'p', b'a', b'c', b't', b':', 0xff
            ])
            .is_none()
        );
        assert!(take(b"open-pact://join\nopen-pact://join").is_none());
        assert!(take(b"open-pact://join\0").is_none());
    }

    #[test]
    fn each_app_and_install_has_its_own_window_class() {
        assert_eq!(
            link_window_class(App::Client, KEY),
            "open-pact-client-0123456789abcdef-links"
        );
        assert_ne!(
            link_window_class(App::Client, KEY),
            link_window_class(App::Admin, KEY)
        );
        let scoop =
            Path::new(r"C:\Users\fictional\scoop\apps\open-pact-desktop\current\open-pact.exe");
        let msi = Path::new(r"C:\Program Files\open-pact-client\open-pact.exe");
        assert_ne!(install_key(scoop), install_key(msi));
        assert_eq!(
            install_key(msi),
            install_key(Path::new(
                r"c:/program files/open-pact-client/OPEN-PACT.EXE"
            ))
        );
        assert_ne!(
            mutex_name(App::Client, &install_key(scoop)),
            mutex_name(App::Client, &install_key(msi))
        );
        assert_ne!(
            link_window_class(App::Client, &install_key(scoop)),
            link_window_class(App::Client, &install_key(msi))
        );
    }

    #[test]
    fn each_app_has_its_own_session_mutex() {
        assert_eq!(
            mutex_name(App::Client, KEY),
            r"Local\open-pact-client-0123456789abcdef-window"
        );
        assert_eq!(
            mutex_name(App::Admin, KEY),
            r"Local\open-pact-admin-0123456789abcdef-window"
        );
    }

    /// Every link goes once, in the order given, and nothing is reported.
    #[test]
    fn every_link_is_sent_once_and_in_order() {
        let clock = Clock::new();
        let sent = RefCell::new(Vec::new());
        let failed = hand_links(
            &links(&[LINK_A, LINK_B]),
            || Some(7),
            |window: &i32, payload| {
                assert_eq!(*window, 7);
                sent.borrow_mut()
                    .push(String::from_utf8(payload.to_vec()).unwrap());
                Delivery::Accepted
            },
            || Owner::Alive,
            || clock.now(),
            || clock.pause(),
        );
        assert!(failed.is_empty());
        assert_eq!(*sent.borrow(), links(&[LINK_A, LINK_B]));
        assert_eq!(clock.now(), Duration::ZERO);
    }

    /// The first window is still starting: the sender looks again and sends when the window is there.
    #[test]
    fn a_window_that_shows_up_while_the_sender_waits_gets_the_link() {
        let clock = Clock::new();
        let sent = Cell::new(0);
        let failed = hand_links(
            &links(&[LINK_A]),
            || (clock.now() >= Duration::from_secs(8)).then_some(1),
            |_: &i32, _| {
                sent.set(sent.get() + 1);
                Delivery::Accepted
            },
            || Owner::Alive,
            || clock.now(),
            || clock.pause(),
        );
        assert!(failed.is_empty());
        assert_eq!(sent.get(), 1);
    }

    /// No window in the whole wait: the link is reported, and nothing is sent.
    #[test]
    fn a_window_that_never_shows_up_leaves_the_links_reported() {
        let clock = Clock::new();
        let failed = hand_links(
            &links(&[LINK_A, LINK_B]),
            || None::<i32>,
            |_, _| unreachable!("there is no window to send to"),
            || Owner::Alive,
            || clock.now(),
            || clock.pause(),
        );
        assert_eq!(
            failed,
            vec![
                (LINK_A.to_owned(), NotHanded::NotFound),
                (LINK_B.to_owned(), NotHanded::NotFound)
            ]
        );
        assert!(clock.now() >= Duration::from_secs(30));
    }

    /// An owner that is gone ends the wait once the grace time is over.
    #[test]
    fn a_gone_owner_ends_the_search_for_the_window() {
        let clock = Clock::new();
        let failed = hand_links(
            &links(&[LINK_A]),
            || None::<i32>,
            |_, _| unreachable!("there is no window to send to"),
            || Owner::Gone,
            || clock.now(),
            || clock.pause(),
        );
        assert_eq!(failed, vec![(LINK_A.to_owned(), NotHanded::NotFound)]);
        assert!(clock.now() < Duration::from_secs(10));
    }

    /// A refused link is final for that link only: it is not sent again, and the next one goes.
    #[test]
    fn a_refused_link_is_reported_and_the_next_link_still_goes() {
        let clock = Clock::new();
        let sent = RefCell::new(Vec::new());
        let failed = hand_links(
            &links(&[LINK_A, LINK_B]),
            || Some(1),
            |_: &i32, payload| {
                sent.borrow_mut().push(payload.to_vec());
                if payload == LINK_A.as_bytes() {
                    Delivery::Rejected
                } else {
                    Delivery::Accepted
                }
            },
            || Owner::Alive,
            || clock.now(),
            || clock.pause(),
        );
        assert_eq!(failed, vec![(LINK_A.to_owned(), NotHanded::Rejected)]);
        assert_eq!(sent.borrow().len(), 2);
    }

    /// A timeout may still be taken later, so nothing is sent again, and no later link overtakes it
    /// or is blamed for a timeout it did not have.
    #[test]
    fn a_timeout_is_never_sent_again_and_stops_the_links_after_it() {
        let clock = Clock::new();
        let sent = Cell::new(0);
        let failed = hand_links(
            &links(&[LINK_A, LINK_B]),
            || Some(1),
            |_: &i32, _| {
                sent.set(sent.get() + 1);
                Delivery::TimedOut
            },
            || Owner::Alive,
            || clock.now(),
            || clock.pause(),
        );
        assert_eq!(sent.get(), 1);
        assert_eq!(
            failed,
            vec![
                (LINK_A.to_owned(), NotHanded::TimedOut),
                (LINK_B.to_owned(), NotHanded::NotSent)
            ]
        );
    }

    /// A link that was not confirmed may be open already: the text says so, and does not tell the
    /// owner a link failed that was never sent for that reason.
    #[test]
    fn the_message_tells_an_unconfirmed_link_from_a_refused_one() {
        let text = not_handed_text(&[
            (LINK_A.to_owned(), NotHanded::TimedOut),
            (LINK_B.to_owned(), NotHanded::NotSent),
        ]);
        assert!(text.contains(&format!(
            "{LINK_A}\n    (the open window did not confirm it in time)"
        )));
        assert!(text.contains(&format!(
            "{LINK_B}\n    (it was not sent, because the link before it was not confirmed)"
        )));
        assert!(text.contains("look there first"));
        assert!(!text.contains("refused"));
        let refused = not_handed_text(&[(LINK_A.to_owned(), NotHanded::Rejected)]);
        assert!(refused.contains("refused it"));
        assert!(!refused.contains("look there first"));
    }

    /// A window that is gone took nothing: the sender looks for the new one and sends again.
    #[test]
    fn a_window_that_is_gone_is_looked_for_again() {
        let clock = Clock::new();
        let windows = RefCell::new(vec![1, 2]);
        let sent = RefCell::new(Vec::new());
        let failed = hand_links(
            &links(&[LINK_A]),
            || {
                let mut open = windows.borrow_mut();
                (!open.is_empty()).then(|| open.remove(0))
            },
            |window: &i32, _| {
                sent.borrow_mut().push(*window);
                if *window == 1 {
                    Delivery::WindowGone
                } else {
                    Delivery::Accepted
                }
            },
            || Owner::Alive,
            || clock.now(),
            || clock.pause(),
        );
        assert!(failed.is_empty());
        assert_eq!(*sent.borrow(), vec![1, 2]);
    }

    #[test]
    fn the_message_for_a_link_that_was_not_handed_over_holds_the_link_and_the_reason() {
        let text = not_handed_text(&[
            (LINK_A.to_owned(), NotHanded::Rejected),
            (LINK_B.to_owned(), NotHanded::Rejected),
        ]);
        assert!(text.contains("the open window refused it"));
        assert!(text.contains(LINK_A) && text.contains(LINK_B));
    }

    /// Each link is followed by its own reason, so the owner sees which link to look for first.
    #[test]
    fn each_link_in_the_message_has_its_own_reason() {
        let text = not_handed_text(&[
            (LINK_A.to_owned(), NotHanded::Rejected),
            (LINK_B.to_owned(), NotHanded::NotFound),
        ]);
        let a = text.find(LINK_A).unwrap();
        let b = text.find(LINK_B).unwrap();
        let refused = text.find("the open window refused it").unwrap();
        let silent = text
            .find("the open window did not answer to links")
            .unwrap();
        assert!(a < refused && refused < b && b < silent);
    }

    fn age(path: &std::path::Path, hours: u64) {
        let written = std::time::SystemTime::now() - Duration::from_secs(hours * 60 * 60);
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(written)
            .unwrap();
    }

    /// Only an old file of this app and this install is deleted: a younger file, another install's
    /// file or another app's file may belong to a version that still runs.
    #[test]
    fn leftover_pending_link_files_of_this_app_and_install_are_deleted_when_old() {
        let folder = tempfile::tempdir().unwrap();
        let old = [
            "pending-link-client-0123456789abcdef.1-2.txt",
            "pending-link-client-0123456789abcdef.1-2.tmp",
            "pending-link-client-0123456789abcdef.1-2.txt.3.4.taking.txt",
            "pending-link-client-0123456789abcdef-s1-l5.7.1-2.txt",
            "pending-link-client-0123456789abcdef-s1-l5.7.1-2.txt.3.4.9.taking",
            "pending-link-client-0123456789abcdef-s1-l5.7.1-2.txt.done",
            "pending-link-client-0123456789abcdef-s1-l5.seq",
        ];
        let keep_old = [
            // another install, another app, a longer key that starts with this one
            "pending-link-client-fedcba9876543210.1-2.txt",
            "pending-link-admin-0123456789abcdef.1-2.txt",
            "pending-link-client-0123456789abcdef0.1-2.txt",
            "pending-link-client-0123456789abcde.1-2.txt",
            "update-outcome-client.1-2.json",
            "restart-pending-client.json",
            "settings.toml",
        ];
        let young = ["pending-link-client-0123456789abcdef.9-9.txt"];
        for name in old.iter().chain(&keep_old) {
            let path = folder.path().join(name);
            std::fs::write(&path, "x").unwrap();
            age(&path, 2);
        }
        for name in young {
            std::fs::write(folder.path().join(name), "x").unwrap();
        }
        let now = std::time::SystemTime::now();
        assert_eq!(
            remove_legacy_link_files(folder.path(), App::Client, KEY, now),
            old.len()
        );
        let mut left: Vec<String> = std::fs::read_dir(folder.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        let mut want: Vec<String> = keep_old
            .iter()
            .chain(&young)
            .map(|name| (*name).to_owned())
            .collect();
        want.sort();
        assert_eq!(left, want);
        // A second look finds nothing, and a missing folder is no error.
        assert_eq!(
            remove_legacy_link_files(folder.path(), App::Client, KEY, now),
            0
        );
        assert_eq!(
            remove_legacy_link_files(&folder.path().join("none"), App::Client, KEY, now),
            0
        );
        // The same file is old enough an hour later, and the app is told apart by its name.
        let later = now + Duration::from_secs(60 * 60 + 1);
        assert_eq!(
            remove_legacy_link_files(folder.path(), App::Client, KEY, later),
            young.len()
        );
        assert_eq!(
            remove_legacy_link_files(folder.path(), App::Admin, KEY, later),
            1
        );
    }
}

/// The Win32 calls, with a real hidden window of this process. They need a desktop, which the
/// Windows runner of CI has.
#[cfg(all(test, windows))]
#[allow(
    clippy::unwrap_used,
    reason = "test module behind cfg(all(test, windows)); clippy treats only a plain cfg(test) as test code"
)]
mod window_tests {
    use super::windows::{find_link_window, open_link_window, request_close, send_link};
    use super::*;
    use crate::link::LinkQueue;

    fn unique_class(name: &str) -> String {
        format!("open-pact-test-{}-{name}-links", std::process::id())
    }

    /// The exe of this test process: the owner of every window these tests open.
    fn identity() -> ExeIdentity {
        exe_identity(&std::env::current_exe().unwrap())
    }

    fn elsewhere() -> ExeIdentity {
        ExeIdentity {
            text: r"c:\somewhere\else\open-pact.exe".to_owned(),
            exact: false,
            canonical: None,
        }
    }

    fn find(class: &str) -> Option<isize> {
        find_link_window(class, &identity())
    }

    fn link(n: usize) -> String {
        format!("open-pact://join?invitation=opi1-{n}")
    }

    #[test]
    fn a_link_sent_to_the_hidden_window_reaches_the_queue_once_and_in_order() {
        let queue = LinkQueue::default();
        let class = unique_class("order");
        assert!(find(&class).is_none());
        receive_links_in(&class, queue.clone()).unwrap();
        let window = find(&class).expect("the window is there");
        let (a, b) = (link(1), link(2));
        assert_eq!(send_link(window, a.as_bytes()), Delivery::Accepted);
        assert_eq!(send_link(window, b.as_bytes()), Delivery::Accepted);
        let receiver = queue.receiver();
        assert_eq!(receiver.try_recv().unwrap(), crate::link::Incoming::Link(a));
        assert_eq!(receiver.try_recv().unwrap(), crate::link::Incoming::Link(b));
        assert!(receiver.try_recv().is_err());
    }

    /// Five links to a queue of four that nobody reads: the fifth is refused and reported, and no
    /// accepted link is dropped (verdict 160c, P2 1).
    #[test]
    fn a_full_queue_refuses_the_fifth_link_and_the_sender_reports_it() {
        let queue = LinkQueue::default();
        let class = unique_class("full");
        receive_links_in(&class, queue.clone()).unwrap();
        let links: Vec<String> = (0..5).map(link).collect();
        let failed = hand_links(
            &links,
            || find(&class),
            |window, payload| send_link(*window, payload),
            || Owner::Alive,
            || std::time::Duration::ZERO,
            || (),
        );
        assert_eq!(failed, vec![(links[4].clone(), NotHanded::Rejected)]);
        let receiver = queue.receiver();
        for expected in &links[..4] {
            assert_eq!(
                receiver.try_recv().unwrap(),
                crate::link::Incoming::Link(expected.clone())
            );
        }
        assert!(receiver.try_recv().is_err());
    }

    /// A window of this exe is no proof for a raw identity: the link goes only to a window whose
    /// owner is proven by a full path.
    #[test]
    fn a_raw_identity_with_the_same_text_gets_no_window() {
        let queue = LinkQueue::default();
        let class = unique_class("raw");
        receive_links_in(&class, queue.clone()).unwrap();
        let real = identity();
        assert!(find_link_window(&class, &real).is_some());
        let raw = ExeIdentity {
            text: real.text.clone(),
            exact: false,
            canonical: None,
        };
        assert!(find_link_window(&class, &raw).is_none());
    }

    #[test]
    fn the_hidden_window_refuses_what_is_not_a_link() {
        let queue = LinkQueue::default();
        let class = unique_class("refuse");
        receive_links_in(&class, queue.clone()).unwrap();
        let window = find(&class).unwrap();
        assert_eq!(
            send_link(window, b"https://example.test/"),
            Delivery::Rejected
        );
        assert_eq!(send_link(window, b""), Delivery::Rejected);
        assert!(queue.receiver().try_recv().is_err());
    }

    #[test]
    fn a_window_that_the_sink_refuses_answers_rejected() {
        let class = unique_class("sink");
        open_link_window(&class, Box::new(|_| false)).unwrap();
        let window = find(&class).unwrap();
        assert_eq!(send_link(window, link(1).as_bytes()), Delivery::Rejected);
    }

    #[test]
    fn a_class_that_no_window_owns_is_not_found() {
        assert!(find(&unique_class("nobody")).is_none());
    }

    /// A window of the right class that another exe owns gets no link (verdict 160c, P2 2).
    #[test]
    fn a_window_of_the_class_that_another_exe_owns_is_not_found() {
        let queue = LinkQueue::default();
        let class = unique_class("owner");
        receive_links_in(&class, queue.clone()).unwrap();
        assert!(find(&class).is_some());
        assert!(find_link_window(&class, &elsewhere()).is_none());
        let failed = hand_links(
            &[link(1)],
            || find_link_window(&class, &elsewhere()),
            |_: &isize, _| unreachable!("a window of another exe gets no link"),
            || Owner::Gone,
            || std::time::Duration::from_secs(6),
            || (),
        );
        assert_eq!(failed, vec![(link(1), NotHanded::NotFound)]);
        assert!(queue.receiver().try_recv().is_err());
    }

    /// A request to close the hidden window does not end it: the receiver lives with the process
    /// (verdict 160c, P3 1).
    #[test]
    fn a_request_to_close_does_not_end_the_hidden_window() {
        let queue = LinkQueue::default();
        let class = unique_class("close");
        receive_links_in(&class, queue.clone()).unwrap();
        let window = find(&class).unwrap();
        assert!(request_close(window));
        assert_eq!(find(&class), Some(window));
        assert_eq!(send_link(window, link(1).as_bytes()), Delivery::Accepted);
        assert_eq!(
            queue.receiver().try_recv().unwrap(),
            crate::link::Incoming::Link(link(1))
        );
    }

    /// The same pieces as a second process uses: find, send with `hand_links`, nothing left over.
    #[test]
    fn hand_links_delivers_to_a_real_window() {
        let queue = LinkQueue::default();
        let class = unique_class("hand");
        receive_links_in(&class, queue.clone()).unwrap();
        let link = link(1);
        let failed = hand_links(
            std::slice::from_ref(&link),
            || find(&class),
            |window, payload| send_link(*window, payload),
            || Owner::Alive,
            || std::time::Duration::ZERO,
            || (),
        );
        assert!(failed.is_empty());
        assert_eq!(
            queue.receiver().try_recv().unwrap(),
            crate::link::Incoming::Link(link)
        );
    }
}
