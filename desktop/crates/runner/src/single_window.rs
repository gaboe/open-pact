//! One window per app and install per Windows session. The client and the admin app each create a
//! named mutex (`Local\open-pact-<app>-<install>-window`) at start; `<install>` is a hash of the
//! path of the exe, so the exe of another install (a Scoop copy beside an MSI copy) is another app
//! and opens its own window. A process that finds the mutex already there brings the window of the
//! first one to the front and ends with the exit code 0, before it opens a window or reads any
//! outcome file. A second process that was given a join link leaves it in the data folder first, in
//! a file of its own; the open window takes every such file from there (see `take_pending_links`).
//! The name of that file holds the Windows session too, because the mutex is per session and the
//! data folder is not: a link is left for the window of the session of the process that was given it.
//! Two windows of one app are the premise of most races between the readers of the update outcome
//! and of the restart: with one window no second reader exists.

use std::path::{Path, PathBuf};

use crate::link::{LinkQueue, PENDING_MAX, SCHEME};
use crate::update::{App, ProcessId};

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
fn exe_identity(exe: &Path) -> String {
    let full = std::fs::canonicalize(exe).unwrap_or_else(|_| exe.to_path_buf());
    let text = full.to_string_lossy().replace('/', "\\");
    text.strip_prefix(r"\\?\")
        .unwrap_or(&text)
        .to_ascii_lowercase()
}

/// A short name of the install that `exe` belongs to: the hash (FNV-1a, 64 bit) of its path.
pub fn install_key(exe: &Path) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in exe_identity(exe).bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{hash:016x}")
}

/// The name of the mutex of `app` for the install `key`. A `Local` name is the same for every
/// process of a session and is not seen by another session.
pub fn mutex_name(app: App, key: &str) -> String {
    format!("Local\\open-pact-{}-{key}-window", app.name())
}

/// Claims the window of `app` for this process. When another process of this session holds it for
/// this exe, the window with `title` comes to the front, and this process ends with the exit code
/// 0. A window that does not show up in a few seconds (the first process is still starting, or is
/// gone) is no reason to end: this process opens its own, with its own link. Off Windows nothing is
/// claimed.
pub fn claim_or_exit(app: App, title: &str) {
    #[cfg(windows)]
    {
        if refuse_while_updating(windows::update_lock(crate::update::SCOOP_UPDATE_LOCK)) {
            windows::message(title, UPDATE_RUNNING_TEXT);
            std::process::exit(0);
        }
        let exe = std::env::current_exe().unwrap_or_default();
        let key = install_key(&exe);
        if decide(windows::claim(&mutex_name(app, &key))) != Start::HandOver {
            return;
        }
        let identity = exe_identity(&exe);
        let started = std::time::Instant::now();
        if !wait_for_window(
            || windows::bring_to_front(title, &identity),
            || windows::owner_state(&identity),
            || started.elapsed(),
            || std::thread::sleep(std::time::Duration::from_millis(100)),
        ) {
            return;
        }
        let links = link_arguments();
        if let Err(error) = hand_over(
            crate::update::outcome_dir().as_deref(),
            app,
            &link_key(&key, windows::session_id()),
            &crate::update::ProcessId::this().tag(),
            &links,
        ) {
            let text = write_failure_text(&links, &error);
            eprintln!("{text}");
            windows::message(title, &text);
        }
        std::process::exit(0);
    }
    #[cfg(not(windows))]
    {
        let _ = (app, title);
    }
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
#[cfg_attr(not(windows), allow(dead_code))]
pub fn refuse_while_updating(lock: UpdateLock) -> bool {
    lock != UpdateLock::Free
}

#[cfg_attr(not(windows), allow(dead_code))]
const UPDATE_RUNNING_TEXT: &str = "open-pact is being updated. It opens again when the update ends. Open it again in a minute if it does not.";

/// How long a second process looks for the window of the first one without asking whether that
/// process still runs.
#[cfg_attr(not(windows), allow(dead_code))]
const WINDOW_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// The longest a second process waits for the window of a first one that is still there.
#[cfg_attr(not(windows), allow(dead_code))]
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
#[cfg_attr(not(windows), allow(dead_code))]
pub fn keep_waiting(waited: std::time::Duration, owner: impl FnOnce() -> Owner) -> bool {
    if waited >= WINDOW_WAIT {
        false
    } else if waited < WINDOW_GRACE {
        true
    } else {
        owner() != Owner::Gone
    }
}

/// Looks for the window with `front` until it is in front, or until `keep_waiting` says to stop.
/// The clock and the pause are given, so a test needs no real time.
#[cfg_attr(not(windows), allow(dead_code))]
fn wait_for_window(
    mut front: impl FnMut() -> bool,
    mut owner: impl FnMut() -> Owner,
    mut elapsed: impl FnMut() -> std::time::Duration,
    mut pause: impl FnMut(),
) -> bool {
    loop {
        if front() {
            return true;
        }
        if !keep_waiting(elapsed(), &mut owner) {
            return false;
        }
        pause();
    }
}

/// What a second process says when it could not leave a link for the open window: the link is in
/// the text, so the owner can open it again.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn write_failure_text(links: &[String], error: &std::io::Error) -> String {
    let mut text = format!(
        "open-pact is open already, and the invitation link could not be handed to it ({error}). Open the link again, or paste it into the open window:"
    );
    for link in links {
        text.push('\n');
        text.push_str(link);
    }
    text
}

/// The join links given on the command line: the same arguments the client reads at its start.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn link_arguments() -> Vec<String> {
    let prefix = format!("{SCHEME}:");
    std::env::args()
        .skip(1)
        .filter(|argument| argument.to_ascii_lowercase().starts_with(&prefix))
        .collect()
}

/// The key of the pending files of one window: the install and the Windows session. The mutex is
/// `Local\\`, so each session has its own window of an install; the pending files lie in the data
/// folder of the account, which two sessions of one account share (a remote session beside the
/// console). With the session in the name, a link never reaches the window of another session, and a
/// window never waits for a link that was left for another one. The `-s<n>` ends in a number and is
/// followed by a dot in the file name, so `-s1.` and `-s10.` never match each other.
pub fn link_key(install: &str, session: u32) -> String {
    format!("{install}-s{session}")
}

/// The Windows session of this process. Off Windows there is one.
pub fn session_id() -> u32 {
    #[cfg(windows)]
    {
        windows::session_id()
    }
    #[cfg(not(windows))]
    {
        0
    }
}

/// The start of the name of every file that holds join links for the window of `app` for the
/// key `key` (see `link_key`).
fn pending_prefix(app: App, key: &str) -> String {
    format!("pending-link-{}-{key}.", app.name())
}

/// The file in `folder` that one second process (`unique`: its number and its start time) leaves.
/// Each process has its own file, so two links never replace each other.
pub fn pending_link_file(folder: &Path, app: App, key: &str, unique: &str) -> PathBuf {
    folder.join(format!("{}{unique}.txt", pending_prefix(app, key)))
}

/// Leaves `links` for the open window of `app` in `folder`, one per line, in the file of `unique`.
/// Nothing is written when no usable link is given. The text goes to a temp file that is renamed to
/// the pending file, so the window reads either no file or all of it.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn leave_links(
    folder: &Path,
    app: App,
    key: &str,
    unique: &str,
    links: &[String],
) -> std::io::Result<()> {
    let text: String = links
        .iter()
        .filter(|link| !link.trim().is_empty() && !link.contains(['\n', '\r']))
        .map(|link| format!("{link}\n"))
        .collect();
    if text.is_empty() {
        return Ok(());
    }
    std::fs::create_dir_all(folder)?;
    let target = pending_link_file(folder, app, key, unique);
    let temp = target.with_extension("tmp");
    std::fs::write(&temp, text)?;
    let renamed = std::fs::rename(&temp, &target);
    if renamed.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    renamed
}

/// The file name that a reader gives a pending file while it reads it: the pending name, the reader
/// and a count. It ends in `.taking`, not `.txt`, so no look reads it as a pending file; a reader that
/// ended in between leaves a file that `clear_taking` takes again.
fn claimed_name(name: &str, reader: ProcessId, serial: u64) -> String {
    format!("{name}.{}.{serial}.taking", reader.tag())
}

/// Leaves `links` for the open window like `leave_links`. Without a data folder (LOCALAPPDATA is not
/// set) nothing can be left: that is an error when there are links to hand on.
#[cfg_attr(not(windows), allow(dead_code))]
fn hand_over(
    folder: Option<&Path>,
    app: App,
    key: &str,
    unique: &str,
    links: &[String],
) -> std::io::Result<()> {
    match folder {
        Some(folder) => leave_links(folder, app, key, unique, links),
        None if links.is_empty() => Ok(()),
        None => Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "the data folder (LOCALAPPDATA) is not set",
        )),
    }
}

/// How long a file that a reader renamed to its own name (`.taking`) may lie before it is deleted
/// instead of taken again: a link that has waited this long for a window is no longer wanted.
const TAKING_KEPT: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// What a file in the data folder is, by its name, for the window of one app, install and session.
#[derive(Debug, PartialEq, Eq)]
enum Found {
    /// `<prefix><pid>-<start>.txt`: links that a second process left.
    Pending,
    /// `<pending name>.<pid>-<start>.<count>.taking`: a file that a reader renamed to read it. The
    /// parts are that reader and the pending name the file had. `None` is a name that fits no reader.
    Taking(Option<(ProcessId, String)>),
}

fn classify(prefix: &str, name: &str) -> Option<Found> {
    if !name.starts_with(prefix) {
        return None;
    }
    if let Some(claimed) = name.strip_suffix(".taking") {
        let parsed = (|| {
            let (before, count) = claimed.rsplit_once('.')?;
            count.parse::<u64>().ok()?;
            let (original, reader) = before.rsplit_once('.')?;
            let reader = ProcessId::parse(reader)?;
            (original.starts_with(prefix) && original.ends_with(".txt"))
                .then(|| (reader, original.to_owned()))
        })();
        return Some(Found::Taking(parsed));
    }
    name.ends_with(".txt").then_some(Found::Pending)
}

/// Whether `written` is further back than `TAKING_KEPT` from `now`. A file with no time is not old.
fn is_stale(written: Option<std::time::SystemTime>, now: std::time::SystemTime) -> bool {
    written
        .and_then(|written| now.duration_since(written).ok())
        .is_some_and(|age| age > TAKING_KEPT)
}

/// Cleans up the files that a reader left under its own name (`.taking`) when it ended between the
/// rename and the delete. The file of a reader that is gone, or of this very process (it renamed the
/// file and could not rename it back), goes back to its pending name, so the next step takes it in
/// its place by the time it was written; one older than `TAKING_KEPT`, or one whose name names no
/// reader, is deleted. A file of a reader that runs is left alone: that reader still reads it.
fn clear_taking(
    folder: &Path,
    prefix: &str,
    alive: &dyn Fn(ProcessId) -> bool,
    now: std::time::SystemTime,
) {
    let Ok(entries) = std::fs::read_dir(folder) else {
        return;
    };
    let mut me = None;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(Found::Taking(owner)) = classify(prefix, &name) else {
            continue;
        };
        let stale = is_stale(entry.metadata().and_then(|data| data.modified()).ok(), now);
        match owner {
            Some((reader, original)) => {
                let me = *me.get_or_insert_with(ProcessId::this);
                if reader != me && alive(reader) {
                    continue;
                }
                if stale {
                    let _ = std::fs::remove_file(entry.path());
                } else {
                    let _ = std::fs::rename(entry.path(), folder.join(original));
                }
            }
            None if stale => {
                let _ = std::fs::remove_file(entry.path());
            }
            None => {}
        }
    }
}

/// Takes every join link that second processes left for the window of `app` of the key `key` (see
/// `link_key`), the oldest file first, each file in its order. A file is first renamed to a name of this
/// reader (so no second look reads it too), then read, and deleted only after a read that worked. A file
/// that cannot be read goes back to its name, and the next look tries again.
pub fn take_pending_links(folder: &Path, app: App, key: &str) -> Vec<String> {
    take_pending_links_up_to(folder, app, key, usize::MAX)
}

/// Like `take_pending_links`, but takes at most `room` links. A file whose links do not fit in the room
/// that is left stays on disk, with every file after it, so the next look takes it and a full queue
/// drops none. A file with more links than the queue holds could never fit: it is taken when the
/// queue is empty (`room` is `PENDING_MAX`), and the queue then keeps its newest links.
pub fn take_pending_links_up_to(folder: &Path, app: App, key: &str, room: usize) -> Vec<String> {
    take_links(
        folder,
        app,
        key,
        room,
        &crate::update::process_running,
        std::time::SystemTime::now(),
        &|path| std::fs::read(path),
    )
}

/// The work of `take_pending_links_up_to`, with the process check, the clock and the read given, so
/// a test needs no second process, no real time and no file that Windows refuses to read.
///
/// The links come in the order the files were written. A file that cannot be read goes back to its
/// name and ends this look: the files after it wait for the next look, so a link never overtakes an
/// older one, and the next look reads the failed file again first.
fn take_links(
    folder: &Path,
    app: App,
    key: &str,
    room: usize,
    alive: &dyn Fn(ProcessId) -> bool,
    now: std::time::SystemTime,
    read: &dyn Fn(&Path) -> std::io::Result<Vec<u8>>,
) -> Vec<String> {
    static TAKES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let prefix = pending_prefix(app, key);
    clear_taking(folder, &prefix, alive, now);
    let Ok(entries) = std::fs::read_dir(folder) else {
        return Vec::new();
    };
    let mut files: Vec<(Option<std::time::SystemTime>, PathBuf)> = entries
        .flatten()
        .filter(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            entry.file_type().is_ok_and(|kind| kind.is_file())
                && classify(&prefix, &name) == Some(Found::Pending)
        })
        .map(|entry| {
            let written = entry.metadata().and_then(|data| data.modified()).ok();
            (written, entry.path())
        })
        .collect();
    files.sort();
    let mut links = Vec::new();
    if files.is_empty() {
        return links;
    }
    let me = ProcessId::this();
    for (_, path) in files {
        if links.len() >= room {
            break;
        }
        let name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let claimed = path.with_file_name(claimed_name(
            &name,
            me,
            TAKES.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        ));
        if std::fs::rename(&path, &claimed).is_err() {
            if path.exists() {
                // The file is there and cannot be claimed now: a later file must not pass it.
                break;
            }
            // Gone: another reader took it.
            continue;
        }
        match read(&claimed) {
            Ok(bytes) => {
                // Bytes that are no text are a file that was read: a line that is no link is dropped
                // by the queue, and the file does not block the ones after it.
                let text = String::from_utf8_lossy(&bytes);
                let lines: Vec<String> = text
                    .lines()
                    .filter(|line| !line.trim().is_empty())
                    .map(str::to_owned)
                    .collect();
                let oversized = lines.len() > PENDING_MAX && room == PENDING_MAX;
                if lines.len() > room - links.len() && !oversized {
                    let _ = std::fs::rename(&claimed, &path);
                    break;
                }
                let _ = std::fs::remove_file(&claimed);
                links.extend(lines);
            }
            Err(_) => {
                let _ = std::fs::rename(&claimed, &path);
                break;
            }
        }
    }
    links
}

/// One look of the open window: the links that second processes left go into `queue`, where a link
/// given at start goes too, so both start the same flow.
pub fn pass_pending_links(folder: &Path, app: App, queue: &LinkQueue) {
    let install = install_key(&std::env::current_exe().unwrap_or_default());
    pass_pending_links_of(folder, app, &link_key(&install, session_id()), queue);
}

/// Takes only as many links as the queue has free slots, so none is pushed out of it.
fn pass_pending_links_of(folder: &Path, app: App, key: &str, queue: &LinkQueue) {
    for link in take_pending_links_up_to(folder, app, key, queue.free_slots()) {
        queue.push(link);
    }
}

#[cfg(windows)]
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
        fn GetCurrentProcessId() -> u32;
        fn ProcessIdToSessionId(pid: u32, session: *mut u32) -> i32;
        fn OpenMutexW(access: u32, inherit: i32, name: *const u16) -> isize;
        fn K32EnumProcesses(pids: *mut u32, size: u32, needed: *mut u32) -> i32;
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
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
        fn ShowWindow(window: isize, command: i32) -> i32;
        fn MessageBoxW(owner: isize, text: *const u16, caption: *const u16, kind: u32) -> i32;
    }

    fn wide(text: &str) -> Vec<u16> {
        std::ffi::OsStr::new(text)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    /// The session of this process (0 when Windows does not say).
    pub fn session_id() -> u32 {
        let mut session = 0u32;
        // SAFETY: `session` is a valid place for one number.
        unsafe {
            if ProcessIdToSessionId(GetCurrentProcessId(), &mut session) == 0 {
                return 0;
            }
        }
        session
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
        Path(String),
        /// Windows refused the question.
        Denied,
        /// The process is gone, or its path cannot be read.
        Unknown,
    }

    fn image_identity(pid: u32) -> Option<String> {
        match image_of(pid) {
            Image::Path(path) => Some(path),
            _ => None,
        }
    }

    /// Whether a process of the exe `identity` other than this one runs.
    pub fn owner_state(identity: &str) -> super::Owner {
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
                Image::Path(path) if path == identity => return super::Owner::Alive,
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
            Image::Path(super::exe_identity(std::path::Path::new(
                &String::from_utf16_lossy(&buffer[..size as usize]),
            )))
        }
    }

    /// The window with `title` that a process of the exe `identity` owns, to the front. False when
    /// none is there now: the title alone is no proof, an open older version may have the same title.
    pub fn bring_to_front(title: &str, identity: &str) -> bool {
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
                        && image_identity(pid).is_some_and(|image| image == identity)
                    {
                        if IsIconic(window) != 0 {
                            ShowWindow(window, SW_RESTORE);
                        }
                        SetForegroundWindow(window);
                        return true;
                    }
                }
            }
            false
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
    use crate::link::Incoming;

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
            || Owner::Alive,
            || clock.get(),
            pause,
        );
        assert!(found);
        // No window ever: it ends at 30 seconds, not at 5.
        clock.set(Duration::ZERO);
        let found = wait_for_window(|| false, || Owner::Unknown, || clock.get(), pause);
        assert!(!found);
        assert_eq!(clock.get(), Duration::from_secs(30));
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

    #[test]
    fn a_second_process_with_a_link_leaves_it_for_the_window_once() {
        let folder = tempfile::tempdir().unwrap();
        let link = "open-pact://join?invitation=opi1-test".to_owned();
        leave_links(
            folder.path(),
            App::Client,
            KEY,
            "1-2",
            std::slice::from_ref(&link),
        )
        .unwrap();
        assert_eq!(
            take_pending_links(folder.path(), App::Client, KEY),
            vec![link]
        );
        assert!(
            take_pending_links(folder.path(), App::Client, KEY).is_empty(),
            "a link is handed on once"
        );
    }

    /// Two second processes leave two links before the window looks once: both arrive, in the order
    /// they were left (verify10 A-P2-1, B-P2).
    #[test]
    fn two_links_left_before_one_look_both_arrive_in_order() {
        let folder = tempfile::tempdir().unwrap();
        let (first, second) = (
            "open-pact://join?invitation=opi1-a",
            "open-pact://join?invitation=opi1-b",
        );
        leave_links(
            folder.path(),
            App::Client,
            KEY,
            "9-100",
            &[first.to_owned()],
        )
        .unwrap();
        leave_links(
            folder.path(),
            App::Client,
            KEY,
            "3-200",
            &[second.to_owned()],
        )
        .unwrap();
        // The file names sort the other way round: the order is the order of writing.
        let earlier = std::time::SystemTime::now() - std::time::Duration::from_secs(10);
        std::fs::File::options()
            .write(true)
            .open(pending_link_file(folder.path(), App::Client, KEY, "9-100"))
            .unwrap()
            .set_modified(earlier)
            .unwrap();
        assert_eq!(
            take_pending_links(folder.path(), App::Client, KEY),
            vec![first.to_owned(), second.to_owned()]
        );
    }

    /// A file that cannot be read stays where it was, and the next look gets its link
    /// (verify10 A-P2-1: a read error was taken for an empty text).
    #[test]
    fn a_file_that_cannot_be_read_stays_for_the_next_look() {
        let folder = tempfile::tempdir().unwrap();
        // A folder in the place of the file: it renames, and a read of it fails.
        let blocked = pending_link_file(folder.path(), App::Client, KEY, "1-1");
        std::fs::create_dir(&blocked).unwrap();
        assert!(take_pending_links(folder.path(), App::Client, KEY).is_empty());
        assert!(blocked.is_dir(), "the file is back under its own name");
        std::fs::remove_dir(&blocked).unwrap();
        leave_links(
            folder.path(),
            App::Client,
            KEY,
            "1-1",
            &["open-pact://join?invitation=opi1-c".to_owned()],
        )
        .unwrap();
        assert_eq!(take_pending_links(folder.path(), App::Client, KEY).len(), 1);
    }

    #[test]
    fn a_failed_write_is_an_error_and_the_message_holds_the_link() {
        let folder = tempfile::tempdir().unwrap();
        let in_the_way = folder.path().join("data");
        std::fs::write(&in_the_way, "a file, no folder").unwrap();
        let link = "open-pact://join?invitation=opi1-lost".to_owned();
        let error = leave_links(
            &in_the_way,
            App::Client,
            KEY,
            "1-1",
            std::slice::from_ref(&link),
        )
        .expect_err("the folder cannot be made");
        let text = write_failure_text(std::slice::from_ref(&link), &error);
        assert!(text.contains(&link), "{text}");
    }

    #[test]
    fn a_second_process_without_a_link_leaves_no_file() {
        let folder = tempfile::tempdir().unwrap();
        leave_links(folder.path(), App::Client, KEY, "1-1", &[]).unwrap();
        assert!(!pending_link_file(folder.path(), App::Client, KEY, "1-1").exists());
    }

    #[test]
    fn the_window_passes_a_left_link_into_the_queue_that_a_start_link_uses() {
        let folder = tempfile::tempdir().unwrap();
        let link = "open-pact://join?invitation=opi1-test".to_owned();
        let window = LinkQueue::default();
        let reader = window.receiver();
        pass_pending_links_of(folder.path(), App::Client, KEY, &window);
        assert!(reader.try_recv().is_err(), "no file, no link");
        leave_links(
            folder.path(),
            App::Client,
            KEY,
            "1-1",
            std::slice::from_ref(&link),
        )
        .unwrap();
        pass_pending_links_of(folder.path(), App::Client, KEY, &window);
        let start = LinkQueue::default();
        let start_reader = start.receiver();
        start.push(link);
        assert_eq!(reader.try_recv().unwrap(), start_reader.try_recv().unwrap());
    }

    /// A link for the exe of another install opens the window of that install: the mutex name and
    /// the pending files hold the path of the exe (verify10 B-P3-3).
    #[test]
    fn another_exe_has_its_own_mutex_and_its_own_pending_links() {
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
        let folder = tempfile::tempdir().unwrap();
        let (a, b) = (install_key(scoop), install_key(msi));
        leave_links(
            folder.path(),
            App::Client,
            &a,
            "1-1",
            &["open-pact://join?invitation=opi1-d".to_owned()],
        )
        .unwrap();
        assert!(take_pending_links(folder.path(), App::Client, &b).is_empty());
        assert_eq!(take_pending_links(folder.path(), App::Client, &a).len(), 1);
    }

    /// The window takes no more links than its queue has room for: the rest wait on disk for the
    /// next look, so a full queue drops none (verify11 P2-1).
    #[test]
    fn the_window_takes_no_more_links_than_its_queue_has_room_for() {
        let folder = tempfile::tempdir().unwrap();
        let links: Vec<String> = (1..=5)
            .map(|n| format!("open-pact://join?invitation=opi1-{n}"))
            .collect();
        for (n, link) in links.iter().enumerate() {
            leave_links(
                folder.path(),
                App::Client,
                KEY,
                &format!("1-{}", n + 1),
                std::slice::from_ref(link),
            )
            .unwrap();
        }
        let window = LinkQueue::default();
        let reader = window.receiver();
        let drain = || -> Vec<Incoming> { std::iter::from_fn(|| reader.try_recv().ok()).collect() };
        pass_pending_links_of(folder.path(), App::Client, KEY, &window);
        let first: Vec<Incoming> = links[..4].iter().cloned().map(Incoming::Link).collect();
        assert_eq!(drain(), first);
        pass_pending_links_of(folder.path(), App::Client, KEY, &window);
        assert_eq!(drain(), vec![Incoming::Link(links[4].clone())]);
    }

    /// Writes the pending file of `unique` with one link and sets the time it was written, so the
    /// order of the files is the order of the numbers `age` (seconds back from `now`), not of the names.
    fn leave_aged(folder: &Path, key: &str, unique: &str, link: &str, age: u64, now: SystemTime) {
        leave_links(folder, App::Client, key, unique, &[link.to_owned()]).unwrap();
        set_age(
            &pending_link_file(folder, App::Client, key, unique),
            age,
            now,
        );
    }

    fn set_age(path: &Path, age: u64, now: SystemTime) {
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(now - std::time::Duration::from_secs(age))
            .unwrap();
    }

    use std::time::SystemTime;

    fn pending_name(folder: &Path, key: &str, unique: &str) -> String {
        pending_link_file(folder, App::Client, key, unique)
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned()
    }

    fn files_in(folder: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(folder)
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    fn take(
        folder: &Path,
        key: &str,
        alive: &dyn Fn(ProcessId) -> bool,
        read: &dyn Fn(&Path) -> std::io::Result<Vec<u8>>,
    ) -> Vec<String> {
        take_links(
            folder,
            App::Client,
            key,
            usize::MAX,
            alive,
            SystemTime::now(),
            read,
        )
    }

    /// Each Windows session has its own window, so the files of one session are never taken by the
    /// window of another session of the same install, and `-s1` is not `-s10`.
    #[test]
    fn a_link_left_in_one_session_is_taken_only_by_the_window_of_that_session() {
        let (console, remote, tenth) = (link_key(KEY, 1), link_key(KEY, 2), link_key(KEY, 10));
        assert_ne!(console, remote);
        assert_ne!(
            pending_prefix(App::Client, &console),
            pending_prefix(App::Client, &tenth)
        );
        // The mutex of a session is per session already: it keeps its name.
        assert_eq!(
            mutex_name(App::Client, KEY),
            r"Local\open-pact-client-0123456789abcdef-window"
        );
        let folder = tempfile::tempdir().unwrap();
        let (one, two) = (
            "open-pact://join?invitation=opi1-s1",
            "open-pact://join?invitation=opi1-s2",
        );
        leave_links(
            folder.path(),
            App::Client,
            &console,
            "1-1",
            &[one.to_owned()],
        )
        .unwrap();
        leave_links(
            folder.path(),
            App::Client,
            &remote,
            "1-1",
            &[two.to_owned()],
        )
        .unwrap();
        leave_links(
            folder.path(),
            App::Client,
            &tenth,
            "1-1",
            &["open-pact://join?invitation=opi1-s10".to_owned()],
        )
        .unwrap();
        assert_eq!(
            take_pending_links(folder.path(), App::Client, &remote),
            vec![two.to_owned()]
        );
        assert_eq!(
            take_pending_links(folder.path(), App::Client, &console),
            vec![one.to_owned()]
        );
        assert!(take_pending_links(folder.path(), App::Client, &console).is_empty());
        assert_eq!(
            take_pending_links(folder.path(), App::Client, &tenth).len(),
            1
        );
        // A process without a Windows session (off Windows) uses session 0 every time.
        assert_eq!(link_key(KEY, session_id()), link_key(KEY, session_id()));
    }

    /// The first file cannot be read now: the links after it wait, and the next look delivers all of
    /// them in the order they were left, the failed one first (not skipped, not last).
    #[test]
    fn a_read_error_keeps_the_order_and_the_failed_link_is_tried_again() {
        let folder = tempfile::tempdir().unwrap();
        let now = SystemTime::now();
        let link = |n: u8| format!("open-pact://join?invitation=opi1-{n}");
        // The names sort the other way round to the order of writing.
        leave_aged(folder.path(), KEY, "3-1", &link(1), 30, now);
        leave_aged(folder.path(), KEY, "2-1", &link(2), 20, now);
        leave_aged(folder.path(), KEY, "1-1", &link(3), 10, now);
        let failing = std::cell::Cell::new(2u8);
        let read_failing_first = |path: &Path| {
            let name = path.file_name().unwrap().to_string_lossy();
            if name.contains(".3-1.txt") && failing.get() > 0 {
                failing.set(failing.get() - 1);
                return Err(std::io::Error::other("sharing violation"));
            }
            std::fs::read(path)
        };
        let dead = |_: ProcessId| false;
        // Two looks that fail: nothing is delivered, nothing is lost, nothing is renamed away.
        for _ in 0..2 {
            assert!(take(folder.path(), KEY, &dead, &read_failing_first).is_empty());
            assert_eq!(
                files_in(folder.path()),
                vec![
                    pending_name(folder.path(), KEY, "1-1"),
                    pending_name(folder.path(), KEY, "2-1"),
                    pending_name(folder.path(), KEY, "3-1"),
                ]
            );
        }
        assert_eq!(
            take(folder.path(), KEY, &dead, &read_failing_first),
            vec![link(1), link(2), link(3)]
        );
        assert!(files_in(folder.path()).is_empty());
    }

    /// A file that is no text is read, and it does not stop the links after it.
    #[test]
    fn a_file_with_bytes_that_are_no_text_does_not_block_the_next_one() {
        let folder = tempfile::tempdir().unwrap();
        let now = SystemTime::now();
        let good = "open-pact://join?invitation=opi1-good";
        std::fs::write(
            pending_link_file(folder.path(), App::Client, KEY, "1-1"),
            [0xff, 0xfe, b'\n'],
        )
        .unwrap();
        set_age(
            &pending_link_file(folder.path(), App::Client, KEY, "1-1"),
            20,
            now,
        );
        leave_aged(folder.path(), KEY, "2-1", good, 10, now);
        let links = take_pending_links(folder.path(), App::Client, KEY);
        assert_eq!(links.last().map(String::as_str), Some(good));
        assert!(files_in(folder.path()).is_empty());
    }

    /// A reader that ended between the rename and the delete leaves a `.taking` file. When that reader
    /// is gone, the next look takes the file again, in the place of its time among the others.
    #[test]
    fn a_taking_file_of_a_reader_that_is_gone_is_taken_again_in_order() {
        let folder = tempfile::tempdir().unwrap();
        let now = SystemTime::now();
        let link = |n: u8| format!("open-pact://join?invitation=opi1-{n}");
        let crashed = ProcessId { pid: 7, start: 99 };
        let original = pending_name(folder.path(), KEY, "5-5");
        let left = folder.path().join(claimed_name(&original, crashed, 0));
        std::fs::write(&left, format!("{}\n", link(1))).unwrap();
        set_age(&left, 100, now);
        leave_aged(folder.path(), KEY, "6-6", &link(2), 50, now);
        let alive = |who: ProcessId| who != crashed;
        assert_eq!(
            take(folder.path(), KEY, &alive, &|path| std::fs::read(path)),
            vec![link(1), link(2)]
        );
        assert!(files_in(folder.path()).is_empty());
    }

    /// The file of a reader that still runs is not touched, and neither is the file of another
    /// app or install.
    #[test]
    fn a_taking_file_of_a_running_reader_or_of_another_window_is_left_alone() {
        let folder = tempfile::tempdir().unwrap();
        let running = ProcessId { pid: 8, start: 1 };
        let original = pending_name(folder.path(), KEY, "5-5");
        let theirs = claimed_name(&original, running, 0);
        std::fs::write(
            folder.path().join(&theirs),
            "open-pact://join?invitation=opi1-x\n",
        )
        .unwrap();
        let other = claimed_name(
            &pending_name(folder.path(), "ffffffffffffffff-s1", "5-5"),
            ProcessId { pid: 9, start: 1 },
            0,
        );
        std::fs::write(
            folder.path().join(&other),
            "open-pact://join?invitation=opi1-y\n",
        )
        .unwrap();
        let alive = |_: ProcessId| true;
        assert!(take(folder.path(), KEY, &alive, &|path| std::fs::read(path)).is_empty());
        assert_eq!(files_in(folder.path()), {
            let mut v = vec![theirs, other];
            v.sort();
            v
        });
    }

    /// A `.taking` file older than the bound is deleted, not delivered: a reader that is gone, and a
    /// name that names no reader, both.
    #[test]
    fn a_taking_file_older_than_the_bound_is_deleted() {
        let folder = tempfile::tempdir().unwrap();
        let now = SystemTime::now();
        let gone = ProcessId { pid: 7, start: 99 };
        let original = pending_name(folder.path(), KEY, "5-5");
        let old = folder.path().join(claimed_name(&original, gone, 0));
        std::fs::write(&old, "open-pact://join?invitation=opi1-old\n").unwrap();
        set_age(&old, 2 * 60 * 60, now);
        let nameless = folder.path().join(format!("{original}.junk.taking"));
        std::fs::write(&nameless, "open-pact://join?invitation=opi1-junk\n").unwrap();
        set_age(&nameless, 2 * 60 * 60, now);
        let fresh_junk = folder.path().join(format!(
            "{}.junk.taking",
            pending_name(folder.path(), KEY, "6-6")
        ));
        std::fs::write(&fresh_junk, "x\n").unwrap();
        let none_alive = |_: ProcessId| false;
        assert!(take(folder.path(), KEY, &none_alive, &|path| std::fs::read(path)).is_empty());
        assert_eq!(
            files_in(folder.path()),
            vec![
                fresh_junk
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned()
            ],
            "only the new file that fits no reader stays"
        );
    }

    /// A file that this process renamed and could not rename back (a read that failed, then a rename
    /// that failed) is taken again by the next look of this process.
    #[test]
    fn a_taking_file_of_this_very_process_is_taken_again() {
        let folder = tempfile::tempdir().unwrap();
        let link = "open-pact://join?invitation=opi1-mine".to_owned();
        let original = pending_name(folder.path(), KEY, "5-5");
        std::fs::write(
            folder
                .path()
                .join(claimed_name(&original, ProcessId::this(), 0)),
            format!("{link}\n"),
        )
        .unwrap();
        let alive = |_: ProcessId| true;
        assert_eq!(
            take(folder.path(), KEY, &alive, &|path| std::fs::read(path)),
            vec![link]
        );
    }

    /// The name of a claimed file reads back into its reader and its pending name.
    #[test]
    fn a_claimed_name_reads_back_into_its_reader_and_its_pending_name() {
        let prefix = pending_prefix(App::Client, KEY);
        let reader = ProcessId { pid: 12, start: 34 };
        let original = format!("{prefix}5-6.txt");
        assert_eq!(
            classify(&prefix, &claimed_name(&original, reader, 3)),
            Some(Found::Taking(Some((reader, original.clone()))))
        );
        assert_eq!(classify(&prefix, &original), Some(Found::Pending));
        assert_eq!(classify(&prefix, "update-outcome-client.json"), None);
        assert_eq!(
            classify(&prefix, &format!("{original}.x.taking")),
            Some(Found::Taking(None))
        );
    }

    /// Without a data folder (LOCALAPPDATA is not set) the links cannot be left, and the error
    /// says so, so the caller can show them (verify11 P3-3).
    #[test]
    fn without_a_data_folder_the_links_are_reported_not_dropped() {
        let link = "open-pact://join?invitation=opi1-nofolder".to_owned();
        assert!(hand_over(None, App::Client, KEY, "1-1", std::slice::from_ref(&link)).is_err());
        assert!(hand_over(None, App::Client, KEY, "1-1", &[]).is_ok());
        let folder = tempfile::tempdir().unwrap();
        assert!(
            hand_over(
                Some(folder.path()),
                App::Client,
                KEY,
                "1-1",
                std::slice::from_ref(&link)
            )
            .is_ok()
        );
        assert_eq!(
            take_pending_links(folder.path(), App::Client, KEY),
            vec![link]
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
}
