//! One window per app and install per Windows session. The client and the admin app each create a
//! named mutex (`Local\open-pact-<app>-<install>-window`) at start; `<install>` is a hash of the
//! path of the exe, so the exe of another install (a Scoop copy beside an MSI copy) is another app
//! and opens its own window. A process that finds the mutex already there brings the window of the
//! first one to the front and ends with the exit code 0, before it opens a window or reads any
//! outcome file. A second process that was given a join link leaves it in the data folder first, in
//! a file of its own; the open window takes every such file from there (see `take_pending_links`).
//! Two windows of one app are the premise of most races between the readers of the update outcome
//! and of the restart: with one window no second reader exists.

use std::path::{Path, PathBuf};

use crate::link::{LinkQueue, PENDING_MAX, SCHEME};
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
            &key,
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

/// The start of the name of every file that holds join links for the window of `app` of the
/// install `key`.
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

/// The file name that a reader gives a pending file while it reads it. It still ends in `.txt`, so
/// a reader that crashed in between leaves a file that the next look takes.
fn claimed_name(name: &str, pid: u32, serial: u64) -> String {
    format!("{name}.{pid}.{serial}.taking.txt")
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

/// Takes every join link that second processes left for the window of `app` of the install `key`,
/// the oldest file first, each file in its order. A file is first renamed to a name of this reader
/// (so no second look reads it too), then read, and deleted only after a read that worked. A file
/// that cannot be read goes back to its name, and the next look tries again.
pub fn take_pending_links(folder: &Path, app: App, key: &str) -> Vec<String> {
    take_pending_links_up_to(folder, app, key, usize::MAX)
}

/// Like `take_pending_links`, but takes at most `room` links. A file whose links do not fit in the room
/// that is left stays on disk, with every file after it, so the next look takes it and a full queue
/// drops none. A file with more links than the queue holds could never fit: it is taken when the
/// queue is empty (`room` is `PENDING_MAX`), and the queue then keeps its newest links.
pub fn take_pending_links_up_to(folder: &Path, app: App, key: &str, room: usize) -> Vec<String> {
    static TAKES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let Ok(entries) = std::fs::read_dir(folder) else {
        return Vec::new();
    };
    let prefix = pending_prefix(app, key);
    let mut files: Vec<(Option<std::time::SystemTime>, PathBuf)> = entries
        .flatten()
        .filter(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            name.starts_with(&prefix) && name.ends_with(".txt")
        })
        .map(|entry| {
            let written = entry.metadata().and_then(|data| data.modified()).ok();
            (written, entry.path())
        })
        .collect();
    files.sort();
    let mut links = Vec::new();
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
            std::process::id(),
            TAKES.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        ));
        if std::fs::rename(&path, &claimed).is_err() {
            continue;
        }
        match std::fs::read_to_string(&claimed) {
            Ok(text) => {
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
            }
        }
    }
    links
}

/// One look of the open window: the links that second processes left go into `queue`, where a link
/// given at start goes too, so both start the same flow.
pub fn pass_pending_links(folder: &Path, app: App, queue: &LinkQueue) {
    let key = install_key(&std::env::current_exe().unwrap_or_default());
    pass_pending_links_of(folder, app, &key, queue);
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

    /// A file that a reader had claimed when it crashed is read by the next look, not skipped
    /// (verify11 P3-2).
    #[test]
    fn a_claim_left_by_a_crashed_reader_is_taken_by_the_next_look() {
        let folder = tempfile::tempdir().unwrap();
        let link = "open-pact://join?invitation=opi1-crash".to_owned();
        let name = pending_link_file(folder.path(), App::Client, KEY, "1-1")
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        std::fs::write(
            folder.path().join(claimed_name(&name, 7, 0)),
            format!("{link}\n"),
        )
        .unwrap();
        assert_eq!(
            take_pending_links(folder.path(), App::Client, KEY),
            vec![link]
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
