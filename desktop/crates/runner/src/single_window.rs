//! One window per app and install per Windows session. The client and the admin app each create a
//! named mutex (`Local\open-pact-<app>-<install>-window`) at start; `<install>` is a hash of the
//! path of the exe, so the exe of another install (a Scoop copy beside an MSI copy) is another app
//! and opens its own window. A process that finds the mutex already there brings the window of the
//! first one to the front and ends with the exit code 0, before it opens a window or reads any
//! outcome file. A second process that was given a join link leaves it in the data folder first, in
//! a file of its own; the open window takes every such file from there (see `take_pending_links`).
//! The name of that file holds the Windows session and its logon too, because the mutex is per
//! session and the data folder is not: a link is left for the window of the session of the process
//! that was given it. It holds a link number as well, given while the writer holds a short mutex, so
//! the window delivers the links in the order they were left.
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
        let key = link_key(&key, session());
        // The number of the link and its rename to the pending name are one step: a second process
        // that is slower between the two never publishes after one that started later.
        let handed = windows::with_links_lock(&links_mutex_name(app, &key), || {
            hand_over(
                crate::update::outcome_dir().as_deref(),
                app,
                &key,
                &crate::update::ProcessId::this().tag(),
                &links,
            )
        });
        if let Err(error) = handed {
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

/// The Windows session of a process and the moment its user logged on. Windows hands out a session
/// number again after the session ended, so the number alone names a past logon as well as the
/// present one; the logon time (a FILETIME) tells them apart. Off Windows both are 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Session {
    pub id: u32,
    pub logon: u64,
}

/// The key of the pending files of one window: the install and the Windows session with its logon.
/// The mutex is `Local\\`, so each session has its own window of an install; the pending files lie in
/// the data folder of the account, which two sessions of one account share (a remote session beside
/// the console), and which outlives a session. With the session and the logon in the name, a link
/// never reaches the window of another session, nor of a later logon that got the same session
/// number, and a window never waits for a link that was left for another one. Both numbers are
/// followed by a dot in the file name, so `-s1-l5.` and `-s1-l50.` never match each other.
pub fn link_key(install: &str, session: Session) -> String {
    format!("{install}-s{}-l{}", session.id, session.logon)
}

/// The Windows session of this process. Off Windows there is one.
pub fn session() -> Session {
    static SESSION: std::sync::OnceLock<Session> = std::sync::OnceLock::new();
    *SESSION.get_or_init(|| {
        #[cfg(windows)]
        {
            windows::session()
        }
        #[cfg(not(windows))]
        {
            Session { id: 0, logon: 0 }
        }
    })
}

/// The logon time in a `WTSINFOW` that `WTSQuerySessionInformationW` gave for `WTSSessionInfo`: the
/// fourth time after `State`, `SessionId`, six counters, `WinStationName[32]`, `Domain[17]` and
/// `UserName[21]` (all UTF-16), which is offset 200. A time of 0 is no time.
#[cfg_attr(not(windows), allow(dead_code))]
fn logon_time_of(info: &[u8]) -> Option<u64> {
    const LOGON_TIME: usize = 200;
    let bytes = info.get(LOGON_TIME..LOGON_TIME + 8)?;
    let time = i64::from_le_bytes(bytes.try_into().ok()?);
    u64::try_from(time).ok().filter(|time| *time != 0)
}

/// The start of the name of every file that holds join links for the window of `app` for the
/// key `key` (see `link_key`).
fn pending_prefix(app: App, key: &str) -> String {
    format!("pending-link-{}-{key}.", app.name())
}

/// The name of the mutex that a second process holds while it publishes a link (see `leave_links`).
/// It is `Local\\` and holds the key, so it is per session and per window.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn links_mutex_name(app: App, key: &str) -> String {
    format!("Local\\open-pact-{}-links-{key}", app.name())
}

/// The file in `folder` that one second process (`unique`: its number and its start time) leaves
/// as the link number `seq`. Each process has its own file, so two links never replace each other.
pub fn pending_link_file(folder: &Path, app: App, key: &str, seq: u64, unique: &str) -> PathBuf {
    folder.join(format!("{}{seq}.{unique}.txt", pending_prefix(app, key)))
}

/// The file that holds the last link number of one window. It is read and written only while the
/// writer holds the mutex of `links_mutex_name`; it ends in `.seq`, so no look reads it as a link.
fn counter_file(folder: &Path, prefix: &str) -> PathBuf {
    folder.join(format!("{prefix}seq"))
}

/// The next link number of the window with `prefix`: above the counter and above every number a
/// file in the folder holds, so a lost or torn counter file never makes a number go back. The number
/// is written to the counter before the link file exists, so a crash leaves a gap, not a repeat.
fn reserve_sequence(folder: &Path, prefix: &str) -> std::io::Result<u64> {
    let counted = std::fs::read_to_string(counter_file(folder, prefix))
        .ok()
        .and_then(|text| text.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let listed = std::fs::read_dir(folder)?
        .flatten()
        .filter_map(
            |entry| match classify(prefix, &entry.file_name().to_string_lossy()) {
                Some(Found::Pending(pending)) => Some(pending.seq),
                Some(Found::Taking(Some(claimed))) => Some(claimed.pending.seq),
                _ => None,
            },
        )
        .max()
        .unwrap_or(0);
    let next = counted.max(listed).saturating_add(1);
    std::fs::write(counter_file(folder, prefix), next.to_string())?;
    Ok(next)
}

/// Leaves `links` for the open window of `app` in `folder`, one per line, in the file of `unique`.
/// Nothing is written when no usable link is given. The file name holds a number that counts the
/// links of the window in the order they are left, and the window reads in that order: neither the
/// time of the write nor the name of the process says which link came first. The caller holds the
/// mutex `links_mutex_name` from here to the end of this call, so the number and the rename that
/// makes the file visible happen as one step. The text goes to a temp file that is renamed to the
/// pending file, so the window reads either no file or all of it.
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
    let seq = reserve_sequence(folder, &pending_prefix(app, key))?;
    let target = pending_link_file(folder, app, key, seq, unique);
    let temp = target.with_extension("tmp");
    std::fs::write(&temp, text)?;
    let renamed = std::fs::rename(&temp, &target);
    if renamed.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    renamed
}

/// The file name that a reader gives a pending file while it reads it: the pending name, the reader,
/// a count and the second (Unix time) it claimed the file. It ends in `.taking`, not `.txt`, so no look
/// reads it as a pending file; a reader that ended in between leaves a file that the next look takes
/// again. The time is in the name because a rename does not change the time of the write.
fn claimed_name(name: &str, reader: ProcessId, serial: u64, claimed_at: u64) -> String {
    format!("{name}.{}.{serial}.{claimed_at}.taking", reader.tag())
}

/// What a reader that delivered a file leaves when it could not delete it: a name that no look reads
/// as a link, and that every look deletes.
fn done_name(original: &str) -> String {
    format!("{original}.done")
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
/// instead of taken again, counted from the moment it was claimed: a link that a window could not
/// take for this long is no longer wanted. A file that this very process claimed is never deleted.
const TAKING_KEPT: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// How long a file of the format of the older versions (no session in the name) may lie before a
/// look deletes it. A window of an older version, which may still run in another session, takes its
/// files within seconds.
const LEGACY_KEPT: std::time::Duration = std::time::Duration::from_secs(5 * 60);

/// The name of a pending file after the prefix: `<seq>.<unique>.txt`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct PendingName {
    seq: u64,
    unique: String,
}

/// A file that a reader renamed: `<pending name>.<reader>.<count>.<claimed at>.taking`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Claimed {
    reader: ProcessId,
    /// The second (Unix time) the reader claimed it.
    claimed_at: u64,
    /// The pending name the file had.
    original: String,
    pending: PendingName,
}

/// What a file in the data folder is, by its name, for the window of one app, install and session.
#[derive(Debug, PartialEq, Eq)]
enum Found {
    /// `<prefix><seq>.<pid>-<start>.txt`: links that a second process left.
    Pending(PendingName),
    /// A file that a reader renamed to read it. `None` is a name that fits no reader.
    Taking(Option<Claimed>),
    /// `<pending name>.done`: a file that was delivered and could not be deleted.
    Done,
}

fn parse_pending(prefix: &str, name: &str) -> Option<PendingName> {
    let (seq, unique) = name
        .strip_prefix(prefix)?
        .strip_suffix(".txt")?
        .split_once('.')?;
    (!unique.is_empty()).then_some(())?;
    Some(PendingName {
        seq: seq.parse().ok()?,
        unique: unique.to_owned(),
    })
}

fn classify(prefix: &str, name: &str) -> Option<Found> {
    if !name.starts_with(prefix) {
        return None;
    }
    if let Some(claimed) = name.strip_suffix(".taking") {
        let parsed = (|| {
            let (rest, claimed_at) = claimed.rsplit_once('.')?;
            let claimed_at = claimed_at.parse::<u64>().ok()?;
            let (rest, serial) = rest.rsplit_once('.')?;
            serial.parse::<u64>().ok()?;
            let (original, reader) = rest.rsplit_once('.')?;
            Some(Claimed {
                reader: ProcessId::parse(reader)?,
                claimed_at,
                original: original.to_owned(),
                pending: parse_pending(prefix, original)?,
            })
        })();
        return Some(Found::Taking(parsed));
    }
    if name.ends_with(".done") {
        return Some(Found::Done);
    }
    parse_pending(prefix, name).map(Found::Pending)
}

fn unix_secs(time: std::time::SystemTime) -> u64 {
    time.duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Whether `written` is further back than `kept` from `now`. A file with no time is not old.
fn is_older(
    written: Option<std::time::SystemTime>,
    now: std::time::SystemTime,
    kept: std::time::Duration,
) -> bool {
    written
        .and_then(|written| now.duration_since(written).ok())
        .is_some_and(|age| age > kept)
}

/// Whether a file that fits no pending name of this window is a leftover that a look deletes: a file
/// of the format of the older versions (`pending-link-<app>-<install>.…`, no session in the name,
/// so it cannot go to the right window), a file of an earlier logon that had the same session
/// number as this one, and a temp file that a writer left. A look delivers none of them.
fn is_left_over(
    app: App,
    key: &str,
    name: &str,
    written: Option<std::time::SystemTime>,
    now: std::time::SystemTime,
) -> bool {
    let Some((install, session)) = key.split_once("-s") else {
        return false;
    };
    let prefix = pending_prefix(app, key);
    if name.starts_with(&prefix) {
        return name.ends_with(".tmp") && is_older(written, now, TAKING_KEPT);
    }
    if name.starts_with(&format!("pending-link-{}-{install}.", app.name())) {
        return is_older(written, now, LEGACY_KEPT);
    }
    let earlier = session.split_once("-l").is_some_and(|(id, _)| {
        name.starts_with(&format!("pending-link-{}-{install}-s{id}-l", app.name()))
    });
    earlier && is_older(written, now, TAKING_KEPT)
}

/// What a reader does to files: the process check, the clock, and the file operations are given, so a
/// test needs no second process, no real time and no file that Windows refuses to read, rename or
/// delete.
struct Io<'a> {
    alive: &'a dyn Fn(ProcessId) -> bool,
    now: std::time::SystemTime,
    read: &'a dyn Fn(&Path) -> std::io::Result<Vec<u8>>,
    rename: &'a dyn Fn(&Path, &Path) -> std::io::Result<()>,
    remove: &'a dyn Fn(&Path) -> std::io::Result<()>,
}

/// Takes every join link that second processes left for the window of `app` of the key `key` (see
/// `link_key`), in the order they were left. A file is first renamed to a name of this reader (so
/// no second look reads it too), then read, and deleted only after a read that worked. A file that
/// cannot be read goes back to its name, and the next look tries again.
pub fn take_pending_links(folder: &Path, app: App, key: &str) -> Vec<String> {
    take_pending_links_up_to(folder, app, key, usize::MAX)
}

/// The names of the files this reader delivered and could not delete yet, for the life of the
/// process. A file in it is never read again, whatever name it ends up with.
static DELIVERED: std::sync::Mutex<std::collections::BTreeSet<PathBuf>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

/// Like `take_pending_links`, but takes at most `room` links. A file whose links do not fit in the room
/// that is left stays on disk, with every file after it, so the next look takes it and a full queue
/// drops none. A file with more links than the queue holds could never fit: it is taken when the
/// queue is empty (`room` is `PENDING_MAX`), and the queue then keeps its newest links.
pub fn take_pending_links_up_to(folder: &Path, app: App, key: &str, room: usize) -> Vec<String> {
    let io = Io {
        alive: &crate::update::process_running,
        now: std::time::SystemTime::now(),
        read: &|path| std::fs::read(path),
        rename: &|from, to| std::fs::rename(from, to),
        remove: &|path| std::fs::remove_file(path),
    };
    let mut delivered = DELIVERED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    take_links(folder, app, key, room, &io, &mut delivered)
}

/// A file that waits for a reader: a pending file, or a `.taking` file that a look may take again.
struct Waiting {
    pending: PendingName,
    /// The pending name that the file has or had.
    original: String,
    path: PathBuf,
}

/// The work of `take_pending_links_up_to`.
///
/// Every file that waits goes into one list, ordered by its link number (the number of the process
/// breaks a tie): a pending file, the `.taking` file of a reader that is gone, and the `.taking` file
/// of this very process (it claimed the file and could not give it back). So a link never overtakes
/// an older one that is still on disk. A file that cannot be claimed or read ends the look: the files
/// after it wait for the next look, and the next look takes the failed file first.
///
/// A file whose links were delivered is never delivered again, also when the delete failed
/// (`delivered` holds it): a file that cannot be deleted is renamed to `.done`, which no look reads
/// and every look deletes.
fn take_links(
    folder: &Path,
    app: App,
    key: &str,
    room: usize,
    io: &Io,
    delivered: &mut std::collections::BTreeSet<PathBuf>,
) -> Vec<String> {
    static TAKES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let prefix = pending_prefix(app, key);
    let Ok(entries) = std::fs::read_dir(folder) else {
        return Vec::new();
    };
    let me = ProcessId::this();
    let now = unix_secs(io.now);
    let mut waiting: Vec<Waiting> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        let written = entry.metadata().and_then(|data| data.modified()).ok();
        let is_file = entry.file_type().is_ok_and(|kind| kind.is_file());
        let (pending, original) = match classify(&prefix, &name) {
            Some(Found::Pending(pending)) if is_file => (pending, name),
            Some(Found::Taking(Some(claimed))) if is_file => {
                if claimed.reader != me {
                    if (io.alive)(claimed.reader) {
                        continue;
                    }
                    if now.saturating_sub(claimed.claimed_at) > TAKING_KEPT.as_secs() {
                        let _ = (io.remove)(&path);
                        continue;
                    }
                }
                (claimed.pending, claimed.original)
            }
            Some(Found::Taking(None)) => {
                if is_older(written, io.now, TAKING_KEPT) {
                    let _ = (io.remove)(&path);
                }
                continue;
            }
            Some(Found::Done) => {
                let _ = (io.remove)(&path);
                continue;
            }
            None if is_left_over(app, key, &name, written, io.now) => {
                let _ = (io.remove)(&path);
                continue;
            }
            _ => continue,
        };
        let original_path = folder.join(&original);
        if delivered.contains(&original_path) {
            if dispose(io, folder, &original, &path) {
                delivered.remove(&original_path);
            }
            continue;
        }
        waiting.push(Waiting {
            pending,
            original,
            path,
        });
    }
    waiting.sort_by(|a, b| {
        (a.pending.seq, &a.pending.unique, &a.original).cmp(&(
            b.pending.seq,
            &b.pending.unique,
            &b.original,
        ))
    });
    let mut links = Vec::new();
    for file in waiting {
        if links.len() >= room {
            break;
        }
        let original_path = folder.join(&file.original);
        let claimed = folder.join(claimed_name(
            &file.original,
            me,
            TAKES.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            now,
        ));
        if (io.rename)(&file.path, &claimed).is_err() {
            if file.path.exists() {
                // The file is there and cannot be claimed now: a later file must not pass it.
                break;
            }
            // Gone: another reader took it.
            continue;
        }
        let Ok(bytes) = (io.read)(&claimed) else {
            let _ = (io.rename)(&claimed, &original_path);
            break;
        };
        // Bytes that are no text are a file that was read: a line that is no link is dropped by the
        // queue, and the file does not block the ones after it.
        let text = String::from_utf8_lossy(&bytes);
        let lines: Vec<String> = text
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(str::to_owned)
            .collect();
        let oversized = lines.len() > PENDING_MAX && room == PENDING_MAX;
        if lines.len() > room - links.len() && !oversized {
            let _ = (io.rename)(&claimed, &original_path);
            break;
        }
        delivered.insert(original_path.clone());
        links.extend(lines);
        if dispose(io, folder, &file.original, &claimed) {
            delivered.remove(&original_path);
        }
    }
    links
}

/// Gets a delivered file out of the way: deletes it, or renames it to `.done` when it cannot be
/// deleted (a program that reads it without sharing the delete). False when neither worked.
fn dispose(io: &Io, folder: &Path, original: &str, path: &Path) -> bool {
    (io.remove)(path).is_ok() || (io.rename)(path, &folder.join(done_name(original))).is_ok()
}

/// One look of the open window: the links that second processes left go into `queue`, where a link
/// given at start goes too, so both start the same flow.
pub fn pass_pending_links(folder: &Path, app: App, queue: &LinkQueue) {
    let install = install_key(&std::env::current_exe().unwrap_or_default());
    pass_pending_links_of(folder, app, &link_key(&install, session()), queue);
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
        fn WaitForSingleObject(handle: isize, milliseconds: u32) -> u32;
        fn ReleaseMutex(handle: isize) -> i32;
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
    #[link(name = "wtsapi32")]
    unsafe extern "system" {
        fn WTSQuerySessionInformationW(
            server: isize,
            session: u32,
            class: i32,
            buffer: *mut *mut u8,
            bytes: *mut u32,
        ) -> i32;
        fn WTSFreeMemory(memory: *mut u8);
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

    /// The session of this process and the time of its logon (0 for what Windows does not say).
    pub fn session() -> super::Session {
        let id = session_id();
        super::Session {
            id,
            logon: logon_time(id).unwrap_or(0),
        }
    }

    /// The logon time of the session `id`, from the session information of Windows.
    fn logon_time(id: u32) -> Option<u64> {
        // `WTSSessionInfo` of `WTS_INFO_CLASS`; the server handle 0 is this computer.
        const WTS_SESSION_INFO: i32 = 24;
        let mut buffer: *mut u8 = std::ptr::null_mut();
        let mut bytes = 0u32;
        // SAFETY: Windows sets `buffer` to `bytes` bytes that it owns until `WTSFreeMemory`; the
        // bytes are copied before that and never used after.
        unsafe {
            if WTSQuerySessionInformationW(0, id, WTS_SESSION_INFO, &mut buffer, &mut bytes) == 0
                || buffer.is_null()
            {
                return None;
            }
            let info = std::slice::from_raw_parts(buffer, bytes as usize).to_vec();
            WTSFreeMemory(buffer);
            super::logon_time_of(&info)
        }
    }

    /// Runs `work` while this process holds the mutex `name`. A mutex that cannot be made or taken
    /// within 10 seconds does not stop the work: a link is better left out of order than lost.
    pub fn with_links_lock<T>(name: &str, work: impl FnOnce() -> T) -> T {
        const WAIT_OBJECT_0: u32 = 0;
        const WAIT_ABANDONED: u32 = 0x80;
        const LOCK_WAIT_MS: u32 = 10_000;
        let name = wide(name);
        // SAFETY: `name` ends with a zero; the handle is closed once, and the mutex is released only
        // after this thread took it.
        unsafe {
            let handle = CreateMutexW(std::ptr::null::<u8>(), 0, name.as_ptr());
            if handle == 0 {
                return work();
            }
            let taken = matches!(
                WaitForSingleObject(handle, LOCK_WAIT_MS),
                WAIT_OBJECT_0 | WAIT_ABANDONED
            );
            let result = work();
            if taken {
                ReleaseMutex(handle);
            }
            CloseHandle(handle);
            result
        }
    }

    /// The session of this process (0 when Windows does not say).
    fn session_id() -> u32 {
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

    const INSTALL: &str = "0123456789abcdef";
    /// The key of the window of the tests: the install, session 1, logon 77.
    const KEY: &str = "0123456789abcdef-s1-l77";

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

    fn link(n: u8) -> String {
        format!("open-pact://join?invitation=opi1-{n}")
    }

    /// Leaves the link `link` as the process `unique`.
    fn leave(folder: &Path, key: &str, unique: &str, link: &str) {
        leave_links(folder, App::Client, key, unique, &[link.to_owned()]).unwrap();
    }

    /// The pending file of the process `unique` (the one that the writer gave a number).
    fn file_of(folder: &Path, unique: &str) -> PathBuf {
        let end = format!(".{unique}.txt");
        std::fs::read_dir(folder)
            .unwrap()
            .flatten()
            .map(|entry| entry.path())
            .find(|path| path.to_string_lossy().ends_with(&end))
            .expect("the file is there")
    }

    fn set_age(path: &Path, age: u64, now: SystemTime) {
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(now - std::time::Duration::from_secs(age))
            .unwrap();
    }

    use std::cell::Cell;
    use std::collections::BTreeSet;
    use std::time::SystemTime;

    /// The name of a pending file of the window `key` with the number `seq`.
    fn pending_name(key: &str, seq: u64, unique: &str) -> String {
        format!("{}{seq}.{unique}.txt", pending_prefix(App::Client, key))
    }

    /// The names in the folder, without the counter file.
    fn files_in(folder: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(folder)
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| !name.ends_with(".seq"))
            .collect();
        names.sort();
        names
    }

    fn sorted(mut names: Vec<String>) -> Vec<String> {
        names.sort();
        names
    }

    fn now_secs() -> u64 {
        unix_secs(SystemTime::now())
    }

    /// A reader of the tests: files that Windows would refuse to read, to rename or to delete are
    /// set by the flags. A rename is judged by the name it goes to: a claim goes to `.taking` (a new
    /// claim of a file that is `.taking` already is `no_claim`), a return to `.txt`, and a file that
    /// could not be deleted goes to `.done`.
    #[derive(Default)]
    struct Probe {
        no_read: Cell<bool>,
        no_remove: Cell<bool>,
        no_claim: Cell<bool>,
        no_restore: Cell<bool>,
        no_done: Cell<bool>,
        delivered: std::cell::RefCell<BTreeSet<PathBuf>>,
    }

    impl Probe {
        /// One look. Every reader but this process is gone.
        fn look(&self, folder: &Path, key: &str) -> Vec<String> {
            self.look_with(folder, key, usize::MAX, &|_| false)
        }

        fn look_with(
            &self,
            folder: &Path,
            key: &str,
            room: usize,
            alive: &dyn Fn(ProcessId) -> bool,
        ) -> Vec<String> {
            fn refused<T>() -> std::io::Result<T> {
                Err(std::io::Error::other("sharing violation"))
            }
            let read = |path: &Path| {
                if self.no_read.get() {
                    return refused();
                }
                std::fs::read(path)
            };
            let rename = |from: &Path, to: &Path| {
                let to_name = to.file_name().unwrap().to_string_lossy().into_owned();
                let from_name = from.file_name().unwrap().to_string_lossy().into_owned();
                let refuse = (self.no_claim.get()
                    && from_name.ends_with(".taking")
                    && to_name.ends_with(".taking"))
                    || (self.no_restore.get() && to_name.ends_with(".txt"))
                    || (self.no_done.get() && to_name.ends_with(".done"));
                if refuse {
                    return refused();
                }
                std::fs::rename(from, to)
            };
            let remove = |path: &Path| {
                if self.no_remove.get() {
                    return refused();
                }
                std::fs::remove_file(path)
            };
            let io = Io {
                alive,
                now: SystemTime::now(),
                read: &read,
                rename: &rename,
                remove: &remove,
            };
            take_links(
                folder,
                App::Client,
                key,
                room,
                &io,
                &mut self.delivered.borrow_mut(),
            )
        }
    }

    /// Two links left before one look: both arrive in the order they were left. The names of the
    /// files and the times of their writes say the opposite (the first file is the newest one, and
    /// its process name sorts last), so only the number of the link decides.
    #[test]
    fn links_arrive_in_the_order_they_were_left_not_by_time_or_name() {
        let folder = tempfile::tempdir().unwrap();
        leave(folder.path(), KEY, "9-100", &link(1));
        leave(folder.path(), KEY, "3-200", &link(2));
        set_age(
            &file_of(folder.path(), "3-200"),
            10,
            SystemTime::now() + std::time::Duration::from_secs(20),
        );
        assert_eq!(
            take_pending_links(folder.path(), App::Client, KEY),
            vec![link(1), link(2)]
        );
    }

    /// The number of a link is the next one after every number that is in use, also when the counter
    /// file is gone, and it never goes back after the files were taken.
    #[test]
    fn the_number_of_a_link_counts_up_and_never_goes_back() {
        let folder = tempfile::tempdir().unwrap();
        let prefix = pending_prefix(App::Client, KEY);
        let numbers = |folder: &Path| -> Vec<u64> {
            let mut numbers: Vec<u64> = files_in(folder)
                .iter()
                .filter_map(|name| match classify(&prefix, name) {
                    Some(Found::Pending(pending)) => Some(pending.seq),
                    _ => None,
                })
                .collect();
            numbers.sort_unstable();
            numbers
        };
        for (n, unique) in ["9-1", "1-1", "5-1"].into_iter().enumerate() {
            leave(folder.path(), KEY, unique, &link(n as u8));
        }
        assert_eq!(numbers(folder.path()), vec![1, 2, 3]);
        assert_eq!(take_pending_links(folder.path(), App::Client, KEY).len(), 3);
        leave(folder.path(), KEY, "2-2", &link(4));
        assert_eq!(
            numbers(folder.path()),
            vec![4],
            "the counter outlives the files"
        );
        // A lost counter does not give a number that a file holds.
        std::fs::remove_file(counter_file(folder.path(), &prefix)).unwrap();
        leave(folder.path(), KEY, "3-3", &link(5));
        assert_eq!(numbers(folder.path()), vec![4, 5]);
        // A torn counter does not either.
        std::fs::write(counter_file(folder.path(), &prefix), "garb").unwrap();
        leave(folder.path(), KEY, "4-4", &link(6));
        assert_eq!(numbers(folder.path()), vec![4, 5, 6]);
    }

    /// Two files with one number (a counter that was lost with the older file gone) are read in an
    /// order that does not change: by the name of the process.
    #[test]
    fn files_with_one_number_are_read_in_a_fixed_order() {
        let folder = tempfile::tempdir().unwrap();
        for (unique, n) in [("2-1", 1), ("1-9", 2), ("10-1", 3)] {
            std::fs::write(
                folder.path().join(pending_name(KEY, 5, unique)),
                format!("{}\n", link(n)),
            )
            .unwrap();
        }
        assert_eq!(
            take_pending_links(folder.path(), App::Client, KEY),
            vec![link(2), link(3), link(1)],
            "by the text of the name: 1-9, 10-1, 2-1"
        );
    }

    /// A file that cannot be read stays where it was, and the next look gets its link
    /// (verify10 A-P2-1: a read error was taken for an empty text).
    #[test]
    fn a_file_that_cannot_be_read_stays_for_the_next_look() {
        let folder = tempfile::tempdir().unwrap();
        leave(folder.path(), KEY, "1-1", &link(1));
        let probe = Probe::default();
        probe.no_read.set(true);
        assert!(probe.look(folder.path(), KEY).is_empty());
        assert_eq!(files_in(folder.path()), vec![pending_name(KEY, 1, "1-1")]);
        probe.no_read.set(false);
        assert_eq!(probe.look(folder.path(), KEY), vec![link(1)]);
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
        assert!(std::fs::read_dir(folder.path()).unwrap().next().is_none());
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
        let session = Session { id: 1, logon: 5 };
        let (a, b) = (
            link_key(&install_key(scoop), session),
            link_key(&install_key(msi), session),
        );
        leave(folder.path(), &a, "1-1", &link(4));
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

    /// Each Windows session has its own window, so the files of one session are never taken by the
    /// window of another session of the same install, and `-s1` is not `-s10`. A later logon that got
    /// the same session number is another window too.
    #[test]
    fn a_link_left_in_one_session_is_taken_only_by_the_window_of_that_session() {
        let key = |id, logon| link_key(INSTALL, Session { id, logon });
        let (console, remote, tenth, later) = (key(1, 5), key(2, 5), key(10, 5), key(1, 6));
        assert_ne!(console, remote);
        assert_ne!(console, later);
        assert_ne!(
            pending_prefix(App::Client, &console),
            pending_prefix(App::Client, &tenth)
        );
        assert_ne!(
            pending_prefix(App::Client, &console),
            pending_prefix(App::Client, &key(1, 50))
        );
        // The mutex of a session is per session already: it keeps its name.
        assert_eq!(
            mutex_name(App::Client, INSTALL),
            r"Local\open-pact-client-0123456789abcdef-window"
        );
        let folder = tempfile::tempdir().unwrap();
        for (n, key) in [&console, &remote, &tenth].into_iter().enumerate() {
            leave(folder.path(), key, "1-1", &link(n as u8));
        }
        assert!(take_pending_links(folder.path(), App::Client, &later).is_empty());
        assert_eq!(
            take_pending_links(folder.path(), App::Client, &remote),
            vec![link(1)]
        );
        assert_eq!(
            take_pending_links(folder.path(), App::Client, &console),
            vec![link(0)]
        );
        assert!(take_pending_links(folder.path(), App::Client, &console).is_empty());
        assert_eq!(
            take_pending_links(folder.path(), App::Client, &tenth),
            vec![link(2)]
        );
        // The same process asks twice and gets one key. Off Windows the session is 0, logon 0.
        assert_eq!(session(), session());
        #[cfg(not(windows))]
        assert_eq!(session(), Session { id: 0, logon: 0 });
    }

    /// The logon time is read from the session information of Windows at a fixed place.
    #[test]
    fn the_logon_time_is_read_from_the_session_information() {
        let mut info = vec![0u8; 216];
        assert_eq!(logon_time_of(&info), None, "no time");
        info[200..208].copy_from_slice(&133_800_000_000_000_000i64.to_le_bytes());
        assert_eq!(logon_time_of(&info), Some(133_800_000_000_000_000));
        assert_eq!(logon_time_of(&info[..207]), None, "too short");
    }

    #[test]
    fn the_mutex_of_a_publish_is_per_app_and_per_window() {
        assert_eq!(
            links_mutex_name(App::Client, KEY),
            r"Local\open-pact-client-links-0123456789abcdef-s1-l77"
        );
        assert_ne!(
            links_mutex_name(App::Admin, KEY),
            links_mutex_name(App::Client, KEY)
        );
    }

    /// The first file cannot be read now: the links after it wait, and the next look delivers all of
    /// them in the order they were left, the failed one first (not skipped, not last).
    #[test]
    fn a_read_error_keeps_the_order_and_the_failed_link_is_tried_again() {
        let folder = tempfile::tempdir().unwrap();
        // The names of the processes sort the other way round to the order of the links.
        leave(folder.path(), KEY, "3-1", &link(1));
        leave(folder.path(), KEY, "2-1", &link(2));
        leave(folder.path(), KEY, "1-1", &link(3));
        let expected = sorted(vec![
            pending_name(KEY, 1, "3-1"),
            pending_name(KEY, 2, "2-1"),
            pending_name(KEY, 3, "1-1"),
        ]);
        let probe = Probe::default();
        probe.no_read.set(true);
        // Two looks that fail: nothing is delivered, nothing is lost, nothing is renamed away.
        for _ in 0..2 {
            assert!(probe.look(folder.path(), KEY).is_empty());
            assert_eq!(files_in(folder.path()), expected);
        }
        probe.no_read.set(false);
        assert_eq!(
            probe.look(folder.path(), KEY),
            vec![link(1), link(2), link(3)]
        );
        assert!(files_in(folder.path()).is_empty());
    }

    /// A file that is no text is read, and it does not stop the links after it.
    #[test]
    fn a_file_with_bytes_that_are_no_text_does_not_block_the_next_one() {
        let folder = tempfile::tempdir().unwrap();
        let good = "open-pact://join?invitation=opi1-good";
        std::fs::write(
            folder.path().join(pending_name(KEY, 1, "1-1")),
            [0xff, 0xfe, b'\n'],
        )
        .unwrap();
        leave(folder.path(), KEY, "2-1", good);
        let links = take_pending_links(folder.path(), App::Client, KEY);
        assert_eq!(links.last().map(String::as_str), Some(good));
        assert!(files_in(folder.path()).is_empty());
    }

    /// The read worked and the delete did not (a program holds the file without sharing the delete,
    /// verify P2-1). The link is delivered once: the file is renamed to a name that no look reads
    /// and a later look deletes.
    #[test]
    fn a_file_that_cannot_be_deleted_is_renamed_and_its_link_is_delivered_once() {
        let folder = tempfile::tempdir().unwrap();
        leave(folder.path(), KEY, "1-1", &link(1));
        let probe = Probe::default();
        probe.no_remove.set(true);
        assert_eq!(probe.look(folder.path(), KEY), vec![link(1)]);
        let done = format!("{}.done", pending_name(KEY, 1, "1-1"));
        assert_eq!(files_in(folder.path()), vec![done]);
        assert!(probe.look(folder.path(), KEY).is_empty(), "not again");
        probe.no_remove.set(false);
        assert!(probe.look(folder.path(), KEY).is_empty());
        assert!(
            files_in(folder.path()).is_empty(),
            "the next look deletes it"
        );
        assert!(probe.delivered.borrow().is_empty());
    }

    /// Neither the delete nor the rename works: the file stays under the name of this reader, and
    /// this reader never delivers it again, however many looks pass, until it can delete it.
    #[test]
    fn a_file_that_can_be_neither_deleted_nor_renamed_is_still_delivered_once() {
        let folder = tempfile::tempdir().unwrap();
        leave(folder.path(), KEY, "1-1", &link(1));
        let probe = Probe::default();
        probe.no_remove.set(true);
        probe.no_done.set(true);
        assert_eq!(probe.look(folder.path(), KEY), vec![link(1)]);
        for _ in 0..3 {
            assert!(probe.look(folder.path(), KEY).is_empty());
        }
        assert_eq!(files_in(folder.path()).len(), 1);
        probe.no_remove.set(false);
        probe.no_done.set(false);
        assert!(probe.look(folder.path(), KEY).is_empty());
        assert!(files_in(folder.path()).is_empty());
        assert!(probe.delivered.borrow().is_empty());
    }

    /// A file that was read and cannot be given back (a read error, then a rename error) keeps its
    /// place: a newer link does not pass it, and both arrive in order once it can be taken again.
    #[test]
    fn a_file_that_cannot_be_given_back_keeps_its_place_in_the_order() {
        let folder = tempfile::tempdir().unwrap();
        leave(folder.path(), KEY, "1-1", &link(1));
        leave(folder.path(), KEY, "2-1", &link(2));
        let probe = Probe::default();
        probe.no_read.set(true);
        probe.no_restore.set(true);
        assert!(probe.look(folder.path(), KEY).is_empty());
        // The first file now has the name of this reader; the second one is still pending.
        assert_eq!(files_in(folder.path()).len(), 2);
        probe.no_read.set(false);
        probe.no_restore.set(false);
        // It cannot be claimed again now, so the newer link waits behind it.
        probe.no_claim.set(true);
        for _ in 0..2 {
            assert!(probe.look(folder.path(), KEY).is_empty());
        }
        probe.no_claim.set(false);
        assert_eq!(probe.look(folder.path(), KEY), vec![link(1), link(2)]);
        assert!(files_in(folder.path()).is_empty());
    }

    /// A reader that ended between the rename and the delete leaves a `.taking` file. When that reader
    /// is gone, the next look takes the file again, in the place of its number among the others.
    #[test]
    fn a_taking_file_of_a_reader_that_is_gone_is_taken_again_in_order() {
        let folder = tempfile::tempdir().unwrap();
        let crashed = ProcessId { pid: 7, start: 99 };
        let left = folder.path().join(claimed_name(
            &pending_name(KEY, 1, "5-5"),
            crashed,
            0,
            now_secs(),
        ));
        std::fs::write(&left, format!("{}\n", link(1))).unwrap();
        leave(folder.path(), KEY, "6-6", &link(2));
        // The leave took the next number after the one that the taking file holds.
        let probe = Probe::default();
        assert_eq!(probe.look(folder.path(), KEY), vec![link(1), link(2)]);
        assert!(files_in(folder.path()).is_empty());
    }

    /// The file of a reader that still runs is not touched, and neither is the file of another
    /// app or install.
    #[test]
    fn a_taking_file_of_a_running_reader_or_of_another_window_is_left_alone() {
        let folder = tempfile::tempdir().unwrap();
        let running = ProcessId { pid: 8, start: 1 };
        let theirs = claimed_name(&pending_name(KEY, 5, "5-5"), running, 0, now_secs());
        std::fs::write(folder.path().join(&theirs), format!("{}\n", link(1))).unwrap();
        let other = claimed_name(
            &pending_name("ffffffffffffffff-s1-l77", 5, "5-5"),
            ProcessId { pid: 9, start: 1 },
            0,
            now_secs(),
        );
        std::fs::write(folder.path().join(&other), format!("{}\n", link(2))).unwrap();
        let probe = Probe::default();
        assert!(
            probe
                .look_with(folder.path(), KEY, usize::MAX, &|_| true)
                .is_empty()
        );
        assert_eq!(files_in(folder.path()), sorted(vec![theirs, other]));
    }

    /// A `.taking` file is deleted when it was claimed more than the bound ago, by the time in its
    /// name (a rename does not change the time of the write), and not when only the link is old.
    /// A name that names no reader goes by the time of the write.
    #[test]
    fn the_bound_of_a_taking_file_counts_from_the_claim_not_from_the_write() {
        let folder = tempfile::tempdir().unwrap();
        let now = SystemTime::now();
        let gone = ProcessId { pid: 7, start: 99 };
        let hours = |n: u64| now_secs() - n * 60 * 60;
        // Claimed two hours ago: deleted.
        let stale = folder.path().join(claimed_name(
            &pending_name(KEY, 1, "5-5"),
            gone,
            0,
            hours(2),
        ));
        std::fs::write(&stale, format!("{}\n", link(1))).unwrap();
        // The link was written two hours ago, the claim is new: delivered.
        let old_link = folder.path().join(claimed_name(
            &pending_name(KEY, 2, "5-5"),
            gone,
            1,
            now_secs(),
        ));
        std::fs::write(&old_link, format!("{}\n", link(2))).unwrap();
        set_age(&old_link, 2 * 60 * 60, now);
        let nameless = folder
            .path()
            .join(format!("{}.junk.taking", pending_name(KEY, 3, "5-5")));
        std::fs::write(&nameless, "x\n").unwrap();
        set_age(&nameless, 2 * 60 * 60, now);
        let fresh_junk = format!("{}.junk.taking", pending_name(KEY, 4, "5-5"));
        std::fs::write(folder.path().join(&fresh_junk), "x\n").unwrap();
        let probe = Probe::default();
        assert_eq!(probe.look(folder.path(), KEY), vec![link(2)]);
        assert_eq!(
            files_in(folder.path()),
            vec![fresh_junk],
            "only the new file that fits no reader stays"
        );
    }

    /// A file that this process claimed is never deleted for its age: it was claimed by this live
    /// reader, which has not given up on it.
    #[test]
    fn a_taking_file_of_this_very_process_is_never_deleted_and_is_taken_again() {
        let folder = tempfile::tempdir().unwrap();
        let mine = folder.path().join(claimed_name(
            &pending_name(KEY, 5, "5-5"),
            ProcessId::this(),
            0,
            now_secs() - 3 * 60 * 60,
        ));
        std::fs::write(&mine, format!("{}\n", link(1))).unwrap();
        let probe = Probe::default();
        assert_eq!(
            probe.look_with(folder.path(), KEY, usize::MAX, &|_| true),
            vec![link(1)]
        );
    }

    /// A look deletes the files of the older format (no session in the name) once they are older than
    /// five minutes, the files of an earlier logon of the same session number and the temp files that a
    /// writer left once they are older than an hour, and delivers none of them. Younger ones stay.
    #[test]
    fn files_of_the_older_formats_and_of_earlier_logons_are_deleted_and_never_delivered() {
        let folder = tempfile::tempdir().unwrap();
        let now = SystemTime::now();
        let put = |name: &str, age: u64| {
            let path = folder.path().join(name);
            std::fs::write(&path, format!("{}\n", link(9))).unwrap();
            set_age(&path, age, now);
        };
        let minutes = |n: u64| n * 60;
        let hours = |n: u64| n * 60 * 60;
        // The format of the versions before sessions: no session in the name.
        put("pending-link-client-0123456789abcdef.7-8.txt", minutes(10));
        put(
            "pending-link-client-0123456789abcdef.7-8.0.taking.txt",
            minutes(10),
        );
        put("pending-link-client-0123456789abcdef.9-9.txt", minutes(1));
        // An earlier logon with the same session number; a window of another session.
        put(
            "pending-link-client-0123456789abcdef-s1-l5.1.3-4.txt",
            hours(2),
        );
        put(
            "pending-link-client-0123456789abcdef-s1-l5.2.3-4.txt",
            minutes(1),
        );
        put(
            "pending-link-client-0123456789abcdef-s2-l5.1.3-4.txt",
            hours(2),
        );
        // A temp file of this window that a writer left.
        put(
            &format!("{}1.3-4.tmp", pending_prefix(App::Client, KEY)),
            hours(2),
        );
        leave(folder.path(), KEY, "1-1", &link(1));
        let probe = Probe::default();
        assert_eq!(probe.look(folder.path(), KEY), vec![link(1)]);
        assert_eq!(
            files_in(folder.path()),
            vec![
                "pending-link-client-0123456789abcdef-s1-l5.2.3-4.txt".to_owned(),
                "pending-link-client-0123456789abcdef-s2-l5.1.3-4.txt".to_owned(),
                "pending-link-client-0123456789abcdef.9-9.txt".to_owned(),
            ],
            "a fresh file waits for a window of an older version, which may run in another session"
        );
    }

    /// The name of a claimed file reads back into its reader, its time and its pending name.
    #[test]
    fn a_claimed_name_reads_back_into_its_reader_and_its_pending_name() {
        let prefix = pending_prefix(App::Client, KEY);
        let reader = ProcessId { pid: 12, start: 34 };
        let original = pending_name(KEY, 5, "5-6");
        assert_eq!(
            classify(&prefix, &claimed_name(&original, reader, 3, 1_700_000_000)),
            Some(Found::Taking(Some(Claimed {
                reader,
                claimed_at: 1_700_000_000,
                original: original.clone(),
                pending: PendingName {
                    seq: 5,
                    unique: "5-6".to_owned()
                },
            })))
        );
        assert_eq!(
            classify(&prefix, &original),
            Some(Found::Pending(PendingName {
                seq: 5,
                unique: "5-6".to_owned()
            }))
        );
        assert_eq!(classify(&prefix, &done_name(&original)), Some(Found::Done));
        assert_eq!(classify(&prefix, "update-outcome-client.json"), None);
        assert_eq!(classify(&prefix, &format!("{prefix}seq")), None);
        assert_eq!(
            classify(&prefix, &format!("{original}.x.taking")),
            Some(Found::Taking(None))
        );
        // A name without a number is no pending file of this format.
        assert_eq!(classify(&prefix, &format!("{prefix}5-6.txt")), None);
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
            mutex_name(App::Client, INSTALL),
            r"Local\open-pact-client-0123456789abcdef-window"
        );
        assert_eq!(
            mutex_name(App::Admin, INSTALL),
            r"Local\open-pact-admin-0123456789abcdef-window"
        );
    }
}
