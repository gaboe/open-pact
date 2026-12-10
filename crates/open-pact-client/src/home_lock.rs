//! The home lock: one lock file for one client home. Every command that writes the home holds it
//! exclusive while it runs, so two writers never overlap, and the uninstall, which deletes the
//! whole home, never runs beside a writer.
//!
//! The lock is taken in one place before any operation lock (`claim.lock`, the schedule lock) and
//! before the VPN recovery of Windows: the dispatch of [`crate::run`] for the CLI, and each
//! writing method of [`crate::Session`] for an app. The functions below the entry never take it
//! again, except a join that waits for IT: it sets the lock down while it waits and takes it up
//! again for each write (see [`Lease`]), so a check, an accept, an uninstall or a job tick works
//! during a wait of hours. A writer that finds the lock held says so (the step an app shows, or a
//! line of the CLI), waits up to [`WAIT`] and then fails with a clear error; the tick of the user
//! job skips its run instead, and the uninstall fails at once.
//!
//! The lock file sits next to the home, in the folder that holds it (the config folder of the
//! user), because the uninstall removes the home and must not remove the lock it holds. Its name
//! is the hash of the canonical identity of the home, the one the OS job uses ([`identity`]), so the
//! CLI, the app and the job reach the same file whatever way each one spells the path. It is opened
//! with mode 0600 and without following a link, and a file that another user owns is refused.

use std::fs::{File, OpenOptions, TryLockError};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};

/// How long a writer waits for the lock before it fails: as long as the operation lock waits for
/// the scheduled job (`claim.lock`).
pub(crate) const WAIT: Duration = Duration::from_secs(60);

static WAIT_MS: AtomicU64 = AtomicU64::new(WAIT.as_secs() * 1_000);
// WAIT_MS is exact only for whole seconds, so a fractional WAIT fails to compile.
const _: () = assert!(WAIT.subsec_nanos() == 0);

/// Shortens the wait of a test that holds the lock on purpose.
#[cfg(test)]
pub(crate) fn set_wait_for_tests(wait: Duration) {
    WAIT_MS.store(wait.as_millis() as u64, Ordering::Relaxed);
}

/// A held lock. The lock ends when this value drops.
#[must_use]
pub(crate) struct HomeLock(File);

impl Drop for HomeLock {
    fn drop(&mut self) {
        // A failed unlock needs no answer: closing the file releases the lock anyway.
        self.0.unlock().ok();
    }
}

/// The text that names the home for the lock: the canonical path the scheduler uses for its job
/// ([`schedule_home`]), spelled so that every spelling of one path is the same text.
fn identity(home: &Path) -> PathBuf {
    crate::schedule::schedule_home(home, true).unwrap_or_else(|_| home.to_path_buf())
}

/// `identity` as text. On Windows the paths ignore case and the `\\?\` prefix does not count.
fn identity_text(path: &Path, windows: bool) -> String {
    let text = path.to_string_lossy();
    if windows {
        crate::home_fs::plain_path(&text)
    } else {
        text.into_owned()
    }
}

/// The lock file of the home at `home`.
pub(crate) fn lock_path(home: &Path) -> PathBuf {
    let canonical = identity(home);
    let hash = hex::encode(Sha256::digest(
        identity_text(&canonical, cfg!(windows)).as_bytes(),
    ));
    let folder = canonical
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map_or_else(std::env::temp_dir, Path::to_path_buf);
    folder.join(format!(".open-pact-home-{}.lock", &hash[..16]))
}

/// Refuses a lock file that another user owns: that user could hold it for ever.
#[cfg(unix)]
fn require_owner(file_uid: u32, process_uid: u32, path: &Path) -> std::io::Result<()> {
    if file_uid == process_uid {
        return Ok(());
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        format!(
            "the lock file {} belongs to another user (uid {file_uid}). Remove it, or ask its owner to.",
            path.display()
        ),
    ))
}

fn open(home: &Path) -> std::io::Result<File> {
    let path = lock_path(home);
    if let Some(folder) = path.parent() {
        std::fs::create_dir_all(folder)?;
    }
    let mut options = OpenOptions::new();
    options.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(&path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(std::io::Error::other(format!(
                "the lock file {} is not a file",
                path.display()
            )));
        }
        // SAFETY: geteuid has no arguments and cannot fail.
        #[allow(unsafe_code, reason = "geteuid FFI: one call, no pointers")]
        let effective = unsafe { libc::geteuid() };
        require_owner(metadata.uid(), effective, &path)?;
    }
    Ok(file)
}

/// An elevated Windows process resolves the home and refuses a link in its path before it opens
/// any file next to the home. The lock file sits in a folder that the standard user controls, so
/// a junction there must not lead an administrator's `create` to another folder.
fn refuse_link_when_elevated(home: &Path, elevated: bool) -> Result<()> {
    if !elevated {
        return Ok(());
    }
    let resolved = crate::schedule::schedule_home(home, true)?;
    crate::schedule::require_home_without_link(home, &resolved)
}

fn opened(home: &Path) -> Result<File> {
    refuse_link_when_elevated(
        home,
        cfg!(windows) && crate::DeviceKey::process_is_elevated(),
    )?;
    open(home).with_context(|| format!("open the home lock {}", lock_path(home).display()))
}

/// The lock of a command that writes the home. It waits while another command holds the lock, up
/// to [`WAIT`], and then fails: the write does not start. On the first wait it says what it waits
/// for: an app that follows the steps shows the step, the CLI prints a line. The holder is usually
/// the scheduled job.
pub(crate) async fn writer(home: &Path) -> Result<HomeLock> {
    let file = opened(home)?;
    let deadline = Instant::now() + Duration::from_millis(WAIT_MS.load(Ordering::Relaxed));
    let mut announced = false;
    loop {
        match file.try_lock() {
            Ok(()) => {
                if announced {
                    crate::json_out::job_done();
                }
                return Ok(HomeLock(file));
            }
            Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                if !announced {
                    announced = true;
                    if !crate::json_out::waiting_for_job() {
                        eprintln!(
                            "Waiting for the scheduled job, which holds {}. It releases the lock when its claim is done.",
                            lock_path(home).display()
                        );
                    }
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(TryLockError::WouldBlock) => bail!(
                "Another open-pact command (join, check, accept, schedule or the job) has held this home for {} s. Nothing was changed. Run the command again when it is over.",
                WAIT_MS.load(Ordering::Relaxed) / 1000
            ),
            Err(TryLockError::Error(error)) => return Err(error.into()),
        }
    }
}

/// The lock of the uninstall. It fails at once when a command holds the lock: the owner runs the
/// uninstall again when that command is over.
pub(crate) fn exclusive(home: &Path) -> Result<HomeLock> {
    let file = opened(home)?;
    match file.try_lock() {
        Ok(()) => Ok(HomeLock(file)),
        Err(TryLockError::WouldBlock) => bail!(
            "Another open-pact command (join, check, accept, schedule or the job) is running for this home. Nothing was removed. Run uninstall again when it is over."
        ),
        Err(TryLockError::Error(error)) => Err(error.into()),
    }
}

/// The lock for a tick of the user job: `None` when another command holds it, so the tick does
/// nothing and the next one runs.
pub(crate) fn tick(home: &Path) -> Result<Option<HomeLock>> {
    let file = opened(home)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(HomeLock(file))),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(error)) => Err(error.into()),
    }
}

/// The lock of a command that writes the home, which its holder can set down while it waits for
/// something outside the home and take up again before its next write. A join that waits for IT
/// does that: the wait lasts hours, and a lock held through it would stop every other command of
/// the device. The lease belongs to the entry that took the lock (the CLI dispatch or a
/// [`crate::Session`] join) and reaches the join through a task local ([`scoped`]), so a call
/// without an entry that holds the lock does nothing here.
pub(crate) struct Lease {
    home: PathBuf,
    held: Mutex<Option<HomeLock>>,
}

impl Lease {
    pub(crate) fn new(home: &Path, lock: HomeLock) -> Arc<Self> {
        Arc::new(Self {
            home: home.to_path_buf(),
            held: Mutex::new(Some(lock)),
        })
    }

    fn held(&self) -> std::sync::MutexGuard<'_, Option<HomeLock>> {
        self.held
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

tokio::task_local! {
    static LEASE: Arc<Lease>;
}

/// Runs `future` with `lease` in reach of [`set_down`] and [`take_up`].
pub(crate) async fn scoped<F: Future>(lease: Arc<Lease>, future: F) -> F::Output {
    // On the heap, for the reason given at `host::with_host`.
    LEASE.scope(lease, Box::pin(future)).await
}

/// Sets the lock down for a wait that writes nothing. Does nothing without a lease.
pub(crate) fn set_down() {
    // Without a lease there is nothing to set down: the task-local is not set.
    LEASE.try_with(|lease| lease.held().take()).ok();
}

/// Takes the lock up again before a write, and waits for it like [`writer`] does. Does nothing
/// when the lock is held already, and without a lease.
pub(crate) async fn take_up() -> Result<()> {
    let Ok(lease) = LEASE.try_with(Arc::clone) else {
        return Ok(());
    };
    if lease.held().is_some() {
        return Ok(());
    }
    let lock = writer(&lease.home).await?;
    *lease.held() = Some(lock);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A home in a folder of its own, so that its lock file is removed with the folder.
    fn home() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        (dir, home)
    }

    #[tokio::test]
    async fn a_writer_waits_for_the_holder_and_then_fails() {
        set_wait_for_tests(Duration::from_millis(300));
        let (_dir, home) = home();
        let held = writer(&home).await.unwrap();
        let error = writer(&home).await.err().expect("the lock is held");
        assert!(
            format!("{error:#}").contains("Nothing was changed"),
            "{error:#}"
        );
        let error = exclusive(&home).err().expect("the lock is held");
        assert!(
            format!("{error:#}").contains("Nothing was removed"),
            "{error:#}"
        );
        assert!(tick(&home).unwrap().is_none(), "a tick skips its run");
        drop(held);
        let _again = writer(&home).await.expect("free again");
    }

    #[tokio::test]
    async fn a_writer_that_waits_gets_the_lock_when_it_is_released() {
        set_wait_for_tests(Duration::from_secs(10));
        let (_dir, home) = home();
        let held = exclusive(&home).unwrap();
        let waiting = tokio::spawn({
            let home = home.clone();
            async move { writer(&home).await.is_ok() }
        });
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(!waiting.is_finished(), "the writer waits for the holder");
        drop(held);
        assert!(waiting.await.unwrap());
    }

    #[test]
    fn every_spelling_of_one_home_is_one_lock() {
        let (dir, home) = home();
        std::fs::create_dir_all(&home).unwrap();
        let canonical = std::fs::canonicalize(&home).unwrap();
        let dotted = home.join("..").join("home");
        assert_eq!(lock_path(&home), lock_path(&canonical));
        assert_eq!(lock_path(&home), lock_path(&dotted));
        // A relative path to the same home, from the folder that holds it.
        let relative = pathdiff(&canonical);
        assert_eq!(lock_path(&home), lock_path(&relative));
        // The lock file is next to the home, in a folder only the user writes.
        assert_eq!(lock_path(&home).parent(), canonical.parent());
        drop(dir);
    }

    /// The path of `target` from the current folder.
    fn pathdiff(target: &Path) -> PathBuf {
        let current = std::env::current_dir().unwrap();
        let mut up = PathBuf::new();
        for _ in current.components().skip(1) {
            up.push("..");
        }
        up.join(target.strip_prefix("/").unwrap_or(target))
    }

    #[test]
    fn the_windows_forms_of_one_home_are_one_text() {
        let spelled = |text: &str| identity_text(Path::new(text), true);
        assert_eq!(
            spelled(r"\\?\C:\Users\Example\.config\open-pact"),
            spelled(r"C:\Users\Example\.config\open-pact")
        );
        assert_eq!(
            spelled(r"c:/users/example/.config/open-pact/"),
            spelled(r"C:\Users\Example\.config\open-pact")
        );
        assert_ne!(
            spelled(r"C:\Users\Example\.config\open-pact"),
            spelled(r"C:\Users\Example\.config\other")
        );
        // Another system keeps the case: two names are two homes.
        assert_ne!(
            identity_text(Path::new("/home/a/Open-Pact"), false),
            identity_text(Path::new("/home/a/open-pact"), false)
        );
    }

    #[tokio::test]
    async fn a_lease_sets_the_lock_down_for_a_wait_and_takes_it_up_again() {
        set_wait_for_tests(Duration::from_secs(10));
        let (_dir, home) = home();
        // Without a lease the two calls do nothing.
        set_down();
        take_up().await.unwrap();
        let lease = Lease::new(&home, writer(&home).await.unwrap());
        scoped(lease, async {
            assert!(tick(&home).unwrap().is_none(), "held: a tick skips its run");
            set_down();
            // Down: the uninstall, a writer and a tick all get the lock at once.
            drop(exclusive(&home).expect("down: the uninstall gets the lock"));
            drop(tick(&home).unwrap().expect("down: a tick gets the lock"));
            take_up().await.unwrap();
            assert!(exclusive(&home).is_err(), "taken up again");
            // Taking up what is held is no second lock.
            take_up().await.unwrap();
            set_down();
            assert!(tick(&home).unwrap().is_some());
        })
        .await;
    }

    #[tokio::test]
    async fn a_writer_that_waits_says_so_once_as_the_step_an_app_shows() {
        use crate::json_out::{Answers, Json, WAITING_FOR_JOB, scope};
        set_wait_for_tests(Duration::from_millis(400));
        let (_dir, home) = home();
        let held = exclusive(&home).unwrap();
        let steps = Arc::new(Mutex::new(Vec::new()));
        let seen = steps.clone();
        let error = scope(
            Json::observed(Answers::default(), move |step| {
                seen.lock().unwrap().push(step)
            }),
            writer(&home),
        )
        .await
        .err()
        .expect("the lock is held for the whole wait");
        assert!(
            format!("{error:#}").contains("Nothing was changed"),
            "{error:#}"
        );
        let steps = steps.lock().unwrap();
        assert_eq!(
            steps
                .iter()
                .filter(|step| step.title == WAITING_FOR_JOB)
                .count(),
            1,
            "{steps:?}"
        );
        drop(held);
    }

    #[tokio::test]
    async fn a_writer_that_gets_the_lock_after_a_wait_ends_the_wait_step() {
        use crate::json_out::{Answers, Json, StepState, WAITING_FOR_JOB, scope};
        set_wait_for_tests(Duration::from_millis(400));
        let (_dir, home) = home();
        let held = exclusive(&home).unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            drop(held);
        });
        let steps = Arc::new(Mutex::new(Vec::new()));
        let seen = steps.clone();
        let lock = scope(
            Json::observed(Answers::default(), move |step| {
                seen.lock().unwrap().push(step)
            }),
            writer(&home),
        )
        .await
        .expect("the lock frees before the deadline");
        release.join().unwrap();
        drop(lock);
        let steps = steps.lock().unwrap();
        let states: Vec<StepState> = steps
            .iter()
            .filter(|step| step.title == WAITING_FOR_JOB)
            .map(|step| step.state)
            .collect();
        assert_eq!(
            states,
            vec![StepState::Waiting, StepState::Done],
            "{steps:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn an_elevated_process_refuses_a_linked_home_before_it_opens_any_file() {
        let dir = tempfile::tempdir().unwrap();
        // The canonical folder: a system temp folder can be a link itself (`/var` on macOS).
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let target = root.join("elsewhere").join("home");
        std::fs::create_dir_all(&target).unwrap();
        let linked = root.join("linked");
        std::os::unix::fs::symlink(&target, &linked).unwrap();
        let error = refuse_link_when_elevated(&linked, true).unwrap_err();
        assert!(
            format!("{error:#}").contains("a link leads to"),
            "{error:#}"
        );
        // The refusal comes before any file is opened: no lock file stands in either folder.
        assert!(!lock_path(&linked).exists());
        let names = |path: &Path| std::fs::read_dir(path).unwrap().count();
        assert_eq!(names(&root), 2, "only the two folders of the test");
        assert_eq!(names(&root.join("elsewhere")), 1);
        // A home without a link passes, and so does any home that is not opened by an administrator.
        refuse_link_when_elevated(&target, true).unwrap();
        refuse_link_when_elevated(&linked, false).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_lock_file_of_another_user_is_refused() {
        let path = Path::new("/home/example/.config/.open-pact-home-0.lock");
        assert!(require_owner(501, 501, path).is_ok());
        let error = require_owner(0, 501, path).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(error.to_string().contains("another user"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn the_lock_file_is_private_and_never_a_followed_link() {
        use std::os::unix::fs::PermissionsExt;
        let (_dir, home) = home();
        let _file = open(&home).unwrap();
        let mode = std::fs::metadata(lock_path(&home))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        // A link in place of the lock file is not followed.
        let (_other, home) = self::home();
        let target = home.with_file_name("target");
        std::fs::write(&target, "x").unwrap();
        std::os::unix::fs::symlink(&target, lock_path(&home)).unwrap();
        assert!(open(&home).is_err(), "the link is refused");
    }
}
