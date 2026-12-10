use std::io::{Read, Write};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(any(target_os = "macos", target_os = "linux", test))]
pub const TIMEOUT: Duration = Duration::from_secs(3);

type Captured = Arc<Mutex<Vec<u8>>>;

/// How often the wait loop looks at the child.
const POLL: Duration = Duration::from_millis(10);

/// Output of a command that exited before the timeout, with stdout and stderr together.
#[cfg(any(target_os = "macos", target_os = "linux", test))]
pub struct Ran {
    pub success: bool,
    pub text: String,
}

/// The output of `program`, whatever its exit status. `None` when it cannot start or times out.
#[cfg(any(target_os = "macos", target_os = "linux", test))]
pub fn run(program: &str, args: &[&str]) -> Option<String> {
    run_status(program, args).map(|ran| ran.text)
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
pub fn run_status(program: &str, args: &[&str]) -> Option<Ran> {
    run_status_with_timeout(program, args, TIMEOUT)
}

#[cfg(test)]
pub fn run_with_timeout(program: &str, args: &[&str], timeout: Duration) -> Option<String> {
    run_status_with_timeout(program, args, timeout).map(|ran| ran.text)
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
pub(super) fn run_status_with_timeout(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Option<Ran> {
    let output = capture(program, args, timeout).ok()?;
    if output.timed_out || output.read_failed {
        return None;
    }
    Some(Ran {
        success: output.status?.success(),
        text: output.stdout + &output.stderr,
    })
}

/// The two streams of a command that exited with status 0 in time, kept apart.
#[cfg(any(target_os = "macos", test))]
pub(super) struct Strict {
    pub stdout: String,
    pub stderr: String,
}

/// For a caller that reads a verdict from the text. It returns `None` unless the command exited
/// with status 0 before the deadline (a late exit counts as a timeout), both streams are valid UTF-8,
/// and both reached their end.
#[cfg(any(target_os = "macos", test))]
pub(super) fn run_status_strict(program: &str, args: &[&str], timeout: Duration) -> Option<Strict> {
    let limits = Limits {
        late_exit_is_timeout: true,
        ..Limits::default()
    };
    let output = capture_with(program, args, None, timeout, limits, POLL, &[]).ok()?;
    if output.timed_out
        || output.read_failed
        || output.stdout_invalid_utf8
        || output.stderr_invalid_utf8
        || !output.stdout_complete
        || !output.stderr_complete
    {
        return None;
    }
    output.status?.success().then_some(Strict {
        stdout: output.stdout,
        stderr: output.stderr,
    })
}

/// The most stderr that `run_limited` keeps. A command that prints more is stopped and read as a failure.
#[cfg(any(target_os = "macos", test))]
const STDERR_LIMIT: usize = 64 << 10;

/// What `run_limited` read from a command whose stdout is capped.
#[cfg(any(target_os = "macos", test))]
pub(super) struct Limited {
    /// The command exited with status 0. False for a command that this module stopped (`cut`).
    pub success: bool,
    /// This module stopped the command after the limit on purpose, or the command ended by itself
    /// with status 0 after it printed more than the limit. `stdout` then holds the whole lines
    /// before the limit. A command that ends by itself with an error is never a cut.
    pub cut: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Runs `program` with `env` added, and keeps at most `max_stdout` bytes of its stdout. With
/// `may_cut`, a command that prints more is stopped, and `cut` is set: the first lines of a long
/// stream are enough for a caller that only needs the head. Without it, more output is `None`.
/// `None` also when the command cannot start, times out (the deadline wins over the limit), prints
/// bytes that are not UTF-8 in the part kept, prints more than `STDERR_LIMIT` on stderr, or leaves
/// stderr open after it exits, because then the end of stderr was not seen. Stderr is returned apart
/// from stdout, so that the caller can tell a warning from output.
#[cfg(any(target_os = "macos", test))]
pub(super) fn run_limited(
    program: &str,
    args: &[&str],
    env: &[(&str, &str)],
    timeout: Duration,
    max_stdout: usize,
    may_cut: bool,
) -> Option<Limited> {
    let limits = Limits {
        stdout: Some(max_stdout),
        stderr: Some(STDERR_LIMIT),
        late_exit_is_timeout: false,
    };
    let output = capture_with(program, args, None, timeout, limits, POLL, env).ok()?;
    limited_from(output, max_stdout, may_cut)
}

/// What `run_limited` makes of a finished run: a stop on purpose, a failure of the command itself
/// after the limit, or a whole stream. It reads only `output`, so a test can build the run by hand.
#[cfg(any(target_os = "macos", test))]
fn limited_from(output: CapturedOutput, max_stdout: usize, may_cut: bool) -> Option<Limited> {
    if output.timed_out || output.stderr_overflowed || !output.stderr_complete || output.read_failed
    {
        return None;
    }
    if output.stdout_overflowed {
        // The marker is for a reader of the text; the lines below are parsed.
        let kept = output
            .stdout
            .strip_suffix(&cut_marker(max_stdout))
            .unwrap_or(&output.stdout);
        if !output.stopped_on_limit && !output.status?.success() {
            // The command failed by itself. Its output over the limit does not make it a stop.
            return Some(Limited {
                success: false,
                cut: false,
                stdout: kept.to_owned(),
                stderr: output.stderr,
            });
        }
        if !may_cut {
            return None;
        }
        let end = kept.rfind('\n')? + 1;
        // The cut can fall inside a character of the last line, which is dropped. A byte that is not
        // UTF-8 in a whole line is an error.
        if output.stdout_valid_len < end {
            return None;
        }
        return Some(Limited {
            success: false,
            cut: true,
            stdout: kept[..end].to_owned(),
            stderr: output.stderr,
        });
    }
    if output.stdout_invalid_utf8 {
        return None;
    }
    Some(Limited {
        success: output.status?.success(),
        cut: false,
        stdout: output.stdout,
        stderr: output.stderr,
    })
}

#[derive(Debug)]
pub struct CapturedOutput {
    pub status: Option<ExitStatus>,
    /// The child did not exit before the deadline. With a stdout limit, a child that exits after it counts too.
    pub timed_out: bool,
    /// The child printed more than the stdout limit. `stdout` holds the bytes up to it, then the cut marker.
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    pub stdout_overflowed: bool,
    /// The child's stdout was not valid UTF-8. `stdout` then has U+FFFD in place of those bytes.
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    pub stdout_invalid_utf8: bool,
    /// The length of the part of the raw stdout that is valid UTF-8, from its start.
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    pub stdout_valid_len: usize,
    /// The stdout read ended: the pipe closed, or the reader stopped at the grace period. False when a
    /// process that the child started keeps stdout open, so that the end of the stream was not seen.
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    pub stdout_complete: bool,
    /// The child's stderr was not valid UTF-8. `stderr` then has U+FFFD in place of those bytes.
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    pub stderr_invalid_utf8: bool,
    /// The child printed more than the stderr limit. `stderr` then holds the bytes up to it, then the cut marker.
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    pub stderr_overflowed: bool,
    /// The stderr read ended: the pipe closed, or the limit stopped it. False when a process that
    /// the child started keeps stderr open, so that the end of the stream was not seen.
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    pub stderr_complete: bool,
    /// This module killed the child because a stream passed its limit. A child that ended by itself
    /// before the kill is not a stop.
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    pub stopped_on_limit: bool,
    /// A pipe read ended with an error, or a reader panicked. The output may then be cut anywhere,
    /// so the run is a failure. A pipe that is still open after the grace period is not counted here.
    #[cfg_attr(
        not(any(target_os = "macos", target_os = "linux", test)),
        allow(dead_code)
    )]
    pub read_failed: bool,
    #[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
    pub elapsed: Duration,
    pub stdout: String,
    pub stderr: String,
}

#[cfg(unix)]
fn program_exists(program: &str, path: Option<&std::ffi::OsStr>) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let executable = |candidate: &std::path::Path| {
        std::fs::metadata(candidate)
            .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    };
    if program.contains('/') {
        return executable(std::path::Path::new(program));
    }
    let default = default_search_path();
    std::env::split_paths(path.unwrap_or(&default)).any(|entry| executable(&entry.join(program)))
}

#[cfg(unix)]
fn default_search_path() -> std::ffi::OsString {
    use std::os::unix::ffi::OsStringExt;
    // confstr supplies the platform's exec search path without consulting PATH.
    unsafe {
        let size = libc::confstr(libc::_CS_PATH, std::ptr::null_mut(), 0);
        let mut bytes = vec![0; size];
        if size == 0 || libc::confstr(libc::_CS_PATH, bytes.as_mut_ptr().cast(), size) == 0 {
            return "/bin:/usr/bin".into();
        }
        bytes.pop();
        std::ffi::OsString::from_vec(bytes)
    }
}

fn spawn(
    program: impl AsRef<std::ffi::OsStr>,
    args: &[&str],
    env: &[(&str, &str)],
    piped_stdin: bool,
) -> std::io::Result<std::process::Child> {
    let mut command = Command::new(program);
    // The job program has no console: a console child gets a window of its own without this.
    crate::child_window::hide(&mut command);
    command
        .args(args)
        .env("LC_ALL", "C")
        .envs(env.iter().copied())
        .stdin(if piped_stdin {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
}

/// A process that descends from the child, with the start time of the process that held its pid when
/// it was seen. A pid that the system gave to another process since then has another start time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(unix), allow(dead_code))]
struct Tracked {
    pid: u32,
    started: u64,
}

/// Kills the child, then the processes that it started (`seen`, see `track_descendants`). The
/// child stays in the process group of this process, which the desktop runner and Ctrl-C signal,
/// so the tree is found by parent links, not by group. The child goes first, so that a command
/// that ends because its helper was killed is still read as killed.
fn kill_tree(child: &mut std::process::Child, seen: &[Tracked]) {
    let _ = child.kill();
    kill_descendants(seen);
}

/// Adds to `seen` every process that now descends from `root`, parents before their children. A
/// process whose parent exited is no longer found from `root`, so the loop in `capture_with` calls
/// this on every look and keeps what it saw.
///
/// Two limits are known. A process whose parent exits between two looks (10 ms) is reparented to
/// init before it is seen, so a double fork such as `(helper &)` escapes; the process group of the
/// desktop runner still reaches it. Linux reads `/proc/<pid>/task/*/children`, which needs a kernel
/// with CONFIG_PROC_CHILDREN (without it nothing is found) and which the kernel documents as exact
/// only for a stopped task, so a child that starts during a read can be missed until the next look.
#[cfg(unix)]
fn track_descendants(seen: &mut Vec<Tracked>, root: u32) {
    let mut pending = vec![root];
    while let Some(parent) = pending.pop() {
        for pid in children_of(parent) {
            if !seen.iter().any(|tracked| tracked.pid == pid) {
                // A process that exited since the listing has no start time and is not kept.
                if let Some(started) = start_time(pid) {
                    seen.push(Tracked { pid, started });
                }
            }
            pending.push(pid);
        }
    }
}

#[cfg(not(unix))]
fn track_descendants(_: &mut Vec<Tracked>, _: u32) {}

/// SIGKILLs the processes of `seen`, parents first: a dead parent cannot start another child that
/// `seen` does not hold, and its children are killed next by pid. A process that exited is gone
/// (ESRCH), and a pid that another process holds now (another start time) is left alone. The pid
/// can still pass to another process between the check and the signal, a window of microseconds.
#[cfg(unix)]
fn kill_descendants(seen: &[Tracked]) {
    for tracked in seen {
        let Ok(pid) = libc::pid_t::try_from(tracked.pid) else {
            continue;
        };
        // Never 0 or 1: `kill` would reach a whole group, or init.
        if pid > 1 && start_time(tracked.pid) == Some(tracked.started) {
            // SAFETY: kill only sends a signal, to the process that the child started.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
    }
}

#[cfg(not(unix))]
fn kill_descendants(_: &[Tracked]) {}

/// When the process with this pid started, in microseconds since the epoch. None when it is gone.
#[cfg(target_os = "macos")]
fn start_time(pid: u32) -> Option<u64> {
    let pid = libc::pid_t::try_from(pid).ok()?;
    let size = libc::c_int::try_from(std::mem::size_of::<libc::proc_bsdinfo>()).ok()?;
    // SAFETY: every field of `proc_bsdinfo` is a number or an array of them, so all zeros is valid.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    // SAFETY: `info` has `size` bytes.
    let written = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            std::ptr::addr_of_mut!(info).cast(),
            size,
        )
    };
    if written != size {
        return None;
    }
    info.pbi_start_tvsec
        .checked_mul(1_000_000)?
        .checked_add(info.pbi_start_tvusec)
}

/// When the process with this pid started, in clock ticks after boot (field 22 of its stat file).
/// None when it is gone.
#[cfg(all(unix, not(target_os = "macos")))]
fn start_time(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The command name (field 2) sits in parentheses and can hold spaces and `)`, so the fields
    // after it are counted from the last `)`. They begin with field 3.
    let after_name = &stat[stat.rfind(')')? + 1..];
    after_name.split_whitespace().nth(19)?.parse().ok()
}

#[cfg(target_os = "macos")]
fn children_of(parent: u32) -> Vec<u32> {
    const PID: usize = std::mem::size_of::<libc::pid_t>();
    let Ok(parent) = libc::pid_t::try_from(parent) else {
        return Vec::new();
    };
    // SAFETY: a null buffer writes nothing. It returns a count of pids, but an estimate for all
    // processes of the system, not the children of `parent`. It only sizes the buffer below.
    let estimate = unsafe { libc::proc_listchildpids(parent, std::ptr::null_mut(), 0) };
    let Ok(estimate) = usize::try_from(estimate) else {
        return Vec::new();
    };
    // Far more room than a check has children, and room for those that start between the two
    // calls. The second call returns a count too, and leaves the unused entries 0.
    let mut pids: Vec<libc::pid_t> = vec![0; estimate + 16];
    let size = libc::c_int::try_from(pids.len() * PID).unwrap_or(0);
    // SAFETY: `pids` has `size` bytes.
    unsafe { libc::proc_listchildpids(parent, pids.as_mut_ptr().cast(), size) };
    pids.into_iter()
        .filter_map(|pid| u32::try_from(pid).ok())
        .filter(|&pid| pid > 0)
        .collect()
}

#[cfg(all(unix, not(target_os = "macos")))]
fn children_of(parent: u32) -> Vec<u32> {
    let Ok(tasks) = std::fs::read_dir(format!("/proc/{parent}/task")) else {
        return Vec::new();
    };
    let mut children = Vec::new();
    for task in tasks.flatten() {
        let listed = std::fs::read_to_string(task.path().join("children")).unwrap_or_default();
        children.extend(
            listed
                .split_whitespace()
                .filter_map(|pid| pid.parse::<u32>().ok()),
        );
    }
    children
}

/// The line after a stream that was kept only up to its limit. The text before it is the whole
/// stream up to the limit, so a caller that parses the stream takes the marker off again.
fn cut_marker(limit: usize) -> String {
    format!("\n[output cut at {limit} bytes]\n")
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
pub fn capture(program: &str, args: &[&str], timeout: Duration) -> std::io::Result<CapturedOutput> {
    capture_input(program, args, None, timeout)
}

/// Like [`capture`], and writes `input` to the child's stdin, then closes it. A script sent this
/// way does not count against the command line limit of the platform.
#[cfg(any(windows, test))]
pub fn capture_with_stdin(
    program: &str,
    args: &[&str],
    input: &[u8],
    timeout: Duration,
) -> std::io::Result<CapturedOutput> {
    capture_input(program, args, Some(input), timeout)
}

fn capture_input(
    program: &str,
    args: &[&str],
    input: Option<&[u8]>,
    timeout: Duration,
) -> std::io::Result<CapturedOutput> {
    readable(capture_with(
        program,
        args,
        input,
        timeout,
        Limits::default(),
        POLL,
        &[],
    )?)
}

/// A run whose pipe read failed may have lost output anywhere. A caller that takes the output as a
/// whole gets an error here, not the partial text.
fn readable(output: CapturedOutput) -> std::io::Result<CapturedOutput> {
    if output.read_failed {
        return Err(std::io::Error::other(
            "a pipe read failed, so the output may be partial",
        ));
    }
    Ok(output)
}

#[cfg(test)]
fn capture_limited(
    program: &str,
    args: &[&str],
    timeout: Duration,
    max_stdout: Option<usize>,
    poll: Duration,
) -> std::io::Result<CapturedOutput> {
    let limits = Limits {
        stdout: max_stdout,
        stderr: None,
        late_exit_is_timeout: false,
    };
    capture_with(program, args, None, timeout, limits, poll, &[])
}

/// The most bytes that `capture_with` keeps from each stream. None is no limit.
#[derive(Clone, Copy, Default)]
struct Limits {
    stdout: Option<usize>,
    stderr: Option<usize>,
    /// An exit that the loop sees after the deadline counts as a timeout, as it does with a stdout
    /// limit. Only a caller that needs the whole output sets it; the other callers keep the exit.
    late_exit_is_timeout: bool,
}

/// Whether this module killed the child: only a kill ends it with SIGKILL.
fn killed(status: &ExitStatus) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        status.signal() == Some(libc::SIGKILL)
    }
    #[cfg(not(unix))]
    {
        let _ = status;
        true
    }
}

fn capture_with(
    program: &str,
    args: &[&str],
    input: Option<&[u8]>,
    timeout: Duration,
    limits: Limits,
    poll: Duration,
    env: &[(&str, &str)],
) -> std::io::Result<CapturedOutput> {
    let start = Instant::now();
    #[cfg(unix)]
    if !program_exists(program, std::env::var_os("PATH").as_deref()) {
        return Err(std::io::ErrorKind::NotFound.into());
    }
    let mut child = spawn(program, args, env, input.is_some())?;
    // A thread writes, so that a child that does not read cannot block the timeout below. The
    // write fails once the child exits or is killed, and the thread ends with it.
    if let (Some(input), Some(mut stdin)) = (input, child.stdin.take()) {
        let input = input.to_vec();
        thread::spawn(move || {
            let _ = stdin.write_all(&input);
        });
    }
    let overflow = Arc::new(AtomicBool::new(false));
    let stderr_overflow = Arc::new(AtomicBool::new(false));
    let readers = [
        child
            .stdout
            .take()
            .map(|pipe| drain(pipe, limits.stdout, Arc::clone(&overflow))),
        child
            .stderr
            .take()
            .map(|pipe| drain(pipe, limits.stderr, Arc::clone(&stderr_overflow))),
    ];
    let deadline = Instant::now() + timeout;
    let timed_out;
    let mut stopped_on_limit = false;
    let mut seen = Vec::new();
    let status = loop {
        track_descendants(&mut seen, child.id());
        if overflow.load(Ordering::Relaxed) || stderr_overflow.load(Ordering::Relaxed) {
            // The child can have ended by itself just before this look, with an error. That exit
            // is not a stop, and a deadline that has passed is a timeout, not a stop.
            if let Ok(Some(status)) = child.try_wait() {
                timed_out = Instant::now() >= deadline;
                // The limit ends the run either way: a helper that the child left must not live on.
                kill_descendants(&seen);
                break Some(status);
            }
            kill_tree(&mut child, &seen);
            let status = child.wait().ok();
            timed_out = Instant::now() >= deadline;
            stopped_on_limit = status.as_ref().is_some_and(killed);
            break status;
        }
        match child.try_wait() {
            // With a stdout limit, an exit that this loop sees after the deadline is a timeout, as if
            // it had been killed.
            Ok(Some(status)) => {
                timed_out = (limits.stdout.is_some() || limits.late_exit_is_timeout)
                    && Instant::now() >= deadline;
                if timed_out {
                    kill_descendants(&seen);
                }
                break Some(status);
            }
            Ok(None) if Instant::now() < deadline => thread::sleep(poll),
            result => {
                timed_out = matches!(result, Ok(None));
                kill_tree(&mut child, &seen);
                let status = child.wait();
                result?;
                break status.ok();
            }
        }
    };
    #[cfg(windows)]
    crate::timings::note_child(&child);
    let grace = Instant::now() + Duration::from_millis(250);
    let mut streams = [String::new(), String::new()];
    let mut stdout_invalid_utf8 = false;
    let mut stderr_invalid_utf8 = false;
    let mut stdout_valid_len = 0;
    let mut stdout_complete = true;
    let mut stderr_complete = true;
    let mut read_failed = false;
    let mut overflowed = [false; 2];
    for (index, (stream, reader)) in streams.iter_mut().zip(readers).enumerate() {
        let Some((buf, reader)) = reader else {
            continue;
        };
        while !reader.is_finished() && Instant::now() < grace {
            thread::sleep(Duration::from_millis(5));
        }
        let ended = reader.is_finished();
        if ended {
            // A finished thread joins at once. Only `Ok(Ok(()))` is a pipe read to its end.
            read_failed |= !matches!(reader.join(), Ok(Ok(())));
        }
        if index == 0 {
            stdout_complete = ended;
        }
        if index == 1 {
            stderr_complete = ended;
        }
        let bytes = buf
            .lock()
            .map_err(|_| std::io::Error::other("output reader panicked"))?;
        if index == 0 {
            match std::str::from_utf8(&bytes) {
                Ok(_) => stdout_valid_len = bytes.len(),
                Err(error) => {
                    stdout_invalid_utf8 = true;
                    stdout_valid_len = error.valid_up_to();
                }
            }
        }
        if index == 1 {
            stderr_invalid_utf8 = std::str::from_utf8(&bytes).is_err();
        }
        *stream = String::from_utf8_lossy(&bytes).into_owned();
        // The reader sets the flag while it holds the lock that this thread holds now.
        let (flag, limit) = match index {
            0 => (&overflow, limits.stdout),
            _ => (&stderr_overflow, limits.stderr),
        };
        overflowed[index] = flag.load(Ordering::Relaxed);
        if let (true, Some(limit)) = (overflowed[index], limit) {
            stream.push_str(&cut_marker(limit));
        }
    }
    if !stdout_complete || !stderr_complete {
        // A process that the child started holds a pipe after the grace period. The caller reads the
        // run as incomplete; the process must not live on.
        kill_descendants(&seen);
    }
    let [stdout, stderr] = streams;
    Ok(CapturedOutput {
        status,
        timed_out,
        stdout_overflowed: overflowed[0],
        stdout_invalid_utf8,
        stderr_invalid_utf8,
        stdout_valid_len,
        stderr_overflowed: overflowed[1],
        stdout_complete,
        stderr_complete,
        stopped_on_limit,
        read_failed,
        elapsed: start.elapsed(),
        stdout,
        stderr,
    })
}

/// A background grandchild can keep the pipe open after the child exits, so
/// the reader fills a shared buffer and the caller stops waiting shortly after the child exits.
///
/// With a `limit`, the reader keeps the bytes before the first byte past it, drops the rest, and sets
/// `overflow`, so a child that prints without end cannot fill memory.
///
/// The thread returns `Ok` only when the pipe reached its end (`Ok(0)`). A read error ends it with
/// that error, so the caller can tell a complete stream from a cut one.
fn drain<R: Read + Send + 'static>(
    mut pipe: R,
    limit: Option<usize>,
    overflow: Arc<AtomicBool>,
) -> (Captured, thread::JoinHandle<std::io::Result<()>>) {
    let buf: Captured = Arc::default();
    let sink = Arc::clone(&buf);
    let handle = thread::spawn(move || -> std::io::Result<()> {
        let mut chunk = [0u8; 4096];
        loop {
            let n = match pipe.read(&mut chunk) {
                Ok(0) => return Ok(()),
                Ok(n) => n,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            let mut bytes = sink
                .lock()
                .map_err(|_| std::io::Error::other("output buffer poisoned"))?;
            let room = limit.map_or(n, |limit| limit.saturating_sub(bytes.len()).min(n));
            bytes.extend_from_slice(&chunk[..room]);
            if room < n {
                // The reader goes on and drops what follows. A closed pipe would end the child with
                // SIGPIPE, which this module could not tell from a failure of the child itself.
                overflow.store(true, Ordering::Relaxed);
            }
        }
    });
    (buf, handle)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A pipe whose read always fails, as a broken descriptor does.
    struct BrokenPipe;

    impl Read for BrokenPipe {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("pipe broke"))
        }
    }

    #[test]
    fn a_pipe_read_to_its_end_joins_with_ok() {
        let (buf, handle) = drain(std::io::empty(), None, Arc::new(AtomicBool::new(false)));
        assert!(handle.join().unwrap().is_ok());
        assert!(buf.lock().unwrap().is_empty());
    }

    #[test]
    fn a_pipe_read_error_joins_with_that_error() {
        let (_, handle) = drain(BrokenPipe, None, Arc::new(AtomicBool::new(false)));
        assert!(handle.join().unwrap().is_err());
    }

    /// A finished run with nothing wrong: no status, whole streams, `stdout` as given.
    fn captured(stdout: &str) -> CapturedOutput {
        CapturedOutput {
            status: None,
            timed_out: false,
            stdout_overflowed: false,
            stdout_invalid_utf8: false,
            stderr_invalid_utf8: false,
            stdout_valid_len: stdout.len(),
            stderr_overflowed: false,
            stdout_complete: true,
            stderr_complete: true,
            stopped_on_limit: false,
            read_failed: false,
            elapsed: Duration::ZERO,
            stdout: stdout.to_owned(),
            stderr: String::new(),
        }
    }

    #[test]
    fn a_run_with_a_failed_pipe_read_is_an_error_for_whole_output_callers() {
        let output = |read_failed| CapturedOutput {
            read_failed,
            ..captured("partial")
        };
        assert!(readable(output(true)).is_err());
        assert_eq!(readable(output(false)).unwrap().stdout, "partial");
    }

    /// A run that printed past a limit of 100 bytes and ended as `status` says, with whole records
    /// kept and the marker after them. `stopped` is whether this module killed it.
    #[cfg(unix)]
    fn over_the_limit(raw_status: i32, stopped: bool) -> CapturedOutput {
        use std::os::unix::process::ExitStatusExt;
        let kept = "fictional-record\n".repeat(5);
        CapturedOutput {
            status: Some(ExitStatus::from_raw(raw_status)),
            stdout_overflowed: true,
            stopped_on_limit: stopped,
            ..captured(&format!("{kept}{}", cut_marker(100)))
        }
    }

    #[test]
    #[cfg(unix)]
    fn a_command_that_fails_by_itself_after_the_limit_is_an_error_not_a_cut() {
        // Exit status 3 (the wait status holds the code in its second byte), not killed by this module.
        let ran = limited_from(over_the_limit(3 << 8, false), 100, true).unwrap();
        assert!(!ran.success && !ran.cut, "a natural error is not a stop");
        assert_eq!(ran.stdout, "fictional-record\n".repeat(5));
        // The failure is the same for a caller that does not accept a cut.
        let ran = limited_from(over_the_limit(3 << 8, false), 100, false).unwrap();
        assert!(!ran.success && !ran.cut);
    }

    #[test]
    #[cfg(unix)]
    fn a_command_that_this_module_killed_at_the_limit_is_a_cut() {
        let ran = limited_from(over_the_limit(libc::SIGKILL, true), 100, true).unwrap();
        assert!(ran.cut && !ran.success);
        assert_eq!(ran.stdout, "fictional-record\n".repeat(5));
        assert!(limited_from(over_the_limit(libc::SIGKILL, true), 100, false).is_none());
        // A command that ended with status 0 by itself after the limit is read as a cut too.
        let ran = limited_from(over_the_limit(0, false), 100, true).unwrap();
        assert!(ran.cut && !ran.success);
    }

    fn limited(script: &str, max: usize, may_cut: bool) -> Option<Limited> {
        run_limited(
            "sh",
            &["-c", script],
            &[],
            Duration::from_secs(5),
            max,
            may_cut,
        )
    }

    #[test]
    #[cfg(unix)]
    fn a_long_stream_is_cut_at_a_whole_line_and_stopped_on_purpose() {
        let started = Instant::now();
        let head = limited("while true; do echo fictional-record; done", 100, true).unwrap();
        assert!(started.elapsed() < Duration::from_secs(4));
        assert!(head.cut && !head.success, "a stop is not a success");
        assert!(
            head.stdout.len() <= 100 && head.stdout.ends_with('\n'),
            "{head:?}",
            head = head.stdout
        );
        assert!(head.stdout.lines().all(|line| line == "fictional-record"));
    }

    #[test]
    #[cfg(unix)]
    fn a_stream_over_the_limit_is_none_unless_the_caller_accepts_a_cut() {
        let bytes = |count: usize| format!("head -c {count} /dev/zero | tr '\\0' 'x'");
        assert_eq!(
            limited(&bytes(1024), 1024, false).unwrap().stdout.len(),
            1024
        );
        assert!(limited(&bytes(1025), 1024, false).is_none());
        // A cut stream with no newline has no whole line to give.
        assert!(limited(&bytes(1025), 1024, true).is_none());
        // A producer that never stops is cut off long before its own timeout.
        let start = Instant::now();
        let endless = run_limited("yes", &[], &[], Duration::from_secs(5), 1 << 20, false);
        assert!(endless.is_none());
        assert!(start.elapsed() < Duration::from_secs(4));
    }

    #[test]
    #[cfg(unix)]
    fn a_short_stream_is_whole_and_a_command_that_fails_is_not_a_cut() {
        let ran = limited("echo one; echo two", 100, true).unwrap();
        assert!(ran.success && !ran.cut);
        assert_eq!(ran.stdout, "one\ntwo\n");
        let failed = limited("echo one; echo warning >&2; exit 1", 100, true).unwrap();
        assert!(!failed.success && !failed.cut, "a failure is not a stop");
        assert_eq!(failed.stderr, "warning\n");
        let slow = run_limited(
            "sh",
            &["-c", "exec sleep 30"],
            &[],
            Duration::from_millis(300),
            100,
            true,
        );
        assert!(slow.is_none());
    }

    #[test]
    #[cfg(unix)]
    fn stderr_is_kept_apart_from_stdout() {
        let ran = limited("printf out; printf warning >&2", 1024, false).unwrap();
        assert!(ran.success);
        assert_eq!(
            (ran.stdout.as_str(), ran.stderr.as_str()),
            ("out", "warning")
        );
    }

    #[test]
    #[cfg(unix)]
    fn a_character_cut_in_half_at_the_limit_is_dropped_with_the_last_line() {
        // Four records of 4 bytes, then a 3 byte character that the limit cuts after its first byte.
        let script = "printf 'ab\\n'; printf 'cd\\n'; printf '\\342\\202\\254\\n'";
        let ran = limited(script, 7, true).unwrap();
        assert!(ran.cut);
        assert_eq!(ran.stdout, "ab\ncd\n");
    }

    #[test]
    #[cfg(unix)]
    fn a_byte_that_is_not_utf8_in_a_whole_line_is_none() {
        assert!(limited("printf '\\377\\n'", 1024, true).is_none());
        assert!(limited("printf 'ok\\n\\377\\n'", 6, true).is_none());
        assert!(
            limited(
                "printf 'ok\\n'; printf '\\377'; printf 'x%.0s' 1 2 3 4 5 6 7 8",
                4,
                true
            )
            .is_some()
        );
    }

    #[test]
    #[cfg(unix)]
    fn the_environment_of_the_command_is_set() {
        let ran = run_limited(
            "sh",
            &["-c", "printf %s \"$TZ\""],
            &[("TZ", "UTC")],
            Duration::from_secs(5),
            1024,
            false,
        )
        .unwrap();
        assert_eq!(ran.stdout, "UTC");
    }

    #[test]
    #[cfg(unix)]
    fn a_stream_over_the_limit_is_cut_at_a_whole_line_only_for_a_caller_that_accepts_it() {
        let ran = limited("yes fictional-record | head -n 20", 100, true).unwrap();
        assert!(ran.cut);
        assert!(ran.stdout.len() <= 100 && ran.stdout.ends_with('\n'));
        assert!(limited("yes fictional-record | head -n 20", 100, false).is_none());
    }

    #[test]
    #[cfg(unix)]
    fn the_deadline_wins_over_the_limit() {
        // The loop looks again only at 2 s. By then the output is over the limit and the 100 ms
        // deadline is long past, so the run timed out and is not a stop on purpose.
        let output = capture_limited(
            "sh",
            &["-c", "head -c 200 /dev/zero | tr '\\0' 'x'; exec sleep 30"],
            Duration::from_millis(100),
            Some(100),
            Duration::from_secs(2),
        )
        .unwrap();
        assert!(output.timed_out, "{output:?}");
    }

    #[test]
    #[cfg(unix)]
    fn stderr_over_its_cap_is_none() {
        let flood = "head -c 200000 /dev/zero | tr '\\0' 'e' >&2";
        assert!(limited(flood, 1024, true).is_none());
    }

    #[test]
    #[cfg(unix)]
    fn a_stderr_read_that_does_not_end_is_none() {
        // A background process keeps stderr open after the command exits, so its end is not seen.
        assert!(limited("echo ok; sleep 3 >/dev/null &", 1024, false).is_none());
    }

    #[test]
    fn captures_stdout_and_stderr() {
        let out = run("sh", &["-c", "echo out; echo err >&2"]).unwrap();
        assert!(out.contains("out") && out.contains("err"));
    }

    #[test]
    fn reports_the_exit_status() {
        assert!(run_status("sh", &["-c", "echo ok"]).unwrap().success);
        let failed = run_status("sh", &["-c", "echo no >&2; exit 1"]).unwrap();
        assert!(!failed.success && failed.text.contains("no"));
    }

    #[test]
    #[cfg(unix)]
    fn timeout_preserves_partial_stdout_and_stderr() {
        let output = capture(
            "sh",
            &[
                "-c",
                "printf 'bitlocker\t1\nsecure_boot\t1'; printf 'diagnostic' >&2; exec sleep 30",
            ],
            Duration::from_millis(200),
        )
        .unwrap();
        assert!(output.timed_out, "{output:?}");
        assert!(!output.status.unwrap().success());
        assert_eq!(output.stdout, "bitlocker\t1\nsecure_boot\t1");
        assert_eq!(output.stderr, "diagnostic");
    }

    #[test]
    #[cfg(unix)]
    fn a_timeout_kills_a_grandchild_too() {
        let output = capture(
            "sh",
            &["-c", "sleep 30 & echo $!; wait"],
            Duration::from_millis(500),
        )
        .unwrap();
        let pid = echoed_pid(&output);
        assert!(output.timed_out, "{output:?}");
        assert!(
            ended_within_5_s(pid),
            "the grandchild {pid} outlived the timeout"
        );
    }

    /// The pid that `echo $!` printed on the first line of stdout.
    #[cfg(unix)]
    fn echoed_pid(output: &CapturedOutput) -> libc::pid_t {
        let first = output.stdout.lines().next().unwrap_or_default();
        first
            .trim()
            .parse()
            .unwrap_or_else(|_| panic!("the shell prints a pid first: {output:?}"))
    }

    /// Waits up to 5 s for the process to end, and ends it if it does not.
    #[cfg(unix)]
    fn ended_within_5_s(pid: libc::pid_t) -> bool {
        // SAFETY: signal 0 only checks that the process exists.
        let alive = || unsafe { libc::kill(pid, 0) == 0 };
        let gone_by = Instant::now() + Duration::from_secs(5);
        while alive() && Instant::now() < gone_by {
            thread::sleep(Duration::from_millis(20));
        }
        let ended = !alive();
        if !ended {
            // SAFETY: the test started this process and ends it, so that it does not outlive the run.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
        ended
    }

    #[test]
    #[cfg(unix)]
    fn a_check_command_stays_in_the_process_group_of_this_process() {
        let mut child = spawn("sleep", &["5"], &[], false).unwrap();
        let pid = libc::pid_t::try_from(child.id()).unwrap();
        // SAFETY: getpgid only reads the group of a process that this test started.
        let (group_of_child, own_group) = unsafe { (libc::getpgid(pid), libc::getpgid(0)) };
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(group_of_child, own_group);
    }

    #[test]
    #[cfg(unix)]
    fn a_stop_at_the_limit_kills_a_helper_of_the_command_too() {
        // The helper holds no pipe, so only the tree kill can end it. It starts at once and is
        // seen at the first looks. The flood starts after 300 ms and passes the limit of 100 bytes.
        let output = capture_limited(
            "sh",
            &["-c", "sleep 30 >/dev/null 2>&1 & echo $!; sleep 0.3; yes"],
            Duration::from_secs(20),
            Some(100),
            POLL,
        )
        .unwrap();
        let pid = echoed_pid(&output);
        assert!(output.stopped_on_limit && !output.timed_out, "{output:?}");
        assert!(ended_within_5_s(pid), "the helper {pid} outlived the stop");
    }

    #[test]
    #[cfg(unix)]
    fn a_pid_that_another_process_holds_now_is_not_killed() {
        let mut child = spawn("sleep", &["30"], &[], false).unwrap();
        let started = start_time(child.id()).expect("a running process has a start time");
        let pid = child.id();
        // The pid is the same and the start time is not: the process of the record is gone.
        kill_descendants(&[Tracked {
            pid,
            started: started + 1,
        }]);
        thread::sleep(Duration::from_millis(100));
        let alive = child.try_wait().unwrap().is_none();
        kill_descendants(&[Tracked { pid, started }]);
        let status = child.wait().unwrap();
        assert!(alive, "a record with another start time killed the process");
        assert!(killed(&status), "the record of the process did not kill it");
    }

    #[test]
    #[cfg(unix)]
    fn a_child_that_exits_after_the_deadline_leaves_no_helper_running() {
        // The helper holds no pipe. The child exits at about 850 ms, after the 700 ms deadline and
        // before the look at 1000 ms, which is the first one after the deadline.
        let output = capture_limited(
            "sh",
            &["-c", "sleep 30 >/dev/null 2>&1 & echo $!; sleep 0.85"],
            Duration::from_millis(700),
            Some(1000),
            Duration::from_millis(500),
        )
        .unwrap();
        let pid = echoed_pid(&output);
        assert!(output.timed_out, "{output:?}");
        assert!(ended_within_5_s(pid), "the helper {pid} outlived the run");
    }

    #[test]
    #[cfg(unix)]
    fn a_helper_that_holds_a_pipe_after_the_child_exited_in_time_is_killed() {
        let output = capture(
            "sh",
            &["-c", "sleep 30 & echo $!; sleep 0.3"],
            Duration::from_secs(5),
        )
        .unwrap();
        let pid = echoed_pid(&output);
        assert!(!output.timed_out && !output.stdout_complete, "{output:?}");
        assert!(ended_within_5_s(pid), "the helper {pid} outlived the run");
    }

    #[test]
    #[cfg(unix)]
    fn a_stream_cut_at_the_limit_ends_with_a_marker_and_a_whole_stream_has_none() {
        let cut = capture_limited(
            "sh",
            &["-c", "head -c 5000 /dev/zero | tr '\\0' 'x'"],
            Duration::from_secs(5),
            Some(1000),
            POLL,
        )
        .unwrap();
        assert!(cut.stdout_overflowed, "{cut:?}");
        assert_eq!(
            cut.stdout,
            format!("{}\n[output cut at 1000 bytes]\n", "x".repeat(1000))
        );
        let whole = capture_limited(
            "sh",
            &["-c", "printf 'fictional-record\\n'"],
            Duration::from_secs(5),
            Some(1000),
            POLL,
        )
        .unwrap();
        assert!(!whole.stdout_overflowed);
        assert_eq!(whole.stdout, "fictional-record\n");
    }

    #[test]
    #[cfg(unix)]
    fn stdin_input_reaches_the_child_and_is_closed() {
        let input = "x".repeat(1 << 20);
        let output =
            capture_with_stdin("cat", &[], input.as_bytes(), Duration::from_secs(20)).unwrap();
        assert!(!output.timed_out, "{output:?}");
        assert!(output.status.unwrap().success());
        assert_eq!(output.stdout, input);
    }

    #[test]
    #[cfg(unix)]
    fn a_child_that_ignores_stdin_still_times_out() {
        let input = vec![b'x'; 1 << 20];
        let output = capture_with_stdin(
            "sh",
            &["-c", "exec sleep 30"],
            &input,
            Duration::from_millis(200),
        )
        .unwrap();
        assert!(output.timed_out, "{output:?}");
    }

    #[test]
    #[cfg(unix)]
    fn an_exit_seen_after_the_deadline_is_a_timeout() {
        // The child exits at about 500 ms. The loop looks again only at 2 s, well past the 100 ms deadline
        // and the exit, so a slow runner still sees an exited child on that second look.
        let output = capture_limited(
            "sh",
            &["-c", "printf late; sleep 0.5"],
            Duration::from_millis(100),
            Some(1024),
            Duration::from_secs(2),
        )
        .unwrap();
        // The status is a success, so the late exit set the timeout, not a kill.
        assert!(output.timed_out, "{output:?}");
        assert!(output.status.unwrap().success(), "{output:?}");
    }

    #[test]
    #[cfg(unix)]
    fn an_exit_seen_after_the_deadline_is_kept_without_a_stdout_limit() {
        let output = capture_limited(
            "sh",
            &["-c", "printf late; sleep 0.5"],
            Duration::from_millis(100),
            None,
            Duration::from_secs(2),
        )
        .unwrap();
        assert!(!output.timed_out, "{output:?}");
        assert!(output.status.unwrap().success(), "{output:?}");
        assert_eq!(output.stdout, "late");
    }

    #[test]
    #[cfg(unix)]
    fn an_exit_seen_after_the_deadline_is_a_timeout_for_a_strict_caller() {
        // The child exits at about 30 ms, after the 10 ms deadline. The loop looks again at 100 ms,
        // so it sees the exit late, and only the strict caller counts that as a timeout.
        let limits = Limits {
            late_exit_is_timeout: true,
            ..Limits::default()
        };
        let output = capture_with(
            "sh",
            &[
                "-c",
                "/bin/sleep 0.03; printf 'No new software available.\\n'",
            ],
            None,
            Duration::from_millis(10),
            limits,
            Duration::from_millis(100),
            &[],
        )
        .unwrap();
        assert!(output.timed_out, "{output:?}");
        assert!(output.status.unwrap().success(), "{output:?}");
    }

    #[test]
    fn missing_program_is_none() {
        assert_eq!(run("open-pact-no-such-binary", &[]), None);
    }

    #[test]
    fn background_child_holding_the_pipe_does_not_stall() {
        let start = Instant::now();
        let out = run("sh", &["-c", "sleep 20 & echo started"]).unwrap();
        assert!(out.contains("started"));
        assert!(start.elapsed() < Duration::from_secs(6));
    }

    #[test]
    fn hanging_program_is_killed() {
        let start = Instant::now();
        assert_eq!(run("sleep", &["30"]), None);
        assert!(start.elapsed() < Duration::from_secs(6));
    }

    #[test]
    #[cfg(unix)]
    fn explicit_timeout_kills_a_hanging_program() {
        let start = Instant::now();
        assert_eq!(
            run_with_timeout("sleep", &["30"], Duration::from_millis(200)),
            None
        );
        assert!(start.elapsed() < Duration::from_secs(6));
    }

    #[cfg(windows)]
    #[test]
    fn explicit_timeout_kills_a_hanging_program_on_windows() {
        let timeout = Duration::from_millis(200);
        let start = Instant::now();
        assert_eq!(
            run_with_timeout(
                &crate::machine::system_powershell().to_string_lossy(),
                &["-NoProfile", "-Command", "Start-Sleep -Seconds 30"],
                timeout
            ),
            None
        );
        assert!(start.elapsed() >= timeout);
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}

#[cfg(all(test, unix))]
mod unix_resolution_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    fn write_program(path: &Path, executable: bool, output: &str) {
        std::fs::write(path, format!("#!/bin/sh\nprintf '{output}'\n")).unwrap();
        std::fs::set_permissions(
            path,
            std::fs::Permissions::from_mode(if executable { 0o700 } else { 0o600 }),
        )
        .unwrap();
    }

    #[test]
    fn absent_path_uses_platform_default_but_empty_path_does_not() {
        assert!(program_exists("sh", None));
        assert!(!program_exists("sh", Some(std::ffi::OsStr::new(""))));
    }

    #[test]
    fn missing_bare_program_returns_not_found() {
        let root = tempfile::tempdir().unwrap();
        assert!(!program_exists(
            "fictional-missing",
            Some(root.path().as_os_str())
        ));
        assert!(!program_exists("fictional-missing", None));
    }

    #[test]
    fn missing_absolute_program_returns_not_found_without_spawning() {
        let root = tempfile::tempdir().unwrap();
        let missing = root.path().join("fictional-missing");
        assert_eq!(
            capture(missing.to_str().unwrap(), &[], TIMEOUT)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::NotFound
        );
    }

    #[test]
    fn non_executable_file_and_directory_are_not_programs() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("fictional-program");
        write_program(&file, false, "fictional");
        for path in [file.as_path(), root.path()] {
            assert_eq!(
                capture(path.to_str().unwrap(), &[], TIMEOUT)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::NotFound
            );
        }
    }

    #[test]
    fn execute_bit_precheck_does_not_test_effective_access_or_interpreters() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("fictional-program");
        std::fs::write(&file, "#!/fictional/missing-interpreter\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o601)).unwrap();
        assert!(program_exists(file.to_str().unwrap(), None));
        assert!(program_exists(
            "fictional-program",
            Some(root.path().as_os_str())
        ));
    }

    #[test]
    fn lookup_child() {
        let Ok(program) = std::env::var("FICTIONAL_LOOKUP_PROGRAM") else {
            return;
        };
        let expected = spawn(&program, &["-c", "printf default-path"], &[], false)
            .and_then(|child| child.wait_with_output());
        let actual = capture(&program, &["-c", "printf default-path"], TIMEOUT);
        match (expected, actual) {
            (Ok(expected), Ok(actual)) => {
                assert_eq!(actual.status, Some(expected.status));
                assert_eq!(actual.stdout.as_bytes(), expected.stdout);
                assert_eq!(actual.stderr.as_bytes(), expected.stderr);
            }
            (Err(expected), Err(actual)) => assert_eq!(actual.kind(), expected.kind()),
            (expected, actual) => panic!("direct spawn {expected:?}, capture {actual:?}"),
        }
    }

    fn compare_lookup(program: &str, path: Option<&std::ffi::OsStr>, cwd: &Path) {
        let mut child = Command::new(std::env::current_exe().unwrap());
        child
            .args([
                "--exact",
                "checks::exec::unix_resolution_tests::lookup_child",
                "--nocapture",
            ])
            .current_dir(cwd)
            .env("FICTIONAL_LOOKUP_PROGRAM", program);
        if let Some(path) = path {
            child.env("PATH", path);
        } else {
            child.env_remove("PATH");
        }
        let output = child.output().unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn original_name_preserves_platform_lookup_for_all_script_formats() {
        let root = tempfile::tempdir().unwrap();
        let first = root.path().join("first");
        let second = root.path().join("second");
        std::fs::create_dir_all(&first).unwrap();
        std::fs::create_dir_all(&second).unwrap();
        let file = first.join("fictional-program");
        write_program(&second.join("fictional-program"), true, "second");
        let path = std::env::join_paths([&first, &second]).unwrap();
        for script in [
            "#!\nprintf first",
            "#!   \nprintf first",
            "printf first",
            "#!/fictional/missing-interpreter\n",
            "#!/bin/sh\nprintf first",
        ] {
            std::fs::write(&file, script).unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o700)).unwrap();
            compare_lookup("fictional-program", Some(&path), root.path());
            compare_lookup(file.to_str().unwrap(), Some(&path), root.path());
        }
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o601)).unwrap();
        compare_lookup("fictional-program", Some(&path), root.path());
        compare_lookup("sh", None, root.path());
        compare_lookup(
            "fictional-program",
            Some(std::ffi::OsStr::new(":")),
            &second,
        );
    }
}
