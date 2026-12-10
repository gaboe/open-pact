//! The locks of the gateway panic in the calling thread when another thread panicked while it held one.
//!
//! A poisoned lock means the state behind it may be half written, so no caller goes on with it. These
//! functions are the one place that says so; the caller names the state in `what`. A panic ends only
//! the thread or task that locks; it does not stop the process by itself.

use std::sync::{Condvar, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

/// Locks `mutex` and panics, naming `what`, when another thread panicked while it held the lock.
#[track_caller]
#[allow(
    clippy::expect_used,
    reason = "a poisoned lock means a thread panicked in the middle of an update; the process must stop"
)]
pub fn lock<'a, T>(mutex: &'a Mutex<T>, what: &str) -> MutexGuard<'a, T> {
    mutex.lock().expect(what)
}

/// Waits on `ready` with the guard of its mutex, and panics, naming `what`, when the lock is poisoned.
#[track_caller]
#[allow(
    clippy::expect_used,
    reason = "a poisoned lock means a thread panicked in the middle of an update; the process must stop"
)]
pub fn wait<'a, T>(ready: &Condvar, guard: MutexGuard<'a, T>, what: &str) -> MutexGuard<'a, T> {
    ready.wait(guard).expect(what)
}

/// Reads `lock` and panics, naming `what`, when another thread panicked while it held the write lock.
#[track_caller]
#[allow(
    clippy::expect_used,
    reason = "a poisoned lock means a thread panicked in the middle of an update; the process must stop"
)]
pub fn read<'a, T>(lock: &'a RwLock<T>, what: &str) -> RwLockReadGuard<'a, T> {
    lock.read().expect(what)
}

/// Writes `lock` and panics, naming `what`, when another thread panicked while it held the lock.
#[track_caller]
#[allow(
    clippy::expect_used,
    reason = "a poisoned lock means a thread panicked in the middle of an update; the process must stop"
)]
pub fn write<'a, T>(lock: &'a RwLock<T>, what: &str) -> RwLockWriteGuard<'a, T> {
    lock.write().expect(what)
}
