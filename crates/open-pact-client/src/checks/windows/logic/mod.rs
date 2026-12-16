//! The parts of the native Windows reads that need no Windows API: they map what Windows returned to
//! the exact strings that windows.ps1 emitted. They compile on every platform, so `cargo test` runs
//! them on any machine.

pub(crate) mod bitlocker;
pub(crate) mod browsers;
pub(crate) mod cim;
pub(crate) mod defender;
pub(crate) mod eventlog;
pub(crate) mod nt_buffers;
pub(crate) mod os;
pub(crate) mod policy;
pub(crate) mod power_lock;
pub(crate) mod regtext;
pub(crate) mod screensaver;
pub(crate) mod security;
pub(crate) mod updates;
pub(crate) mod user;
pub(crate) mod user_path;
