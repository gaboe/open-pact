//! The parts of the native Windows reads that need no Windows API: they map what Windows returned to
//! the exact strings that windows.ps1 emitted. They compile on every platform, so `cargo test` runs
//! them on any machine.

pub(crate) mod bitlocker;
pub(crate) mod os;
pub(crate) mod policy;
pub(crate) mod regtext;
pub(crate) mod screensaver;
pub(crate) mod user;
