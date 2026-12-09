//! The dev tooling of the repository, run as `cargo xtask <command>`.

pub mod check_helm;
pub mod check_helm_upgrade;
pub mod check_nonce_durability;
pub mod checkpoint_proxy;
pub mod demo;
pub mod image_notes;
pub mod linux_checks;
pub mod linux_docker;
pub mod linux_selftest;
pub mod log_lookup_gate;
pub mod proc;
pub mod publish_winget;
pub mod release_metadata;
pub mod release_notes;
pub mod release_version;
pub mod repo;
pub mod rerun_no_runner;
pub mod smoke;
pub mod windows_imports;

// Every dependency of every slice is declared in Cargo.toml up front, so no slice edits it.
// Each line keeps the `unused_dependencies` lint quiet until a slice uses its crate.
use libc as _;
use quick_xml as _;
use serde as _;
use serde_json as _;
use sha1 as _;
use sha2 as _;
use toml as _;

/// What a declared command returns until its slice ports it.
#[derive(Debug)]
pub struct NotImplemented(pub &'static str);

impl std::fmt::Display for NotImplemented {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "xtask {}: not implemented yet", self.0)
    }
}

impl std::error::Error for NotImplemented {}

pub fn not_implemented<T>(command: &'static str) -> anyhow::Result<T> {
    Err(NotImplemented(command).into())
}
