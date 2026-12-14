//! The client home folder: its files, the enrolment record, and atomic writes.

use crate::log_sync::OwnEntries;

use crate::home_fs;

use crate::manifest::stored_manifest_mismatch;
use anyhow::{Context, Result};
use open_pact_core::{Checkpoint, DeviceStatus, Manifest, ManifestHash, Note, Pseudonym};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Enrolment {
    pub(crate) gateway: String,
    pub(crate) manifest: ManifestHash,
    pub(crate) device: Pseudonym,
    pub(crate) salt: String,
    /// Where the log holds this enrolment's entries. A hint only: every check verifies them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) log_entries: Option<OwnEntries>,
    /// The last device status this client learned from a signed gateway request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_status: Option<DeviceStatus>,
}

pub(crate) const LOG_KEY: &str = "log-key.txt";

pub(crate) const COMPANY_KEY: &str = "company-key.txt";

pub(crate) const LOG_CHECKPOINT: &str = "log-checkpoint.txt";

/// The manifest the owner reads before signing: the one `join` shows, or the one `accept` shows.
const PENDING_MANIFEST: &str = "manifest-to-sign.toml";

/// A copy of a manifest in the home, so the owner can open and read all of it while the client
/// waits for a yes. It is removed when the question is answered.
pub(crate) struct ReadingCopy(pub(crate) PathBuf);

impl ReadingCopy {
    pub(crate) fn write(home: &Home, toml: &str) -> Result<Self> {
        Ok(Self(std::path::absolute(
            home.write(PENDING_MANIFEST, toml.as_bytes())?,
        )?))
    }
}

impl Drop for ReadingCopy {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub(crate) const LEGACY_LOG_HEAD: &str = "log-head.json";

#[derive(Clone, Debug)]
pub(crate) struct Home(pub(crate) PathBuf);

/// Removes a file or a link. Returns whether there was one.
pub(crate) fn remove_file_if_exists(path: &Path) -> Result<bool> {
    match home_fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| path.display().to_string()),
    }
}

pub(crate) fn read_optional_file(path: &Path) -> Result<Option<Vec<u8>>> {
    match home_fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("read {}", path.display())),
    }
}

fn write_temporary(
    path: &Path,
    bytes: &[u8],
    permissions: Option<std::fs::Permissions>,
) -> Result<PathBuf> {
    let parent = path.parent().context("file has no parent directory")?;
    home_fs::create_dir_all(parent)?;
    let name = path
        .file_name()
        .context("file has no name")?
        .to_string_lossy();
    let temporary = parent.join(format!("{name}.{}.tmp", uuid::Uuid::new_v4()));
    let result = (|| -> Result<PathBuf> {
        let mut file = home_fs::open(&temporary, home_fs::Open::CreateNew)
            .with_context(|| format!("create {}", temporary.display()))?;
        if let Some(permissions) = permissions {
            file.set_permissions(permissions)?;
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        Ok(temporary.clone())
    })();
    if result.is_err() {
        let _ = home_fs::remove_file(&temporary);
    }
    result
}

/// The client's folder inside the user's profile: `.config/open-pact`.
fn default_home_dir(profile: Option<PathBuf>) -> Result<PathBuf> {
    let profile = profile.context(if cfg!(windows) {
        "USERPROFILE is not set"
    } else {
        "HOME is not set"
    })?;
    Ok(profile.join(".config/open-pact"))
}

/// The folder of the user's own profile, where `~` points.
pub(crate) fn user_profile() -> Option<PathBuf> {
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from)
}

impl Home {
    pub(crate) fn new(dir: Option<PathBuf>) -> Result<Home> {
        match dir {
            Some(dir) => Ok(Home(dir)),
            None => Ok(Home(default_home_dir(user_profile())?)),
        }
    }

    pub(crate) fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    pub(crate) fn read_json<T: for<'de> Deserialize<'de>>(&self, name: &str) -> Result<Option<T>> {
        let path = self.file(name);
        match home_fs::read(&path) {
            Ok(bytes) => Ok(Some(
                serde_json::from_slice(&bytes).with_context(|| format!("{}", path.display()))?,
            )),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("{}", path.display())),
        }
    }

    /// Replaces `name` in one step: the bytes go to a synced temporary file beside it, which is
    /// renamed over it. A crash leaves the old file or the new one, never a part of either.
    pub(crate) fn write(&self, name: &str, bytes: &[u8]) -> Result<PathBuf> {
        let path = self.file(name);
        let temp = write_temporary(&path, bytes, None)?;
        if let Err(error) = home_fs::rename(&temp, &path) {
            let _ = home_fs::remove_file(&temp);
            return Err(error).with_context(|| format!("{}", path.display()));
        }
        Ok(path)
    }

    /// A file that must be there: a missing one names its path in the error.
    pub(crate) fn read_file(&self, name: &str) -> Result<Vec<u8>> {
        let path = self.file(name);
        home_fs::read(&path).with_context(|| format!("{}", path.display()))
    }

    pub(crate) fn read_text(&self, name: &str) -> Result<Option<String>> {
        let path = self.file(name);
        let text = home_fs::read(&path).and_then(|bytes| {
            String::from_utf8(bytes)
                .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
        });
        match text {
            Ok(text) => Ok(Some(text)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("{}", path.display())),
        }
    }

    /// The last checkpoint this device verified. It was verified when stored, so it is trusted as is.
    pub(crate) fn checkpoint(&self) -> Result<Option<Checkpoint>> {
        self.read_text(LOG_CHECKPOINT)?
            .map(|text| -> Result<Checkpoint> {
                let note = Note::parse(&text)?;
                Ok(Checkpoint::parse(&note.text)?)
            })
            .transpose()
            .with_context(|| format!("{}", self.file(LOG_CHECKPOINT).display()))
    }

    /// A v0.1.0 hash-chain head with no Merkle checkpoint next to it.
    pub(crate) fn has_legacy_log_head(&self) -> bool {
        self.file(LEGACY_LOG_HEAD).exists() && !self.file(LOG_CHECKPOINT).exists()
    }

    /// The manifest this owner signed: the stored text, checked against the signed hash.
    pub(crate) fn signed_manifest(&self) -> Result<Manifest> {
        self.manifest_signed_in(&self.enrolment()?)
    }

    /// `signed_manifest` for a caller that holds the enrolment already.
    pub(crate) fn manifest_signed_in(&self, enrolment: &Enrolment) -> Result<Manifest> {
        let manifest = Manifest::parse(&self.read_file("manifest.toml")?)?;
        if manifest.hash() != &enrolment.manifest {
            return Err(stored_manifest_mismatch(
                self,
                manifest.hash(),
                &enrolment.manifest,
            ));
        }
        Ok(manifest)
    }

    pub(crate) fn enrolment(&self) -> Result<Enrolment> {
        self.read_json("enrolment.json")?
            .context("not enrolled; run `open-pact-client join <invitation from IT>` first")
    }
}

#[cfg(test)]
mod tests;
