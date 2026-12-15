//! The device key that signs claims. Its backing sets the claim's trust level.
#![cfg_attr(
    dylint_lib = "gmac_lints",
    allow(large_file, reason = "split pending; tracked by the 800-line cap")
)]

#[cfg(any(windows, test))]
use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result, bail};
use open_pact_core::Os;
use open_pact_core::{
    Claim, PublicKey, Signature, SigningKey, TrustLevel, dev_key, sign_claim_with,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

#[cfg(target_os = "macos")]
use crate::secure_enclave::SecureEnclaveKey;

#[cfg(windows)]
#[path = "windows_key.rs"]
mod windows_key;

const TPM_FILE: &str = "device-tpm.key";
const SOFTWARE_FILE: &str = "device-dev.pem";
const SECURE_ENCLAVE_FILE: &str = "device-se.key";

/// Where a device key lives. The key file of the home names it, so `join` and `uninstall` can
/// say it before they touch it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyStore {
    SecureEnclave,
    Tpm,
    File,
}

impl KeyStore {
    /// The file in the client home that holds the key, or names it in the TPM.
    pub(crate) fn marker(self) -> &'static str {
        match self {
            Self::SecureEnclave => SECURE_ENCLAVE_FILE,
            Self::Tpm => TPM_FILE,
            Self::File => SOFTWARE_FILE,
        }
    }
}

/// Why a device key is a key file. The join says it, so the owner sees what to change.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyFileReason {
    /// The owner asked for `--software-key`.
    SoftwareKeyAsked,
    /// The home held this key file before the join.
    ExistingFile,
    /// The TPM did not open or did not make the key.
    NoUsableTpm,
}

impl KeyFileReason {
    /// The English words of the CLI for the reason.
    pub fn words(self) -> &'static str {
        match self {
            Self::SoftwareKeyAsked => "because you asked for --software-key",
            Self::ExistingFile => "because this home already had this key file",
            Self::NoUsableTpm => "because no usable TPM was found",
        }
    }
}

impl std::fmt::Display for KeyStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::SecureEnclave => "Secure Enclave",
            Self::Tpm => "TPM",
            Self::File => "key file",
        })
    }
}

/// What a key marker of the home was when the owner approved an uninstall list: the file it was
/// (volume, number and size) and the SHA-256 of what it held. A marker that another process
/// replaced since then, with a key of the same kind, differs here, so the run refuses before it
/// deletes anything.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MarkerIdentity {
    marker: &'static str,
    file: crate::home_fs::FileId,
    sha256: String,
}

impl MarkerIdentity {
    /// The file in the home that the marker is.
    pub(crate) fn marker(&self) -> &'static str {
        self.marker
    }
}

/// The code that `join --json` puts on the error line of a [`NeedsElevation`] refusal.
pub const NEEDS_ELEVATION_CODE: &str = "needs_elevation";

/// A new device on Windows joins from an elevated process, or it would end with a software key and
/// no SYSTEM job. The refusal comes before the first network request.
#[derive(Debug)]
pub struct NeedsElevation;

impl std::fmt::Display for NeedsElevation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "Join on Windows needs an elevated PowerShell, so that the device key goes into the \
             TPM and the scheduled job runs as SYSTEM. Open PowerShell with Run as administrator, \
             using the account you sign in with every day, and run the same join command again. \
             The join enrols the account that runs it. If Windows asks for another person's \
             password, stop and ask IT. Nothing was sent. To join without that, for testing \
             only, add --software-key.",
        )
    }
}

impl std::error::Error for NeedsElevation {}

/// The name of a TPM key: `open-pact-<sha256 of the home path>-<uuid>`. The code that creates the
/// key and the code that deletes it share this form.
pub(super) fn tpm_key_name(home_path: &std::ffi::OsStr, unique: &uuid::Uuid) -> String {
    format!(
        "open-pact-{}-{unique}",
        hex::encode(Sha256::digest(home_path.as_encoded_bytes()))
    )
}

/// Whether `name` is a TPM key name that was made for the home at `home_path`: the hash in it is
/// the hash of that path. A marker can be rewritten, so a delete checks this before it deletes the
/// key that the marker names.
pub(super) fn tpm_key_belongs_to(name: &str, home_path: &std::ffi::OsStr) -> bool {
    let Some(rest) = name.strip_prefix("open-pact-") else {
        return false;
    };
    let Some((hash, unique)) = rest.split_at_checked(64) else {
        return false;
    };
    let Some(unique) = unique.strip_prefix('-') else {
        return false;
    };
    uuid::Uuid::parse_str(unique).is_ok_and(|unique| tpm_key_name(home_path, &unique) == name)
        && hash == hex::encode(Sha256::digest(home_path.as_encoded_bytes()))
}

/// True when a join must stop: the process is not elevated, the owner did not ask for a software
/// key, and the home holds no device key yet. A home with a key keeps using it.
#[cfg(any(windows, test))]
fn windows_join_needs_elevation(elevated: bool, software_key: bool, has_key: bool) -> bool {
    !elevated && !software_key && !has_key
}

/// Whether a new device key on Windows asks the TPM. A key file that the approved plan names, or a
/// home that holds a key file already, never does.
#[cfg(any(windows, test))]
fn tries_tpm(software: bool, planned: Option<KeyStore>, has_file: bool) -> bool {
    !software && !has_file && planned != Some(KeyStore::File)
}

/// Whether a TPM that cannot make the key falls back to a key file. An approved TPM plan does not
/// fall back: the join stops instead.
#[cfg(any(windows, test))]
fn tpm_failure_makes_file(planned: Option<KeyStore>) -> bool {
    planned != Some(KeyStore::Tpm)
}

/// What stops a join whose approved plan puts the device key in the TPM and the TPM does not make it.
const TPM_PLAN_FAILED: &str = "the approved plan puts the device key in the TPM, and the TPM did not make it; nothing was registered, start join again";

/// A fixed key store for a test home, so that a test can set what a plan says and change it later.
#[cfg(test)]
pub(crate) mod seam {
    use super::KeyStore;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    static STORES: Mutex<Vec<(PathBuf, KeyStore)>> = Mutex::new(Vec::new());

    pub(crate) fn set_store(home: &Path, store: KeyStore) {
        let mut stores = STORES.lock().unwrap_or_else(|e| e.into_inner());
        stores.retain(|(path, _)| path != home);
        stores.push((home.to_path_buf(), store));
    }

    pub(super) fn store_of(home: &Path) -> Option<KeyStore> {
        let stores = STORES.lock().unwrap_or_else(|e| e.into_inner());
        stores
            .iter()
            .find(|(path, _)| path == home)
            .map(|(_, store)| *store)
    }
}

/// Whether a test made this home's TPM a fake that never makes a key.
#[cfg(all(windows, test))]
fn fake_tpm(home: &Path) -> bool {
    seam::store_of(home).is_some()
}

#[cfg(all(windows, not(test)))]
fn fake_tpm(_home: &Path) -> bool {
    false
}

/// Whether `home` already holds a device key of any kind.
#[cfg(any(windows, test))]
fn holds_key(home: &Path) -> bool {
    [TPM_FILE, SECURE_ENCLAVE_FILE, SOFTWARE_FILE]
        .iter()
        .any(|name| home.join(name).exists())
}

#[cfg(any(windows, test))]
#[derive(Debug)]
pub(super) struct ProviderUnavailable;

#[cfg(any(windows, test))]
impl std::fmt::Display for ProviderUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TPM provider unavailable")
    }
}

#[cfg(any(windows, test))]
impl std::error::Error for ProviderUnavailable {}

#[cfg(any(windows, test))]
fn hardware_result<T>(result: Result<T>) -> Result<Option<T>> {
    match result {
        Ok(key) => Ok(Some(key)),
        Err(error) if error.is::<ProviderUnavailable>() => {
            eprintln!("No TPM key ({error:#}); using a software device key.");
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

#[cfg(any(windows, test))]
fn write_marker(path: &Path, bytes: &[u8]) -> Result<()> {
    write_marker_with(path, |file| {
        file.write_all(bytes)?;
        file.sync_all()
    })
}

#[cfg(any(windows, test))]
fn write_marker_with(
    path: &Path,
    write: impl FnOnce(&mut std::fs::File) -> std::io::Result<()>,
) -> Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    if let Err(error) = write(&mut file) {
        drop(file);
        std::fs::remove_file(path)?;
        return Err(error.into());
    }
    Ok(())
}

fn key_lock(home: &Path) -> Result<std::fs::File> {
    let file = crate::home_fs::open(&home.join("device-key.lock"), crate::home_fs::Open::Lock)?;
    file.lock()?;
    Ok(file)
}

fn remove_if_present(path: &Path) -> Result<()> {
    match crate::home_fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub enum DeviceKey {
    Software(SigningKey),
    #[cfg(windows)]
    Tpm(windows_key::WindowsKey),
    #[cfg(target_os = "macos")]
    SecureEnclave(SecureEnclaveKey),
}

impl DeviceKey {
    /// The key `join` created. Never creates one.
    pub fn load(home: &Path) -> Result<Self> {
        if home.join(TPM_FILE).exists() {
            #[cfg(windows)]
            return Ok(Self::Tpm(windows_key::WindowsKey::load(home)?));
            #[cfg(not(windows))]
            bail!("{} needs the Windows TPM key store", home.display());
        }
        let blob_path = home.join(SECURE_ENCLAVE_FILE);
        if blob_path.exists() {
            #[cfg(target_os = "macos")]
            return Ok(Self::SecureEnclave(SecureEnclaveKey::from_blob(
                &std::fs::read(&blob_path).with_context(|| format!("{}", blob_path.display()))?,
            )?));
            #[cfg(not(target_os = "macos"))]
            bail!("{} needs a Mac's Secure Enclave", blob_path.display());
        }
        let software = home.join(SOFTWARE_FILE);
        let bytes =
            crate::home_fs::read(&software).with_context(|| format!("{}", software.display()))?;
        let pem = std::str::from_utf8(&bytes)?;
        Ok(Self::Software(dev_key::from_pem(pem)?))
    }

    /// Whether a join with these choices must stop for lack of an elevated process.
    #[cfg(windows)]
    pub fn join_needs_elevation(home: &Path, software: bool) -> Result<bool> {
        Ok(windows_join_needs_elevation(
            windows_key::is_elevated()?,
            software,
            holds_key(home),
        ))
    }

    /// Whether a join with these choices must stop for lack of an elevated process. Only Windows
    /// stops.
    #[cfg(not(windows))]
    pub fn join_needs_elevation(_home: &Path, _software: bool) -> Result<bool> {
        Ok(false)
    }

    /// Whether this process runs elevated on Windows. False when Windows does not say.
    #[cfg(windows)]
    pub fn process_is_elevated() -> bool {
        windows_key::is_elevated().unwrap_or(false)
    }

    /// Whether this process runs elevated on Windows. False everywhere else.
    #[cfg(not(windows))]
    pub fn process_is_elevated() -> bool {
        false
    }

    /// The store of the key that `home` holds, with the file that names it. `None` without a key.
    pub(crate) fn existing_store(home: &Path) -> Option<KeyStore> {
        [KeyStore::Tpm, KeyStore::SecureEnclave, KeyStore::File]
            .into_iter()
            .find(|store| home.join(store.marker()).exists())
    }

    /// The store a join creates the device key in, or `None` when `home` holds a key already. A
    /// Mac without a usable Secure Enclave, or a PC whose TPM provider does not open (`tpm_open`),
    /// ends with a key file.
    pub(crate) fn planned_store(
        home: &Path,
        software: bool,
        os: Os,
        elevated: bool,
        tpm_open: bool,
    ) -> Option<KeyStore> {
        if Self::existing_store(home).is_some() {
            return None;
        }
        #[cfg(test)]
        if let Some(store) = seam::store_of(home) {
            return Some(store);
        }
        Some(match os {
            Os::Macos if !software => KeyStore::SecureEnclave,
            Os::Windows if !software && elevated && tpm_open => KeyStore::Tpm,
            _ => KeyStore::File,
        })
    }

    /// Whether the platform TPM provider opens on this PC. It opens nothing else: no key is read or
    /// made. Off Windows it is false, and no join reads it there.
    pub(crate) fn tpm_provider_opens(home: &Path, software: bool) -> bool {
        // A join that makes no new key, or no TPM key, never asks the TPM.
        if software || Self::existing_store(home).is_some() {
            return false;
        }
        // A test reads its fixed store before the real provider: the preview never calls it.
        #[cfg(test)]
        if let Some(store) = seam::store_of(home) {
            return store == KeyStore::Tpm;
        }
        #[cfg(windows)]
        {
            windows_key::provider_opens()
        }
        #[cfg(not(windows))]
        {
            false
        }
    }

    /// The store of this key.
    pub fn store(&self) -> KeyStore {
        match self {
            Self::Software(_) => KeyStore::File,
            #[cfg(windows)]
            Self::Tpm(_) => KeyStore::Tpm,
            #[cfg(target_os = "macos")]
            Self::SecureEnclave(_) => KeyStore::SecureEnclave,
        }
    }

    /// Where the key file of `home` is or would be.
    #[cfg(test)]
    pub(crate) fn key_file_path(home: &Path) -> std::path::PathBuf {
        home.join(KeyStore::File.marker())
    }

    /// The key file that `home` holds, when the device key is a file. The join and the app name it,
    /// so the owner sees where the key is.
    pub fn key_file(home: &Path) -> Option<std::path::PathBuf> {
        (Self::existing_store(home) == Some(KeyStore::File))
            .then(|| home.join(KeyStore::File.marker()))
    }

    /// Reuses the existing key. Tries platform hardware for a new key unless `software`.
    #[cfg(test)]
    pub fn load_or_create(home: &Path, software: bool) -> Result<Self> {
        Self::load_or_create_planned(home, software, None)
    }

    /// Reuses the key of `home`, or makes the new key that `planned` names (`None`: no plan, so the
    /// first usable hardware). A planned TPM key never turns into a key file.
    pub fn load_or_create_planned(
        home: &Path,
        software: bool,
        planned: Option<KeyStore>,
    ) -> Result<Self> {
        let _lock = key_lock(home)?;
        if home.join(TPM_FILE).exists() {
            if software {
                bail!(
                    "this home already holds a TPM device key; use a new --home for a software key"
                );
            }
            return Self::load(home);
        }
        if home.join(SECURE_ENCLAVE_FILE).exists() {
            if software {
                bail!(
                    "{} already holds a Secure Enclave device key; use a new --home for a software key",
                    home.display()
                );
            }
            return Self::load(home);
        }
        let pem = home.join(SOFTWARE_FILE);
        #[cfg(windows)]
        if tries_tpm(software, planned, pem.exists()) && fake_tpm(home) {
            // A test never touches a real TPM: the fake refuses the key.
            if !tpm_failure_makes_file(planned) {
                return Err(
                    anyhow::anyhow!("the fictional TPM refused the key").context(TPM_PLAN_FAILED)
                );
            }
        } else if tries_tpm(software, planned, pem.exists()) {
            if windows_key::is_elevated()? {
                if tpm_failure_makes_file(planned) {
                    if let Some(key) = hardware_result(windows_key::WindowsKey::create(home))? {
                        return Ok(Self::Tpm(key));
                    }
                } else {
                    // Whatever stops the TPM key carries the retry hint and keeps its own text.
                    let key = windows_key::WindowsKey::create(home)
                        .map_err(|error| error.context(TPM_PLAN_FAILED))?;
                    return Ok(Self::Tpm(key));
                }
            } else if planned == Some(KeyStore::Tpm) {
                bail!(
                    "the approved plan puts the device key in the TPM, which needs an elevated join; nothing was registered, start join again from an elevated PowerShell"
                );
            } else {
                eprintln!("TPM protection requires an elevated join; using a software device key.");
            }
        }
        // Only Windows has a TPM: an approved TPM plan stops here and never becomes a key file.
        #[cfg(not(windows))]
        if planned == Some(KeyStore::Tpm) && !pem.exists() {
            bail!("{TPM_PLAN_FAILED}: this system has no TPM key store");
        }
        #[cfg(target_os = "macos")]
        if !software && !pem.exists() && planned != Some(KeyStore::File) {
            match SecureEnclaveKey::create() {
                Ok((key, blob)) => {
                    dev_key::write_new(&home.join(SECURE_ENCLAVE_FILE), &blob)?;
                    return Ok(Self::SecureEnclave(key));
                }
                Err(e) => eprintln!("No Secure Enclave key ({e:#}); using a software device key."),
            }
        }
        Ok(Self::Software(dev_key::load_or_create(&pem)?))
    }

    /// The key stores whose marker is in `home` now. The names come through the checked home when
    /// it is protected.
    pub(crate) fn markers_now(home: &Path) -> Vec<KeyStore> {
        [KeyStore::Tpm, KeyStore::SecureEnclave, KeyStore::File]
            .into_iter()
            .filter(|store| crate::home_fs::exists(&home.join(store.marker())))
            .collect()
    }

    /// The identity of every key marker that is in `home` now, in the order of the stores. The
    /// names and the contents come through the checked home when it is protected. A marker that
    /// changes while it is read fails the read.
    pub(crate) fn marker_identities(home: &Path) -> Result<Vec<MarkerIdentity>> {
        let mut identities = Vec::new();
        for store in Self::markers_now(home) {
            let path = home.join(store.marker());
            let before = match crate::home_fs::identity(&path) {
                Ok(id) => id,
                // Gone since the listing.
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            };
            let bytes = crate::home_fs::read(&path)?;
            if crate::home_fs::identity(&path)? != before {
                bail!("{} changed while it was read", path.display());
            }
            identities.push(MarkerIdentity {
                marker: store.marker(),
                file: before,
                sha256: hex::encode(Sha256::digest(&bytes)),
            });
        }
        Ok(identities)
    }

    /// Whether the markers of `home` are the ones `approved` names, each one the same file with
    /// the same content. A marker that is gone already is fine: its delete does nothing.
    /// A TPM marker that the list does not delete (`stores` lacks the TPM store) is the one the
    /// uninstall keeps, because this account cannot delete the key: it is no target and no
    /// change, so it does not count.
    fn same_identities(
        home: &Path,
        approved: &[MarkerIdentity],
        stores: &[KeyStore],
    ) -> Result<bool> {
        let kept_tpm = !stores.contains(&KeyStore::Tpm);
        Ok(Self::marker_identities(home)?
            .iter()
            .filter(|now| !(kept_tpm && now.marker == KeyStore::Tpm.marker()))
            .all(|now| approved.contains(now)))
    }

    /// Whether the markers of `home` that the list deletes (`stores`) are still the ones it
    /// approved.
    pub(crate) fn unchanged_since(
        home: &Path,
        approved: &[MarkerIdentity],
        stores: &[KeyStore],
    ) -> Result<bool> {
        Self::same_identities(home, approved, stores)
    }

    /// Whether the TPM key `name` was made for `home` (its name holds the hash of this home's
    /// path). A marker can hold the name of another home's key.
    pub(crate) fn tpm_key_is_of_home(home: &Path, name: &str) -> bool {
        std::fs::canonicalize(home).is_ok_and(|path| tpm_key_belongs_to(name, path.as_os_str()))
    }

    /// The account that may delete the TPM key of `home`, in words: the account that made the
    /// key, or SYSTEM. `None` where no TPM key exists to name.
    #[cfg(windows)]
    pub(crate) fn tpm_key_owner(home: &Path) -> Option<String> {
        windows_key::WindowsKey::owner(home).ok()
    }

    /// The account that may delete the TPM key of `home`. Only Windows has one.
    #[cfg(not(windows))]
    pub(crate) fn tpm_key_owner(_home: &Path) -> Option<String> {
        None
    }

    /// Whether this process may delete the TPM key that the marker of `home` names. A key that
    /// another account made is not deletable here: an administrator removes it.
    #[cfg(windows)]
    pub(crate) fn tpm_key_deletable(home: &Path) -> bool {
        windows_key::WindowsKey::can_delete(home).unwrap_or(false)
    }

    /// Whether this process may delete the TPM key that the marker of `home` names. Only Windows
    /// has one, and its delete there is a refusal.
    #[cfg(not(windows))]
    pub(crate) fn tpm_key_deletable(_home: &Path) -> bool {
        true
    }

    /// Deletes the key that an uninstall list approved, and nothing else. Under the key lock it
    /// reads the markers again: when the stores are not the approved ones, a marker is another
    /// file or holds other content than `identities` says, or the TPM marker names another key
    /// than `tpm_key`, it refuses and deletes nothing. Each marker goes only when it is still the
    /// file that was verified. Gives whether it deleted.
    pub(crate) fn delete_approved(
        home: &Path,
        approved: &[KeyStore],
        tpm_key: Option<&str>,
        identities: &[MarkerIdentity],
    ) -> Result<bool> {
        const CHANGED: &str = "The device key is not the one in the list you approved. Nothing was removed. Run uninstall again for a new list.";
        // The markers are the approved ones, or the key is gone already.
        let markers = |home: &Path| -> Result<Vec<KeyStore>> {
            // The TPM marker that an uninstall keeps is not a target: it stays whatever it is.
            let now: Vec<KeyStore> = Self::markers_now(home)
                .into_iter()
                .filter(|store| *store != KeyStore::Tpm || approved.contains(&KeyStore::Tpm))
                .collect();
            if !now.is_empty()
                && (now.len() != approved.len()
                    || !now.iter().all(|store| approved.contains(store)))
            {
                bail!(CHANGED);
            }
            Ok(now)
        };
        // A key that is gone already, or another one, is seen before the lock is made: a lock
        // file that a refusal leaves behind would be a change.
        if markers(home)?.is_empty() {
            return Ok(false);
        }
        let _lock = key_lock(home)?;
        let now = markers(home)?;
        if now.is_empty() {
            return Ok(false);
        }
        if !Self::same_identities(home, identities, approved)? {
            bail!(CHANGED);
        }
        let verified = |store: KeyStore| {
            identities
                .iter()
                .find(|identity| identity.marker == store.marker())
        };
        if now.contains(&KeyStore::Tpm) {
            let marker = home.join(TPM_FILE);
            let name = String::from_utf8(crate::home_fs::read(&marker)?)?;
            if Some(name.as_str()) != tpm_key {
                bail!(CHANGED);
            }
            let Some(verified) = verified(KeyStore::Tpm) else {
                bail!(CHANGED);
            };
            #[cfg(windows)]
            windows_key::WindowsKey::delete_approved(home, &name, verified.file)?;
            #[cfg(not(windows))]
            {
                let _ = verified;
                bail!("delete this home's TPM key on Windows before removing its marker");
            }
        }
        for store in [KeyStore::SecureEnclave, KeyStore::File] {
            if now.contains(&store) {
                let Some(verified) = verified(store) else {
                    bail!(CHANGED);
                };
                match crate::home_fs::remove_file_if_same(&home.join(store.marker()), verified.file)
                {
                    Ok(()) => {}
                    // Gone since it was verified: nothing is left to delete.
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => {
                        return Err(error).with_context(|| {
                            format!("delete {}: {CHANGED}", home.join(store.marker()).display())
                        });
                    }
                }
            }
        }
        Ok(true)
    }

    /// Destroy the device credential before full uninstall or rotation.
    pub fn delete(home: &Path) -> Result<()> {
        let _lock = key_lock(home)?;
        if home.join(TPM_FILE).exists() {
            #[cfg(windows)]
            windows_key::WindowsKey::delete(home)?;
            #[cfg(not(windows))]
            bail!("delete this home's TPM key on Windows before removing its marker");
        }
        remove_if_present(&home.join(SECURE_ENCLAVE_FILE))?;
        remove_if_present(&home.join(SOFTWARE_FILE))?;
        Ok(())
    }

    pub fn public_key(&self) -> PublicKey {
        match self {
            Self::Software(key) => PublicKey::from(key),
            #[cfg(windows)]
            Self::Tpm(key) => key.public_key().clone(),
            #[cfg(target_os = "macos")]
            Self::SecureEnclave(key) => key.public_key().clone(),
        }
    }

    pub fn trust_level(&self) -> TrustLevel {
        match self {
            Self::Software(_) => TrustLevel::L0,
            #[cfg(windows)]
            Self::Tpm(_) => TrustLevel::L1,
            #[cfg(target_os = "macos")]
            Self::SecureEnclave(_) => TrustLevel::L1,
        }
    }

    #[cfg(all(test, windows))]
    pub fn protection(&self) -> &'static str {
        match self {
            Self::Software(_) => "os_permissions",
            #[cfg(windows)]
            Self::Tpm(_) => "tpm",
            #[cfg(target_os = "macos")]
            Self::SecureEnclave(_) => "secure_enclave",
        }
    }

    pub fn describe(&self) -> &'static str {
        match self {
            Self::Software(_) => "software key file",
            #[cfg(windows)]
            Self::Tpm(_) => "TPM",
            #[cfg(target_os = "macos")]
            Self::SecureEnclave(_) => "Secure Enclave",
        }
    }

    pub fn sign(&self, message: &[u8]) -> Result<Signature> {
        match self {
            Self::Software(key) => Ok(Signature::sign(key, message)),
            #[cfg(windows)]
            Self::Tpm(key) => key.sign(message),
            #[cfg(target_os = "macos")]
            Self::SecureEnclave(key) => key.sign(message),
        }
    }

    pub fn sign_claim(&self, claim: &Claim) -> Result<String> {
        sign_claim_with(claim, &self.public_key(), |input| self.sign(input))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use open_pact_core::{
        Endorsement, EnrolRequest, InvitationCode, ManifestHash, Os, Pseudonym, SignedManifest,
        Virtualized, verify_claim,
    };

    use super::*;

    #[test]
    fn a_tpm_key_name_belongs_only_to_the_home_it_was_made_for() {
        let home = std::ffi::OsStr::new(r"\\?\C:\Users\example\.config\open-pact");
        let other = std::ffi::OsStr::new(r"\\?\C:\Users\example\.config\other");
        let unique = uuid::Uuid::new_v4();
        let name = tpm_key_name(home, &unique);
        assert!(tpm_key_belongs_to(&name, home));
        assert!(
            !tpm_key_belongs_to(&name, other),
            "the hash is another home's"
        );
        // A marker that a user rewrote to name another key, or only starts like one of ours.
        for bad in [
            "open-pact-",
            "open-pact-abc",
            "other-key",
            &format!("open-pact-{}-notauuid", "0".repeat(64)),
            &format!("open-pact-{}-{unique}", "0".repeat(64)),
            &format!("{name}x"),
            &name.replacen("open-pact-", "open-pact-1", 1),
        ] {
            assert!(!tpm_key_belongs_to(bad, home), "{bad}");
        }
    }

    #[test]
    fn deleting_the_approved_key_removes_that_key_and_refuses_any_other() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        std::fs::write(home.join(SOFTWARE_FILE), "x").unwrap();
        // A second marker that the list did not name: refused, and nothing goes.
        std::fs::write(home.join(SECURE_ENCLAVE_FILE), "x").unwrap();
        let identities = DeviceKey::marker_identities(home).unwrap();
        let error =
            DeviceKey::delete_approved(home, &[KeyStore::File], None, &identities).unwrap_err();
        assert!(
            format!("{error:#}").contains("Run uninstall again for a new list"),
            "{error:#}"
        );
        assert!(home.join(SOFTWARE_FILE).exists() && home.join(SECURE_ENCLAVE_FILE).exists());
        // A marker that the list names and that is gone: refused too, unless nothing is left.
        let error =
            DeviceKey::delete_approved(home, &[KeyStore::File, KeyStore::Tpm], None, &identities)
                .unwrap_err();
        assert!(format!("{error:#}").contains("not the one"), "{error:#}");
        // The approved markers go, and only they.
        assert!(
            DeviceKey::delete_approved(
                home,
                &[KeyStore::File, KeyStore::SecureEnclave],
                None,
                &identities
            )
            .unwrap()
        );
        assert!(!home.join(SOFTWARE_FILE).exists() && !home.join(SECURE_ENCLAVE_FILE).exists());
        assert!(
            home.join("device-key.lock").exists(),
            "the lock stays for the files step"
        );
        // Gone already is no change.
        assert!(!DeviceKey::delete_approved(home, &[KeyStore::File], None, &identities).unwrap());
    }

    #[test]
    fn a_key_file_that_another_process_replaced_since_the_list_deletes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        std::fs::write(home.join(SOFTWARE_FILE), "first key").unwrap();
        let identities = DeviceKey::marker_identities(home).unwrap();
        // Another key of the same kind with other content takes the place of the first.
        std::fs::write(home.join("new.pem"), "second key").unwrap();
        std::fs::rename(home.join("new.pem"), home.join(SOFTWARE_FILE)).unwrap();
        let error =
            DeviceKey::delete_approved(home, &[KeyStore::File], None, &identities).unwrap_err();
        assert!(
            format!("{error:#}").contains("not the one in the list you approved"),
            "{error:#}"
        );
        assert_eq!(
            std::fs::read_to_string(home.join(SOFTWARE_FILE)).unwrap(),
            "second key",
            "the new key stays"
        );
        assert!(!DeviceKey::unchanged_since(home, &identities, &[KeyStore::File]).unwrap());
        // The same bytes in another file are another file too.
        let identities = DeviceKey::marker_identities(home).unwrap();
        std::fs::write(home.join("copy.pem"), "second key").unwrap();
        std::fs::rename(home.join("copy.pem"), home.join(SOFTWARE_FILE)).unwrap();
        assert!(
            DeviceKey::delete_approved(home, &[KeyStore::File], None, &identities).is_err(),
            "the volume and file number differ"
        );
        assert!(home.join(SOFTWARE_FILE).exists());
        // The file that was approved goes.
        let identities = DeviceKey::marker_identities(home).unwrap();
        assert!(DeviceKey::delete_approved(home, &[KeyStore::File], None, &identities).unwrap());
        assert!(!home.join(SOFTWARE_FILE).exists());
    }

    #[test]
    fn a_tpm_marker_that_names_another_key_than_the_approved_one_deletes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        std::fs::write(home.join(TPM_FILE), "open-pact-other").unwrap();
        let identities = DeviceKey::marker_identities(home).unwrap();
        let error = DeviceKey::delete_approved(
            home,
            &[KeyStore::Tpm],
            Some("open-pact-approved"),
            &identities,
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("not the one in the list you approved"),
            "{error:#}"
        );
        assert!(home.join(TPM_FILE).exists());
        let error =
            DeviceKey::delete_approved(home, &[KeyStore::Tpm], None, &identities).unwrap_err();
        assert!(format!("{error:#}").contains("not the one"), "{error:#}");
    }

    pub(super) fn claim_for(key: &DeviceKey, nonce: usize) -> Claim {
        let device_key = key.public_key();
        Claim {
            manifest: ManifestHash::of(b"manifest_version = 1\n"),
            device: Pseudonym::of(&device_key),
            device_key,
            nonce: format!("n{nonce}"),
            time: open_pact_core::timestamp::parse_rfc3339("2026-11-03T08:12:44Z").unwrap(),
            client: "open-pact-client test".into(),
            os: Os::Macos,
            trust_level: key.trust_level(),
            virtualized: Some(Virtualized::No),
            results: BTreeMap::from([("firewall".into(), "on".into())]),
            csr_sha256: None,
            log_checkpoint: None,
        }
    }

    pub(super) fn enrol(key: &DeviceKey) -> EnrolRequest {
        let toml = include_str!("../../../examples/manifest.toml");
        let hash = ManifestHash::of(toml.as_bytes());
        let owner = dev_key::generate();
        let signed = SignedManifest {
            toml: toml.into(),
            company: Endorsement::sign(&dev_key::generate(), &hash),
            owner: Endorsement::sign(&owner, &hash),
        };
        EnrolRequest::sign_with(
            signed,
            InvitationCode::from_bytes([7; 32]),
            &owner,
            &key.public_key(),
            |statement| key.sign(statement),
        )
        .unwrap()
    }

    #[test]
    fn only_a_new_device_without_elevation_or_a_software_key_needs_elevation() {
        for elevated in [false, true] {
            for software_key in [false, true] {
                for has_key in [false, true] {
                    assert_eq!(
                        windows_join_needs_elevation(elevated, software_key, has_key),
                        !elevated && !software_key && !has_key,
                        "elevated {elevated}, software key {software_key}, has key {has_key}"
                    );
                }
            }
        }
        assert!(windows_join_needs_elevation(false, false, false));
        assert!(!windows_join_needs_elevation(false, false, true));
        assert!(!windows_join_needs_elevation(false, true, false));
        assert!(!windows_join_needs_elevation(true, false, false));
    }

    #[test]
    fn an_elevated_windows_join_without_an_open_tpm_plans_a_key_file() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            DeviceKey::planned_store(dir.path(), false, Os::Windows, true, false),
            Some(KeyStore::File)
        );
        assert_eq!(
            DeviceKey::planned_store(dir.path(), false, Os::Windows, true, true),
            Some(KeyStore::Tpm)
        );
    }

    #[test]
    fn a_tpm_plan_never_falls_back_to_a_key_file_and_a_file_plan_never_asks_the_tpm() {
        assert!(!tpm_failure_makes_file(Some(KeyStore::Tpm)));
        assert!(tpm_failure_makes_file(Some(KeyStore::File)));
        assert!(tpm_failure_makes_file(None));
        assert!(tries_tpm(false, Some(KeyStore::Tpm), false));
        assert!(tries_tpm(false, None, false));
        assert!(!tries_tpm(false, Some(KeyStore::File), false));
        assert!(!tries_tpm(false, None, true));
        assert!(!tries_tpm(true, Some(KeyStore::Tpm), false));
    }

    #[test]
    fn an_existing_key_file_is_named_and_a_home_without_one_names_nothing() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(DeviceKey::key_file(dir.path()), None);
        std::fs::write(dir.path().join(SOFTWARE_FILE), b"key").unwrap();
        assert_eq!(
            DeviceKey::key_file(dir.path()),
            Some(dir.path().join(SOFTWARE_FILE))
        );
    }

    #[test]
    fn a_home_holds_a_key_when_any_key_file_exists() {
        for name in [TPM_FILE, SECURE_ENCLAVE_FILE, SOFTWARE_FILE] {
            let home = tempfile::tempdir().unwrap();
            assert!(!holds_key(home.path()), "{name}");
            std::fs::write(home.path().join(name), b"x").unwrap();
            assert!(holds_key(home.path()), "{name}");
        }
        let home = tempfile::tempdir().unwrap();
        std::fs::write(home.path().join("owner-dev.pem"), b"x").unwrap();
        assert!(!holds_key(home.path()), "the owner key is not a device key");
    }

    #[test]
    fn the_refusal_says_what_to_do_and_that_nothing_was_sent() {
        let text = NeedsElevation.to_string();
        for part in [
            "elevated PowerShell",
            "Run as administrator",
            "account you sign in with every day",
            "enrols the account that runs it",
            "another person's password",
            "ask IT",
            "same join command again",
            "TPM",
            "SYSTEM",
            "Nothing was sent",
            "--software-key",
            "testing only",
        ] {
            assert!(text.contains(part), "{part}: {text}");
        }
    }

    #[test]
    fn software_key_proves_possession_at_enrolment() {
        let home = tempfile::tempdir().unwrap();
        let key = DeviceKey::load_or_create(home.path(), true).unwrap();
        let request = enrol(&key);
        assert_eq!(request.device_key, key.public_key());
        request.verify().unwrap();
    }

    #[test]
    fn software_key_is_reused_and_signs_l0_claims() {
        let home = tempfile::tempdir().unwrap();
        let key = DeviceKey::load_or_create(home.path(), true).unwrap();
        assert_eq!(key.trust_level(), TrustLevel::L0);
        assert!(home.path().join(SOFTWARE_FILE).exists());
        let again = DeviceKey::load_or_create(home.path(), false).unwrap();
        assert_eq!(again.public_key(), key.public_key());
        let jws = DeviceKey::load(home.path())
            .unwrap()
            .sign_claim(&claim_for(&key, 0))
            .unwrap();
        assert_eq!(
            verify_claim(&jws).unwrap().claim().trust_level,
            TrustLevel::L0
        );
    }

    #[test]
    fn load_never_creates_a_key() {
        let home = tempfile::tempdir().unwrap();
        assert!(DeviceKey::load(home.path()).is_err());
        assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
    }

    #[test]
    fn software_flag_refuses_a_home_with_a_secure_enclave_key() {
        let home = tempfile::tempdir().unwrap();
        std::fs::write(home.path().join(SECURE_ENCLAVE_FILE), b"blob").unwrap();
        assert!(DeviceKey::load_or_create(home.path(), true).is_err());
        assert!(!home.path().join(SOFTWARE_FILE).exists());
    }

    #[test]
    fn tpm_marker_never_silently_becomes_a_software_key() {
        let home = tempfile::tempdir().unwrap();
        std::fs::write(home.path().join(TPM_FILE), b"invalid-key-name").unwrap();
        assert!(DeviceKey::load(home.path()).is_err());
        assert!(DeviceKey::load_or_create(home.path(), false).is_err());
        assert!(DeviceKey::load_or_create(home.path(), true).is_err());
        assert!(!home.path().join(SOFTWARE_FILE).exists());
    }

    #[test]
    fn partial_marker_write_is_removed_and_does_not_fall_back() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join(TPM_FILE);
        let result: Result<()> = write_marker_with(&path, |file| {
            file.write_all(b"partial")?;
            Err(std::io::Error::other("injected write failure"))
        });
        assert!(hardware_result(result).is_err());
        assert!(!path.exists());
        assert!(!home.path().join(SOFTWARE_FILE).exists());
    }

    #[test]
    fn competing_marker_is_preserved_and_does_not_fall_back() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join(TPM_FILE);
        write_marker(&path, b"winner").unwrap();
        assert!(hardware_result(write_marker(&path, b"loser")).is_err());
        assert_eq!(std::fs::read(path).unwrap(), b"winner");
        assert!(!home.path().join(SOFTWARE_FILE).exists());
    }

    #[test]
    fn only_provider_unavailability_permits_hardware_fallback() {
        assert!(
            hardware_result::<()>(Err(ProviderUnavailable.into()))
                .unwrap()
                .is_none()
        );
        assert!(hardware_result::<()>(Err(anyhow::anyhow!("ACL setup failed"))).is_err());
    }

    #[test]
    fn delete_removes_software_identity_and_can_be_repeated() {
        let home = tempfile::tempdir().unwrap();
        DeviceKey::load_or_create(home.path(), true).unwrap();
        DeviceKey::delete(home.path()).unwrap();
        assert!(!home.path().join(SOFTWARE_FILE).exists());
        assert!(DeviceKey::load(home.path()).is_err());
        DeviceKey::delete(home.path()).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "needs a Mac with a Secure Enclave"]
    fn secure_enclave_key_signs_l1_claims_that_verify() {
        let home = tempfile::tempdir().unwrap();
        let key = DeviceKey::load_or_create(home.path(), false).unwrap();
        assert!(matches!(key, DeviceKey::SecureEnclave(_)));
        assert!(!home.path().join(SOFTWARE_FILE).exists());
        let reloaded = DeviceKey::load(home.path()).unwrap();
        assert_eq!(reloaded.public_key(), key.public_key());
        for nonce in 0..32 {
            let jws = reloaded.sign_claim(&claim_for(&key, nonce)).unwrap();
            let verified = verify_claim(&jws).unwrap();
            assert_eq!(verified.claim().trust_level, TrustLevel::L1);
            assert_eq!(verified.claim().device_key, key.public_key());
        }
        let request = enrol(&reloaded);
        assert_eq!(request.device_key, key.public_key());
        request.verify().unwrap();
        let other = tempfile::tempdir().unwrap();
        let foreign = DeviceKey::load_or_create(other.path(), false).unwrap();
        assert!(reloaded.sign_claim(&claim_for(&foreign, 0)).is_err());
    }

    #[test]
    fn a_kept_tpm_marker_is_no_target_and_no_change() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        std::fs::write(home.join(SOFTWARE_FILE), "software key").unwrap();
        std::fs::write(home.join(TPM_FILE), "open-pact-fictional").unwrap();
        let identities = DeviceKey::marker_identities(home).unwrap();
        let file_only: Vec<MarkerIdentity> = identities
            .iter()
            .filter(|identity| identity.marker == KeyStore::File.marker())
            .cloned()
            .collect();
        assert_eq!(identities.len(), 2);
        // The list deletes the file marker and keeps the TPM marker.
        assert!(DeviceKey::unchanged_since(home, &file_only, &[KeyStore::File]).unwrap());
        // A list that deletes the TPM marker too does not approve this one.
        assert!(
            !DeviceKey::unchanged_since(home, &file_only, &[KeyStore::File, KeyStore::Tpm])
                .unwrap()
        );
        assert!(DeviceKey::delete_approved(home, &[KeyStore::File], None, &file_only).unwrap());
        assert!(!home.join(SOFTWARE_FILE).exists());
        assert!(home.join(TPM_FILE).exists(), "the kept marker stays");
    }
}
