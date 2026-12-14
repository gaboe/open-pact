//! The VPN certificate pair in the home: install, switch, removal, recovery, and the certificate request.

use crate::home::Home;
use crate::home::remove_file_if_exists;
use crate::home_fs;
use crate::vpn_names;
use anyhow::Context;
use anyhow::Result;
use anyhow::bail;
use rcgen::{CertificateParams, DistinguishedName, KeyPair};
use std::io::Write;
use std::path::Path;
#[cfg(any(unix, all(test, windows)))]
use std::path::PathBuf;

/// The directory of VPN credential generations, the selected generation, and its files,
/// CA first.
pub(crate) const VPN_DIR: &str = vpn_names::DIR;

const VPN_CURRENT: &str = vpn_names::CURRENT;

#[cfg(windows)]
const VPN_FLAT_STALE: &str = vpn_names::FLAT_STALE;

pub(crate) const VPN_FILES: [&str; 2] = vpn_names::FILES;

/// Written (and synced) in the client home before a removal deletes anything. While it exists,
/// recovery finishes the deletion and never restores the pair; only the install of a later
/// accepted claim removes it.
pub(crate) const VPN_REMOVAL_MARKER: &str = "vpn-removal-pending";

#[cfg(test)]
thread_local! {
    /// The number of install steps left before a test interrupts the process, if it does.
    pub(crate) static INTERRUPT_AFTER: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

#[cfg(all(test, windows))]
thread_local! {
    static VPN_RENAME_ERROR: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

/// Where an interruption could leave the installed files half changed. A test can stop the
/// install here as if the process were killed.
fn interruption_point() {
    #[cfg(test)]
    INTERRUPT_AFTER.with(|left| match left.get() {
        Some(0 | 1) => {
            left.set(None);
            panic!("interrupted");
        }
        Some(n) => left.set(Some(n - 1)),
        None => {}
    });
}

#[cfg(windows)]
struct VpnLock(std::fs::File);

#[cfg(windows)]
impl Drop for VpnLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// Puts the marker file in a folder that the VPN writer made, so that uninstall can tell it from a
/// folder of the owner that has the same name. A marker that is there already stays.
fn mark_vpn_folder(folder: &Path) -> Result<()> {
    let marker = folder.join(vpn_names::MARKER);
    match home_fs::open(&marker, home_fs::Open::CreateNew) {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error).with_context(|| marker.display().to_string()),
    }
}

/// A certificate request for the VPN key with an empty subject and no attributes: it carries the
/// public key and nothing else. Returns the PEM and the DER.
pub(crate) fn vpn_csr(home: &Home) -> Result<(String, Vec<u8>)> {
    let path = home.file("vpn-key.pem");
    let key = if path.exists() {
        KeyPair::from_pem(std::str::from_utf8(&home_fs::read(&path)?)?)?
    } else {
        let key = KeyPair::generate()?;
        home_fs::create_dir_all(&home.0)?;
        home_fs::open(&path, home_fs::Open::CreateNew)?
            .write_all(key.serialize_pem().as_bytes())?;
        key
    };
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    let csr = params.serialize_request(&key)?;
    Ok((csr.pem()?, csr.der().to_vec()))
}

/// Checks the VPN CA and client certificate that will replace the installed pair, so a pair a
/// VPN client could not use never replaces a working one (R6-L1, R7-L1). Each must be exactly
/// one DER certificate, valid now, with no critical extension this check does not know. The CA
/// must be a CA that may sign certificates. The certificate must carry this device's VPN key,
/// name the CA as its issuer, verify under the CA's key, and be a client certificate that is
/// not a CA, may sign, and is for client authentication. Returns a description of the
/// certificate.
pub(crate) fn check_vpn_pair(ca_pem: &str, cert_pem: &str, vpn_key: &KeyPair) -> Result<String> {
    let ca_der = pem_certificate(ca_pem).context("ca_pem")?;
    let ca = whole_certificate(&ca_der).context("ca_pem")?;
    if !ca.is_ca() || !ca.validity().is_valid() {
        bail!("ca_pem is not a CA certificate valid now");
    }
    if !ca.key_usage()?.is_some_and(|ku| ku.value.key_cert_sign()) {
        bail!("ca_pem may not sign certificates");
    }
    let cert_der = pem_certificate(cert_pem).context("certificate_pem")?;
    let cert = whole_certificate(&cert_der).context("certificate_pem")?;
    if !cert.validity().is_valid() {
        bail!("certificate_pem is not valid now");
    }
    if cert.public_key().raw != rcgen::PublicKeyData::subject_public_key_info(vpn_key).as_slice() {
        bail!("certificate_pem is not for this device's VPN key");
    }
    if cert.issuer().as_raw() != ca.subject().as_raw() {
        bail!("certificate_pem names another issuer than ca_pem");
    }
    cert.verify_signature(Some(ca.public_key()))
        .map_err(|e| anyhow::anyhow!("certificate_pem was not issued by ca_pem: {e}"))?;
    if cert.is_ca() {
        bail!("certificate_pem is a CA certificate");
    }
    if !cert
        .key_usage()?
        .is_some_and(|ku| ku.value.digital_signature())
    {
        bail!("certificate_pem may not sign");
    }
    if !cert
        .extended_key_usage()?
        .is_some_and(|eku| eku.value.client_auth)
    {
        bail!("certificate_pem is not for client authentication");
    }
    Ok(format!(
        "subject {}, expires {}",
        cert.subject(),
        cert.validity().not_after
    ))
}

/// A certificate that is all of `der`, with no critical extension other than the basic
/// constraints, key usages and subject names that `check_vpn_pair` reads or allows.
fn whole_certificate(der: &[u8]) -> Result<x509_parser::certificate::X509Certificate<'_>> {
    use x509_parser::oid_registry::{
        OID_X509_EXT_BASIC_CONSTRAINTS, OID_X509_EXT_EXTENDED_KEY_USAGE, OID_X509_EXT_KEY_USAGE,
        OID_X509_EXT_SUBJECT_ALT_NAME,
    };
    let (rest, cert) = x509_parser::parse_x509_certificate(der)?;
    if !rest.is_empty() {
        bail!("{} bytes follow the certificate", rest.len());
    }
    let known = [
        OID_X509_EXT_BASIC_CONSTRAINTS,
        OID_X509_EXT_KEY_USAGE,
        OID_X509_EXT_EXTENDED_KEY_USAGE,
        OID_X509_EXT_SUBJECT_ALT_NAME,
    ];
    if let Some(ext) = cert
        .extensions()
        .iter()
        .find(|ext| ext.critical && !known.contains(&ext.oid))
    {
        bail!("unknown critical extension {}", ext.oid);
    }
    Ok(cert)
}

/// The DER of a text that is exactly one PEM certificate block.
fn pem_certificate(text: &str) -> Result<Vec<u8>> {
    let (rest, pem) = x509_parser::pem::parse_x509_pem(text.as_bytes())?;
    if pem.label != "CERTIFICATE" || !rest.iter().all(u8::is_ascii_whitespace) {
        bail!("not a single PEM certificate");
    }
    Ok(pem.contents)
}

impl Home {
    /// Installs a VPN CA and certificate as one generation (R7-L2).
    /// Unix selects it through a symlink, with flat paths linked into that generation.
    /// Windows selects it through a pointer file, then copies the flat files one at a time.
    /// Windows flat copies may lag after a failed replacement; recovery retries them.
    pub(crate) fn install_vpn_pair(&self, ca: &[u8], cert: &[u8]) -> Result<()> {
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (ca, cert);
            bail!("installing the VPN pair is not supported on this OS yet");
        }
        #[cfg(windows)]
        {
            let _lock = self.lock_vpn()?;
            self.recover_vpn_locked()?;
            self.clear_vpn_removal_marker()?;
            let vpn = self.file(VPN_DIR);
            if self.vpn_generation(VPN_CURRENT)?.is_none()
                && let (Ok(old_ca), Ok(old_cert)) = (
                    home_fs::read(&self.file(VPN_FILES[0])),
                    home_fs::read(&self.file(VPN_FILES[1])),
                )
            {
                let baseline = self.write_windows_vpn_generation(&old_ca, &old_cert)?;
                Self::replace_vpn_file(&vpn.join(VPN_CURRENT), baseline.as_bytes())?;
            }
            let generation = self.write_windows_vpn_generation(ca, cert)?;
            if let Some(current) = self.vpn_generation(VPN_CURRENT)? {
                Self::replace_vpn_file(&vpn.join("previous"), current.as_bytes())?;
            }
            Self::replace_vpn_file(&vpn.join(VPN_CURRENT), generation.as_bytes())?;
            self.recover_vpn_locked()
        }
        #[cfg(unix)]
        {
            self.recover_vpn()?;
            self.clear_vpn_removal_marker()?;
            if !self.file(VPN_DIR).join(VPN_CURRENT).exists()
                && let (Ok(ca), Ok(cert)) = (
                    std::fs::read(self.file(VPN_FILES[0])),
                    std::fs::read(self.file(VPN_FILES[1])),
                )
            {
                self.switch_vpn_generation(&ca, &cert)?;
                self.link_vpn_files()?;
            }
            self.switch_vpn_generation(ca, cert)?;
            self.link_vpn_files()?;
            self.recover_vpn()
        }
    }

    /// Writes a new generation and points `vpn/current` at it.
    #[cfg(unix)]
    fn switch_vpn_generation(&self, ca: &[u8], cert: &[u8]) -> Result<()> {
        let vpn = self.file(VPN_DIR);
        let generation = vpn_names::generation(
            i64::try_from(time::OffsetDateTime::now_utc().unix_timestamp_nanos())
                .context("clock")?,
            std::process::id(),
        );
        let dir = vpn.join(&generation);
        std::fs::create_dir_all(&vpn).with_context(|| vpn.display().to_string())?;
        mark_vpn_folder(&vpn)?;
        std::fs::create_dir_all(&dir).with_context(|| dir.display().to_string())?;
        mark_vpn_folder(&dir)?;
        for (name, bytes) in VPN_FILES.iter().zip([ca, cert]) {
            let mut file = std::fs::File::create(dir.join(name))?;
            file.write_all(bytes)?;
            file.sync_all()?;
            interruption_point();
        }
        std::fs::File::open(&dir)?.sync_all()?;
        let link = vpn.join(vpn_names::temporary(
            VPN_CURRENT,
            &std::process::id().to_string(),
        ));
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&generation, &link)?;
        interruption_point();
        std::fs::rename(&link, vpn.join(VPN_CURRENT))
            .with_context(|| vpn.join(VPN_CURRENT).display().to_string())?;
        interruption_point();
        std::fs::File::open(&vpn)?.sync_all()?;
        Ok(())
    }

    /// Deletes the installed VPN generation: the documented files, `vpn/current` and every
    /// generation. Returns whether it deleted anything. A durable marker goes first, so an
    /// interrupted deletion is finished by recovery and never undone. A later accepted claim
    /// installs a new pair and clears the marker. The caller holds the claim lock.
    pub(crate) fn remove_vpn_pair(&self) -> Result<bool> {
        #[cfg(not(any(unix, windows)))]
        {
            Ok(false)
        }
        #[cfg(windows)]
        {
            if !self.vpn_removal_pending() && !self.vpn_pair_present() {
                return Ok(false);
            }
            let _lock = self.lock_vpn()?;
            self.begin_vpn_removal()?;
            self.finish_vpn_removal()
        }
        #[cfg(unix)]
        {
            if !self.vpn_removal_pending() && !self.vpn_pair_present() {
                return Ok(false);
            }
            self.begin_vpn_removal()?;
            self.finish_vpn_removal()
        }
    }

    /// Whether a removal would delete something: any file of the pair is still there.
    pub(crate) fn vpn_removal_owed(&self) -> bool {
        #[cfg(any(unix, windows))]
        {
            self.vpn_pair_present()
        }
        #[cfg(not(any(unix, windows)))]
        {
            false
        }
    }

    fn vpn_removal_pending(&self) -> bool {
        home_fs::exists(&self.file(VPN_REMOVAL_MARKER))
    }

    /// Whether any generation, temporary file or documented file exists.
    #[cfg(any(unix, windows))]
    fn vpn_pair_present(&self) -> bool {
        VPN_FILES
            .iter()
            .any(|name| home_fs::exists(&self.file(name)))
            || {
                let vpn = self.file(VPN_DIR);
                match home_fs::list(&vpn) {
                    Ok(entries) => entries
                        .iter()
                        .any(|entry| entry.name != "write.lock" && entry.name != vpn_names::MARKER),
                    // Under a protection a refused listing, such as a link, is not proof of an
                    // empty folder: count the pair as present so the removal fails loudly.
                    Err(error) => {
                        error.kind() != std::io::ErrorKind::NotFound && home_fs::is_protected(&vpn)
                    }
                }
            }
    }

    /// Records the intent to delete, durably: the file and then its directory entry reach disk
    /// before anything is deleted.
    #[cfg(any(unix, windows))]
    fn begin_vpn_removal(&self) -> Result<()> {
        if self.vpn_removal_pending() {
            return Ok(());
        }
        let path = self.file(VPN_REMOVAL_MARKER);
        let mut file = home_fs::open(&path, home_fs::Open::Truncate)
            .with_context(|| path.display().to_string())?;
        file.write_all(b"removing\n")?;
        file.sync_all()?;
        drop(file);
        #[cfg(unix)]
        std::fs::File::open(&self.0)?.sync_all()?;
        interruption_point();
        Ok(())
    }

    /// Removes the marker once a new pair is about to be installed.
    #[cfg(any(unix, windows))]
    fn clear_vpn_removal_marker(&self) -> Result<()> {
        if remove_file_if_exists(&self.file(VPN_REMOVAL_MARKER))? {
            #[cfg(unix)]
            std::fs::File::open(&self.0)?.sync_all()?;
        }
        Ok(())
    }

    /// Completes a marked deletion; safe to repeat after any interruption. Returns whether this
    /// call deleted anything. On Windows the caller holds the VPN lock.
    #[cfg(any(unix, windows))]
    fn finish_vpn_removal(&self) -> Result<bool> {
        let vpn = self.file(VPN_DIR);
        let mut removed = false;
        // Windows: the pointers go first, so that no recovery can copy the pair back. Unix: the
        // documented files are links into `vpn/current`, so they go first.
        #[cfg(windows)]
        for pointer in [VPN_CURRENT, "previous"] {
            removed |= remove_file_if_exists(&vpn.join(pointer))?;
            interruption_point();
        }
        for name in VPN_FILES {
            removed |= remove_file_if_exists(&self.file(name))?;
            interruption_point();
        }
        #[cfg(unix)]
        {
            removed |= remove_file_if_exists(&vpn.join(VPN_CURRENT))?;
            interruption_point();
        }
        removed |= self.remove_vpn_leftovers(&vpn)?;
        Ok(removed)
    }

    /// Every generation, and every temporary file, below `vpn/`. Keeps the directory and the
    /// Windows write lock.
    #[cfg(any(unix, windows))]
    pub(crate) fn remove_vpn_leftovers(&self, vpn: &Path) -> Result<bool> {
        let entries = match home_fs::list(vpn) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e).with_context(|| vpn.display().to_string()),
        };
        let mut removed = false;
        for entry in entries {
            if entry.name == "write.lock" || entry.name == vpn_names::MARKER {
                continue;
            }
            let path = vpn.join(&entry.name);
            if entry.directory {
                home_fs::remove_dir_all(&path)
            } else {
                home_fs::remove_file(&path)
            }
            .with_context(|| path.display().to_string())?;
            removed = true;
            interruption_point();
        }
        Ok(removed)
    }

    /// Makes each documented VPN file a link into `vpn/current/`, replacing a plain file.
    #[cfg(unix)]
    fn link_vpn_files(&self) -> Result<()> {
        for name in VPN_FILES {
            let target = Path::new(VPN_DIR).join(VPN_CURRENT).join(name);
            let path = self.file(name);
            if std::fs::read_link(&path).is_ok_and(|t| t == target) {
                continue;
            }
            let link = self.file(&vpn_names::temporary(name, &std::process::id().to_string()));
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink(&target, &link)?;
            std::fs::rename(&link, &path).with_context(|| path.display().to_string())?;
            interruption_point();
        }
        std::fs::File::open(&self.0)?.sync_all()?;
        Ok(())
    }

    /// Restores one whole VPN pair after an interrupted install: keeps only the generation
    /// `vpn/current` points at, and links the documented files to it. Does nothing in a home
    /// that has never installed a generation.
    #[cfg(unix)]
    pub(crate) fn recover_vpn(&self) -> Result<()> {
        if self.vpn_removal_pending() {
            self.finish_vpn_removal()?;
            return Ok(());
        }
        let vpn = self.file(VPN_DIR);
        let entries = match std::fs::read_dir(&vpn) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e).with_context(|| vpn.display().to_string()),
        };
        let current = std::fs::read_link(vpn.join(VPN_CURRENT)).ok();
        for entry in entries {
            let entry = entry?;
            let name = PathBuf::from(entry.file_name());
            if name == Path::new(VPN_CURRENT)
                || name == Path::new(vpn_names::MARKER)
                || current.as_ref() == Some(&name)
            {
                continue;
            }
            let path = entry.path();
            if entry.file_type()?.is_dir() {
                std::fs::remove_dir_all(&path)
            } else {
                std::fs::remove_file(&path)
            }
            .with_context(|| path.display().to_string())?;
        }
        if current.is_some() {
            self.link_vpn_files()?;
        }
        Ok(())
    }

    #[cfg(windows)]
    fn write_windows_vpn_generation(&self, ca: &[u8], cert: &[u8]) -> Result<String> {
        let vpn = self.file(VPN_DIR);
        let generation = vpn_names::generation(
            i64::try_from(time::OffsetDateTime::now_utc().unix_timestamp_nanos())
                .context("clock")?,
            std::process::id(),
        );
        let dir = vpn.join(&generation);
        home_fs::create_dir_all(&vpn)?;
        mark_vpn_folder(&vpn)?;
        home_fs::create_dir(&dir)?;
        mark_vpn_folder(&dir)?;
        for (name, bytes) in VPN_FILES.iter().zip([ca, cert]) {
            let mut file = home_fs::open(&dir.join(name), home_fs::Open::CreateNew)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            interruption_point();
        }
        Ok(generation)
    }

    #[cfg(windows)]
    fn replace_vpn_file(path: &Path, bytes: &[u8]) -> Result<()> {
        let temp = path.with_file_name(vpn_names::temporary(
            &path.file_name().context("VPN file name")?.to_string_lossy(),
            &format!(
                "{}-{}",
                std::process::id(),
                i64::try_from(time::OffsetDateTime::now_utc().unix_timestamp_nanos())
                    .context("clock")?
            ),
        ));
        let mut file = home_fs::open(&temp, home_fs::Open::CreateNew)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        interruption_point();
        // Rust uses MoveFileExW with MOVEFILE_REPLACE_EXISTING on Windows.
        #[cfg(test)]
        VPN_RENAME_ERROR.with(|target| -> Result<()> {
            if target.borrow().as_deref() == Some(path) {
                target.replace(None);
                return Err(std::io::Error::from_raw_os_error(32).into());
            }
            Ok(())
        })?;
        home_fs::rename(&temp, path).with_context(|| path.display().to_string())?;
        interruption_point();
        Ok(())
    }

    #[cfg(windows)]
    fn lock_vpn(&self) -> Result<VpnLock> {
        let file = self.open_vpn_lock()?;
        file.lock().context("lock VPN files")?;
        Ok(VpnLock(file))
    }

    #[cfg(windows)]
    fn try_lock_vpn(&self) -> Result<Option<VpnLock>> {
        let file = self.open_vpn_lock()?;
        match file.try_lock() {
            Ok(()) => Ok(Some(VpnLock(file))),
            Err(std::fs::TryLockError::WouldBlock) => Ok(None),
            Err(std::fs::TryLockError::Error(error)) => Err(error).context("lock VPN files"),
        }
    }

    #[cfg(windows)]
    fn open_vpn_lock(&self) -> Result<std::fs::File> {
        let vpn = self.file(VPN_DIR);
        home_fs::create_dir_all(&vpn)?;
        mark_vpn_folder(&vpn)?;
        Ok(home_fs::open(&vpn.join("write.lock"), home_fs::Open::Lock)?)
    }

    #[cfg(windows)]
    pub(crate) fn recover_vpn_at_startup(&self) -> Result<bool> {
        if !home_fs::exists(&self.file(VPN_DIR)) && !self.vpn_removal_pending() {
            return Ok(true);
        }
        let Some(_lock) = self.try_lock_vpn()? else {
            return Ok(false);
        };
        self.recover_vpn_locked()?;
        Ok(true)
    }

    #[cfg(windows)]
    pub(crate) fn recover_vpn(&self) -> Result<()> {
        // A command such as uninstall must not recreate a missing home.
        if !home_fs::exists(&self.file(VPN_DIR)) && !self.vpn_removal_pending() {
            return Ok(());
        }
        let _lock = self.lock_vpn()?;
        self.recover_vpn_locked()
    }

    #[cfg(windows)]
    fn vpn_generation(&self, pointer: &str) -> Result<Option<String>> {
        match home_fs::read(&self.file(VPN_DIR).join(pointer)) {
            Ok(bytes) => {
                let name = String::from_utf8(bytes).context("VPN generation is not UTF-8")?;
                if name.is_empty() || !name.bytes().all(|b| b.is_ascii_digit() || b == b'-') {
                    bail!("invalid VPN generation name");
                }
                Ok(Some(name))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).context("read VPN generation"),
        }
    }

    #[cfg(windows)]
    fn recover_vpn_locked(&self) -> Result<()> {
        if self.vpn_removal_pending() {
            self.finish_vpn_removal()?;
            return Ok(());
        }
        let vpn = self.file(VPN_DIR);
        let current = self.vpn_generation(VPN_CURRENT)?;
        let previous = self.vpn_generation("previous")?;
        // Read the complete selected pair before changing either documented file.
        let pair = current
            .as_ref()
            .map(|name| -> Result<_> {
                let dir = vpn.join(name);
                Ok([
                    home_fs::read(&dir.join(VPN_FILES[0]))?,
                    home_fs::read(&dir.join(VPN_FILES[1]))?,
                ])
            })
            .transpose()?;
        if let Some(pair) = pair {
            for (name, bytes) in VPN_FILES.iter().zip(pair) {
                let path = self.file(name);
                let refresh = (|| -> Result<()> {
                    match home_fs::read(&path) {
                        Ok(existing) if existing == bytes => return Ok(()),
                        Ok(_) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => return Err(e).with_context(|| path.display().to_string()),
                    }
                    Self::replace_vpn_file(&path, &bytes)
                })();
                if let Err(error) = refresh {
                    let marker = vpn.join(VPN_FLAT_STALE);
                    let marker_error = home_fs::open(&marker, home_fs::Open::Truncate)
                        .and_then(|mut file| file.write_all(b"stale"))
                        .err();
                    return Err(error).with_context(|| {
                        let message = format!(
                            "cannot replace {}; close the program that holds it and run check again",
                            path.display()
                        );
                        match marker_error {
                            Some(marker_error) => format!(
                                "{message}; could not record stale flat copies at {}: {marker_error}",
                                marker.display()
                            ),
                            None => message,
                        }
                    });
                }
            }
            home_fs::remove_file(&vpn.join(VPN_FLAT_STALE)).or_else(|error| {
                if error.kind() == std::io::ErrorKind::NotFound {
                    Ok(())
                } else {
                    Err(error)
                }
            })?;
        }
        for parent in [&self.0, &vpn] {
            let entries = match home_fs::list(parent) {
                Ok(entries) => entries,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e).with_context(|| parent.display().to_string()),
            };
            for entry in entries {
                let name = entry.name.to_string_lossy();
                let temporary = if parent == &vpn {
                    vpn_names::is_pointer_temporary(&name)
                } else {
                    vpn_names::is_flat_temporary(&name)
                };
                let old_generation = parent == &vpn
                    && entry.directory
                    && current.as_deref() != Some(name.as_ref())
                    && previous.as_deref() != Some(name.as_ref());
                if old_generation {
                    home_fs::remove_dir_all(&parent.join(&entry.name))?;
                } else if temporary {
                    home_fs::remove_file(&parent.join(&entry.name))?;
                }
            }
        }
        Ok(())
    }

    #[cfg(not(any(unix, windows)))]
    pub(crate) fn recover_vpn(&self) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
