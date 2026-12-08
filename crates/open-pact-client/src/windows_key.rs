//! Machine-scope CNG keys shared by the joining user and SYSTEM.

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use open_pact_core::{PublicKey, Signature};
use sha2::{Digest, Sha256};
use std::{os::windows::ffi::OsStrExt, path::Path, ptr};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, LocalFree, NTE_BAD_ALGID, NTE_BAD_KEYSET, NTE_NOT_FOUND, NTE_NOT_SUPPORTED,
        NTE_PERM,
    },
    Security::{
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            ConvertStringSidToSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT, SetNamedSecurityInfoW,
        },
        Cryptography::*,
        *,
    },
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

const PLATFORM: &str = "Microsoft Platform Crypto Provider";
const FLAGS: u32 = NCRYPT_MACHINE_KEY_FLAG | NCRYPT_SILENT_FLAG;
/// The flags of `NCryptDeleteKey`. The Platform Crypto Provider answers NTE_BAD_FLAGS (0x80090009)
/// to `NCRYPT_SILENT_FLAG` there, measured on a real TPM (see `examples/windows_tpm_attestation.rs`):
/// flags 0 delete the key. A key that these calls make has no UI policy, so nothing shows.
const DELETE_FLAGS: u32 = 0;

struct Handle(usize);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            NCryptFreeObject(self.0);
        }
    }
}

pub struct WindowsKey {
    key: Handle,
    public: PublicKey,
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}
fn check(status: i32) -> Result<()> {
    ensure!(status == 0, "CNG status 0x{:08x}", status as u32);
    Ok(())
}

fn provider(name: &str) -> Result<Handle> {
    let mut handle = 0;
    check(unsafe { NCryptOpenStorageProvider(&mut handle, wide(name).as_ptr(), 0) })?;
    Ok(Handle(handle))
}

/// Whether the platform TPM provider opens and makes an ECDSA P-256 key. The probe makes an
/// ephemeral key (a null key name: Windows stores nothing) and frees its handle, so no named key
/// exists at any moment and nothing needs a delete. Any failure answers false, so the join makes a
/// key file.
pub(super) fn provider_opens() -> bool {
    let Ok(provider) = provider(PLATFORM) else {
        return false;
    };
    let mut raw = 0;
    let created = unsafe {
        NCryptCreatePersistedKey(
            provider.0,
            &mut raw,
            BCRYPT_ECDSA_P256_ALGORITHM,
            ptr::null(),
            0,
            FLAGS,
        )
    };
    if created != 0 {
        return false;
    }
    // The handle frees the key when it drops, finalized or not.
    let key = Handle(raw);
    let finalized = unsafe { NCryptFinalizeKey(key.0, NCRYPT_SILENT_FLAG) };
    finalized == 0
}

fn file_owner_sid(path: &Path) -> Result<String> {
    let path: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut owner = ptr::null_mut();
    let mut descriptor = ptr::null_mut();
    let status = unsafe {
        GetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    ensure!(status == 0, "read device key marker owner");
    let result = (|| {
        let mut text = ptr::null_mut();
        ensure!(
            unsafe { ConvertSidToStringSidW(owner, &mut text) } != 0,
            "format device key marker owner"
        );
        let mut len = 0;
        unsafe {
            while *text.add(len) != 0 {
                len += 1;
            }
        }
        let sid = String::from_utf16(unsafe { std::slice::from_raw_parts(text, len) });
        unsafe {
            LocalFree(text.cast());
        }
        Ok(sid?)
    })();
    unsafe {
        LocalFree(descriptor.cast());
    }
    result
}

fn set_file_owner(path: &Path, sid: &str) -> Result<()> {
    let path: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let sid = wide(sid);
    let mut owner = ptr::null_mut();
    ensure!(
        unsafe { ConvertStringSidToSidW(sid.as_ptr(), &mut owner) } != 0,
        "format device key creator SID"
    );
    let status = unsafe {
        SetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            owner,
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
        )
    };
    unsafe {
        LocalFree(owner.cast());
    }
    ensure!(status == 0, "set device key marker owner");
    Ok(())
}

pub(super) fn is_elevated() -> Result<bool> {
    let mut token = ptr::null_mut();
    ensure!(
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } != 0,
        "open process token"
    );
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut size = 0;
    let success = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut size,
        )
    };
    unsafe {
        CloseHandle(token);
    }
    ensure!(success != 0, "read process token elevation");
    Ok(elevation.TokenIsElevated != 0)
}

fn current_sid() -> Result<String> {
    let mut token = ptr::null_mut();
    ensure!(
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } != 0,
        "open process token"
    );
    let result = (|| {
        let mut size = 0;
        unsafe {
            GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut size);
        }
        ensure!(size > 0, "read token user size");
        let mut buffer = vec![0usize; (size as usize).div_ceil(size_of::<usize>())];
        ensure!(
            unsafe {
                GetTokenInformation(
                    token,
                    TokenUser,
                    buffer.as_mut_ptr().cast(),
                    size,
                    &mut size,
                )
            } != 0,
            "read token user"
        );
        let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
        let mut text = ptr::null_mut();
        ensure!(
            unsafe { ConvertSidToStringSidW(user.User.Sid, &mut text) } != 0,
            "format user SID"
        );
        let mut len = 0;
        unsafe {
            while *text.add(len) != 0 {
                len += 1;
            }
        }
        let sid = String::from_utf16(unsafe { std::slice::from_raw_parts(text, len) });
        unsafe {
            LocalFree(text.cast());
        }
        Ok(sid?)
    })();
    unsafe {
        CloseHandle(token);
    }
    result
}

fn grant_user_and_system(key: &Handle) -> Result<()> {
    let sddl = wide(&format!("D:P(A;;GA;;;SY)(A;;GA;;;{})", current_sid()?));
    let mut descriptor = ptr::null_mut();
    let mut size = 0;
    ensure!(
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut descriptor,
                &mut size,
            )
        } != 0,
        "build key ACL"
    );
    let result = check(unsafe {
        NCryptSetProperty(
            key.0,
            NCRYPT_SECURITY_DESCR_PROPERTY,
            descriptor.cast(),
            size,
            DACL_SECURITY_INFORMATION | NCRYPT_PERSIST_FLAG,
        )
    });
    unsafe {
        LocalFree(descriptor);
    }
    result.context("grant key access to the joining user and SYSTEM")
}

impl WindowsKey {
    pub fn create(home: &Path) -> Result<Self> {
        Self::create_with_provider(home, PLATFORM)
    }

    fn create_with_provider(home: &Path, name: &str) -> Result<Self> {
        ensure!(is_elevated()?, "TPM protection requires an elevated join");
        let provider = provider(name).map_err(|error| error.context(super::ProviderUnavailable))?;
        let home_name = std::fs::canonicalize(home)?;
        let id = super::tpm_key_name(home_name.as_os_str(), &uuid::Uuid::new_v4());
        let mut raw = 0;
        let status = unsafe {
            NCryptCreatePersistedKey(
                provider.0,
                &mut raw,
                BCRYPT_ECDSA_P256_ALGORITHM,
                wide(&id).as_ptr(),
                0,
                FLAGS,
            )
        };
        // A TPM 1.2 has no ECDSA P-256 key: the provider opens, but it refuses the algorithm.
        if status == NTE_NOT_SUPPORTED || status == NTE_BAD_ALGID {
            return Err(
                anyhow::Error::from(super::ProviderUnavailable).context(format!(
                    "create machine-scope CNG key (status 0x{:08x})",
                    status as u32
                )),
            );
        }
        check(status).context("create machine-scope CNG key")?;
        let key = Handle(raw);
        let mut marker_created = false;
        let result: Result<PublicKey> = (|| {
            check(unsafe {
                NCryptSetProperty(
                    key.0,
                    NCRYPT_EXPORT_POLICY_PROPERTY,
                    0u32.to_le_bytes().as_ptr(),
                    4,
                    0,
                )
            })
            .context("set CNG key export policy")?;
            check(unsafe {
                NCryptSetProperty(
                    key.0,
                    NCRYPT_KEY_USAGE_PROPERTY,
                    NCRYPT_ALLOW_SIGNING_FLAG.to_le_bytes().as_ptr(),
                    4,
                    0,
                )
            })
            .context("set CNG key signing usage")?;
            check(unsafe { NCryptFinalizeKey(key.0, NCRYPT_SILENT_FLAG) })
                .context("finalize machine-scope CNG key")?;
            grant_user_and_system(&key)?;
            let public = Self::export_public(&key)?;
            // The marker contains no key material. A failed marker write must not orphan a key.
            let marker = home.join(super::TPM_FILE);
            super::write_marker(&marker, id.as_bytes())?;
            marker_created = true;
            set_file_owner(&marker, &current_sid()?)?;
            Ok(public)
        })();
        match result {
            Ok(public) => Ok(Self { key, public }),
            Err(error) => {
                check(unsafe { NCryptDeleteKey(key.0, DELETE_FLAGS) }).with_context(|| {
                    format!(
                        "clean up failed CNG creation after {error:#}; retry with delete-device-key"
                    )
                })?;
                // NCryptDeleteKey freed the handle, so the destructor must not free it again.
                std::mem::forget(key);
                if marker_created {
                    super::remove_if_present(&home.join(super::TPM_FILE))?;
                }
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|error| error.kind() == std::io::ErrorKind::AlreadyExists)
                {
                    return Self::load_with_provider(home, name)
                        .context("load the competing device identity");
                }
                Err(error)
            }
        }
    }

    pub fn delete(home: &Path) -> Result<()> {
        Self::delete_with_provider(home, PLATFORM, None)
    }

    /// Deletes the key that an uninstall list approved: the marker must still name `approved_key`,
    /// and it goes only when it is still the file `marker` names.
    pub(crate) fn delete_approved(
        home: &Path,
        approved_key: &str,
        marker: crate::home_fs::FileId,
    ) -> Result<()> {
        Self::delete_with_provider(home, PLATFORM, Some((approved_key, marker)))
    }

    /// The account that may delete the key of `home`, in words: the account that made it (the owner
    /// of its marker, by SID) or SYSTEM.
    pub(crate) fn owner(home: &Path) -> Result<String> {
        let sid = file_owner_sid(&home.join(super::TPM_FILE))?;
        Ok(format!(
            "the account with the SID {sid} (the account that made the key), or SYSTEM"
        ))
    }

    /// Whether this process may delete the key that the marker names: it is the account that made
    /// the key, or SYSTEM, and the key store does not refuse it. A key that is gone already can be
    /// cleaned up by the same account.
    pub(crate) fn can_delete(home: &Path) -> Result<bool> {
        let marker = home.join(super::TPM_FILE);
        let id = String::from_utf8(crate::home_fs::read(&marker)?)?;
        ensure!(
            !id.contains('\0') && id.starts_with("open-pact-"),
            "invalid TPM key name"
        );
        let sid = current_sid()?;
        if sid != "S-1-5-18" && sid != file_owner_sid(&marker)? {
            return Ok(false);
        }
        let Ok(provider) = provider(PLATFORM) else {
            return Ok(false);
        };
        let mut raw = 0;
        let status = unsafe { NCryptOpenKey(provider.0, &mut raw, wide(&id).as_ptr(), 0, FLAGS) };
        if status == 0 {
            drop(Handle(raw));
            return Ok(true);
        }
        // NTE_PERM, and E_ACCESSDENIED as the key store may say it.
        Ok(!(status == NTE_PERM || status as u32 == 0x8007_0005))
    }

    fn delete_with_provider(
        home: &Path,
        name: &str,
        approved: Option<(&str, crate::home_fs::FileId)>,
    ) -> Result<()> {
        let result = (|| {
            let marker = home.join(super::TPM_FILE);
            let id = String::from_utf8(crate::home_fs::read(&marker)?)?;
            if let Some((approved_key, _)) = approved {
                ensure!(
                    id == approved_key,
                    "the TPM marker names another key than the list approved"
                );
            }
            // The marker goes only when it is still the file that the list approved.
            let remove_marker = || -> Result<()> {
                match approved {
                    Some((_, file)) => match crate::home_fs::remove_file_if_same(&marker, file) {
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                        result => Ok(result?),
                    },
                    None => super::remove_if_present(&marker),
                }
            };
            ensure!(
                !id.contains('\0') && id.starts_with("open-pact-"),
                "invalid TPM key name"
            );
            // The marker names the key, and a user can rewrite a marker that another account
            // owns. Only a key that was made for this home is deleted: its name holds the hash of
            // this home's path, as at its creation.
            let home_name = std::fs::canonicalize(home)?;
            ensure!(
                super::tpm_key_belongs_to(&id, home_name.as_os_str()),
                "the TPM key named in the marker was not made for this home"
            );
            let provider = provider(name)?;
            let mut raw = 0;
            let status =
                unsafe { NCryptOpenKey(provider.0, &mut raw, wide(&id).as_ptr(), 0, FLAGS) };
            // The marker names the key, and a user can write a marker. Only the account that
            // created it, or SYSTEM, deletes the key it names, found or not.
            let owned = || -> Result<bool> {
                let sid = current_sid()?;
                Ok(sid == "S-1-5-18" || sid == file_owner_sid(&marker)?)
            };
            if status == NTE_BAD_KEYSET || status == NTE_NOT_FOUND {
                if !owned()? {
                    check(NTE_PERM)?;
                }
                return remove_marker();
            }
            check(status)?;
            let key = Handle(raw);
            if !owned()? {
                check(NTE_PERM)?;
            }
            Self::export_public(&key)?;
            check(unsafe { NCryptDeleteKey(key.0, DELETE_FLAGS) })
                .with_context(|| format!("delete TPM key {id}"))?;
            std::mem::forget(key);
            remove_marker()
        })();
        result.context("delete persisted device key; use the creating user or SYSTEM")
    }

    pub fn load(home: &Path) -> Result<Self> {
        Self::load_with_provider(home, PLATFORM)
    }

    fn load_with_provider(home: &Path, name: &str) -> Result<Self> {
        let id = String::from_utf8(crate::home_fs::read(&home.join(super::TPM_FILE))?)?;
        ensure!(
            !id.contains('\0') && id.starts_with("open-pact-"),
            "invalid TPM key name"
        );
        let provider = provider(name)?;
        let mut raw = 0;
        check(unsafe { NCryptOpenKey(provider.0, &mut raw, wide(&id).as_ptr(), 0, FLAGS) })?;
        let key = Handle(raw);
        let public = Self::export_public(&key)?;
        Ok(Self { key, public })
    }

    fn export_public(key: &Handle) -> Result<PublicKey> {
        let mut blob = [0u8; 72];
        let mut size = 0;
        check(unsafe {
            NCryptExportKey(
                key.0,
                0,
                BCRYPT_ECCPUBLIC_BLOB,
                ptr::null(),
                blob.as_mut_ptr(),
                blob.len() as u32,
                &mut size,
                0,
            )
        })?;
        ensure!(
            size == 72
                && u32::from_le_bytes(blob[..4].try_into()?) == BCRYPT_ECDSA_PUBLIC_P256_MAGIC
                && u32::from_le_bytes(blob[4..8].try_into()?) == 32,
            "invalid CNG P-256 public key"
        );
        let mut sec1 = vec![4];
        sec1.extend_from_slice(&blob[8..]);
        Ok(PublicKey::from_sec1(&sec1)?)
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    pub fn sign(&self, message: &[u8]) -> Result<Signature> {
        let hash = Sha256::digest(message);
        let mut signature = [0u8; 64];
        let mut size = 0;
        check(unsafe {
            NCryptSignHash(
                self.key.0,
                ptr::null(),
                hash.as_ptr(),
                hash.len() as u32,
                signature.as_mut_ptr(),
                64,
                &mut size,
                NCRYPT_SILENT_FLAG,
            )
        })?;
        if size != 64 {
            bail!("invalid CNG ES256 signature length");
        }
        Signature::try_from(URL_SAFE_NO_PAD.encode(signature)).map_err(anyhow::Error::msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const SOFTWARE: &str = "Microsoft Software Key Storage Provider";

    fn roundtrip(name: &str) {
        let home = tempfile::tempdir().unwrap();
        let key = WindowsKey::create_with_provider(home.path(), name).unwrap();
        let competing = WindowsKey::create_with_provider(home.path(), name).unwrap();
        assert_eq!(key.public_key(), competing.public_key());
        drop(competing);
        let loaded = WindowsKey::load_with_provider(home.path(), name).unwrap();
        assert_eq!(key.public_key(), loaded.public_key());
        let device = super::super::DeviceKey::Tpm(loaded);
        assert_eq!(device.protection(), "tpm");
        let jws = device
            .sign_claim(&super::super::tests::claim_for(&device, 0))
            .unwrap();
        assert_eq!(
            open_pact_core::verify_claim(&jws)
                .unwrap()
                .claim()
                .trust_level,
            open_pact_core::TrustLevel::L1
        );
        let request = super::super::tests::enrol(&device);
        request.verify().unwrap();
        let mut size = 0;
        assert_ne!(
            unsafe {
                NCryptExportKey(
                    key.key.0,
                    0,
                    BCRYPT_ECCPRIVATE_BLOB,
                    ptr::null(),
                    ptr::null_mut(),
                    0,
                    &mut size,
                    0,
                )
            },
            0
        );
        assert!(super::super::DeviceKey::load_or_create(home.path(), true).is_err());
        check(unsafe { NCryptDeleteKey(key.key.0, NCRYPT_SILENT_FLAG) }).unwrap();
        std::mem::forget(key.key);
    }

    #[test]
    #[ignore = "Windows CI invokes this under a standard user and SYSTEM"]
    fn windows_cng_shared_fixture() {
        let home = std::path::PathBuf::from(std::env::var_os("OPEN_PACT_CNG_HOME").unwrap());
        let action = std::env::var("OPEN_PACT_CNG_ACTION").unwrap();
        if action == "retry-delete" {
            let key = WindowsKey::load_with_provider(&home, SOFTWARE).unwrap();
            check(unsafe { NCryptDeleteKey(key.key.0, NCRYPT_SILENT_FLAG) }).unwrap();
            std::mem::forget(key.key);
            assert!(home.join(super::super::TPM_FILE).exists());
            WindowsKey::delete_with_provider(&home, SOFTWARE, None).unwrap();
            assert!(!home.join(super::super::TPM_FILE).exists());
            assert!(WindowsKey::load_with_provider(&home, SOFTWARE).is_err());
            return;
        }
        let key = match action.as_str() {
            "software" => {
                assert!(!is_elevated().unwrap());
                let key = super::super::DeviceKey::load_or_create(&home, false).unwrap();
                assert_eq!(key.protection(), "os_permissions");
                assert!(!home.join(super::super::TPM_FILE).exists());
                super::super::tests::enrol(&key).verify().unwrap();
                return;
            }
            "deny-delete" => {
                let error = match WindowsKey::delete_with_provider(&home, SOFTWARE, None) {
                    Ok(()) => panic!("unrelated administrator deleted the device key"),
                    Err(error) => error,
                };
                assert!(
                    error
                        .to_string()
                        .contains("use the creating user or SYSTEM")
                );
                assert!(home.join(super::super::TPM_FILE).exists());
                return;
            }
            "create" => {
                let key = WindowsKey::create_with_provider(&home, SOFTWARE).unwrap();
                assert_eq!(
                    file_owner_sid(&home.join(super::super::TPM_FILE)).unwrap(),
                    current_sid().unwrap()
                );
                key
            }
            "sign" | "delete" => WindowsKey::load_with_provider(&home, SOFTWARE).unwrap(),
            _ => panic!("unknown fixture action"),
        };
        let device = super::super::DeviceKey::Tpm(key);
        super::super::tests::enrol(&device).verify().unwrap();
        if action == "delete" {
            let super::super::DeviceKey::Tpm(key) = device else {
                unreachable!()
            };
            drop(key);
            WindowsKey::delete_with_provider(&home, SOFTWARE, None).unwrap();
            assert!(!home.join(super::super::TPM_FILE).exists());
            assert!(WindowsKey::load_with_provider(&home, SOFTWARE).is_err());
        }
    }

    #[test]
    #[ignore = "requires elevation; Windows CI invokes explicitly"]
    fn windows_cng_software_provider_roundtrip() {
        roundtrip(SOFTWARE);
    }

    #[test]
    #[ignore = "requires a real TPM; unverified on hosted runners"]
    fn windows_tpm_roundtrip() {
        roundtrip(PLATFORM);
    }
}
