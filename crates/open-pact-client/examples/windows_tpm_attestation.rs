//! Prototype: prove that a device key lives in this TPM 2.0 without Microsoft's AIK service.
//!
//! The example plays both roles on one machine:
//!
//! 1. TPM side: it creates an attestation identity key (AIK) in the Microsoft Platform Crypto
//!    Provider (`NCRYPT_PCP_IDENTITY_KEY`).
//! 2. Verifier side: it reads the endorsement key (EK) public key, checks it against the EK
//!    certificate and, when given, the vendor chain, then runs TPM2 MakeCredential for the AIK
//!    name.
//! 3. TPM side: ActivateCredential through the provider (`PCP_TPM12_IDACTIVATION`). The TPM
//!    releases the secret only when the AIK with that exact name sits in the TPM that holds the EK.
//! 4. TPM side: it creates a non-exportable ECDSA P-256 machine key with the parameters of
//!    `windows_key.rs` and passes the AIK handle to `NCryptCreateClaim` to certify it.
//! 5. Verifier side: it checks the claim: nonce, key name, key attributes, the exported public
//!    key, and which key the signature matches. The signer is identified afterwards. Only a
//!    signature by the activated AIK makes the certify structure TPM-generated for the verifier.
//! 6. It deletes both keys, also after a failure.
//!
//! Run it from an elevated PowerShell prompt on Windows with a TPM 2.0 (`--ek-ca` and
//! `--ek-root` are optional):
//!
//! ```text
//! $ek = (Get-TpmEndorsementKeyInfo).AdditionalCertificates[0]   # or ManufacturerCertificates[0]
//! [IO.File]::WriteAllBytes("$PWD\ek.cer", $ek.RawData)
//! cargo run -p open-pact-client --example windows_tpm_attestation -- --ek-cert ek.cer --ek-ca intermediate.cer --ek-root root.cer
//! cargo run -p open-pact-client --example windows_tpm_attestation -- --verify-dump DIR
//! ```
//!
//! `--ek-ca` and `--ek-root` add a signature check of the vendor chain (download them from the AIA
//! URLs of the EK certificate); the example prints the SHA-256 of the root so that the reader can
//! compare it with a pinned value. With `OPEN_PACT_ATTEST_DUMP=DIR`, it writes the claim and its
//! public inputs to `DIR`. The run creates `DIR`, so `DIR` must not exist yet, and two runs cannot
//! share one directory. `--verify-dump DIR` checks them again without a TPM. It changes nothing in
//! the client and sends nothing over the network.
//!
//! In the measured runs (Windows 11 build 26300, Intel PTT) steps 1 to 3 proved EK -> AIK: the TPM
//! released the MakeCredential secret only to the AIK. Step 4 then passed the AIK handle to
//! `NCryptCreateClaim`. Of the five claims, four had their signature checked: in each, it matched
//! a key carried in the claim, not the AIK, and that key differed between runs.
//! `TPM2_Certify` through the provider's TBS context was not available. The example then exits with
//! an error that says so. See docs/platform-support.md, "Measured TPM results".

#[cfg(not(windows))]
fn main() {
    eprintln!("windows_tpm_attestation runs on Windows with a TPM 2.0 only");
}

#[cfg(windows)]
fn main() -> anyhow::Result<()> {
    proto::run()
}

#[cfg(windows)]
mod proto {
    use anyhow::{Context, Result, bail, ensure};
    use sha2::{Digest, Sha256};
    use std::{ffi::c_void, ptr, time::Instant};
    use windows_sys::{Win32::Security::Cryptography::*, core::PCWSTR};

    const PLATFORM: &str = "Microsoft Platform Crypto Provider";
    const FLAGS: u32 = NCRYPT_MACHINE_KEY_FLAG | NCRYPT_SILENT_FLAG;

    // TPM 2.0 constants (TCG TPM 2.0 Library, Part 2).
    const TPM_GENERATED: u32 = 0xff54_4347;
    const TPM_ST_ATTEST_CERTIFY: u16 = 0x8017;
    const TPM_ST_ATTEST_CREATION: u16 = 0x801a;
    const TPM_ALG_RSA: u16 = 0x0001;
    const TPM_ALG_SHA1: u16 = 0x0004;
    const TPM_ALG_SHA256: u16 = 0x000b;
    const TPM_ALG_NULL: u16 = 0x0010;
    const TPM_ALG_RSASSA: u16 = 0x0014;
    const TPM_ALG_ECDAA: u16 = 0x001a;
    const TPM_ALG_ECC: u16 = 0x0023;
    const TPM_ECC_NIST_P256: u16 = 0x0003;
    const FIXED_TPM: u32 = 1 << 1;
    const FIXED_PARENT: u32 = 1 << 4;
    const SENSITIVE_DATA_ORIGIN: u32 = 1 << 5;
    const RESTRICTED: u32 = 1 << 16;
    const DECRYPT: u32 = 1 << 17;
    const SIGN: u32 = 1 << 18;
    /// `PCP_KEY_ATTESTATION_BLOB` magic, "KADS".
    const KEY_ATTESTATION_MAGIC: u32 = 0x5344_414b;
    /// Magic of the container that `NCryptCreateClaim` returned on the measured build, "KAST".
    const KEY_ATTESTATION_CONTAINER_MAGIC: u32 = 0x5453_414b;

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(Some(0)).collect()
    }

    fn hr(status: i32, what: &str) -> Result<()> {
        ensure!(status == 0, "{what}: HRESULT 0x{:08x}", status as u32);
        Ok(())
    }

    struct NHandle(usize);
    impl Drop for NHandle {
        fn drop(&mut self) {
            unsafe {
                NCryptFreeObject(self.0);
            }
        }
    }

    struct NKey {
        name: String,
        handle: NHandle,
        finalized: bool,
    }
    /// What `NKey::delete` did with a key.
    enum Removal {
        /// The key was never finalized, so the provider never stored it. Only the handle was freed.
        HandleFreed,
        /// NCryptDeleteKey deleted the stored key.
        Deleted,
    }
    impl NKey {
        fn delete(self) -> Result<Removal> {
            // A key that was never finalized was never stored; only its handle is freed.
            if !self.finalized {
                let status = unsafe { NCryptFreeObject(self.handle.0) };
                // NCryptFreeObject releases the handle, so NHandle::drop must not free it again.
                std::mem::forget(self.handle);
                hr(status, &format!("NCryptFreeObject {}", self.name))?;
                return Ok(Removal::HandleFreed);
            }
            // The Platform Crypto Provider rejects NCRYPT_SILENT_FLAG here with NTE_BAD_FLAGS
            // (0x80090009) on the measured TPM; flags 0 deletes the key.
            let status = unsafe { NCryptDeleteKey(self.handle.0, 0) };
            // NCryptDeleteKey frees the handle on success only.
            if status == 0 {
                std::mem::forget(self.handle);
            }
            hr(status, &format!("NCryptDeleteKey {}", self.name))?;
            Ok(Removal::Deleted)
        }
    }

    /// The keys that this run created. `delete_all` deletes them and fails when one delete fails;
    /// `Drop` deletes whatever is left, so a panic does not leave a persisted key behind.
    #[derive(Default)]
    struct Keys(Vec<NKey>);
    impl Keys {
        fn delete_all(&mut self) -> Result<()> {
            let mut failed = Vec::new();
            for key in self.0.drain(..).rev() {
                let name = key.name.clone();
                match key.delete() {
                    Ok(Removal::HandleFreed) => report(&format!(
                        "[ok] released the handle of {name}; the provider never stored it"
                    )),
                    Ok(Removal::Deleted) => report(&format!("[ok] deleted {name}")),
                    Err(error) => {
                        report(&format!("[!!] could not delete {name}: {error:#}"));
                        failed.push(name);
                    }
                }
            }
            ensure!(
                failed.is_empty(),
                "cleanup failed for {}; a stored key may remain in the provider",
                failed.join(", ")
            );
            Ok(())
        }
    }
    impl Drop for Keys {
        fn drop(&mut self) {
            let _ = self.delete_all();
        }
    }

    /// Writes a line to stderr without panicking when stderr is closed.
    fn report(line: &str) {
        use std::io::Write;
        let _ = writeln!(std::io::stderr(), "{line}");
    }

    fn get_prop(handle: usize, name: PCWSTR, what: &str) -> Result<Vec<u8>> {
        let mut size = 0;
        hr(
            unsafe { NCryptGetProperty(handle, name, ptr::null_mut(), 0, &mut size, 0) },
            what,
        )?;
        let mut out = vec![0u8; size as usize];
        hr(
            unsafe { NCryptGetProperty(handle, name, out.as_mut_ptr(), size, &mut size, 0) },
            what,
        )?;
        out.truncate(size as usize);
        Ok(out)
    }

    fn set_prop(handle: usize, name: PCWSTR, value: &[u8], what: &str) -> Result<()> {
        hr(
            unsafe { NCryptSetProperty(handle, name, value.as_ptr(), value.len() as u32, 0) },
            what,
        )
    }

    fn export(key: usize, blob: PCWSTR, what: &str) -> Result<Vec<u8>> {
        let mut size = 0;
        hr(
            unsafe { NCryptExportKey(key, 0, blob, ptr::null(), ptr::null_mut(), 0, &mut size, 0) },
            what,
        )?;
        let mut out = vec![0u8; size as usize];
        hr(
            unsafe {
                NCryptExportKey(
                    key,
                    0,
                    blob,
                    ptr::null(),
                    out.as_mut_ptr(),
                    size,
                    &mut size,
                    0,
                )
            },
            what,
        )?;
        out.truncate(size as usize);
        Ok(out)
    }

    fn random(len: usize) -> Result<Vec<u8>> {
        let mut out = vec![0u8; len];
        let status = unsafe {
            BCryptGenRandom(
                ptr::null_mut(),
                out.as_mut_ptr(),
                len as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        ensure!(status == 0, "BCryptGenRandom: 0x{:08x}", status as u32);
        Ok(out)
    }

    fn sha256(data: &[u8]) -> Vec<u8> {
        Sha256::digest(data).as_slice().to_vec()
    }

    fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
        let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, key);
        aws_lc_rs::hmac::sign(&key, data).as_ref().to_vec()
    }

    /// KDFa with SHA-256 (TPM 2.0 Part 1, 11.4.10.2).
    fn kdfa(key: &[u8], label: &str, context_u: &[u8], context_v: &[u8], bits: u32) -> Vec<u8> {
        let mut out = Vec::new();
        let mut counter = 1u32;
        while out.len() * 8 < bits as usize {
            let mut data = counter.to_be_bytes().to_vec();
            data.extend_from_slice(label.as_bytes());
            data.push(0);
            data.extend_from_slice(context_u);
            data.extend_from_slice(context_v);
            data.extend_from_slice(&bits.to_be_bytes());
            out.extend(hmac_sha256(key, &data));
            counter += 1;
        }
        out.truncate(bits as usize / 8);
        out
    }

    /// AES-128 in full-block CFB mode with a zero IV, as TPM2 credential protection uses.
    fn aes128_cfb(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        let mut alg = ptr::null_mut();
        let status =
            unsafe { BCryptOpenAlgorithmProvider(&mut alg, BCRYPT_AES_ALGORITHM, ptr::null(), 0) };
        ensure!(status == 0, "open AES: 0x{:08x}", status as u32);
        let result = (|| {
            let mode = wide("ChainingModeECB");
            let status = unsafe {
                BCryptSetProperty(
                    alg,
                    BCRYPT_CHAINING_MODE,
                    mode.as_ptr().cast(),
                    mode.len() as u32 * 2,
                    0,
                )
            };
            ensure!(status == 0, "set AES ECB: 0x{:08x}", status as u32);
            let mut handle = ptr::null_mut();
            let status = unsafe {
                BCryptGenerateSymmetricKey(
                    alg,
                    &mut handle,
                    ptr::null_mut(),
                    0,
                    key.as_ptr(),
                    key.len() as u32,
                    0,
                )
            };
            ensure!(status == 0, "AES key: 0x{:08x}", status as u32);
            let mut out = Vec::with_capacity(data.len());
            let mut feedback = [0u8; 16];
            let block = (|| {
                for chunk in data.chunks(16) {
                    let mut stream = [0u8; 16];
                    let mut written = 0;
                    let status = unsafe {
                        BCryptEncrypt(
                            handle,
                            feedback.as_ptr(),
                            16,
                            ptr::null(),
                            ptr::null_mut(),
                            0,
                            stream.as_mut_ptr(),
                            16,
                            &mut written,
                            0,
                        )
                    };
                    ensure!(status == 0, "AES block: 0x{:08x}", status as u32);
                    let cipher: Vec<u8> = chunk
                        .iter()
                        .zip(stream)
                        .map(|(byte, key)| byte ^ key)
                        .collect();
                    if cipher.len() == 16 {
                        feedback.copy_from_slice(&cipher);
                    }
                    out.extend(cipher);
                }
                Ok(())
            })();
            unsafe {
                BCryptDestroyKey(handle);
            }
            block.map(|()| out)
        })();
        unsafe {
            BCryptCloseAlgorithmProvider(alg, 0);
        }
        result
    }

    /// RSA-OAEP with SHA-256 under a `BCRYPT_RSAPUBLIC_BLOB` key.
    fn rsa_oaep(public_blob: &[u8], data: &[u8], label: &[u8]) -> Result<Vec<u8>> {
        let mut alg = ptr::null_mut();
        let status =
            unsafe { BCryptOpenAlgorithmProvider(&mut alg, BCRYPT_RSA_ALGORITHM, ptr::null(), 0) };
        ensure!(status == 0, "open RSA: 0x{:08x}", status as u32);
        let result = (|| {
            let mut key = ptr::null_mut();
            let status = unsafe {
                BCryptImportKeyPair(
                    alg,
                    ptr::null_mut(),
                    BCRYPT_RSAPUBLIC_BLOB,
                    &mut key,
                    public_blob.as_ptr(),
                    public_blob.len() as u32,
                    0,
                )
            };
            ensure!(status == 0, "import EK public key: 0x{:08x}", status as u32);
            let mut label = label.to_vec();
            let padding = BCRYPT_OAEP_PADDING_INFO {
                pszAlgId: BCRYPT_SHA256_ALGORITHM,
                pbLabel: label.as_mut_ptr(),
                cbLabel: label.len() as u32,
            };
            let mut out = vec![0u8; 512];
            let mut written = 0;
            let status = unsafe {
                BCryptEncrypt(
                    key,
                    data.as_ptr(),
                    data.len() as u32,
                    (&padding as *const BCRYPT_OAEP_PADDING_INFO).cast::<c_void>(),
                    ptr::null_mut(),
                    0,
                    out.as_mut_ptr(),
                    out.len() as u32,
                    &mut written,
                    BCRYPT_PAD_OAEP,
                )
            };
            unsafe {
                BCryptDestroyKey(key);
            }
            ensure!(status == 0, "RSA-OAEP: 0x{:08x}", status as u32);
            out.truncate(written as usize);
            Ok(out)
        })();
        unsafe {
            BCryptCloseAlgorithmProvider(alg, 0);
        }
        result
    }

    /// Modulus and exponent (big-endian) of a `BCRYPT_RSAKEY_BLOB` public blob.
    fn rsa_blob_parts(blob: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        ensure!(
            le32(blob, 0)? == BCRYPT_RSAPUBLIC_MAGIC as usize,
            "not an RSA public blob"
        );
        let (exponent_len, modulus_len) = (le32(blob, 8)?, le32(blob, 12)?);
        let mut r = Reader::new(blob.get(24..).context("short RSA blob")?);
        let exponent = r.take(exponent_len)?.to_vec();
        let modulus = r.take(modulus_len)?.to_vec();
        Ok((modulus, exponent))
    }

    /// An RSA public exponent as a number, read as it is stored.
    fn rsa_exponent(bytes: &[u8]) -> Result<u64> {
        let bytes = trim(bytes);
        ensure!(bytes.len() <= 8, "RSA exponent is too long");
        Ok(bytes
            .iter()
            .fold(0u64, |value, byte| (value << 8) | u64::from(*byte)))
    }

    fn trim(bytes: &[u8]) -> &[u8] {
        let start = bytes
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(bytes.len());
        &bytes[start..]
    }

    struct Reader<'a> {
        bytes: &'a [u8],
        at: usize,
    }
    impl<'a> Reader<'a> {
        fn new(bytes: &'a [u8]) -> Self {
            Self { bytes, at: 0 }
        }
        fn take(&mut self, len: usize) -> Result<&'a [u8]> {
            let end = self.at.checked_add(len).context("TPM length overflows")?;
            let out = self
                .bytes
                .get(self.at..end)
                .context("TPM structure ends early")?;
            self.at = end;
            Ok(out)
        }
        fn u8(&mut self) -> Result<u8> {
            Ok(self.take(1)?[0])
        }
        fn u16(&mut self) -> Result<u16> {
            Ok(u16::from_be_bytes(self.take(2)?.try_into()?))
        }
        fn u32(&mut self) -> Result<u32> {
            Ok(u32::from_be_bytes(self.take(4)?.try_into()?))
        }
        fn u64(&mut self) -> Result<u64> {
            Ok(u64::from_be_bytes(self.take(8)?.try_into()?))
        }
        fn tpm2b(&mut self) -> Result<&'a [u8]> {
            let len = self.u16()? as usize;
            self.take(len)
        }
        fn rest(&mut self) -> &'a [u8] {
            let out = &self.bytes[self.at..];
            self.at = self.bytes.len();
            out
        }
    }

    enum Unique {
        Rsa { modulus: Vec<u8>, exponent: u32 },
        Ecc { curve: u16, x: Vec<u8>, y: Vec<u8> },
    }

    struct Public {
        attributes: u32,
        unique: Unique,
        /// TPM name: nameAlg || H(TPMT_PUBLIC).
        name: Vec<u8>,
    }

    fn parse_public(area: &[u8]) -> Result<Public> {
        let mut r = Reader::new(area);
        let kind = r.u16()?;
        let name_alg = r.u16()?;
        ensure!(
            name_alg == TPM_ALG_SHA256,
            "name algorithm 0x{name_alg:04x} is not SHA-256"
        );
        let attributes = r.u32()?;
        r.tpm2b()?; // authPolicy
        if r.u16()? != TPM_ALG_NULL {
            r.u16()?; // keyBits
            r.u16()?; // mode
        }
        let unique = match kind {
            TPM_ALG_RSA => {
                if r.u16()? != TPM_ALG_NULL {
                    r.u16()?;
                }
                r.u16()?; // keyBits
                // A TPM writes 0 for the default exponent 65537.
                let exponent = match r.u32()? {
                    0 => 65537,
                    value => value,
                };
                Unique::Rsa {
                    exponent,
                    modulus: r.tpm2b()?.to_vec(),
                }
            }
            TPM_ALG_ECC => {
                let scheme = r.u16()?;
                if scheme != TPM_ALG_NULL {
                    r.u16()?;
                    if scheme == TPM_ALG_ECDAA {
                        r.u16()?;
                    }
                }
                let curve = r.u16()?;
                if r.u16()? != TPM_ALG_NULL {
                    r.u16()?;
                }
                let x = r.tpm2b()?.to_vec();
                let y = r.tpm2b()?.to_vec();
                Unique::Ecc { curve, x, y }
            }
            other => bail!("unsupported TPM key type 0x{other:04x}"),
        };
        ensure!(r.rest().is_empty(), "trailing bytes after TPMT_PUBLIC");
        let mut name = name_alg.to_be_bytes().to_vec();
        name.extend(sha256(area));
        Ok(Public {
            attributes,
            unique,
            name,
        })
    }

    struct Attest<'a> {
        kind: u16,
        extra_data: &'a [u8],
        first: &'a [u8],
        second: &'a [u8],
    }

    fn parse_attest(bytes: &[u8]) -> Result<Attest<'_>> {
        let mut r = Reader::new(bytes);
        ensure!(
            r.u32()? == TPM_GENERATED,
            "attest structure is not TPM_GENERATED"
        );
        let kind = r.u16()?;
        r.tpm2b()?; // qualifiedSigner
        let extra_data = r.tpm2b()?;
        r.u64()?; // clock
        r.u32()?; // resetCount
        r.u32()?; // restartCount
        r.u8()?; // safe
        r.u64()?; // firmwareVersion
        let first = r.tpm2b()?;
        let second = r.tpm2b()?;
        Ok(Attest {
            kind,
            extra_data,
            first,
            second,
        })
    }

    /// Verifies an RSASSA-PKCS1-v1_5 signature, raw or as TPMT_SIGNATURE, and returns the hash
    /// algorithm that it used. A raw signature is tried with SHA-256, then SHA-1.
    fn verify_rsa(public: &Public, message: &[u8], signature: &[u8]) -> Result<&'static str> {
        use aws_lc_rs::signature::{
            RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY as SHA1,
            RSA_PKCS1_2048_8192_SHA256 as SHA256, RsaParameters,
        };
        let Unique::Rsa { modulus, exponent } = &public.unique else {
            bail!("the AIK is not an RSA key");
        };
        let (signature, candidates): (&[u8], Vec<(&'static str, &RsaParameters)>) = if signature
            .len()
            == modulus.len()
        {
            (signature, vec![("SHA-256", &SHA256), ("SHA-1", &SHA1)])
        } else {
            let mut r = Reader::new(signature);
            let scheme = r.u16()?;
            let hash = r.u16()?;
            ensure!(
                scheme == TPM_ALG_RSASSA,
                "AIK signature scheme 0x{scheme:04x} hash 0x{hash:04x} ({} bytes) is not RSASSA",
                signature.len()
            );
            let candidate = match hash {
                TPM_ALG_SHA256 => ("SHA-256", &SHA256),
                TPM_ALG_SHA1 => ("SHA-1", &SHA1),
                other => bail!("AIK signature hash 0x{other:04x} is not supported"),
            };
            (r.tpm2b()?, vec![candidate])
        };
        let exponent = exponent.to_be_bytes();
        let key = aws_lc_rs::signature::RsaPublicKeyComponents {
            n: modulus.as_slice(),
            e: trim(&exponent),
        };
        for (name, parameters) in candidates {
            if key.verify(parameters, message, signature).is_ok() {
                return Ok(name);
            }
        }
        bail!("AIK signature does not verify")
    }

    struct Args {
        ek_cert: Option<String>,
        ek_ca: Option<String>,
        ek_root: Option<String>,
        verify_dump: Option<String>,
    }

    fn args() -> Result<Args> {
        let mut out = Args {
            ek_cert: None,
            ek_ca: None,
            ek_root: None,
            verify_dump: None,
        };
        let mut args = std::env::args().skip(1);
        while let Some(flag) = args.next() {
            let value = args
                .next()
                .with_context(|| format!("{flag} needs a path"))?;
            match flag.as_str() {
                "--ek-cert" => out.ek_cert = Some(value),
                "--ek-ca" => out.ek_ca = Some(value),
                "--ek-root" => out.ek_root = Some(value),
                "--verify-dump" => out.verify_dump = Some(value),
                _ => bail!(
                    "usage: windows_tpm_attestation [--ek-cert PATH] [--ek-ca PATH] [--ek-root PATH] | --verify-dump DIR"
                ),
            }
        }
        Ok(out)
    }

    /// The directory that `OPEN_PACT_ATTEST_DUMP` names, if set. This run creates it, so it must
    /// not exist yet: `create_dir` is atomic, so two runs cannot write into one directory.
    fn dump_dir() -> Result<Option<std::path::PathBuf>> {
        let Some(dir) = std::env::var_os("OPEN_PACT_ATTEST_DUMP") else {
            return Ok(None);
        };
        let dir = std::path::PathBuf::from(dir);
        match std::fs::create_dir(&dir) {
            Ok(()) => Ok(Some(dir)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => bail!(
                "dump directory {} already exists: name a new directory so that the files of two runs cannot mix",
                dir.display()
            ),
            Err(error) => {
                Err(error).with_context(|| format!("create dump directory {}", dir.display()))
            }
        }
    }

    fn step(number: &str, title: &str, started: Instant) {
        println!(
            "[ok] {number} {title} ({} ms)",
            started.elapsed().as_millis()
        );
    }

    pub fn run() -> Result<()> {
        let args = args()?;
        if let Some(dir) = &args.verify_dump {
            return verify_dump(dir);
        }
        let mut provider = 0;
        hr(
            unsafe { NCryptOpenStorageProvider(&mut provider, wide(PLATFORM).as_ptr(), 0) },
            "NCryptOpenStorageProvider",
        )?;
        let provider = NHandle(provider);
        // Declared after the provider, so it drops first, also during a panic.
        let mut keys = Keys::default();
        let result = attest(&provider, &args, &mut keys);
        let cleanup = keys.delete_all();
        if let Err(error) = &result {
            report(&format!("[!!] FAILED: {error:#}"));
        }
        match (result, cleanup) {
            (Err(error), Err(cleanup)) => Err(error.context(format!("{cleanup:#}"))),
            (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
            (Ok(()), Ok(())) => Ok(()),
        }
    }

    fn create_key(
        provider: &NHandle,
        algorithm: PCWSTR,
        role: &str,
        keys: &mut Keys,
    ) -> Result<usize> {
        let name = format!("open-pact-attest-proto-{role}-{}", uuid::Uuid::new_v4());
        let mut raw = 0;
        hr(
            unsafe {
                NCryptCreatePersistedKey(
                    provider.0,
                    &mut raw,
                    algorithm,
                    wide(&name).as_ptr(),
                    0,
                    FLAGS,
                )
            },
            &format!("NCryptCreatePersistedKey {role}"),
        )?;
        keys.0.push(NKey {
            name,
            handle: NHandle(raw),
            finalized: false,
        });
        Ok(raw)
    }

    fn finalize(key: usize, keys: &mut Keys, what: &str) -> Result<()> {
        hr(unsafe { NCryptFinalizeKey(key, NCRYPT_SILENT_FLAG) }, what)?;
        if let Some(entry) = keys.0.iter_mut().find(|entry| entry.handle.0 == key) {
            entry.finalized = true;
        }
        Ok(())
    }

    fn attest(provider: &NHandle, args: &Args, keys: &mut Keys) -> Result<()> {
        let dump = dump_dir()?;
        let platform = get_prop(
            provider.0,
            NCRYPT_PCP_PLATFORM_TYPE_PROPERTY,
            "PCP_PLATFORM_TYPE",
        )?;
        let platform = String::from_utf16_lossy(
            &platform
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_le_bytes(*pair))
                .take_while(|unit| *unit != 0)
                .collect::<Vec<_>>(),
        );
        println!("platform: {platform}");

        // Verifier: EK public key, EK certificate, vendor chain.
        let started = Instant::now();
        let ek_blob = get_prop(provider.0, NCRYPT_PCP_EKPUB_PROPERTY, "PCP_EKPUB")?;
        let (ek_modulus, ek_exponent) = rsa_blob_parts(&ek_blob)?;
        // PCP_EKCERT does not return a bare DER certificate on the measured build, so the EK
        // certificate comes from a file.
        let path = args.ek_cert.as_deref().context(
            "pass --ek-cert: export it with (Get-TpmEndorsementKeyInfo).AdditionalCertificates[0] or ManufacturerCertificates[0]",
        )?;
        let ek_cert = std::fs::read(path).with_context(|| format!("read {path}"))?;
        let (_, cert) = x509_parser::parse_x509_certificate(&ek_cert)
            .map_err(|error| anyhow::anyhow!("parse EK certificate: {error}"))?;
        let Ok(x509_parser::public_key::PublicKey::RSA(cert_key)) = cert.public_key().parsed()
        else {
            bail!("the EK certificate does not hold an RSA key");
        };
        ensure!(
            trim(cert_key.modulus) == trim(&ek_modulus)
                && rsa_exponent(cert_key.exponent)? == rsa_exponent(&ek_exponent)?,
            "EK certificate does not match PCP_EKPUB"
        );
        println!("     EK certificate issuer: {}", cert.issuer());
        match (&args.ek_ca, &args.ek_root) {
            (Some(ca), Some(root)) => {
                let ca = std::fs::read(ca)?;
                let root = std::fs::read(root)?;
                let (_, ca_cert) = x509_parser::parse_x509_certificate(&ca)
                    .map_err(|error| anyhow::anyhow!("parse EK CA: {error}"))?;
                let (_, root_cert) = x509_parser::parse_x509_certificate(&root)
                    .map_err(|error| anyhow::anyhow!("parse EK root: {error}"))?;
                cert.verify_signature(Some(ca_cert.public_key()))
                    .map_err(|error| anyhow::anyhow!("EK certificate signature: {error}"))?;
                ca_cert
                    .verify_signature(Some(root_cert.public_key()))
                    .map_err(|error| anyhow::anyhow!("EK CA signature: {error}"))?;
                root_cert
                    .verify_signature(None)
                    .map_err(|error| anyhow::anyhow!("EK root self-signature: {error}"))?;
                println!(
                    "     EK chain signatures are valid up to the supplied root {} (no root trust or revocation check)",
                    root_cert.subject()
                );
                println!(
                    "     supplied root SHA-256 {}; compare it with a pinned value",
                    hex::encode(sha256(&root))
                );
            }
            _ => println!("     EK chain not checked: pass --ek-ca and --ek-root"),
        }
        step("1", "EK public key matches the EK certificate", started);

        // TPM: create the AIK with a nonce for its creation certification.
        let started = Instant::now();
        let aik = create_key(provider, BCRYPT_RSA_ALGORITHM, "aik", keys)?;
        set_prop(
            aik,
            NCRYPT_PCP_KEY_USAGE_POLICY_PROPERTY,
            &NCRYPT_PCP_IDENTITY_KEY.to_le_bytes(),
            "set PCP_KEY_USAGE_POLICY identity",
        )?;
        // The creation nonce is optional: MakeCredential and the claim nonce give freshness.
        let mut binding_nonce = sha256(&random(32)?)[..20].to_vec();
        if let Err(error) = set_prop(
            aik,
            NCRYPT_PCP_TPM12_IDBINDING_PROPERTY,
            &binding_nonce,
            "set PCP_TPM12_IDBINDING nonce",
        ) {
            println!("     {error:#}; continuing without a creation nonce");
            binding_nonce.clear();
        }
        finalize(aik, keys, "NCryptFinalizeKey AIK")?;
        let binding = get_prop(
            aik,
            NCRYPT_PCP_TPM12_IDBINDING_PROPERTY,
            "get PCP_TPM12_IDBINDING",
        )?;
        step("2", "AIK created in the Platform Crypto Provider", started);

        // Verifier: AIK public area, attributes, and its creation certification.
        let started = Instant::now();
        let mut r = Reader::new(&binding);
        let aik_area = r.tpm2b()?;
        let creation_data = r.tpm2b()?;
        let creation_attest = r.tpm2b()?;
        let creation_signature = r.rest();
        let aik_public = parse_public(aik_area)?;
        let required = FIXED_TPM | FIXED_PARENT | SENSITIVE_DATA_ORIGIN | RESTRICTED | SIGN;
        ensure!(
            aik_public.attributes & required == required && aik_public.attributes & DECRYPT == 0,
            "AIK attributes 0x{:08x} are not a restricted signing key",
            aik_public.attributes
        );
        let (exported, exported_exponent) =
            rsa_blob_parts(&export(aik, BCRYPT_RSAPUBLIC_BLOB, "export AIK")?)?;
        let Unique::Rsa { modulus, exponent } = &aik_public.unique else {
            bail!("AIK is not RSA");
        };
        ensure!(
            trim(modulus) == trim(&exported)
                && rsa_exponent(&exponent.to_be_bytes())? == rsa_exponent(&exported_exponent)?,
            "AIK public area does not match its export"
        );
        let hash = verify_rsa(&aik_public, creation_attest, creation_signature)?;
        println!("     AIK creation signature: RSASSA {hash}");
        let creation = parse_attest(creation_attest)?;
        ensure!(
            creation.kind == TPM_ST_ATTEST_CREATION,
            "AIK binding is not a creation attest"
        );
        ensure!(
            creation.extra_data == binding_nonce,
            "AIK binding nonce differs"
        );
        ensure!(
            creation.first == aik_public.name,
            "AIK creation attest names another key"
        );
        ensure!(
            creation.second == sha256(creation_data),
            "AIK creation hash differs"
        );
        step(
            "3",
            "AIK binding verifies (restricted signing key, nonce, creation hash)",
            started,
        );

        // Verifier: TPM2 MakeCredential for the AIK name under the EK.
        let started = Instant::now();
        let secret = random(32)?;
        let seed = random(32)?;
        let encrypted_seed = rsa_oaep(&ek_blob, &seed, b"IDENTITY\0")?;
        let symmetric = kdfa(&seed, "STORAGE", &aik_public.name, &[], 128);
        let integrity = kdfa(&seed, "INTEGRITY", &[], &[], 256);
        let mut plain = (secret.len() as u16).to_be_bytes().to_vec();
        plain.extend_from_slice(&secret);
        let encrypted_identity = aes128_cfb(&symmetric, &plain)?;
        let mut hmac_input = encrypted_identity.clone();
        hmac_input.extend_from_slice(&aik_public.name);
        let outer_hmac = hmac_sha256(&integrity, &hmac_input);
        let mut id_object = (outer_hmac.len() as u16).to_be_bytes().to_vec();
        id_object.extend_from_slice(&outer_hmac);
        id_object.extend_from_slice(&encrypted_identity);
        let mut activation = (id_object.len() as u16).to_be_bytes().to_vec();
        activation.extend_from_slice(&id_object);
        activation.extend_from_slice(&(encrypted_seed.len() as u16).to_be_bytes());
        activation.extend_from_slice(&encrypted_seed);
        step("4", "MakeCredential for the AIK name under the EK", started);

        // TPM: ActivateCredential through the provider.
        let started = Instant::now();
        set_prop(
            aik,
            NCRYPT_PCP_TPM12_IDACTIVATION_PROPERTY,
            &activation,
            "set PCP_TPM12_IDACTIVATION",
        )?;
        let released = get_prop(
            aik,
            NCRYPT_PCP_TPM12_IDACTIVATION_PROPERTY,
            "get PCP_TPM12_IDACTIVATION",
        )?;
        ensure!(released == secret, "the TPM released another secret");
        step(
            "5",
            "ActivateCredential released the secret: AIK and EK share this TPM",
            started,
        );

        // TPM: a device key with the parameters of windows_key.rs.
        let started = Instant::now();
        let device = create_key(provider, BCRYPT_ECDSA_P256_ALGORITHM, "device", keys)?;
        set_prop(
            device,
            NCRYPT_EXPORT_POLICY_PROPERTY,
            &0u32.to_le_bytes(),
            "set export policy",
        )?;
        set_prop(
            device,
            NCRYPT_KEY_USAGE_PROPERTY,
            &NCRYPT_ALLOW_SIGNING_FLAG.to_le_bytes(),
            "set signing usage",
        )?;
        finalize(device, keys, "NCryptFinalizeKey device")?;
        let device_blob = export(device, BCRYPT_ECCPUBLIC_BLOB, "export device key")?;
        ensure!(device_blob.len() == 72, "device key is not P-256");
        step(
            "6",
            "non-exportable ECDSA P-256 device key created",
            started,
        );

        // TPM: certify the device key with the AIK.
        let started = Instant::now();
        let mut claim_nonce = random(32)?;
        let mut buffer = BCryptBuffer {
            cbBuffer: claim_nonce.len() as u32,
            BufferType: NCRYPTBUFFER_CLAIM_KEYATTESTATION_NONCE,
            pvBuffer: claim_nonce.as_mut_ptr().cast(),
        };
        let parameters = BCryptBufferDesc {
            ulVersion: BCRYPTBUFFER_VERSION,
            cBuffers: 1,
            pBuffers: &mut buffer,
        };
        let mut size = 0;
        hr(
            unsafe {
                NCryptCreateClaim(
                    device,
                    aik,
                    NCRYPT_CLAIM_AUTHORITY_AND_SUBJECT,
                    &parameters,
                    ptr::null_mut(),
                    0,
                    &mut size,
                    0,
                )
            },
            "NCryptCreateClaim size",
        )?;
        let mut claim = vec![0u8; size as usize];
        hr(
            unsafe {
                NCryptCreateClaim(
                    device,
                    aik,
                    NCRYPT_CLAIM_AUTHORITY_AND_SUBJECT,
                    &parameters,
                    claim.as_mut_ptr(),
                    size,
                    &mut size,
                    0,
                )
            },
            "NCryptCreateClaim",
        )?;
        claim.truncate(size as usize);
        step(
            "7",
            &format!("NCryptCreateClaim returned {} bytes", claim.len()),
            started,
        );
        if let Some(dir) = &dump {
            std::fs::write(dir.join("claim.bin"), &claim)?;
            std::fs::write(dir.join("claim-nonce.bin"), &claim_nonce)?;
            std::fs::write(dir.join("aik-public.bin"), aik_area)?;
            std::fs::write(dir.join("device-public.bin"), &device_blob)?;
            println!("     wrote the claim and its inputs to {}", dir.display());
        }

        // Verifier: the claim, with the AIK public key only.
        let started = Instant::now();
        let result = verify_claim(&claim, &claim_nonce, aik_area, &device_blob)?;
        let claim_by_aik = matches!(result.signer, Signer::Aik(_));
        if claim_by_aik {
            step(
                "8",
                &format!(
                    "claim verifies with {}: TPM-generated certify of the device key (nonce, name, P-256 point, attributes)",
                    result.signer
                ),
                started,
            );
        } else {
            println!(
                "[--] 8 claim names the device key (nonce, name, P-256 point, attributes), but its signature matches {}; this proves nothing about TPM origin",
                result.signer
            );
        }

        // Windows' own verifier, as a cross-check.
        let mut output = BCryptBufferDesc {
            ulVersion: BCRYPTBUFFER_VERSION,
            cBuffers: 0,
            pBuffers: ptr::null_mut(),
        };
        let status = unsafe {
            NCryptVerifyClaim(
                device,
                aik,
                NCRYPT_CLAIM_AUTHORITY_AND_SUBJECT,
                &parameters,
                claim.as_ptr(),
                claim.len() as u32,
                &mut output,
                0,
            )
        };
        println!(
            "     NCryptVerifyClaim with the AIK handle: HRESULT 0x{:08x}",
            status as u32
        );

        // TPM: TPM2_Certify of the device key by the activated AIK, as PCPTool does.
        let started = Instant::now();
        let certify_nonce = random(32)?;
        let certified = match tpm2_certify(provider.0, device, aik, &certify_nonce) {
            Ok((attest, signature)) => {
                if let Some(dir) = &dump {
                    std::fs::write(dir.join("certify-attest.bin"), &attest)?;
                    std::fs::write(dir.join("certify-signature.bin"), &signature)?;
                    std::fs::write(dir.join("certify-nonce.bin"), &certify_nonce)?;
                }
                step(
                    "9",
                    "TPM2_Certify by the AIK through the provider's TBS context",
                    started,
                );
                // Verifier: the certify, with the AIK public key that MakeCredential bound to the EK.
                let started = Instant::now();
                let device_public = check_device(&result.device_area, &device_blob)?;
                let hash = verify_certify(
                    aik_area,
                    &attest,
                    &signature,
                    &certify_nonce,
                    &device_public,
                )?;
                step(
                    "10",
                    &format!("TPM2_Certify verifies with the AIK (RSASSA {hash})"),
                    started,
                );
                true
            }
            Err(error) => {
                println!(
                    "[--] 9 TPM2_Certify by the AIK through the provider's TBS context: {error:#}"
                );
                false
            }
        };

        println!("RESULT: EK -> AIK proven by ActivateCredential.");
        if claim_by_aik || certified {
            println!("RESULT: AIK -> device key proven: EK -> AIK -> device key.");
            Ok(())
        } else {
            bail!(
                "AIK -> device key not proven: the claim signature matches no key the verifier trusts, and TPM2_Certify through the provider failed"
            )
        }
    }

    #[link(name = "tbs")]
    unsafe extern "system" {
        fn Tbsip_Submit_Command(
            context: *const c_void,
            locality: u32,
            priority: u32,
            command: *const u8,
            command_len: u32,
            result: *mut u8,
            result_len: *mut u32,
        ) -> u32;
    }

    /// TPM2_Certify of `object` by `signer`, sent through the provider's own TBS context, as
    /// PCPTool does. Both keys use password sessions with their PCP usage auth.
    fn tpm2_certify(
        provider: usize,
        object: usize,
        signer: usize,
        nonce: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        // The provider handle answered NTE_NOT_SUPPORTED (0x80090029) on the measured build; the
        // key handle is the other place to ask.
        let context = get_prop(
            provider,
            NCRYPT_PCP_PROVIDERHANDLE_PROPERTY,
            "provider PCP_PROVIDERMHANDLE",
        )
        .or_else(|first| {
            println!("     {first:#}; asking the AIK handle");
            get_prop(
                signer,
                NCRYPT_PCP_PROVIDERHANDLE_PROPERTY,
                "AIK PCP_PROVIDERMHANDLE",
            )
        })?;
        ensure!(
            context.len() == size_of::<usize>(),
            "TBS context has {} bytes",
            context.len()
        );
        let context = usize::from_le_bytes(context.as_slice().try_into()?) as *const c_void;
        let handle = |key: usize, what: &str| -> Result<u32> {
            let raw = get_prop(key, NCRYPT_PCP_PLATFORMHANDLE_PROPERTY, what)?;
            Ok(u32::from_le_bytes(
                raw.get(..4).context("short TPM handle")?.try_into()?,
            ))
        };
        let auth = |key: usize| {
            get_prop(key, NCRYPT_PCP_USAGEAUTH_PROPERTY, "PCP_USAGEAUTH").unwrap_or_default()
        };
        let (object_handle, signer_handle) = (
            handle(object, "device PCP_PLATFORMHANDLE")?,
            handle(signer, "AIK PCP_PLATFORMHANDLE")?,
        );
        let session = |auth: &[u8]| {
            let mut out = 0x4000_0009u32.to_be_bytes().to_vec(); // TPM_RS_PW
            out.extend_from_slice(&0u16.to_be_bytes()); // nonceCaller
            out.push(0); // sessionAttributes
            out.extend_from_slice(&(auth.len() as u16).to_be_bytes());
            out.extend_from_slice(auth);
            out
        };
        let mut sessions = session(&auth(object));
        sessions.extend(session(&auth(signer)));
        let mut body = object_handle.to_be_bytes().to_vec();
        body.extend_from_slice(&signer_handle.to_be_bytes());
        body.extend_from_slice(&(sessions.len() as u32).to_be_bytes());
        body.extend(sessions);
        body.extend_from_slice(&(nonce.len() as u16).to_be_bytes());
        body.extend_from_slice(nonce);
        body.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // inScheme: the AIK's own scheme
        let mut command = 0x8002u16.to_be_bytes().to_vec(); // TPM_ST_SESSIONS
        command.extend_from_slice(&((10 + body.len()) as u32).to_be_bytes());
        command.extend_from_slice(&0x0000_0148u32.to_be_bytes()); // TPM_CC_Certify
        command.extend(body);
        let mut response = vec![0u8; 4096];
        let mut len = response.len() as u32;
        let status = unsafe {
            Tbsip_Submit_Command(
                context,
                0,
                200,
                command.as_ptr(),
                command.len() as u32,
                response.as_mut_ptr(),
                &mut len,
            )
        };
        ensure!(status == 0, "Tbsip_Submit_Command: 0x{status:08x}");
        let mut r = Reader::new(&response[..len as usize]);
        r.u16()?;
        r.u32()?;
        let code = r.u32()?;
        ensure!(code == 0, "TPM2_Certify response code 0x{code:08x}");
        r.u32()?; // parameterSize
        let attest = r.tpm2b()?.to_vec();
        let signature_start = r.at;
        let scheme = r.u16()?;
        ensure!(
            scheme == TPM_ALG_RSASSA,
            "TPM2_Certify signature scheme 0x{scheme:04x}"
        );
        r.u16()?;
        r.tpm2b()?;
        let signature = response[signature_start..r.at].to_vec();
        Ok((attest, signature))
    }

    fn le32(bytes: &[u8], at: usize) -> Result<usize> {
        let end = at.checked_add(4).context("offset overflows")?;
        Ok(u32::from_le_bytes(
            bytes
                .get(at..end)
                .context("structure ends early")?
                .try_into()?,
        ) as usize)
    }

    /// The verifier side: checks a `NCRYPT_CLAIM_AUTHORITY_AND_SUBJECT` claim against the AIK
    /// public area (TPMT_PUBLIC, from the AIK binding that MakeCredential bound to the EK), the
    /// nonce that the verifier chose, and the device public key (`BCRYPT_ECCPUBLIC_BLOB`) that the
    /// client reports. It needs no TPM.
    ///
    /// On the measured Windows build the claim is a "KAST" container: magic, version, platform,
    /// header size, then the sizes of three parts. Part 1 is the creation binding of a restricted
    /// signing key (TPM2B_PUBLIC, TPM2B_CREATION_DATA, TPM2B_ATTEST, TPMT_SIGNATURE). Part 2 is a
    /// "KADS" key attestation (header, TPMS_ATTEST of TPM2_Certify of the device key, signature,
    /// PCP key blob). Part 3 is the PCP key blob ("PCPM") of the part 1 key. In the measured runs the
    /// part 2 signature matched the part 1 key, not the AIK. A bare "KADS" blob is also accepted.
    struct ClaimResult {
        /// TPMT_PUBLIC of the certified device key.
        device_area: Vec<u8>,
        signer: Signer,
    }

    /// Which key the claim signature matches.
    enum Signer {
        /// The activated AIK: the certify structure is TPM-generated, by the TPM that holds the EK.
        Aik(&'static str),
        /// Only the key carried in part 1 of the claim. The verifier has no reason to trust that
        /// key, so this says nothing about TPM origin.
        ClaimKey { name: Vec<u8>, restricted: bool },
    }
    impl std::fmt::Display for Signer {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::Aik(hash) => write!(f, "the activated AIK (RSASSA {hash})"),
                Self::ClaimKey { name, restricted } => write!(
                    f,
                    "only the ECC P-256 key in the claim (restricted={restricted}, name {}..., ECDSA SHA-1), not the AIK",
                    hex::encode(&name[..8])
                ),
            }
        }
    }

    /// ECDSA P-256 verification of an r||s signature over a SHA-1 digest, through BCrypt.
    fn verify_ecdsa_sha1(x: &[u8], y: &[u8], message: &[u8], signature: &[u8]) -> Result<bool> {
        let digest =
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY, message);
        let mut blob = BCRYPT_ECDSA_PUBLIC_P256_MAGIC.to_le_bytes().to_vec();
        blob.extend_from_slice(&32u32.to_le_bytes());
        blob.extend_from_slice(x);
        blob.extend_from_slice(y);
        let mut alg = ptr::null_mut();
        let status = unsafe {
            BCryptOpenAlgorithmProvider(&mut alg, BCRYPT_ECDSA_P256_ALGORITHM, ptr::null(), 0)
        };
        ensure!(status == 0, "open ECDSA: 0x{:08x}", status as u32);
        let mut key = ptr::null_mut();
        let status = unsafe {
            BCryptImportKeyPair(
                alg,
                ptr::null_mut(),
                BCRYPT_ECCPUBLIC_BLOB,
                &mut key,
                blob.as_ptr(),
                blob.len() as u32,
                0,
            )
        };
        let result = if status == 0 {
            let verified = unsafe {
                BCryptVerifySignature(
                    key,
                    ptr::null(),
                    digest.as_ref().as_ptr(),
                    digest.as_ref().len() as u32,
                    signature.as_ptr(),
                    signature.len() as u32,
                    0,
                )
            } == 0;
            unsafe {
                BCryptDestroyKey(key);
            }
            Ok(verified)
        } else {
            Err(anyhow::anyhow!("import ECDSA key: 0x{:08x}", status as u32))
        };
        unsafe {
            BCryptCloseAlgorithmProvider(alg, 0);
        }
        result
    }

    /// Checks a TPMT_PUBLIC of the device key against the P-256 point the client reports.
    fn check_device(area: &[u8], device_blob: &[u8]) -> Result<Public> {
        ensure!(
            device_blob.len() == 72,
            "device key is not a P-256 public blob"
        );
        let device_public = parse_public(area)?;
        let Unique::Ecc { curve, x, y } = &device_public.unique else {
            bail!("certified key is not ECC");
        };
        ensure!(*curve == TPM_ECC_NIST_P256, "certified key is not P-256");
        ensure!(
            x.as_slice() == &device_blob[8..40] && y.as_slice() == &device_blob[40..72],
            "certified key differs from the device public key"
        );
        let required = FIXED_TPM | FIXED_PARENT | SENSITIVE_DATA_ORIGIN | SIGN;
        ensure!(
            device_public.attributes & required == required
                && device_public.attributes & DECRYPT == 0,
            "device key attributes 0x{:08x}",
            device_public.attributes
        );
        Ok(device_public)
    }

    /// Checks a TPM2_Certify of the device key by the AIK: TPM-generated, nonce, and key name.
    fn verify_certify(
        aik_area: &[u8],
        attest: &[u8],
        signature: &[u8],
        nonce: &[u8],
        device: &Public,
    ) -> Result<&'static str> {
        let hash = verify_rsa(&parse_public(aik_area)?, attest, signature)?;
        let certify = parse_attest(attest)?;
        ensure!(
            certify.kind == TPM_ST_ATTEST_CERTIFY,
            "not a certify attest"
        );
        ensure!(certify.extra_data == nonce, "certify nonce differs");
        ensure!(certify.first == device.name, "certify names another key");
        Ok(hash)
    }

    fn verify_claim(
        claim: &[u8],
        nonce: &[u8],
        aik_area: &[u8],
        device_blob: &[u8],
    ) -> Result<ClaimResult> {
        let aik_public = parse_public(aik_area)?;
        ensure!(
            device_blob.len() == 72,
            "device key is not a P-256 public blob"
        );
        let (kads, creation_public) = match le32(claim, 0)? as u32 {
            KEY_ATTESTATION_MAGIC => (claim, None),
            KEY_ATTESTATION_CONTAINER_MAGIC => {
                ensure!(
                    le32(claim, 8)? == 2,
                    "claim platform {} is not TPM 2.0",
                    le32(claim, 8)?
                );
                let header = le32(claim, 12)?;
                let (first, second, third) = (le32(claim, 16)?, le32(claim, 20)?, le32(claim, 24)?);
                let total = header
                    .checked_add(first)
                    .and_then(|total| total.checked_add(second))
                    .and_then(|total| total.checked_add(third));
                ensure!(total == Some(claim.len()), "claim sizes do not add up");
                let mut r = Reader::new(claim.get(header..).context("short claim")?);
                let creation = r.take(first)?;
                let kads = r.take(second)?;
                (kads, Some(Reader::new(creation).tpm2b()?))
            }
            other => bail!("claim magic 0x{other:08x} is neither KAST nor KADS"),
        };
        ensure!(
            le32(kads, 0)? as u32 == KEY_ATTESTATION_MAGIC,
            "key attestation magic is not KADS"
        );
        ensure!(
            le32(kads, 4)? == 2,
            "key attestation platform is not TPM 2.0"
        );
        let header = le32(kads, 8)?;
        let (attest_len, signature_len, blob_len) =
            (le32(kads, 12)?, le32(kads, 16)?, le32(kads, 20)?);
        let mut r = Reader::new(kads.get(header..).context("short key attestation")?);
        let key_attest = r.take(attest_len)?;
        let signature = r.take(signature_len)?;
        let key_blob = r.take(blob_len)?;
        // PCP key blob: header size at 4, public size at 16, then TPM2B_PUBLIC.
        let (blob_header, public_len) = (le32(key_blob, 4)?, le32(key_blob, 16)?);
        let mut r = Reader::new(key_blob.get(blob_header..).context("short key blob")?);
        let mut r = Reader::new(r.take(public_len)?);
        let area = r.tpm2b()?;
        let device_public = check_device(area, device_blob)?;
        let certify = parse_attest(key_attest)?;
        ensure!(
            certify.kind == TPM_ST_ATTEST_CERTIFY,
            "claim is not a certify attest"
        );
        ensure!(certify.extra_data == nonce, "claim nonce differs");
        ensure!(
            certify.first == device_public.name,
            "claim certifies another key"
        );
        let signer = if let Ok(hash) = verify_rsa(&aik_public, key_attest, signature) {
            Signer::Aik(hash)
        } else if let Some(other) = creation_public {
            // Part 1 holds another key: does the signature match it?
            let other = parse_public(other)?;
            let Unique::Ecc { x, y, .. } = &other.unique else {
                bail!("claim signature matches no known key");
            };
            ensure!(
                verify_ecdsa_sha1(x, y, key_attest, signature)?,
                "claim signature matches no known key"
            );
            Signer::ClaimKey {
                name: other.name.clone(),
                restricted: other.attributes & RESTRICTED != 0,
            }
        } else {
            bail!("claim signature does not verify with the AIK");
        };
        Ok(ClaimResult {
            device_area: area.to_vec(),
            signer,
        })
    }

    /// Verifies a claim that a run with `OPEN_PACT_ATTEST_DUMP` wrote, without a TPM.
    fn verify_dump(dir: &str) -> Result<()> {
        let dir = std::path::Path::new(dir);
        let read =
            |name: &str| std::fs::read(dir.join(name)).with_context(|| format!("read {name}"));
        let aik_area = read("aik-public.bin")?;
        let device_blob = read("device-public.bin")?;
        let claim = verify_claim(
            &read("claim.bin")?,
            &read("claim-nonce.bin")?,
            &aik_area,
            &device_blob,
        )?;
        match &claim.signer {
            Signer::Aik(hash) => println!(
                "[ok] stored claim is signed by the supplied AIK (RSASSA {hash}); check the AIK activation separately"
            ),
            Signer::ClaimKey { .. } => println!(
                "[--] stored claim names the device key (nonce, name, P-256 point, attributes), but its signature matches {}",
                claim.signer
            ),
        }
        // The three certify files are one group: all of them, or none.
        let certify = [
            "certify-attest.bin",
            "certify-signature.bin",
            "certify-nonce.bin",
        ];
        let mut present = 0;
        for name in certify {
            if dir
                .join(name)
                .try_exists()
                .with_context(|| format!("check {name}"))?
            {
                present += 1;
            }
        }
        let certified = match present {
            0 => {
                println!("[--] no stored TPM2_Certify");
                false
            }
            3 => {
                let device = check_device(&claim.device_area, &device_blob)?;
                let hash = verify_certify(
                    &aik_area,
                    &read(certify[0])?,
                    &read(certify[1])?,
                    &read(certify[2])?,
                    &device,
                )?;
                println!("[ok] stored TPM2_Certify verifies with the AIK (RSASSA {hash})");
                true
            }
            _ => bail!(
                "partial TPM2_Certify group: {present} of {}",
                certify.join(", ")
            ),
        };
        // The AIK activation is not in the dump, so a signature by the AIK alone never passes.
        ensure!(
            certified,
            "AIK -> device key not proven by the stored files: no stored TPM2_Certify verifies with the AIK"
        );
        Ok(())
    }
}
