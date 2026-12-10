use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;

/// An AES-256-GCM key: the key-encryption key (KEK), or a claim period key sealed under it. Each
/// value gets a random 96-bit nonce and its name as associated data, so a sealed value cannot be
/// moved to another name.
pub struct SealingKey(Aes256Gcm);

const PREFIX: &str = "kek1:";
const NONCE_LEN: usize = 12;
/// Public on purpose: `DEV_INSECURE_KEK=1` is for compose and tests, never for real data.
const DEV_INSECURE: &[u8; 32] = b"open-pact INSECURE dev KEK v1 ..";

impl SealingKey {
    pub fn new(key: &[u8; 32]) -> SealingKey {
        SealingKey(Aes256Gcm::new(key.into()))
    }

    /// `GATEWAY_KEK` (32 bytes, base64), or the public development key when only
    /// `DEV_INSECURE_KEK=1` is set.
    pub fn kek_from_env() -> anyhow::Result<SealingKey> {
        if let Ok(b64) = std::env::var("GATEWAY_KEK") {
            return SealingKey::parse(&b64).context("GATEWAY_KEK");
        }
        if matches!(
            std::env::var("DEV_INSECURE_KEK").as_deref(),
            Ok("1" | "true")
        ) {
            eprintln!(
                "DEV_INSECURE_KEK=1: gateway secrets and claims are encrypted with a PUBLIC key. Development only."
            );
            return Ok(SealingKey::new(DEV_INSECURE));
        }
        bail!(
            "GATEWAY_KEK is not set. It encrypts the gateway keys and claims at rest. \
             Create one with `openssl rand -base64 32` and keep a copy outside the database; \
             without it the stored keys and claims cannot be read."
        )
    }

    pub fn parse(b64: &str) -> anyhow::Result<SealingKey> {
        let bytes = STANDARD.decode(b64.trim()).context("must be base64")?;
        let key: [u8; 32] = bytes
            .try_into()
            .map_err(|b: Vec<u8>| anyhow::anyhow!("must be 32 bytes, got {}", b.len()))?;
        Ok(SealingKey::new(&key))
    }

    pub fn is_sealed(value: &str) -> bool {
        value.starts_with(PREFIX)
    }

    pub fn seal(&self, name: &str, plaintext: &[u8]) -> String {
        let nonce: [u8; NONCE_LEN] = rand::random();
        let nonce = Nonce::from(nonce);
        let mut out = nonce.to_vec();
        #[allow(
            clippy::expect_used,
            reason = "AES-GCM fails to encrypt only a message over 64 GiB"
        )]
        let encrypted = self
            .0
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: name.as_bytes(),
                },
            )
            .expect("AES-GCM encrypts any message under 64 GiB");
        out.extend(encrypted);
        format!("{PREFIX}{}", STANDARD.encode(out))
    }

    pub fn open(&self, name: &str, sealed: &str) -> anyhow::Result<Vec<u8>> {
        let Some(b64) = sealed.strip_prefix(PREFIX) else {
            bail!("{name} is not sealed");
        };
        let bytes = STANDARD.decode(b64).with_context(|| name.to_string())?;
        let Some((nonce, ciphertext)) = bytes.split_first_chunk::<NONCE_LEN>() else {
            bail!("{name} is too short");
        };
        let nonce = Nonce::from(*nonce);
        self.0
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: name.as_bytes(),
                },
            )
            .map_err(|_| anyhow::anyhow!("cannot decrypt {name}: wrong key or tampered value"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kek() -> SealingKey {
        SealingKey::new(&[7; 32])
    }

    #[test]
    fn opens_a_value_sealed_by_aes_gcm_0_10() {
        let sealed = "kek1:yjJsUtwYf+FR4tlO+IhGzQyzzsRlaFpsRpgFUuUl01XhIjDendz6suQ3/xNtkM+IwLg=";
        assert_eq!(
            kek().open("ca_key", sealed).unwrap(),
            b"fictional sealed value"
        );
    }

    #[test]
    fn opens_what_it_sealed_under_the_same_name_only() {
        let sealed = kek().seal("ca_key", b"-----BEGIN PRIVATE KEY-----");
        assert!(SealingKey::is_sealed(&sealed));
        assert!(!sealed.contains("BEGIN"));
        assert_eq!(
            kek().open("ca_key", &sealed).unwrap(),
            b"-----BEGIN PRIVATE KEY-----"
        );
        assert!(kek().open("log_signing_key", &sealed).is_err());
        assert!(SealingKey::new(&[8; 32]).open("ca_key", &sealed).is_err());
        assert_ne!(sealed, kek().seal("ca_key", b"-----BEGIN PRIVATE KEY-----"));
    }

    #[test]
    fn rejects_a_tampered_value() {
        let sealed = kek().seal("n", b"secret");
        let mut bytes = STANDARD.decode(&sealed[PREFIX.len()..]).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        let tampered = format!("{PREFIX}{}", STANDARD.encode(bytes));
        assert!(kek().open("n", &tampered).is_err());
        assert!(kek().open("n", "-----BEGIN").is_err());
    }

    #[test]
    fn parses_32_base64_bytes_with_the_newline_openssl_prints() {
        let b64 = format!("{}\n", STANDARD.encode([1u8; 32]));
        assert!(SealingKey::parse(&b64).is_ok());
        assert!(SealingKey::parse(&STANDARD.encode([1u8; 16])).is_err());
        assert!(SealingKey::parse("not base64!").is_err());
    }
}
