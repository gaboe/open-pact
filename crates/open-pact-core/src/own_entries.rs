use serde::{Deserialize, Serialize};

use crate::{Entry, Error, LogHash, ManifestHash, Pseudonym, PublicKey, Signature};

#[derive(Debug, Clone, Copy)]
pub enum DeviceAuthPurpose {
    LogMine,
    DeviceStatus,
    ManifestHistory,
}

pub fn device_auth_statement(
    purpose: DeviceAuthPurpose,
    pseudonym: &Pseudonym,
    nonce: &str,
) -> Vec<u8> {
    let purpose = match purpose {
        DeviceAuthPurpose::LogMine => "log-mine",
        DeviceAuthPurpose::DeviceStatus => "device-status",
        DeviceAuthPurpose::ManifestHistory => "manifest-history",
    };
    serde_jcs::to_vec(&serde_json::json!({
        "type": "open-pact-device-auth/v1", "purpose": purpose,
        "pseudonym": pseudonym, "nonce": nonce,
    }))
    .expect("device authentication fields serialize")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MyEntriesRequest {
    pub pseudonym: Pseudonym,
    pub nonce: String,
    pub device_key: PublicKey,
    pub signature: Signature,
}

impl MyEntriesRequest {
    pub fn verify(&self, purpose: DeviceAuthPurpose) -> Result<(), Error> {
        if Pseudonym::of(&self.device_key) != self.pseudonym {
            return Err(Error::PseudonymMismatch);
        }
        if !self.device_key.verify(
            &device_auth_statement(purpose, &self.pseudonym, &self.nonce),
            &self.signature,
        ) {
            return Err(Error::BadSignature("device authentication"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntryWithProof {
    pub entry: Entry,
    pub proof: Vec<LogHash>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MyEntries {
    pub checkpoint: String,
    pub manifest: EntryWithProof,
    pub device: Vec<EntryWithProof>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceStatus {
    Pending,
    Approved,
    Revoked,
}

/// The newest manifest versions a history answer holds.
pub const MANIFEST_HISTORY_LIMIT: i64 = 100;

/// One stored manifest version, as the gateway keeps it. The admin note is not part of it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredManifest {
    pub version: i64,
    #[serde(with = "crate::timestamp::serde_rfc3339")]
    pub created_at: time::OffsetDateTime,
    /// The database flag. A gateway enforces the manifest it loaded, which can lag a new
    /// version for a few seconds, so this is "stored as active", not "in force": see
    /// `ManifestHistory::enforced`.
    pub active: bool,
    pub manifest_hash: ManifestHash,
    pub toml: String,
}

/// The answer of POST /v1/manifest/history.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestHistory {
    /// The checkpoint every proof below is against.
    pub checkpoint: String,
    /// The hash of the manifest this gateway instance enforces now, from its memory. It is not
    /// part of the log, so the client shows it as the gateway's statement.
    pub enforced: ManifestHash,
    /// The version number of the stored row that this gateway instance loaded as the manifest it
    /// enforces. Several rows can hold one hash, so the hash alone does not name it. Left out
    /// when unknown, and by a gateway that does not send it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforced_version: Option<i64>,
    /// Newest first, at most MANIFEST_HISTORY_LIMIT.
    pub versions: Vec<StoredManifest>,
    /// The gateway holds older versions than the list.
    pub more: bool,
    /// The manifest_published entry of every listed hash that has one, with its proof.
    pub published: Vec<EntryWithProof>,
    /// This device's own entries, as POST /v1/log/mine gives them.
    pub device: Vec<EntryWithProof>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dev_key;

    #[test]
    fn authentication_binds_the_purpose_nonce_and_enrolled_key() {
        let key = dev_key::generate();
        let device_key = PublicKey::from(&key);
        let pseudonym = Pseudonym::of(&device_key);
        let mut request = MyEntriesRequest {
            signature: Signature::sign(
                &key,
                &device_auth_statement(DeviceAuthPurpose::LogMine, &pseudonym, "nonce"),
            ),
            pseudonym: pseudonym.clone(),
            nonce: "nonce".into(),
            device_key,
        };
        request.verify(DeviceAuthPurpose::LogMine).unwrap();
        assert!(request.verify(DeviceAuthPurpose::DeviceStatus).is_err());
        assert!(request.verify(DeviceAuthPurpose::ManifestHistory).is_err());
        request.signature = Signature::sign(
            &key,
            &device_auth_statement(DeviceAuthPurpose::ManifestHistory, &pseudonym, "nonce"),
        );
        request.verify(DeviceAuthPurpose::ManifestHistory).unwrap();
        assert!(request.verify(DeviceAuthPurpose::LogMine).is_err());
        assert!(request.verify(DeviceAuthPurpose::DeviceStatus).is_err());
        request.signature = Signature::sign(
            &key,
            &device_auth_statement(DeviceAuthPurpose::LogMine, &pseudonym, "nonce"),
        );
        request.nonce.push('x');
        assert!(request.verify(DeviceAuthPurpose::LogMine).is_err());
        request.nonce.pop();
        request.device_key = PublicKey::from(&dev_key::generate());
        assert!(request.verify(DeviceAuthPurpose::LogMine).is_err());
    }
}
