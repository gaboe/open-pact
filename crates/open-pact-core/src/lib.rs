#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::fn_params_excessive_bools,
        clippy::undocumented_unsafe_blocks,
        clippy::allow_attributes_without_reason,
        clippy::let_underscore_must_use,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_lossless,
        clippy::print_stdout,
        clippy::print_stderr,
        unsafe_code,
        missing_debug_implementations
    )
)]

mod accept;
mod builtins;
mod claim;
mod client_version;
mod crypto;
pub mod dev_key;
mod enrol;
mod evaluate;
mod invitation;
mod lease;
mod log;
mod manifest;
mod narrowing;
mod note;
mod own_entries;
pub mod timestamp;
mod witness;

pub use accept::{AcceptRequest, accept_statement};
pub use builtins::{BUILTINS, LATER_VERSIONS, builtin_about, builtin_defaults, check_supported};
pub use claim::{
    Claim, LogCheckpoint, NONCE_EXPIRED, NONCE_UNKNOWN, VerifiedClaim, Virtualized,
    is_nonce_refusal, sign_claim, sign_claim_with, verify_claim,
};
pub use client_version::{ClientVersion, Deadline, MinClient};
pub use crypto::{
    CsrHash, Endorsement, ManifestHash, Pseudonym, PublicKey, Signature, SignedManifest,
};
pub use enrol::{EnrolRequest, enrol_statement};
pub use evaluate::{
    ControlStanding, Decision, Evaluation, FirstFailures, Grace, GraceEnds, NotCollected, Reason,
    ValueSeen, control_compliance, evaluate, evaluate_under, verified_trust_level,
};
pub use invitation::{InvalidInvitation, Invitation, InvitationCode, InvitationHash};
pub use lease::vpn_lease;
pub use log::{
    Entry, EntryKind, Frontier, LogHash, MerkleCache, consistency_proof, inclusion_proof,
    leaf_hash, root, verify_consistency, verify_inclusion,
};
pub use manifest::whole_minutes;
pub use manifest::{
    Accepted, AcceptedValues, CheckPeriod, Control, ControlValue, IntegerOutput, IntegerRange,
    Interval, LogPolicy, Manifest, ManifestBody, Maximum, Metadata, Minimum, OnConnect, Os, Output,
    Place, Probe, ProbeAddress, ProbeName, Schedule, Source, Span, TimestampOutput, TrustLevel,
    VpnProbes, VpnSlot, Witness,
};
pub use narrowing::{Violation, is_narrowing, schedule_widened};
pub use note::{Checkpoint, LogKey, Note, NoteSignature, WitnessKey};
pub use own_entries::{
    DeviceAuthPurpose, DeviceStatus, EntryWithProof, MANIFEST_HISTORY_LIMIT, ManifestHistory,
    MyEntries, MyEntriesRequest, StoredManifest, device_auth_statement,
};
pub use p256::ecdsa::SigningKey;
pub use witness::{
    AddCheckpoint, CLOCK_SKEW_SECS, Refusal, add_checkpoint, cosign_time_usable,
    verify_cosignatures,
};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("manifest is not valid TOML: {0}")]
    ManifestToml(#[from] toml::de::Error),
    #[error("invalid manifest: {0}")]
    InvalidManifest(String),
    #[error("invalid public key")]
    InvalidKey,
    #[error("signature does not verify: {0}")]
    BadSignature(&'static str),
    #[error("malformed JWS: {0}")]
    MalformedJws(&'static str),
    #[error("device pseudonym does not match the device key")]
    PseudonymMismatch,
    #[error("signing key does not match the claim's device key")]
    KeyMismatch,
    #[error("transparency log: {0}")]
    Log(String),
    #[error("key file {path}: {reason}")]
    KeyFile { path: String, reason: String },
}

impl Error {
    /// The dotted manifest path a manifest error names, such as `log.witness_quorum` or
    /// `controls.firewall.check`, or `None` when the error names none.
    pub fn manifest_key(&self) -> Option<String> {
        match self {
            Self::ManifestToml(error) => manifest::key_named_by(error.message()),
            Self::InvalidManifest(message) => manifest::key_named_by(message),
            _ => None,
        }
    }
}
