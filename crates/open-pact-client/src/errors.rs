//! Typed errors that apps and the JSON output match on.

use crate::device_config;
use crate::join::plan::{SetupChoices, SetupContext};

/// The job that step 5 was to stop is not registered the way the approved list says: another
/// process registered, replaced or removed it since. Step 5 left it alone.
#[derive(Debug)]
pub(crate) struct JobChanged;

impl std::fmt::Display for JobChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("The job is registered differently than in the list you approved. Nothing was done to it.")
    }
}

impl std::error::Error for JobChanged {}

/// `schedule off --system` found no SYSTEM job of this home. It changed nothing.
#[derive(Debug)]
pub struct SystemJobRefused;

impl std::fmt::Display for SystemJobRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("This home has no SYSTEM job to remove. Nothing was changed.")
    }
}

impl std::error::Error for SystemJobRefused {}

/// The company published another manifest between the moment the owner read one and the moment
/// they signed. The join signed nothing. An app reads the new manifest again and asks again.
#[derive(Debug)]
pub struct ManifestChanged {
    /// The manifest the owner read.
    pub approved: open_pact_core::ManifestHash,
    /// The manifest the gateway publishes now.
    pub now: open_pact_core::ManifestHash,
}

impl std::fmt::Display for ManifestChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "The company changed the manifest after you read it ({} is now {}). Nothing was signed. Read the new manifest and approve it again.",
            self.approved, self.now
        )
    }
}

impl std::error::Error for ManifestChanged {}

/// The code that `join --json` puts on the error line of a [`ManifestChanged`] refusal.
pub const MANIFEST_CHANGED_CODE: &str = "manifest_changed";

/// The code that `join --json` puts on the error line of an [`ApprovalNeeded`] refusal.
pub const APPROVAL_NEEDED_CODE: &str = "approval_needed";

/// The code that `join --json` puts on the error line of a [`PlanChanged`] refusal.
pub const PLAN_CHANGED_CODE: &str = "plan_changed";

/// The code that `join --json` puts on the error line of a [`SetupFailed`] refusal.
pub const SETUP_FAILED_CODE: &str = "setup_failed";

/// A join that waited for IT has no approved list: an older client enrolled it, or the process
/// ended before the list was saved. Step 5 does nothing until the owner approves what is left, so
/// an app shows `steps` and joins again with [`ApprovedSetup`] set to what it showed.
#[derive(Debug)]
pub struct ApprovalNeeded {
    /// What step 5 would do, one line each.
    pub steps: Vec<String>,
    /// Whether it would send claims automatically.
    pub auto_send: bool,
    /// The manifest and the job that the list is for.
    pub identity: SetupIdentity,
}

impl ApprovalNeeded {
    /// What an app passes back to approve exactly this list.
    pub fn approved(&self) -> ApprovedSetup {
        ApprovedSetup {
            auto_send: self.auto_send,
            steps: self.steps.clone(),
            identity: self.identity.clone(),
        }
    }
}

impl std::fmt::Display for ApprovalNeeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "This device joined before the list was approved as a whole. Approve what is left to do first: {}. Nothing was done.",
            self.steps.join("; ")
        )
    }
}

impl std::error::Error for ApprovalNeeded {}

/// The list that the owner approved after an [`ApprovalNeeded`]: the settings and the lines the
/// owner read. Step 5 does it only while the device would do the same now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovedSetup {
    pub auto_send: bool,
    pub steps: Vec<String>,
    /// What the steps are for besides their text: the manifest the device signed and the job that
    /// step 5 stops. Step 5 does the list only while both are the ones that the app showed.
    pub identity: SetupIdentity,
}

/// What an approved list is bound to: the same lines of text can stand for another manifest, with
/// other checks, or for another registration of a job of the same name and place.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetupIdentity {
    /// The manifest the device signed and step 5 runs for.
    pub manifest: open_pact_core::ManifestHash,
    /// The job that step 5 stops, as the OS registers it: its name, the registration and whether
    /// it runs as SYSTEM. `None` when step 5 stops no job.
    pub job: Option<String>,
}

/// The identity of the list that `choices` make for the manifest this device signed.
pub(crate) fn setup_identity(context: &SetupContext, choices: &SetupChoices) -> SetupIdentity {
    SetupIdentity {
        manifest: context.manifest.hash().clone(),
        job: choices.stop.as_ref().map(device_config::StoppedJob::text),
    }
}

/// The device would do something else now than the list that the owner approved: the job or the
/// choice changed since the app showed it. Nothing was done. An app shows `steps`
/// and asks again.
#[derive(Debug)]
pub struct PlanChanged {
    /// What step 5 would do now, one line each.
    pub steps: Vec<String>,
    pub auto_send: bool,
    /// The manifest and the job that the new list is for.
    pub identity: SetupIdentity,
}

impl PlanChanged {
    /// What an app passes back to approve the new list.
    pub fn approved(&self) -> ApprovedSetup {
        ApprovedSetup {
            auto_send: self.auto_send,
            steps: self.steps.clone(),
            identity: self.identity.clone(),
        }
    }
}

impl std::fmt::Display for PlanChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "What this device would do changed after you read the list. Read the new list and approve it again: {}. Nothing was done.",
            self.steps.join("; ")
        )
    }
}

impl std::error::Error for PlanChanged {}

/// Step 5 did not finish: the job was not installed or removed. What the owner approved stays, so
/// that `join` does it again. The first field is the text. The second holds the scripts for IT that
/// the text left out, which only a session of an app gives: the command line keeps them in the text.
#[derive(Debug)]
pub struct SetupFailed(pub String, pub Vec<String>);

impl std::fmt::Display for SetupFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SetupFailed {}
