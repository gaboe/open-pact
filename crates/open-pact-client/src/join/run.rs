//! Join for apps and JSON: the stages and the result.

use crate::home::{Enrolment, Home};
use crate::host;
use crate::it_text::{ItText, invitation_refusal};
use crate::join::setup::{WizardResume, wizard_resume};
use crate::join::wizard::run_wizard;
use crate::join::{JoinOptions, join, resume_join};
use crate::json_out;
use crate::{INVITATION_REFUSED, Toggle};
use anyhow::Result;
use open_pact_core::{DeviceStatus, ManifestHash, Pseudonym};
use serde::Serialize;
#[cfg(test)]
use serde_json::json;
use std::process::ExitCode;

/// How far a finished join got: `done` when the device is approved and its first claim was
/// accepted, `approved` when IT approved it, `enrolled` before that.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum JoinStage {
    Enrolled,
    Approved,
    Done,
}

/// What a finished join reached. `join --json` prints the first three fields as its last line.
#[derive(Clone, Debug, Serialize)]
pub struct JoinResult {
    pub result: JoinStage,
    pub device: Pseudonym,
    pub manifest_hash: ManifestHash,
    /// The first claim, when the join sent one. It is not part of the last line.
    #[serde(skip)]
    pub claim: Option<json_out::ClaimReport>,
}

fn join_stage(home: &Home, enrolment: &Enrolment) -> JoinStage {
    if enrolment.last_status != Some(DeviceStatus::Approved) {
        JoinStage::Enrolled
    } else if matches!(wizard_resume(home), Ok(WizardResume::Complete)) {
        JoinStage::Done
    } else {
        JoinStage::Approved
    }
}

/// What one join run came to: the exit code of the CLI, and either the result or the last thing
/// the run said about why it did not finish.
pub(crate) struct JoinRun {
    pub(crate) code: ExitCode,
    pub(crate) finished: Result<JoinResult, anyhow::Error>,
}

/// The wizard with its questions answered by the caller. It runs under [`json_out::scope`] and
/// ends the step it left open: with the result line when it finished, with the error line when it
/// did not.
pub(crate) async fn join_run(
    home: &Home,
    invitation: Option<&str>,
    software_key: bool,
    options: JoinOptions<'_>,
) -> Result<JoinRun> {
    let JoinOptions {
        insecure_dev,
        executable,
        no_wait,
        poll_interval,
    } = options;
    let operation = async move {
        match invitation {
            Some(invitation) => Box::pin(join(home, invitation, true, software_key, options)).await,
            None => {
                Box::pin(resume_join(
                    home,
                    insecure_dev,
                    executable,
                    no_wait,
                    poll_interval,
                ))
                .await
            }
        }
    };
    let code = run_wizard(home, invitation, no_wait, operation).await?;
    let enrolment = home.read_json::<Enrolment>("enrolment.json").ok().flatten();
    let claim = json_out::claim();
    let denied_claim = claim.as_ref().is_some_and(|report| !report.accepted);
    Ok(match enrolment {
        Some(enrolment) if code == ExitCode::SUCCESS || denied_claim => {
            let result = JoinResult {
                result: join_stage(home, &enrolment),
                device: enrolment.device,
                manifest_hash: enrolment.manifest,
                claim,
            };
            json_out::finish(&result);
            JoinRun {
                code,
                finished: Ok(result),
            }
        }
        _ => {
            let text = json_out::last_note().unwrap_or_else(|| "join did not finish".to_owned());
            json_out::error(&text);
            // The raw answers of a refused invitation ride along: the cause is the text, the answers
            // are the scripts.
            let for_it = json_out::take_for_it();
            let error = if for_it.is_empty() {
                anyhow::anyhow!(text)
            } else {
                invitation_refusal(
                    ItText::say(INVITATION_REFUSED).then_script("", for_it.join("\n")),
                )
            };
            JoinRun {
                code,
                finished: Err(error),
            }
        }
    })
}

/// What the flags of `join --json` answer.
pub(crate) fn join_json_answers(
    auto_send: Option<Toggle>,
    confirm_first_send: Option<ManifestHash>,
) -> Result<json_out::Answers> {
    Ok(json_out::Answers {
        auto_send: auto_send != Some(Toggle::Off),
        // `--auto-send on|off` is the caller's explicit answer for sending: it approves the list
        // the caller makes. Without that flag the join approves nothing, and a resumed join that holds no
        // saved approval asks first.
        approved: if auto_send.is_some() {
            json_out::Approval::Flags
        } else {
            json_out::Approval::No
        },
        // The first send (step 6) after an `accept`, or after an older client, is confirmed by
        // the manifest hash that the `approval_needed` text named.
        first_send: confirm_first_send,
        ..json_out::Answers::default()
    })
}

/// `join --json`: the wizard with its questions answered by flags, one JSON line per step event
/// and a last line that says how far it got. A failure ends with `{"error": ...}`.
pub(crate) async fn join_json(
    home: &Home,
    invitation: Option<&str>,
    software_key: bool,
    options: JoinOptions<'_>,
    json: std::sync::Arc<json_out::Json>,
) -> ExitCode {
    json_out::scope(json, async {
        match join_run(home, invitation, software_key, options).await {
            Ok(run) => json_out::settle(run.code),
            Err(error) if host::is_interrupt(&error) => {
                json_out::error("interrupted");
                json_out::settle(ExitCode::from(130))
            }
            Err(error) => json_out::settle(json_out::failed_error(&error)),
        }
    })
    .await
}

#[cfg(test)]
mod tests;
