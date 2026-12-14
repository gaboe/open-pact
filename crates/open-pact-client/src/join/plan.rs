//! The join plan: the actions a join does and their approval.

use crate::SetupFailed;
use crate::command::client_command;
use crate::device_config;
use crate::device_config::RunAs;
use crate::device_key::{DeviceKey, KeyStore};
use crate::home::Home;
use crate::it_text::{ItText, failure_of};
use crate::json_out;
use crate::schedule;
use anyhow::Result;
use open_pact_core::{Manifest, ManifestHash, Os};
use serde::Serialize;
use std::path::{Path, PathBuf};

/// What the owner chose in wizard step 5.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct SetupChoices {
    pub(crate) auto_send: bool,
    pub(crate) run_as: device_config::RunAs,
    /// The job that step 5 stops, as the OS registers it. Only when sending is off.
    pub(crate) stop: Option<device_config::StoppedJob>,
}

/// What step 5 knows before it asks.
pub(crate) struct SetupContext {
    pub(crate) manifest: Manifest,
    pub(crate) os: Os,
    pub(crate) current: device_config::DeviceConfig,
    /// This process runs elevated on Windows.
    pub(crate) elevated: bool,
    /// The job that a join with sending off stops, from how the OS registers it now.
    pub(crate) stop: Option<device_config::StoppedJob>,
    /// Why the registration could not be read or told apart: a join with sending off refuses then.
    pub(crate) stop_error: Option<String>,
}

/// A path in the preview is text for the owner: a name that is not UTF-8 shows with replacement
/// characters instead of failing the whole document.
fn lossy_path<S: serde::Serializer>(path: &Path, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&path.to_string_lossy())
}

/// One thing that joining does, in the order it does it. The owner reads the whole list and
/// approves it once; nothing outside it happens.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum JoinAction {
    SignManifest {
        #[serde(serialize_with = "lossy_path")]
        owner_key: PathBuf,
        manifest_hash: ManifestHash,
    },
    CreateDeviceKey {
        store: KeyStore,
        #[serde(serialize_with = "lossy_path")]
        path: PathBuf,
    },
    Enrol {
        gateway: String,
        /// The command stays until IT approves the device.
        waits: bool,
    },
    /// What a later `join` does, after IT approves the device. This command stops before it: no
    /// terminal to ask on, or `--no-wait`.
    Deferred {
        command: String,
        actions: Vec<JoinAction>,
    },
    /// After IT approves the device.
    TurnOnJob {
        consent: String,
        job: String,
        runs_as: RunAs,
        location: String,
    },
    /// After IT approves the device, when sending is off and the device has a job already: the
    /// job goes.
    TurnOffJob {
        job: String,
        location: String,
    },
    FirstClaim,
}

impl std::fmt::Display for JoinAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SignManifest {
                owner_key,
                manifest_hash,
            } => write!(
                f,
                "Sign the manifest {manifest_hash} with your owner key {}.",
                owner_key.display()
            ),
            Self::CreateDeviceKey {
                store: KeyStore::SecureEnclave,
                path,
            } => write!(
                f,
                "Create the device key in the Secure Enclave ({} names it). A Mac without one gets a key file instead.",
                path.display()
            ),
            Self::CreateDeviceKey {
                store: KeyStore::Tpm,
                path,
            } => write!(
                f,
                "Create the device key in the TPM ({} names it).",
                path.display()
            ),
            Self::CreateDeviceKey {
                store: KeyStore::File,
                path,
            } => write!(f, "Create the device key as a file: {}.", path.display()),
            Self::Enrol {
                gateway,
                waits: true,
            } => write!(
                f,
                "Enrol this device at {gateway} and wait until IT approves it."
            ),
            Self::Enrol {
                gateway,
                waits: false,
            } => write!(
                f,
                "Enrol this device at {gateway}. This command does not wait for IT to approve it."
            ),
            Self::Deferred { command, actions } => {
                write!(
                    f,
                    "This command stops here. After IT approves the device, run `{command} join` in a terminal. It does the rest of this list: "
                )?;
                for (at, action) in actions.iter().enumerate() {
                    if at > 0 {
                        f.write_str(" ")?;
                    }
                    write!(f, "({}) {action}", at + 1)?;
                }
                Ok(())
            }
            Self::TurnOnJob {
                consent, location, ..
            } => write!(
                f,
                "After IT approves it, turn on automatic sending. {}. The job is the {location}.",
                consent.trim_end_matches('.')
            ),
            Self::TurnOffJob { location, .. } => write!(
                f,
                "After IT approves it, stop the job that runs now: turn off automatic sending. The job is the {location}."
            ),
            Self::FirstClaim => f.write_str("Run the checks and send the first claim."),
        }
    }
}

/// Who runs the job of this device: a new Windows device that joins from an elevated process runs
/// it as SYSTEM, and every other device keeps what it has.
fn job_runner(os: Os, elevated: bool, current: &device_config::DeviceConfig) -> RunAs {
    device_config::default_run_as(
        os == Os::Windows,
        elevated,
        current.setup_answered,
        current.run_as,
    )
}

/// What joining does once IT approves the device: the part of the list that step 5 and step 6 run.
pub(crate) fn after_approval_actions(
    home: &Home,
    manifest: &Manifest,
    os: Os,
    choices: &SetupChoices,
) -> Result<Vec<JoinAction>> {
    let mut actions = Vec::new();
    if choices.auto_send
        && let Some(schedule) = &manifest.body().schedule
    {
        let (job, location) = schedule::job_description(&home.0, choices.run_as, os)?;
        actions.push(JoinAction::TurnOnJob {
            consent: schedule.to_string(),
            job,
            runs_as: choices.run_as,
            location,
        });
    } else if !choices.auto_send
        && let Some(stop) = &choices.stop
    {
        // Step 5 stops the job that the OS has registered now when sending is off: that is a step
        // of the list, not a surprise. It comes from the registration, not from the flag.
        let runs_as = if stop.system {
            device_config::RunAs::System
        } else {
            device_config::RunAs::User
        };
        let (job, mut location) = schedule::job_description(&home.0, runs_as, os)?;
        if stop.system && stop.identity.is_none() {
            location.push_str(
                " (this account cannot read SYSTEM jobs, so it cannot check that job: IT verifies it from an elevated prompt before it is removed)",
            );
        }
        actions.push(JoinAction::TurnOffJob { job, location });
    }
    actions.push(JoinAction::FirstClaim);
    Ok(actions)
}

/// What `join_plan` needs to know.
pub(crate) struct PlanInputs<'a> {
    pub(crate) home: &'a Home,
    pub(crate) manifest: &'a Manifest,
    pub(crate) gateway: &'a str,
    pub(crate) os: Os,
    pub(crate) elevated: bool,
    pub(crate) software_key: bool,
    pub(crate) auto_send: bool,
    pub(crate) current: &'a device_config::DeviceConfig,
    /// The job that a join with sending off stops: the registration the OS has now.
    pub(crate) stop: Option<device_config::StoppedJob>,
    /// The command stays until IT approves the device (no `--no-wait`).
    pub(crate) waits: bool,
    /// The command goes on after the approval: it has a terminal or an app to ask. Else the rest
    /// of the list is for a later `join`.
    pub(crate) finishes: bool,
    /// Whether the TPM provider opens on this PC. A PC where it does not gets a key file.
    pub(crate) tpm_open: bool,
}

/// Everything joining does, in order: the list that the owner approves with one answer.
pub(crate) fn join_plan(inputs: &PlanInputs<'_>) -> Result<Vec<JoinAction>> {
    let PlanInputs {
        home,
        manifest,
        gateway,
        os,
        elevated,
        software_key,
        auto_send,
        current,
        stop,
        waits,
        finishes,
        tpm_open,
    } = inputs;
    let mut plan = vec![JoinAction::SignManifest {
        owner_key: home.file("owner-dev.pem"),
        manifest_hash: manifest.hash().clone(),
    }];
    if let Some(store) = DeviceKey::planned_store(&home.0, *software_key, *os, *elevated, *tpm_open)
    {
        plan.push(JoinAction::CreateDeviceKey {
            store,
            path: home.file(store.marker()),
        });
    }
    plan.push(JoinAction::Enrol {
        gateway: (*gateway).to_owned(),
        waits: *waits,
    });
    let choices = approval_choices(
        &join_approval(manifest, *os, *elevated, current, *auto_send, stop.as_ref()),
        manifest,
        // The list of this run follows this run's `--auto-send`, not an older stored off.
        false,
    );
    let rest = after_approval_actions(home, manifest, *os, &choices)?;
    if *finishes {
        plan.extend(rest);
    } else {
        plan.push(JoinAction::Deferred {
            command: client_command(&home.0),
            actions: rest,
        });
    }
    Ok(plan)
}

/// The choices that the owner approves when they sign: step 5 does them after IT approves the
/// device. Automatic sending needs a manifest that defines it.
pub(crate) fn join_approval(
    manifest: &Manifest,
    os: Os,
    elevated: bool,
    current: &device_config::DeviceConfig,
    auto_send: bool,
    stop: Option<&device_config::StoppedJob>,
) -> device_config::JoinApproval {
    let auto_send = auto_send && manifest.body().schedule.is_some();
    device_config::JoinApproval {
        manifest: Some(manifest.hash().clone()),
        auto_send,
        run_as: if auto_send {
            job_runner(os, elevated, current)
        } else {
            current.run_as
        },
        stops_job: if auto_send { None } else { stop.cloned() },
        _legacy_folders: Default::default(),
    }
}

/// The choices step 5 makes from what the owner approved.
/// Sending turns on only when the approval said on and the owner has not said off since: a
/// `schedule off` that ran while the join waited wins.
pub(crate) fn approval_choices(
    approval: &device_config::JoinApproval,
    manifest: &Manifest,
    owner_chose_off: bool,
) -> SetupChoices {
    let auto_send = approval.auto_send && manifest.body().schedule.is_some() && !owner_chose_off;
    SetupChoices {
        auto_send,
        run_as: approval.run_as,
        stop: if auto_send {
            None
        } else {
            approval.stops_job.clone()
        },
    }
}

/// The owner's choices of step 5. Automatic sending needs a manifest that defines it.
pub(crate) fn setup_answers(context: &SetupContext, answers: &json_out::Answers) -> SetupChoices {
    let auto_send = context.manifest.body().schedule.is_some() && answers.auto_send;
    let run_as = if auto_send {
        job_runner(context.os, context.elevated, &context.current)
    } else {
        context.current.run_as
    };
    SetupChoices {
        auto_send,
        run_as,
        stop: if auto_send {
            None
        } else {
            context.stop.clone()
        },
    }
}

/// What the wizard says when the job did not install. A failed SYSTEM install leaves a pending marker
/// that `status` reports. A failed user install leaves nothing, so the retry is named here. The
/// choices that the owner approved stay, so `join` does them again.
pub(crate) fn install_failure(error: &anyhow::Error, system: bool, command: &str) -> SetupFailed {
    let next = if system {
        "Status shows what is left to fix.".to_owned()
    } else {
        format!("Run `{command} join` to try again.")
    };
    let (cause, scripts) = failure_parts(error);
    SetupFailed(
        format!("The job was not installed: {cause}\nWhat you approved stays. {next}"),
        scripts,
    )
}

/// The text of `error` and the scripts for IT that it holds. A session that an app runs shows the
/// cause and gives the scripts apart; the command line shows all of the text.
pub(crate) fn failure_parts(error: &anyhow::Error) -> (String, Vec<String>) {
    if json_out::keeps_scripts_aside() {
        let failure = failure_of(error);
        (failure.cause, failure.scripts)
    } else {
        (format!("{error:#}"), Vec::new())
    }
}

/// A step 5 failure whose text has parts, see [`failure_parts`].
pub(crate) fn setup_failed(text: &ItText) -> SetupFailed {
    if json_out::keeps_scripts_aside() {
        SetupFailed(text.cause(), text.scripts())
    } else {
        SetupFailed(text.to_string(), Vec::new())
    }
}

#[cfg(test)]
mod tests;
