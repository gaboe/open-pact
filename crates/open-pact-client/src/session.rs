//! The typed API of the client for an app. A [`Session`] runs the same code as the CLI and returns
//! the same documents as the `--json` commands, as values. Nothing reads a terminal, installs a
//! signal handler or ends the process; the text a command would print is dropped.
//!
//! The caller owns the runtime. The CLI builds its runtime on a thread with an 8 MiB stack, because
//! the debug futures overflow the 1 MiB main stack of Windows: an app should do the same.

use std::future::Future;
use std::path::{Path, PathBuf};

use anyhow::{Result, anyhow, bail};

use crate::device_key::DeviceKey;
use crate::json_out::{self, Answers, Json};
use crate::{
    APPROVAL_POLL_INTERVAL, AcceptPreview, ClaimReport, Home, Host, JoinOptions, JoinPreview,
    JoinResult, JoinStep, PreviewChoices, home_lock, host, status,
};

/// The owner's answers to the questions of `join`, which the CLI asks on a terminal.
#[derive(Clone, Debug, Default)]
pub struct JoinChoices {
    /// Keep a new device key in a file (trust level L0) even when a Secure Enclave is available.
    /// On Windows a new join without it needs an elevated process: the call ends with
    /// [`crate::NeedsElevation`] before it sends anything.
    pub software_key: bool,
    /// Stop after the enrolment instead of waiting for IT to approve the device.
    pub no_wait: bool,
    /// Send claims automatically, as the signed manifest allows.
    pub auto_send: bool,
    /// The manifest the owner read (`JoinPreview::manifest_hash`). When the company publishes
    /// another one before the owner signs, the join refuses and signs nothing. `None` signs
    /// whatever the gateway publishes.
    pub manifest_hash: Option<open_pact_core::ManifestHash>,
    /// What the owner approved of the steps that come after IT approves the device (the job and
    /// the first claim). A fresh join saves the list it signed. A join that resumes an
    /// older record without that list ends with [`crate::ApprovalNeeded`], which carries the list
    /// to show. Pass that list back here: the join does it only while it is still the list that
    /// the device would do now, and else ends with [`crate::PlanChanged`] and the new list.
    pub approved: Option<crate::ApprovedSetup>,
    /// The device key store of the plan that the owner approved in the preview
    /// ([`JoinPreview::key_store`]). A new key is made there and nowhere else: when that store is the
    /// TPM and the TPM does not make the key, the join ends with an error and the owner starts it
    /// again. `None` plans the store when the join runs.
    pub key_store: Option<crate::KeyStore>,
    /// The plan that the owner approved had no new key, because the home held one
    /// ([`JoinPreview::key_reuse`]). The join ends with an error when that key is gone. It cannot
    /// go with `key_store`.
    pub key_reuse: bool,
}

/// The error of a call that its caller's cancel future ended.
#[derive(Debug)]
pub struct Cancelled;

impl std::fmt::Display for Cancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("cancelled")
    }
}

impl std::error::Error for Cancelled {}

/// One device home, and the installed client that the OS job runs.
///
/// Keep one call in flight per home. The claim lock keeps two calls, or a call and the job, from
/// writing the same files, but it makes the later one wait.
#[derive(Clone, Debug)]
pub struct Session {
    home: Home,
    cli: PathBuf,
    insecure_dev: bool,
}

impl Session {
    /// The session of `home` (the default home when `None`). `cli` is the installed
    /// `open-pact-client` that the OS job runs and the VPN probe starts, never the app itself.
    pub fn open(home: Option<PathBuf>, cli: PathBuf) -> Result<Session> {
        Ok(Session {
            home: Home::new(home)?,
            cli,
            insecure_dev: false,
        })
    }

    /// Allow a plain http:// gateway other than localhost. For development only.
    pub fn insecure_dev(mut self, allow: bool) -> Session {
        self.insecure_dev = allow;
        self
    }

    /// The installed `open-pact-client` that this session runs, by its full path.
    pub fn cli(&self) -> &Path {
        &self.cli
    }

    /// Where this session keeps its files.
    pub fn home(&self) -> &Path {
        &self.home.0
    }

    /// Installs or refreshes the menu bar item agent that starts `tray` for this home. It passes
    /// this session's installed client to the item for its Check now. `true` when it changed
    /// something; `false` also on a system with no menu bar item, and when the home is gone or
    /// holds no enrolment. It takes the home lock like every writer, so it never runs beside the
    /// uninstall, and it checks the enrolment under that lock.
    pub async fn ensure_tray(&self, tray: &Path) -> Result<bool> {
        match crate::tray::Launchd::real()? {
            Some(launchd) => launchd.ensure_joined(&self.home, tray, &self.cli).await,
            None => Ok(false),
        }
    }

    /// The id of the menu bar item agent of this home. launchd gives it to the item it starts as
    /// `XPC_SERVICE_NAME`, so the item can tell that launchd started it.
    pub fn tray_label(&self) -> Result<String> {
        crate::tray::label(&self.home.0)
    }

    /// Removes the menu bar item agent of this home: the file first, then the bootout. `true` when
    /// there was one. It takes the home lock like `ensure_tray`, so it waits for a running check
    /// instead of ending it.
    pub async fn remove_tray(&self) -> Result<bool> {
        match crate::tray::Launchd::real()? {
            Some(launchd) => launchd.remove(&self.home.0).await,
            None => Ok(false),
        }
    }

    /// The device status. With `online` it also asks the gateway, the VPN probe and the OS.
    pub async fn status(&self, online: bool) -> Result<status::Report> {
        status::report(&self.home, online, self.insecure_dev, &self.cli).await
    }

    /// Whether this device holds an enrolment. `Ok(false)` only when there is none; an enrolment
    /// that cannot be read, or that another command changes while it is read, is an `Err`, so an
    /// app never treats an unknown state as a device that has not joined.
    pub fn is_enrolled(&self) -> Result<bool> {
        status::saved_enrolment(&self.home)
    }

    /// Whether a join of a new device would stop at once for lack of an elevated process: on
    /// Windows, when this process is not elevated and the home holds no device key. An app asks
    /// before it shows the invitation, so that the owner does not paste it twice. It is false on
    /// every other system.
    pub fn join_needs_elevation(&self) -> Result<bool> {
        DeviceKey::join_needs_elevation(&self.home.0, false)
    }

    /// What joining would sign. Makes GET requests only and writes no file.
    pub async fn join_preview(&self, invitation: &str) -> Result<JoinPreview> {
        self.join_preview_with(invitation, &JoinChoices::default())
            .await
    }

    /// `join_preview` for the choices the owner made: the list in `plan` is the one that a
    /// `join` with these choices does.
    pub async fn join_preview_with(
        &self,
        invitation: &str,
        choices: &JoinChoices,
    ) -> Result<JoinPreview> {
        let preview = PreviewChoices {
            software_key: choices.software_key,
            auto_send: choices.auto_send,
            no_wait: choices.no_wait,
            unattended: false,
        };
        let (preview, _) = json_out::scope(
            Json::observed(Answers::default(), |_| {}),
            crate::join_preview(&self.home, invitation, self.insecure_dev, &preview),
        )
        .await?;
        Ok(preview)
    }

    /// Joins with the owner's answers given up front. `on_step` hears each wizard step. When
    /// `cancel` completes, the join ends at once with [`Cancelled`], with or without `no_wait`.
    pub async fn join(
        &self,
        invitation: &str,
        choices: JoinChoices,
        cancel: impl Future<Output = ()>,
        on_step: impl FnMut(JoinStep) + Send + 'static,
    ) -> Result<JoinResult> {
        self.join_with(Some(invitation), choices, cancel, on_step)
            .await
    }

    /// Finishes a join that waits for IT, or that IT approved while the app was closed. It needs no
    /// invitation: the enrolment on this device says what to resume.
    pub async fn resume_join(
        &self,
        choices: JoinChoices,
        cancel: impl Future<Output = ()>,
        on_step: impl FnMut(JoinStep) + Send + 'static,
    ) -> Result<JoinResult> {
        self.join_with(None, choices, cancel, on_step).await
    }

    async fn join_with(
        &self,
        invitation: Option<&str>,
        choices: JoinChoices,
        cancel: impl Future<Output = ()>,
        on_step: impl FnMut(JoinStep) + Send + 'static,
    ) -> Result<JoinResult> {
        let JoinChoices {
            software_key,
            no_wait,
            auto_send,
            manifest_hash,
            approved,
            key_store,
            key_reuse,
        } = choices;
        // Two answers about one key that cannot both hold: no work starts.
        if key_reuse && key_store.is_some() {
            bail!(
                "the join choices name a new key store and also reuse of the key: review the join again"
            );
        }
        if software_key && key_store == Some(crate::KeyStore::Tpm) {
            bail!(
                "the join choices put the key in the TPM and also ask for a key file: review the join again"
            );
        }
        let answers = Answers {
            auto_send,
            manifest: manifest_hash,
            approved: approved.map_or(json_out::Approval::No, json_out::Approval::Shown),
            first_send: None,
            key_store,
            key_reuse,
        };
        let json = Json::observed(answers, on_step);
        let options = JoinOptions {
            insecure_dev: self.insecure_dev,
            executable: &self.cli,
            no_wait,
            poll_interval: APPROVAL_POLL_INTERVAL,
        };
        // The join future is large: it lives on the heap, not on the caller's stack. The home lock
        // is part of it, so a cancel ends the wait for the lock too. The join sets the lock down
        // while it waits for IT (see `home_lock::Lease`), so the other calls of the app work then.
        let flow = Box::pin(json_out::scope(json, async {
            let lease = home_lock::Lease::new(&self.home.0, home_lock::writer(&self.home.0).await?);
            home_lock::scoped(
                lease,
                crate::join_run(&self.home, invitation, software_key, options),
            )
            .await
        }));
        let run = Self::until(cancel, flow).await?;
        run.finished
    }

    /// Sends the claim for the signed manifest and gives what the gateway answered.
    pub async fn check(&self) -> Result<ClaimReport> {
        self.check_with(|_| {}).await
    }

    /// `check`, and `on_step` hears when the call waits for the scheduled job.
    pub async fn check_with(
        &self,
        on_step: impl FnMut(JoinStep) + Send + 'static,
    ) -> Result<ClaimReport> {
        // The lock is taken inside the scope, so that a wait for the scheduled job reaches `on_step`.
        let run = json_out::scope(Json::observed(Answers::default(), on_step), async {
            let _lock = home_lock::writer(&self.home.0).await?;
            crate::check_report(&self.home, self.insecure_dev, &self.cli).await
        })
        .await?;
        run.report.map_err(|text| anyhow!(text))
    }

    /// Check now on a device whose SYSTEM job measures and sends: asks the job to run and waits up to
    /// `wait` for it to record a newer last check. It runs no check here and sends no claim.
    pub async fn check_on_system_job(
        &self,
        wait: std::time::Duration,
    ) -> Result<crate::SystemCheck> {
        crate::system_check::run(&self.home, wait).await
    }

    /// The changes of the manifest the gateway enforces against the one this device signed. Makes
    /// GET requests only and writes no file.
    pub async fn accept_preview(&self) -> Result<AcceptPreview> {
        json_out::scope(
            Json::observed(Answers::default(), |_| {}),
            crate::accept_preview(&self.home, self.insecure_dev),
        )
        .await
    }

    /// The signed manifest and the company's stored versions, each checked here. Writes no file.
    pub async fn company_rules(&self) -> Result<crate::CompanyRules> {
        json_out::scope(
            Json::observed(Answers::default(), |_| {}),
            crate::company_rules(&self.home, self.insecure_dev),
        )
        .await
    }

    /// What this device sent and where, newest first: the document of `log show --json`. `limit`
    /// keeps the newest sends only. Reads the log and writes no file.
    pub fn sent_data(&self, limit: Option<usize>) -> Result<crate::SentData> {
        crate::sent_data::read(&self.home, limit)
    }

    /// Whether agreeing to this manifest turns automatic sending on, as `accept` decides it: the
    /// manifest has a schedule, sending is off, and the owner did not choose off.
    pub fn agreeing_turns_sending_on(&self, preview: &AcceptPreview) -> bool {
        crate::agreeing_turns_sending_on(&self.home, preview)
    }

    /// Signs the manifest the gateway enforces and moves this device to it. With `expected`, it
    /// signs only that manifest and fails with [`crate::MANIFEST_CHANGED`] otherwise.
    pub async fn accept(&self, expected: Option<open_pact_core::ManifestHash>) -> Result<()> {
        self.accept_with(expected, |_| {}).await.map(|_| ())
    }

    /// `accept`, and `on_step` hears when the call waits for the scheduled job. Gives the warning
    /// that accept printed when sending did not turn on: the failure and the command to retry.
    pub async fn accept_with(
        &self,
        expected: Option<open_pact_core::ManifestHash>,
        on_step: impl FnMut(JoinStep) + Send + 'static,
    ) -> Result<Option<String>> {
        // The lock is taken inside the scope, so that a wait for the scheduled job reaches `on_step`.
        json_out::scope(Json::observed(Answers::default(), on_step), async {
            let _lock = home_lock::writer(&self.home.0).await?;
            self.accept_locked(expected).await
        })
        .await
    }

    /// `accept_with`, and then the check under the same home lock, so that nothing runs between the
    /// two. Gives the accept warning and the check: its failure is the inner `Err`. A refused accept
    /// (`MANIFEST_CHANGED` or any other) is the outer `Err` and sends no claim.
    pub async fn accept_and_check_with(
        &self,
        expected: Option<open_pact_core::ManifestHash>,
        on_step: impl FnMut(JoinStep) + Send + 'static,
    ) -> Result<(Option<String>, Result<ClaimReport, String>)> {
        json_out::scope(Json::observed(Answers::default(), on_step), async {
            let _lock = home_lock::writer(&self.home.0).await?;
            let warning = self.accept_locked(expected).await?;
            let check = match crate::check_report(&self.home, self.insecure_dev, &self.cli).await {
                Ok(run) => run.report,
                Err(error) => Err(format!("{error:#}")),
            };
            Ok((warning, check))
        })
        .await
    }

    /// The accept part, for a caller that holds the home lock inside a `json_out::scope`.
    async fn accept_locked(
        &self,
        expected: Option<open_pact_core::ManifestHash>,
    ) -> Result<Option<String>> {
        let code = crate::accept_expecting(
            &self.home,
            true,
            self.insecure_dev,
            &self.cli,
            expected.as_ref(),
        )
        .await;
        match code {
            Ok(code) if code == std::process::ExitCode::SUCCESS => Ok(json_out::take_warning()),
            Ok(_) => Err(anyhow!(
                json_out::last_note().unwrap_or_else(|| "accept did not finish".into())
            )),
            Err(error) => Err(error),
        }
    }

    /// Turns automatic sending on or off, and installs or removes the OS job that runs `cli`.
    pub async fn schedule(&self, on: bool) -> Result<()> {
        let _lock = home_lock::writer(&self.home.0).await?;
        json_out::scope(Json::observed(Answers::default(), |_| {}), async {
            if on {
                crate::schedule::turn_on(&self.home, None, false, &self.cli, None).await
            } else {
                crate::schedule::turn_off(
                    &self.home,
                    false,
                    &self.cli,
                    crate::schedule::OffScope::AnyJob,
                )
                .await
            }
        })
        .await
    }

    /// What `uninstall` would do on this computer: the list the owner approves. Changes nothing.
    pub fn uninstall_plan(&self) -> Result<crate::UninstallPlan> {
        crate::uninstall::plan(&self.home, &self.cli)
    }

    /// Before the elevated step of an approved list: checks that the job and the key are still the
    /// ones the list names. A job that the list does not name is refused here. Changes nothing.
    pub fn check_uninstall_plan(&self, plan: &crate::UninstallPlan) -> Result<()> {
        crate::uninstall::check(&self.home, plan, &self.cli)
    }

    /// Does the steps of `plan` and gives the ones that finished. Call it only after the owner
    /// approved the list that `uninstall_plan` gave. It removes only what this user's client owns
    /// and never elevates. Under the home lock it checks again that the job, the key, the home
    /// and the folders it deletes are the ones the plan lists; when the job, the key or the home
    /// changed it refuses and the app asks for a new plan, and a folder that is another one now
    /// stays and comes back in `kept`. A step whose target is gone does nothing, so a second call
    /// removes nothing.
    pub async fn uninstall(&self, plan: &crate::UninstallPlan) -> Result<crate::UninstallRun> {
        json_out::scope(
            Json::observed(Answers::default(), |_| {}),
            crate::uninstall::run(&self.home, plan, &self.cli),
        )
        .await
    }

    /// Windows: moves the per-user task of this home from the console client to the job program
    /// beside it, when the task exists, is enabled and runs the console client. It changes the
    /// action only: it creates and enables no task and keeps the state and the consent as they are.
    /// The app calls it at start, right after it put the client pair in place.
    pub fn retarget_user_job(&self) -> Result<crate::Retarget> {
        crate::schedule::retarget_user_job(&self.home)
    }

    /// The executable that the recorded OS job runs, or `None` when no job is recorded. An app
    /// compares it with the installed client, which `schedule(true)` writes into the job.
    pub fn job_executable(&self) -> Result<Option<PathBuf>> {
        crate::schedule::recorded_executable(&self.home)
    }

    /// Runs `flow` until it ends. When `cancel` completes first, the flow is dropped where it
    /// waits, and the call ends with [`Cancelled`]. The flow gets no interrupt of its own, so this
    /// holds for a join with `no_wait` too.
    async fn until<T>(
        cancel: impl Future<Output = ()>,
        flow: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        let flow = host::with_host(Host::closed(), flow);
        tokio::pin!(flow, cancel);
        let result = tokio::select! {
            result = &mut flow => result,
            () = &mut cancel => return Err(Cancelled.into()),
        };
        result.map_err(|error| {
            if host::is_interrupt(&error) {
                Cancelled.into()
            } else {
                error
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_job_executable_is_the_one_the_applied_record_names() {
        let dir = tempfile::tempdir().unwrap();
        let session = Session::open(
            Some(dir.path().to_path_buf()),
            PathBuf::from("/fictional/installed/open-pact-client"),
        )
        .unwrap();
        assert_eq!(session.job_executable().unwrap(), None);
        std::fs::write(
            dir.path().join(crate::schedule::APPLIED),
            r#"{"run_as":"user","executable":"/fictional/brew/bin/open-pact-client"}"#,
        )
        .unwrap();
        assert_eq!(
            session.job_executable().unwrap(),
            Some(PathBuf::from("/fictional/brew/bin/open-pact-client"))
        );
    }
}
