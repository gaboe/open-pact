//! The typed API of the client for an app. A [`Session`] runs the same code as the CLI and returns
//! the same documents as the `--json` commands, as values. Nothing reads a terminal, installs a
//! signal handler or ends the process; the text a command would print is dropped.
//!
//! The caller owns the runtime. The CLI builds its runtime on a thread with an 8 MiB stack, because
//! the debug futures overflow the 1 MiB main stack of Windows: an app should do the same.
#![cfg_attr(
    dylint_lib = "gmac_lints",
    allow(large_file, reason = "split pending; tracked by the 800-line cap")
)]

use std::future::Future;
use std::path::{Path, PathBuf};

use anyhow::{Result, anyhow, bail};

use crate::approval::APPROVAL_POLL_INTERVAL;
use crate::device_key::DeviceKey;
use crate::home::Home;
use crate::join::JoinOptions;
use crate::join::preview::PreviewChoices;
use crate::json_out::{self, Answers, Json};
use crate::{
    AcceptPreview, ClaimReport, Host, JoinPreview, JoinResult, JoinStep, home_lock, host, status,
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
    /// there was one.
    pub fn remove_tray(&self) -> Result<bool> {
        match crate::tray::Launchd::real()? {
            Some(launchd) => launchd.remove_held(&self.home.0),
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
            crate::join::preview::join_preview(&self.home, invitation, self.insecure_dev, &preview),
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
                crate::join::run::join_run(&self.home, invitation, software_key, options),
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
            crate::check::check_report(&self.home, self.insecure_dev, &self.cli).await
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
            crate::accept::accept_preview(&self.home, self.insecure_dev),
        )
        .await
    }

    /// The signed manifest and the company's stored versions, each checked here. Writes no file.
    pub async fn company_rules(&self) -> Result<crate::CompanyRules> {
        json_out::scope(
            Json::observed(Answers::default(), |_| {}),
            crate::rules::company_rules(&self.home, self.insecure_dev),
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
        crate::accept::agreeing_turns_sending_on(&self.home, preview)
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
            let check =
                match crate::check::check_report(&self.home, self.insecure_dev, &self.cli).await {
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
        let code = crate::accept::accept_expecting(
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
    use crate::JoinStage;
    use crate::claim;
    use crate::fake_gateway::{Company, FakeGateway, Witness, not_found};
    use crate::join::device_code;
    use crate::join::setup::PRETEND_JOB_ON;
    use crate::json_out::StepState;
    use crate::test_support::{
        accept_home, claim_fixture_replying, cosigned_empty_checkpoint, grown_checkpoint,
        join_fixture, session_of, step_log, valid_pair, with_password_rule, witnessed_join_fixture,
        witnessed_manifest,
    };
    use open_pact_core::{Checkpoint, Invitation, LogHash, Manifest, ManifestHash, PublicKey};
    use serde_json::json;
    use std::time::Duration;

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

    fn assert_send<T: Send>(_: &T) {}

    #[tokio::test]
    async fn a_session_joins_without_a_terminal_and_reports_each_step() {
        let (gateway, invitation) = witnessed_join_fixture().await;
        let dir = tempfile::tempdir().unwrap();
        let session = session_of(&Home(dir.path().to_path_buf()));
        let (steps, on_step) = step_log();

        let call = session.join(
            &invitation,
            JoinChoices {
                software_key: true,
                no_wait: true,
                ..JoinChoices::default()
            },
            std::future::pending(),
            on_step,
        );
        assert_send(&call);
        let result = call.await.unwrap();

        assert_eq!(result.result, JoinStage::Enrolled);
        let enrolment = Home(dir.path().to_path_buf()).enrolment().unwrap();
        assert_eq!(result.device, enrolment.device);
        assert_eq!(result.manifest_hash, enrolment.manifest);
        assert_eq!(gateway.posts(), vec!["POST /v1/enroll"]);
        let steps = steps.lock().unwrap();
        let states: Vec<(u8, StepState)> = steps.iter().map(|s| (s.step, s.state)).collect();
        assert_eq!(
            states,
            [
                (1, StepState::Started),
                (1, StepState::Done),
                (2, StepState::Started),
                (2, StepState::Done),
                (3, StepState::Started),
                (3, StepState::Done),
                (4, StepState::Started),
                (4, StepState::Waiting),
            ],
            "the open step waits for IT, so the run does not finish it: {steps:?}"
        );
        assert_eq!(steps[0].title, "Check the invitation");
        assert_eq!(
            steps[7].detail.as_ref().unwrap()["device_code"],
            device_code(&enrolment.device)
        );
    }

    #[tokio::test]
    async fn a_session_resumes_an_enrolled_join_without_an_invitation() {
        let (gateway, invitation) = witnessed_join_fixture().await;
        let dir = tempfile::tempdir().unwrap();
        let session = session_of(&Home(dir.path().to_path_buf()));
        let choices = || JoinChoices {
            software_key: true,
            no_wait: true,
            ..JoinChoices::default()
        };
        session
            .join(&invitation, choices(), std::future::pending(), |_| {})
            .await
            .unwrap();

        let (steps, on_step) = step_log();
        let call = session.resume_join(choices(), std::future::pending(), on_step);
        assert_send(&call);
        let result = call.await.unwrap();

        assert_eq!(result.result, JoinStage::Enrolled);
        assert_eq!(
            gateway.posts(),
            vec!["POST /v1/enroll"],
            "the resume enrols nothing again"
        );
        let steps = steps.lock().unwrap();
        assert!(
            steps
                .iter()
                .any(|s| s.step == 4 && s.state == StepState::Waiting),
            "the resume waits for IT again: {steps:?}"
        );
    }

    #[tokio::test]
    async fn a_session_join_ends_with_cancelled_when_its_cancel_future_completes() {
        let witness = Witness::new();
        let toml = witnessed_manifest(&witness);
        let company = Company::new();
        let published = Company::published(&toml, &company.key);
        let log = company.log.vkey();
        let mut checkpoint = company.sign(&Checkpoint {
            origin: company.log.origin().into(),
            size: 1,
            root: LogHash([3; 32]),
        });
        witness.cosign(
            &mut checkpoint,
            u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap(),
        );
        let checkpoint = checkpoint.to_string();
        let status_requested = std::sync::Arc::new(tokio::sync::Notify::new());
        let requested = status_requested.clone();
        let gateway = FakeGateway::start(move |line, nth| match line {
            "GET /v1/manifest" => (200, published.clone()),
            "GET /v1/log/key" => (200, format!("{log}\n")),
            "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
            "POST /v1/enroll" => (
                200,
                json!({"salt":"11".repeat(32),"state":"pending"}).to_string(),
            ),
            "POST /v1/nonce" => (200, json!({"nonce":format!("wait-{nth}")}).to_string()),
            "POST /v1/device/status" => {
                // The first status is read before the join shows step 4 as waiting. The second
                // request comes after that status, so the cancel arrives while the join waits.
                if nth >= 1 {
                    requested.notify_one();
                }
                (200, r#"{"state":"pending"}"#.into())
            }
            _ => not_found(),
        })
        .await;
        let invitation = Invitation::new(
            &gateway.url,
            &PublicKey::from(&company.key),
            &company.log,
            open_pact_core::InvitationCode::from_bytes([7; 32]),
        )
        .encode();
        let dir = tempfile::tempdir().unwrap();
        let session = session_of(&Home(dir.path().to_path_buf()));
        let (steps, on_step) = step_log();

        // Cancels at the second status request. The join logs step 4 Waiting before it sends it.
        let error = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            session.join(
                &invitation,
                JoinChoices {
                    software_key: true,
                    ..JoinChoices::default()
                },
                async move { status_requested.notified().await },
                on_step,
            ),
        )
        .await
        .expect("the join did not end within 30 seconds after its cancel future completed")
        .unwrap_err();

        assert!(error.is::<Cancelled>(), "{error:#}");
        assert!(
            gateway
                .requests()
                .contains(&"POST /v1/device/status".to_string()),
            "the join was waiting for IT when it was cancelled"
        );
        let steps = steps.lock().unwrap();
        assert!(
            steps
                .iter()
                .any(|step| step.step == 4 && step.state == StepState::Waiting),
            "{steps:?}"
        );
    }

    #[tokio::test]
    async fn a_session_join_is_cancelled_at_once_when_its_cancel_future_is_ready_without_a_terminal()
     {
        let (gateway, invitation) = witnessed_join_fixture().await;
        let dir = tempfile::tempdir().unwrap();
        let session = session_of(&Home(dir.path().to_path_buf()));

        let error = session
            .join(
                &invitation,
                JoinChoices {
                    software_key: true,
                    no_wait: true,
                    ..JoinChoices::default()
                },
                std::future::ready(()),
                |_| {},
            )
            .await
            .unwrap_err();

        assert!(error.is::<Cancelled>(), "{error:#}");
        assert!(gateway.posts().is_empty(), "{:?}", gateway.posts());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_session_join_is_cancelled_while_its_manifest_request_is_pending() {
        let company = Company::new();
        let toml = witnessed_manifest(&Witness::new());
        let published = Company::published(&toml, &company.key);
        let started = std::sync::Arc::new(tokio::sync::Notify::new());
        let (release, held) = std::sync::mpsc::channel::<()>();
        let held = std::sync::Mutex::new(held);
        let seen = started.clone();
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => {
                seen.notify_one();
                // The reply waits for the test, or gives up after ten seconds.
                let _ = held.lock().unwrap().recv_timeout(Duration::from_secs(10));
                (200, published.clone())
            }
            _ => not_found(),
        })
        .await;
        let invitation = Invitation::new(
            &gateway.url,
            &PublicKey::from(&company.key),
            &company.log,
            open_pact_core::InvitationCode::from_bytes([7; 32]),
        )
        .encode();
        let dir = tempfile::tempdir().unwrap();
        let session = session_of(&Home(dir.path().to_path_buf()));
        let cancel_after = started.clone();

        let call = session.join(
            &invitation,
            JoinChoices {
                software_key: true,
                no_wait: true,
                ..JoinChoices::default()
            },
            async move { cancel_after.notified().await },
            |_| {},
        );
        let outcome = tokio::time::timeout(Duration::from_secs(5), call).await;
        // Release the gateway whatever the outcome, so that no thread waits on it after this test.
        let _ = release.send(());

        let error = outcome
            .expect("the cancelled join returns while the manifest reply is still held")
            .unwrap_err();
        assert!(error.is::<Cancelled>(), "{error:#}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_session_works_while_a_join_waits_for_it() {
        let (gateway, invitation) = join_fixture(true).await;
        let dir = tempfile::tempdir().unwrap();
        let session = session_of(&Home(dir.path().join("client")));
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let join = session.join(
            &invitation,
            JoinChoices {
                software_key: true,
                ..JoinChoices::default()
            },
            async move {
                let _ = stopped.await;
            },
            |_| {},
        );
        tokio::pin!(join);
        // Once the join polled for the approval, it waits ten seconds before the next poll. The
        // lock is down for that wait: the other calls of the app do not wait for IT.
        let other = async {
            loop {
                if gateway
                    .posts()
                    .iter()
                    .any(|post| post == "POST /v1/device/status")
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let started = std::time::Instant::now();
            // The uninstall does not wait for the join. (On Windows it asks
            // the task scheduler, which takes longer than the wait of the join between two polls:
            // the join then polls without the lock, and its write waits for the uninstall.)
            let plan = session.uninstall_plan().unwrap();
            let run = session.uninstall(&plan).await.map(|run| run.done.len());
            (run, started.elapsed())
        };
        // The task scheduler of Windows is slow: its time limit is longer.
        let limit = Duration::from_secs(if cfg!(windows) { 120 } else { 9 });
        // The join runs on while the other calls work; the stop reaches it when they are done. A
        // slow uninstall can outlast the 10 seconds between two polls: the poll that finds the
        // home removed ends the join with its clear message, which is no failure of the test.
        let calls = async {
            let done = tokio::time::timeout(limit, other).await;
            let _ = stop.send(());
            done
        };
        let (done, joined) = tokio::join!(calls, &mut join);
        let (run, took) = done.expect("the calls of the app do not wait for the join");
        assert!(took < limit, "{took:?}");
        // The uninstall is not refused because of the lock. (It removes the home of the join.)
        assert!(run.is_ok(), "{run:?}");
        // It did remove it, and the join did not make it again: no enrolment, no home.
        let client = dir.path().join("client");
        assert!(
            !client.join("enrolment.json").exists(),
            "enrolment.json is left"
        );
        assert!(!client.exists(), "the home is left");
        let error = joined.unwrap_err();
        assert!(
            error.is::<Cancelled>() || format!("{error:#}").contains("enrol"),
            "{error:#}"
        );
    }

    #[tokio::test]
    async fn a_session_check_and_accept_say_when_they_wait_for_the_home_lock() {
        let fixture = claim_fixture_replying(
            None,
            |signed| signed.to_string(),
            grown_checkpoint,
            valid_pair,
            None,
            None,
        )
        .await;
        let session = session_of(&fixture.home);
        home_lock::set_wait_for_tests(Duration::from_secs(10));
        // Another command holds the home lock.
        let held = home_lock::exclusive(&fixture.home.0).unwrap();
        let says_waiting = |notify: std::sync::Arc<tokio::sync::Notify>| {
            move |step: JoinStep| {
                if step.title == json_out::WAITING_FOR_JOB {
                    notify.notify_one();
                }
            }
        };
        let waiting = std::sync::Arc::new(tokio::sync::Notify::new());
        {
            let call = session.check_with(says_waiting(waiting.clone()));
            tokio::pin!(call);
            tokio::select! {
                _ = &mut call => panic!("check waits for the home lock"),
                waited = tokio::time::timeout(Duration::from_secs(5), waiting.notified()) => {
                    waited.expect("check tells the app that it waits");
                }
            }
        }
        {
            let call = session.accept_with(None, says_waiting(waiting.clone()));
            tokio::pin!(call);
            tokio::select! {
                _ = &mut call => panic!("accept waits for the home lock"),
                waited = tokio::time::timeout(Duration::from_secs(5), waiting.notified()) => {
                    waited.expect("accept tells the app that it waits");
                }
            }
        }
        drop(held);
        assert!(
            !fixture
                .gateway
                .posts()
                .contains(&"POST /v1/claim".to_string()),
            "nothing ran while the lock was held"
        );
    }

    #[tokio::test]
    async fn a_session_check_sends_the_claim_and_says_when_it_waits_for_the_job() {
        let fixture = claim_fixture_replying(
            None,
            |signed| signed.to_string(),
            grown_checkpoint,
            valid_pair,
            None,
            None,
        )
        .await;
        let session = session_of(&fixture.home);
        let (steps, mut on_step) = step_log();
        let job = claim::try_lock(&fixture.home).unwrap().unwrap();
        let waiting = std::sync::Arc::new(tokio::sync::Notify::new());
        let says_waiting = waiting.clone();

        let call = session.check_with(move |step| {
            if step.title == json_out::WAITING_FOR_JOB {
                says_waiting.notify_one();
            }
            on_step(step);
        });
        assert_send(&call);
        tokio::pin!(call);
        tokio::select! {
            _ = &mut call => panic!("check must wait while the job holds the lock"),
            waited = tokio::time::timeout(Duration::from_secs(10), waiting.notified()) => {
                waited.expect("check says when it waits for the job");
            }
        }
        tokio::select! {
            _ = &mut call => panic!("check must wait while the job holds the lock"),
            () = tokio::time::sleep(Duration::from_millis(600)) => {}
        }
        assert!(steps.lock().unwrap().iter().any(
            |step| step.title == json_out::WAITING_FOR_JOB && step.state == StepState::Waiting
        ));
        assert!(
            !fixture
                .gateway
                .posts()
                .contains(&"POST /v1/claim".to_string())
        );
        drop(job);

        let report = call.await.unwrap();

        assert!(report.accepted);
        assert!(report.sent_at.ends_with('Z'));
        assert_eq!(report.controls[0].id, "os_supported");
        assert!(
            fixture
                .gateway
                .posts()
                .contains(&"POST /v1/claim".to_string())
        );
    }

    #[tokio::test]
    async fn a_session_previews_and_accepts_the_manifest_the_gateway_enforces() {
        // The job step stands in for the OS: no test installs a real LaunchAgent.
        PRETEND_JOB_ON.set(true);
        let company = Company::new();
        let witness = Witness::new();
        let old = witnessed_manifest(&witness);
        let new_toml = with_password_rule(&old);
        let published = Company::published(&new_toml, &company.key);
        let new = Manifest::parse(new_toml.as_bytes()).unwrap();
        let log = company.log.vkey();
        let checkpoint = cosigned_empty_checkpoint(&company, &witness);
        let reply =
            json!({"status":"accepted","state":"approved","manifest": new.hash()}).to_string();
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => (200, published.clone()),
            "GET /v1/log/key" => (200, format!("{log}\n")),
            "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
            "POST /v1/nonce" => (200, json!({"nonce":"accept-nonce"}).to_string()),
            "POST /v1/device/accept" => (200, reply.clone()),
            _ => not_found(),
        })
        .await;
        let (dir, _) = accept_home(&gateway.url, &company, &old);
        let home = Home(dir.path().to_path_buf());
        let session = session_of(&home);

        let preview = session.accept_preview().await.unwrap();
        assert_eq!(preview.signed_hash, ManifestHash::of(old.as_bytes()));
        assert_eq!(&preview.published_hash, new.hash());
        assert!(!preview.changes.is_empty());
        assert!(gateway.posts().is_empty(), "a preview sends nothing");

        let call = session.accept(Some(new.hash().clone()));
        assert_send(&call);
        call.await.unwrap();

        assert_eq!(
            gateway.posts(),
            ["POST /v1/nonce", "POST /v1/device/accept"]
        );
        assert_eq!(&home.enrolment().unwrap().manifest, new.hash());
        session.accept(None).await.unwrap();
        assert_eq!(gateway.posts().len(), 2, "nothing is left to accept");
    }
}
