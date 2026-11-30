//! The typed API of the client for an app. A [`Session`] runs the same code as the CLI and returns
//! the same documents as the `--json` commands, as values. Nothing reads a terminal, installs a
//! signal handler or ends the process; the text a command would print is dropped.
//!
//! The caller owns the runtime. The CLI builds its runtime on a thread with an 8 MiB stack, because
//! the debug futures overflow the 1 MiB main stack of Windows: an app should do the same.

use std::future::Future;
use std::path::{Path, PathBuf};

use anyhow::{Result, anyhow};

use crate::device_config;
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
    /// Folders that hold the owner's repositories, for the manifest's repository checks. This is
    /// the whole list the owner approved: it replaces the folders the device holds already.
    pub folders: Vec<PathBuf>,
    /// The manifest the owner read (`JoinPreview::manifest_hash`). When the company publishes
    /// another one before the owner signs, the join refuses and signs nothing. `None` signs
    /// whatever the gateway publishes.
    pub manifest_hash: Option<open_pact_core::ManifestHash>,
    /// What the owner approved of the steps that come after IT approves the device (the job, the
    /// folders and the first claim). A fresh join saves the list it signed. A join that resumes an
    /// older record without that list ends with [`crate::ApprovalNeeded`], which carries the list
    /// to show. Pass that list back here: the join does it only while it is still the list that
    /// the device would do now, and else ends with [`crate::PlanChanged`] and the new list.
    pub approved: Option<crate::ApprovedSetup>,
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

    /// Where this session keeps its files.
    pub fn home(&self) -> &Path {
        &self.home.0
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
            folders: join_folders(choices.folders.clone())?,
            no_wait: choices.no_wait,
            answered: false,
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
    /// A repository scan that already runs on a blocking thread keeps that thread until its read
    /// returns.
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
            folders,
            manifest_hash,
            approved,
        } = choices;
        // The CLI normalizes its folders before the join starts. So does a session, so that the
        // folder API finds the same paths again.
        let folders = join_folders(folders)?;
        let answers = Answers {
            auto_send,
            folders,
            exact_folders: true,
            manifest: manifest_hash,
            approved: approved.map_or(json_out::Approval::No, json_out::Approval::Shown),
            first_send: None,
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
        run.finished.map_err(|text| anyhow!(text))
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

    /// The changes of the manifest the gateway enforces against the one this device signed. Makes
    /// GET requests only and writes no file.
    pub async fn accept_preview(&self) -> Result<AcceptPreview> {
        json_out::scope(
            Json::observed(Answers::default(), |_| {}),
            crate::accept_preview(&self.home, self.insecure_dev),
        )
        .await
    }

    /// Signs the manifest the gateway enforces and moves this device to it.
    pub async fn accept(&self) -> Result<()> {
        self.accept_with(|_| {}).await
    }

    /// `accept`, and `on_step` hears when the call waits for the scheduled job.
    pub async fn accept_with(&self, on_step: impl FnMut(JoinStep) + Send + 'static) -> Result<()> {
        // The lock is taken inside the scope, so that a wait for the scheduled job reaches `on_step`.
        let code = json_out::scope(Json::observed(Answers::default(), on_step), async {
            let code = async {
                let _lock = home_lock::writer(&self.home.0).await?;
                crate::accept(&self.home, true, self.insecure_dev, &self.cli).await
            }
            .await;
            (code, json_out::last_note())
        })
        .await;
        match code {
            (Ok(code), _) if code == std::process::ExitCode::SUCCESS => Ok(()),
            (Ok(_), note) => Err(anyhow!(
                note.unwrap_or_else(|| "accept did not finish".into())
            )),
            (Err(error), _) => Err(error),
        }
    }

    /// Turns automatic sending on or off, and installs or removes the OS job that runs `cli`.
    pub async fn schedule(&self, on: bool) -> Result<()> {
        let _lock = home_lock::writer(&self.home.0).await?;
        json_out::scope(Json::observed(Answers::default(), |_| {}), async {
            if on {
                crate::schedule::turn_on(&self.home, None, false, &self.cli, None).await
            } else {
                crate::schedule::turn_off(&self.home, false, &self.cli).await
            }
        })
        .await
    }

    /// What `uninstall` would do on this computer: the list the owner approves. Changes nothing.
    pub fn uninstall_plan(&self) -> Result<crate::UninstallPlan> {
        crate::uninstall::plan(&self.home, &self.cli)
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

    /// The executable that the recorded OS job runs, or `None` when no job is recorded. An app
    /// compares it with the installed client, which `schedule(true)` writes into the job.
    pub fn job_executable(&self) -> Result<Option<PathBuf>> {
        crate::schedule::recorded_executable(&self.home)
    }

    /// The folders that hold the owner's repositories.
    pub fn folders(&self) -> Result<Vec<PathBuf>> {
        crate::folders_list(&self.home)
    }

    /// Adds a folder. Gives `false` when it was listed already.
    pub async fn add_folder(&self, path: &Path) -> Result<bool> {
        let _lock = home_lock::writer(&self.home.0).await?;
        Ok(crate::folder_add(&self.home, path).await?.1)
    }

    /// Removes a folder. Fails when it is not listed.
    pub async fn remove_folder(&self, path: &Path) -> Result<()> {
        let _lock = home_lock::writer(&self.home.0).await?;
        crate::folder_remove(&self.home, path).await?;
        Ok(())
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

/// The folders of a join, as a join takes them: normalized as the CLI normalizes its `--folder`
/// choices. An app shows these paths and passes the same ones, so the list that the owner approves
/// is the list that runs.
pub fn normalize_folders(folders: &[PathBuf]) -> Result<Vec<PathBuf>> {
    join_folders(folders.to_vec())
}

/// The folders of a join, normalized as the CLI normalizes its `--folder` choices: a `~` path
/// expands to the owner's home, a relative path becomes absolute, and an empty path fails.
fn join_folders(folders: Vec<PathBuf>) -> Result<Vec<PathBuf>> {
    let user_home = crate::user_profile();
    folders
        .iter()
        .map(|folder| device_config::absolute_folder(folder, user_home.as_deref()))
        .collect()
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

    #[test]
    fn join_folders_are_absolute_like_the_cli_saves_them() {
        let folders = join_folders(vec![PathBuf::from("work")]).unwrap();
        assert_eq!(folders, vec![std::path::absolute("work").unwrap()]);
        let home = crate::user_profile().expect("the test runs with a home");
        assert_eq!(
            join_folders(vec![PathBuf::from("~/work")]).unwrap(),
            vec![home.join("work")]
        );
    }
}
