/// Under `--json` a command prints JSON and nothing else. These stand in for the standard macros:
/// text goes to a note buffer while JSON output is on. Textual scope covers every module below.
macro_rules! println {
    () => {
        if $crate::json_out::active() {
            $crate::json_out::note_line(String::new());
        } else {
            ::std::println!();
        }
    };
    ($($arg:tt)*) => {
        if $crate::json_out::active() {
            $crate::json_out::note_line(format!($($arg)*));
        } else {
            ::std::println!($($arg)*);
        }
    };
}

/// A warning that cannot be written must not stop the command, so this one ignores a stderr that is
/// closed or full. `std::eprintln!` panics there.
macro_rules! eprintln {
    () => {{
        use ::std::io::Write as _;
        let _ = ::std::writeln!(::std::io::stderr());
    }};
    ($($arg:tt)*) => {{
        use ::std::io::Write as _;
        if $crate::json_out::active() {
            $crate::json_out::note_line(format!($($arg)*));
        }
        if $crate::json_out::stderr_allowed() {
            let _ = ::std::writeln!(::std::io::stderr(), $($arg)*);
        }
    }};
}

macro_rules! print {
    ($($arg:tt)*) => {
        if $crate::json_out::active() {
            $crate::json_out::note_partial(format!($($arg)*));
        } else {
            ::std::print!($($arg)*);
        }
    };
}

pub mod background;
mod checks;
mod child_window;
mod claim;
mod device_config;
mod device_key;
#[cfg(test)]
mod fake_gateway;
mod foreground_value;
mod home_fs;
mod home_lock;
mod host;
mod it_text;
mod json_out;
mod locallog;
pub mod machine;
mod manifest_check;
mod notify;
pub mod release_verify;
mod rules;
mod schedule;
#[cfg(target_os = "macos")]
mod secure_enclave;
mod sent_data;
mod session;
pub mod status;
mod system_check;
mod timings;
mod tray;
mod ui;
mod uninstall;
mod update;
mod vpn_names;

use std::cell::Cell;
use std::collections::BTreeMap;
use std::future::Future;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result, bail};
#[cfg(target_os = "macos")]
pub use checks::{
    DisplaySources, IdleTrigger, Lock, ScreenLockParts, password_policy, screen_lock_parts,
};
pub use device_config::RunAs;
use device_key::DeviceKey;
pub use device_key::{KeyStore, NEEDS_ELEVATION_CODE, NeedsElevation};

/// The key file that `home` holds, when its device key is a file. `None` when it has no such file.
pub fn device_key_file(home: &std::path::Path) -> Option<std::path::PathBuf> {
    DeviceKey::key_file(home)
}
use open_pact_core::{
    AcceptRequest, DeviceAuthPurpose, DeviceStatus, ManifestHistory, MyEntries, MyEntriesRequest,
    device_auth_statement,
};
use open_pact_core::{
    Checkpoint, Endorsement, EnrolRequest, Entry, EntryKind, Invitation, LogCheckpoint, LogHash,
    LogKey, LogPolicy, Manifest, ManifestHash, Metadata, Note, Os, Pseudonym, SignedManifest,
    Virtualized, dev_key, schedule_widened, verify_claim, verify_consistency, verify_cosignatures,
    verify_inclusion,
};
#[cfg(test)]
use open_pact_core::{Claim, PublicKey};
use rcgen::{CertificateParams, DistinguishedName, KeyPair};
pub use rules::{
    CheckedVersion, CompanyRules, Comparison, FailReason, History, RulesTerms, SystemControl,
    SystemRules, VersionCheck,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
#[cfg(test)]
use serde_json::json;
use sha2::{Digest, Sha256};

pub use checks::fix_hint_for_rule_requiring;
pub use host::{Host, InputSource, InterruptFuture, Interrupted, with_host};
pub use it_text::{
    AdministratorNeeded, Failure, InvitationRefused, ItError, ItText, failure_of,
    invitation_refusal, is_administrator_needed, is_invitation_refused,
};
pub use json_out::{ClaimReport, ControlReport, JoinStep, StepState, WAITING_FOR_JOB};
pub use schedule::CONNECT_REUSE_SECS;
pub use schedule::Command as ScheduleCommand;
pub use schedule::JobStatus;
pub use schedule::Retarget;
pub use sent_data::{ClaimOrigin, SendResult, Sent, SentData};
pub use session::{Cancelled, JoinChoices, Session};

/// Keeps the launchd of the user out of the rest of this process. A test of an app that calls the
/// library calls it, because the `cfg(test)` of the library is off there.
pub fn stub_out_launchd() {
    tray::stub_out_launchd();
}
pub use status::{EnrolmentChanged, Options as StatusOptions};
pub use system_check::SystemCheck;
pub use uninstall::{
    Enrolled, Failure as UninstallFailure, Plan as UninstallPlan, Run as UninstallRun,
    Step as UninstallStep,
};
pub use update::Notice;

/// What a command line asks for, after a parser read it. The CLI maps its arguments to this and
/// calls [`run`]; the library has no parser of its own.
#[derive(Clone, Debug)]
pub struct Invocation {
    /// Directory for keys, the signed manifest and logs [default: ~/.config/open-pact]
    pub home: Option<PathBuf>,
    /// Allow a plain http:// gateway other than localhost. For development only
    pub insecure_dev: bool,
    pub command: Command,
}

/// The command prints JSON, so a failure before it starts is JSON too.
pub fn prints_json(command: &Command) -> bool {
    match command {
        Command::Status(options) => options.json,
        command => matches!(
            command,
            Command::Join { preview: true, .. }
                | Command::Join { json: true, .. }
                | Command::Check { json: true, .. }
                | Command::Accept { preview: true, .. }
                | Command::Manifest {
                    command: ManifestCommand::History { json: true }
                }
                | Command::Manifest {
                    command: ManifestCommand::Check { json: true }
                }
                | Command::Uninstall { json: true, .. }
                | Command::Log {
                    command: LogCommand::Show { json: true, .. }
                }
        ),
    }
}

#[derive(Clone, Debug)]
pub enum Command {
    Status(status::Options),
    Join {
        invitation: Option<String>,
        yes: bool,
        software_key: bool,
        no_wait: bool,
        preview: bool,
        json: bool,
        auto_send: Option<Toggle>,
        /// `--json` only: the manifest hash that the owner confirms the first send for, after
        /// `approval_needed` named it. A hash that is not the signed manifest confirms nothing.
        confirm_first_send: Option<open_pact_core::ManifestHash>,
    },
    Check {
        dry_run: bool,
        timings: bool,
        json: bool,
    },
    Accept {
        yes: bool,
        preview: bool,
        /// Sign only the manifest with this hash.
        hash: Option<String>,
    },
    Manifest {
        command: ManifestCommand,
    },
    Schedule {
        command: schedule::Command,
    },
    Log {
        command: LogCommand,
    },
    /// Remove this device from open-pact. `dry_run` shows the list and changes nothing; `yes`
    /// removes without asking.
    Uninstall {
        dry_run: bool,
        yes: bool,
        json: bool,
    },
    DeleteDeviceKey,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Toggle {
    On,
    Off,
}

#[derive(Clone, Debug)]
pub enum ManifestCommand {
    Show,
    Check { json: bool },
    Builtins { json: bool },
    History { json: bool },
}

#[derive(Clone, Debug)]
pub enum LogCommand {
    Head,
    Prove {
        index: Option<u64>,
    },
    /// `json`: print the sends as one document ([`SentData`]), newest first; `limit` keeps the
    /// newest ones only (`--json` only).
    Show {
        json: bool,
        limit: Option<usize>,
    },
}

#[derive(Clone, Serialize, Deserialize)]
struct Enrolment {
    gateway: String,
    manifest: ManifestHash,
    device: Pseudonym,
    salt: String,
    /// Where the log holds this enrolment's entries. A hint only: every check verifies them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    log_entries: Option<OwnEntries>,
    /// The last device status this client learned from a signed gateway request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_status: Option<DeviceStatus>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct OwnEntries {
    manifest: u64,
    enrolment: u64,
}

#[derive(Deserialize)]
struct PublishedManifest {
    toml: String,
    company: Endorsement,
}

#[derive(Deserialize)]
struct Proof {
    proof: Vec<LogHash>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Approval {
    Pending,
    Approved,
    Revoked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ApprovalProgress {
    Pending,
    ProofPending,
    Approved,
    Revoked,
}

struct ApprovalWaitOptions {
    poll_interval: Duration,
    interruptible: bool,
    show_waiting: bool,
    initial: Option<std::result::Result<ApprovalProgress, WaitError>>,
}

#[derive(Deserialize)]
struct DeviceStatusResponse {
    state: Approval,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApprovalWait {
    Approved,
    Revoked,
    Interrupted,
}

#[derive(Clone, Copy)]
enum ClaimResult {
    Accepted,
    Denied,
    ResponseUnverified,
}

#[derive(Clone, Copy)]
struct JoinOptions<'a> {
    insecure_dev: bool,
    /// The installed program the OS job runs.
    executable: &'a Path,
    no_wait: bool,
    poll_interval: Duration,
}

#[derive(Debug)]
enum WaitError {
    Network,
    Alarm(String),
    Fatal(anyhow::Error),
}

#[derive(Debug)]
enum CheckpointVerifyError {
    Network(anyhow::Error),
    Alarm(String),
}

impl CheckpointVerifyError {
    fn alarm_text(self) -> String {
        match self {
            Self::Network(error) => {
                format!("no consistency proof from the gateway: {error:#}")
            }
            Self::Alarm(message) => message,
        }
    }
}

impl WaitError {
    fn from_error(error: anyhow::Error) -> Self {
        if error.chain().any(|cause| {
            cause
                .downcast_ref::<reqwest::Error>()
                .is_some_and(is_retryable_http_error)
        }) {
            Self::Network
        } else {
            Self::Fatal(error)
        }
    }

    fn body_error(_error: reqwest::Error) -> Self {
        Self::Network
    }
}

const APPROVAL_POLL_INTERVAL: Duration = Duration::from_secs(10);

fn is_retryable_http_error(error: &reqwest::Error) -> bool {
    !error.is_decode()
        && (error.is_connect()
            || error.is_timeout()
            || error.is_request()
            || error.is_body()
            || error
                .status()
                .is_some_and(|status| status.is_server_error()))
}

const LOG_KEY: &str = "log-key.txt";
const COMPANY_KEY: &str = "company-key.txt";
const LOG_CHECKPOINT: &str = "log-checkpoint.txt";
/// The manifest the owner reads before signing: the one `join` shows, or the one `accept` shows.
const PENDING_MANIFEST: &str = "manifest-to-sign.toml";

/// A copy of a manifest in the home, so the owner can open and read all of it while the client
/// waits for a yes. It is removed when the question is answered.
struct ReadingCopy(PathBuf);

impl ReadingCopy {
    fn write(home: &Home, toml: &str) -> Result<Self> {
        Ok(Self(std::path::absolute(
            home.write(PENDING_MANIFEST, toml.as_bytes())?,
        )?))
    }
}

impl Drop for ReadingCopy {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}
const LEGACY_LOG_HEAD: &str = "log-head.json";

#[derive(Deserialize)]
struct Nonce {
    nonce: String,
}

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "lowercase")]
enum Response {
    Accepted {
        warnings: Vec<String>,
        certificate_pem: Option<String>,
        ca_pem: String,
        log_checkpoint: Option<String>,
    },
    Denied {
        reasons: Vec<String>,
        /// Failures that still have a grace; an older gateway sends none.
        #[serde(default)]
        warnings: Vec<String>,
    },
}

#[derive(Clone, Debug)]
struct Home(PathBuf);

tokio::task_local! {
    static WIZARD_STEP: Cell<u8>;
    static WIZARD_APPROVAL_WAIT: Cell<bool>;
}

fn wizard_step(step: u8, title: &str) {
    let _ = WIZARD_STEP.try_with(|current| current.set(step));
    if json_out::active() {
        json_out::step_started(step, title);
    } else {
        ui::step(step, 6, title);
    }
}

fn set_wizard_step(step: u8) {
    let _ = WIZARD_STEP.try_with(|current| current.set(step));
}

async fn run_wizard<F>(
    home: &Home,
    invitation: Option<&str>,
    no_wait: bool,
    operation: F,
) -> Result<ExitCode>
where
    F: Future<Output = Result<ExitCode>>,
{
    // The operation lives on the heap, so the scopes below do not copy it in every poll frame of a
    // debug build.
    let operation = Box::pin(operation);
    if !wizard_enabled(no_wait) {
        return operation.await;
    }

    let initial_step = if home.file("enrolment.json").exists() {
        4
    } else {
        1
    };
    WIZARD_STEP
        .scope(Cell::new(initial_step), WIZARD_APPROVAL_WAIT.scope(Cell::new(false), async {
            tokio::select! {
                () = host::interrupted(), if !WIZARD_APPROVAL_WAIT.try_with(Cell::get).unwrap_or(false) => {
                    print_stopped(home, invitation);
                    Err(Interrupted.into())
                },
                result = operation => {
                    if !json_out::active()
                        && !matches!(&result, Ok(code) if *code == ExitCode::SUCCESS)
                        && !result.as_ref().is_err_and(host::is_interrupt)
                    {
                        print_stopped(home, invitation);
                    }
                    result
                },
            }
        }))
        .await
}

fn print_stopped(home: &Home, invitation: Option<&str>) {
    let step = WIZARD_STEP.try_with(Cell::get).unwrap_or(1);
    print_stopped_at(home, invitation, step);
}

fn print_stopped_at(home: &Home, invitation: Option<&str>, step: u8) {
    let command = client_command(&home.0);
    let enrolled = home
        .read_json::<Enrolment>("enrolment.json")
        .ok()
        .flatten()
        .is_some();
    let continuation = if enrolled {
        format!("{command} join")
    } else if let Some(invitation) = invitation {
        format!("{command} join {}", shell_quote_arg(invitation))
    } else {
        format!("{command} join {}", shell_quote_arg("<invitation from IT>"))
    };
    println!("{}", stopped_message(step, &continuation));
}

fn stopped_message(step: u8, continuation: &str) -> String {
    format!("Stopped at [{step}/6]. Continue with: {continuation}")
}

/// The directory of VPN credential generations, the selected generation, and its files,
/// CA first.
const VPN_DIR: &str = vpn_names::DIR;
const VPN_CURRENT: &str = vpn_names::CURRENT;
#[cfg(windows)]
const VPN_FLAT_STALE: &str = vpn_names::FLAT_STALE;
const VPN_FILES: [&str; 2] = vpn_names::FILES;
/// Written (and synced) in the client home before a removal deletes anything. While it exists,
/// recovery finishes the deletion and never restores the pair; only the install of a later
/// accepted claim removes it.
const VPN_REMOVAL_MARKER: &str = "vpn-removal-pending";

#[cfg(test)]
thread_local! {
    /// The number of install steps left before a test interrupts the process, if it does.
    static INTERRUPT_AFTER: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

#[cfg(all(test, windows))]
thread_local! {
    static VPN_RENAME_ERROR: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

/// Where an interruption could leave the installed files half changed. A test can stop the
/// install here as if the process were killed.
fn interruption_point() {
    #[cfg(test)]
    INTERRUPT_AFTER.with(|left| match left.get() {
        Some(0 | 1) => {
            left.set(None);
            panic!("interrupted");
        }
        Some(n) => left.set(Some(n - 1)),
        None => {}
    });
}

#[cfg(windows)]
struct VpnLock(std::fs::File);

#[cfg(windows)]
impl Drop for VpnLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// Removes a file or a link. Returns whether there was one.
fn remove_file_if_exists(path: &Path) -> Result<bool> {
    match home_fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| path.display().to_string()),
    }
}

impl Home {
    fn new(dir: Option<PathBuf>) -> Result<Home> {
        match dir {
            Some(dir) => Ok(Home(dir)),
            None => Ok(Home(default_home_dir(user_profile())?)),
        }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn read_json<T: for<'de> Deserialize<'de>>(&self, name: &str) -> Result<Option<T>> {
        let path = self.file(name);
        match home_fs::read(&path) {
            Ok(bytes) => Ok(Some(
                serde_json::from_slice(&bytes).with_context(|| format!("{}", path.display()))?,
            )),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("{}", path.display())),
        }
    }

    /// Replaces `name` in one step: the bytes go to a synced temporary file beside it, which is
    /// renamed over it. A crash leaves the old file or the new one, never a part of either.
    fn write(&self, name: &str, bytes: &[u8]) -> Result<PathBuf> {
        let path = self.file(name);
        let temp = write_temporary(&path, bytes, None)?;
        if let Err(error) = home_fs::rename(&temp, &path) {
            let _ = home_fs::remove_file(&temp);
            return Err(error).with_context(|| format!("{}", path.display()));
        }
        Ok(path)
    }

    /// Installs a VPN CA and certificate as one generation (R7-L2).
    /// Unix selects it through a symlink, with flat paths linked into that generation.
    /// Windows selects it through a pointer file, then copies the flat files one at a time.
    /// Windows flat copies may lag after a failed replacement; recovery retries them.
    fn install_vpn_pair(&self, ca: &[u8], cert: &[u8]) -> Result<()> {
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (ca, cert);
            bail!("installing the VPN pair is not supported on this OS yet");
        }
        #[cfg(windows)]
        {
            let _lock = self.lock_vpn()?;
            self.recover_vpn_locked()?;
            self.clear_vpn_removal_marker()?;
            let vpn = self.file(VPN_DIR);
            if self.vpn_generation(VPN_CURRENT)?.is_none()
                && let (Ok(old_ca), Ok(old_cert)) = (
                    home_fs::read(&self.file(VPN_FILES[0])),
                    home_fs::read(&self.file(VPN_FILES[1])),
                )
            {
                let baseline = self.write_windows_vpn_generation(&old_ca, &old_cert)?;
                Self::replace_vpn_file(&vpn.join(VPN_CURRENT), baseline.as_bytes())?;
            }
            let generation = self.write_windows_vpn_generation(ca, cert)?;
            if let Some(current) = self.vpn_generation(VPN_CURRENT)? {
                Self::replace_vpn_file(&vpn.join("previous"), current.as_bytes())?;
            }
            Self::replace_vpn_file(&vpn.join(VPN_CURRENT), generation.as_bytes())?;
            self.recover_vpn_locked()
        }
        #[cfg(unix)]
        {
            self.recover_vpn()?;
            self.clear_vpn_removal_marker()?;
            if !self.file(VPN_DIR).join(VPN_CURRENT).exists()
                && let (Ok(ca), Ok(cert)) = (
                    std::fs::read(self.file(VPN_FILES[0])),
                    std::fs::read(self.file(VPN_FILES[1])),
                )
            {
                self.switch_vpn_generation(&ca, &cert)?;
                self.link_vpn_files()?;
            }
            self.switch_vpn_generation(ca, cert)?;
            self.link_vpn_files()?;
            self.recover_vpn()
        }
    }

    /// Writes a new generation and points `vpn/current` at it.
    #[cfg(unix)]
    fn switch_vpn_generation(&self, ca: &[u8], cert: &[u8]) -> Result<()> {
        let vpn = self.file(VPN_DIR);
        let generation = vpn_names::generation(
            i64::try_from(time::OffsetDateTime::now_utc().unix_timestamp_nanos())
                .context("clock")?,
            std::process::id(),
        );
        let dir = vpn.join(&generation);
        std::fs::create_dir_all(&vpn).with_context(|| vpn.display().to_string())?;
        mark_vpn_folder(&vpn)?;
        std::fs::create_dir_all(&dir).with_context(|| dir.display().to_string())?;
        mark_vpn_folder(&dir)?;
        for (name, bytes) in VPN_FILES.iter().zip([ca, cert]) {
            let mut file = std::fs::File::create(dir.join(name))?;
            file.write_all(bytes)?;
            file.sync_all()?;
            interruption_point();
        }
        std::fs::File::open(&dir)?.sync_all()?;
        let link = vpn.join(vpn_names::temporary(
            VPN_CURRENT,
            &std::process::id().to_string(),
        ));
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&generation, &link)?;
        interruption_point();
        std::fs::rename(&link, vpn.join(VPN_CURRENT))
            .with_context(|| vpn.join(VPN_CURRENT).display().to_string())?;
        interruption_point();
        std::fs::File::open(&vpn)?.sync_all()?;
        Ok(())
    }

    /// Deletes the installed VPN generation: the documented files, `vpn/current` and every
    /// generation. Returns whether it deleted anything. A durable marker goes first, so an
    /// interrupted deletion is finished by recovery and never undone. A later accepted claim
    /// installs a new pair and clears the marker. The caller holds the claim lock.
    fn remove_vpn_pair(&self) -> Result<bool> {
        #[cfg(not(any(unix, windows)))]
        {
            Ok(false)
        }
        #[cfg(windows)]
        {
            if !self.vpn_removal_pending() && !self.vpn_pair_present() {
                return Ok(false);
            }
            let _lock = self.lock_vpn()?;
            self.begin_vpn_removal()?;
            self.finish_vpn_removal()
        }
        #[cfg(unix)]
        {
            if !self.vpn_removal_pending() && !self.vpn_pair_present() {
                return Ok(false);
            }
            self.begin_vpn_removal()?;
            self.finish_vpn_removal()
        }
    }

    /// Whether a removal would delete something: any file of the pair is still there.
    fn vpn_removal_owed(&self) -> bool {
        #[cfg(any(unix, windows))]
        {
            self.vpn_pair_present()
        }
        #[cfg(not(any(unix, windows)))]
        {
            false
        }
    }

    fn vpn_removal_pending(&self) -> bool {
        home_fs::exists(&self.file(VPN_REMOVAL_MARKER))
    }

    /// Whether any generation, temporary file or documented file exists.
    #[cfg(any(unix, windows))]
    fn vpn_pair_present(&self) -> bool {
        VPN_FILES
            .iter()
            .any(|name| home_fs::exists(&self.file(name)))
            || {
                let vpn = self.file(VPN_DIR);
                match home_fs::list(&vpn) {
                    Ok(entries) => entries
                        .iter()
                        .any(|entry| entry.name != "write.lock" && entry.name != vpn_names::MARKER),
                    // Under a protection a refused listing, such as a link, is not proof of an
                    // empty folder: count the pair as present so the removal fails loudly.
                    Err(error) => {
                        error.kind() != std::io::ErrorKind::NotFound && home_fs::is_protected(&vpn)
                    }
                }
            }
    }

    /// Records the intent to delete, durably: the file and then its directory entry reach disk
    /// before anything is deleted.
    #[cfg(any(unix, windows))]
    fn begin_vpn_removal(&self) -> Result<()> {
        if self.vpn_removal_pending() {
            return Ok(());
        }
        let path = self.file(VPN_REMOVAL_MARKER);
        let mut file = home_fs::open(&path, home_fs::Open::Truncate)
            .with_context(|| path.display().to_string())?;
        file.write_all(b"removing\n")?;
        file.sync_all()?;
        drop(file);
        #[cfg(unix)]
        std::fs::File::open(&self.0)?.sync_all()?;
        interruption_point();
        Ok(())
    }

    /// Removes the marker once a new pair is about to be installed.
    #[cfg(any(unix, windows))]
    fn clear_vpn_removal_marker(&self) -> Result<()> {
        if remove_file_if_exists(&self.file(VPN_REMOVAL_MARKER))? {
            #[cfg(unix)]
            std::fs::File::open(&self.0)?.sync_all()?;
        }
        Ok(())
    }

    /// Completes a marked deletion; safe to repeat after any interruption. Returns whether this
    /// call deleted anything. On Windows the caller holds the VPN lock.
    #[cfg(any(unix, windows))]
    fn finish_vpn_removal(&self) -> Result<bool> {
        let vpn = self.file(VPN_DIR);
        let mut removed = false;
        // Windows: the pointers go first, so that no recovery can copy the pair back. Unix: the
        // documented files are links into `vpn/current`, so they go first.
        #[cfg(windows)]
        for pointer in [VPN_CURRENT, "previous"] {
            removed |= remove_file_if_exists(&vpn.join(pointer))?;
            interruption_point();
        }
        for name in VPN_FILES {
            removed |= remove_file_if_exists(&self.file(name))?;
            interruption_point();
        }
        #[cfg(unix)]
        {
            removed |= remove_file_if_exists(&vpn.join(VPN_CURRENT))?;
            interruption_point();
        }
        removed |= self.remove_vpn_leftovers(&vpn)?;
        Ok(removed)
    }

    /// Every generation, and every temporary file, below `vpn/`. Keeps the directory and the
    /// Windows write lock.
    #[cfg(any(unix, windows))]
    fn remove_vpn_leftovers(&self, vpn: &Path) -> Result<bool> {
        let entries = match home_fs::list(vpn) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e).with_context(|| vpn.display().to_string()),
        };
        let mut removed = false;
        for entry in entries {
            if entry.name == "write.lock" || entry.name == vpn_names::MARKER {
                continue;
            }
            let path = vpn.join(&entry.name);
            if entry.directory {
                home_fs::remove_dir_all(&path)
            } else {
                home_fs::remove_file(&path)
            }
            .with_context(|| path.display().to_string())?;
            removed = true;
            interruption_point();
        }
        Ok(removed)
    }

    /// Makes each documented VPN file a link into `vpn/current/`, replacing a plain file.
    #[cfg(unix)]
    fn link_vpn_files(&self) -> Result<()> {
        for name in VPN_FILES {
            let target = Path::new(VPN_DIR).join(VPN_CURRENT).join(name);
            let path = self.file(name);
            if std::fs::read_link(&path).is_ok_and(|t| t == target) {
                continue;
            }
            let link = self.file(&vpn_names::temporary(name, &std::process::id().to_string()));
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink(&target, &link)?;
            std::fs::rename(&link, &path).with_context(|| path.display().to_string())?;
            interruption_point();
        }
        std::fs::File::open(&self.0)?.sync_all()?;
        Ok(())
    }

    /// Restores one whole VPN pair after an interrupted install: keeps only the generation
    /// `vpn/current` points at, and links the documented files to it. Does nothing in a home
    /// that has never installed a generation.
    #[cfg(unix)]
    fn recover_vpn(&self) -> Result<()> {
        if self.vpn_removal_pending() {
            self.finish_vpn_removal()?;
            return Ok(());
        }
        let vpn = self.file(VPN_DIR);
        let entries = match std::fs::read_dir(&vpn) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e).with_context(|| vpn.display().to_string()),
        };
        let current = std::fs::read_link(vpn.join(VPN_CURRENT)).ok();
        for entry in entries {
            let entry = entry?;
            let name = PathBuf::from(entry.file_name());
            if name == Path::new(VPN_CURRENT)
                || name == Path::new(vpn_names::MARKER)
                || current.as_ref() == Some(&name)
            {
                continue;
            }
            let path = entry.path();
            if entry.file_type()?.is_dir() {
                std::fs::remove_dir_all(&path)
            } else {
                std::fs::remove_file(&path)
            }
            .with_context(|| path.display().to_string())?;
        }
        if current.is_some() {
            self.link_vpn_files()?;
        }
        Ok(())
    }

    #[cfg(windows)]
    fn write_windows_vpn_generation(&self, ca: &[u8], cert: &[u8]) -> Result<String> {
        let vpn = self.file(VPN_DIR);
        let generation = vpn_names::generation(
            i64::try_from(time::OffsetDateTime::now_utc().unix_timestamp_nanos())
                .context("clock")?,
            std::process::id(),
        );
        let dir = vpn.join(&generation);
        home_fs::create_dir_all(&vpn)?;
        mark_vpn_folder(&vpn)?;
        home_fs::create_dir(&dir)?;
        mark_vpn_folder(&dir)?;
        for (name, bytes) in VPN_FILES.iter().zip([ca, cert]) {
            let mut file = home_fs::open(&dir.join(name), home_fs::Open::CreateNew)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            interruption_point();
        }
        Ok(generation)
    }

    #[cfg(windows)]
    fn replace_vpn_file(path: &Path, bytes: &[u8]) -> Result<()> {
        let temp = path.with_file_name(vpn_names::temporary(
            &path.file_name().context("VPN file name")?.to_string_lossy(),
            &format!(
                "{}-{}",
                std::process::id(),
                i64::try_from(time::OffsetDateTime::now_utc().unix_timestamp_nanos())
                    .context("clock")?
            ),
        ));
        let mut file = home_fs::open(&temp, home_fs::Open::CreateNew)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        interruption_point();
        // Rust uses MoveFileExW with MOVEFILE_REPLACE_EXISTING on Windows.
        #[cfg(test)]
        VPN_RENAME_ERROR.with(|target| -> Result<()> {
            if target.borrow().as_deref() == Some(path) {
                target.replace(None);
                return Err(std::io::Error::from_raw_os_error(32).into());
            }
            Ok(())
        })?;
        home_fs::rename(&temp, path).with_context(|| path.display().to_string())?;
        interruption_point();
        Ok(())
    }

    #[cfg(windows)]
    fn lock_vpn(&self) -> Result<VpnLock> {
        let file = self.open_vpn_lock()?;
        file.lock().context("lock VPN files")?;
        Ok(VpnLock(file))
    }

    #[cfg(windows)]
    fn try_lock_vpn(&self) -> Result<Option<VpnLock>> {
        let file = self.open_vpn_lock()?;
        match file.try_lock() {
            Ok(()) => Ok(Some(VpnLock(file))),
            Err(std::fs::TryLockError::WouldBlock) => Ok(None),
            Err(std::fs::TryLockError::Error(error)) => Err(error).context("lock VPN files"),
        }
    }

    #[cfg(windows)]
    fn open_vpn_lock(&self) -> Result<std::fs::File> {
        let vpn = self.file(VPN_DIR);
        home_fs::create_dir_all(&vpn)?;
        mark_vpn_folder(&vpn)?;
        Ok(home_fs::open(&vpn.join("write.lock"), home_fs::Open::Lock)?)
    }

    #[cfg(windows)]
    fn recover_vpn_at_startup(&self) -> Result<bool> {
        if !home_fs::exists(&self.file(VPN_DIR)) && !self.vpn_removal_pending() {
            return Ok(true);
        }
        let Some(_lock) = self.try_lock_vpn()? else {
            return Ok(false);
        };
        self.recover_vpn_locked()?;
        Ok(true)
    }

    #[cfg(windows)]
    fn recover_vpn(&self) -> Result<()> {
        // A command such as uninstall must not recreate a missing home.
        if !home_fs::exists(&self.file(VPN_DIR)) && !self.vpn_removal_pending() {
            return Ok(());
        }
        let _lock = self.lock_vpn()?;
        self.recover_vpn_locked()
    }

    #[cfg(windows)]
    fn vpn_generation(&self, pointer: &str) -> Result<Option<String>> {
        match home_fs::read(&self.file(VPN_DIR).join(pointer)) {
            Ok(bytes) => {
                let name = String::from_utf8(bytes).context("VPN generation is not UTF-8")?;
                if name.is_empty() || !name.bytes().all(|b| b.is_ascii_digit() || b == b'-') {
                    bail!("invalid VPN generation name");
                }
                Ok(Some(name))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).context("read VPN generation"),
        }
    }

    #[cfg(windows)]
    fn recover_vpn_locked(&self) -> Result<()> {
        if self.vpn_removal_pending() {
            self.finish_vpn_removal()?;
            return Ok(());
        }
        let vpn = self.file(VPN_DIR);
        let current = self.vpn_generation(VPN_CURRENT)?;
        let previous = self.vpn_generation("previous")?;
        // Read the complete selected pair before changing either documented file.
        let pair = current
            .as_ref()
            .map(|name| -> Result<_> {
                let dir = vpn.join(name);
                Ok([
                    home_fs::read(&dir.join(VPN_FILES[0]))?,
                    home_fs::read(&dir.join(VPN_FILES[1]))?,
                ])
            })
            .transpose()?;
        if let Some(pair) = pair {
            for (name, bytes) in VPN_FILES.iter().zip(pair) {
                let path = self.file(name);
                let refresh = (|| -> Result<()> {
                    match home_fs::read(&path) {
                        Ok(existing) if existing == bytes => return Ok(()),
                        Ok(_) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => return Err(e).with_context(|| path.display().to_string()),
                    }
                    Self::replace_vpn_file(&path, &bytes)
                })();
                if let Err(error) = refresh {
                    let marker = vpn.join(VPN_FLAT_STALE);
                    let marker_error = home_fs::open(&marker, home_fs::Open::Truncate)
                        .and_then(|mut file| file.write_all(b"stale"))
                        .err();
                    return Err(error).with_context(|| {
                        let message = format!(
                            "cannot replace {}; close the program that holds it and run check again",
                            path.display()
                        );
                        match marker_error {
                            Some(marker_error) => format!(
                                "{message}; could not record stale flat copies at {}: {marker_error}",
                                marker.display()
                            ),
                            None => message,
                        }
                    });
                }
            }
            home_fs::remove_file(&vpn.join(VPN_FLAT_STALE)).or_else(|error| {
                if error.kind() == std::io::ErrorKind::NotFound {
                    Ok(())
                } else {
                    Err(error)
                }
            })?;
        }
        for parent in [&self.0, &vpn] {
            let entries = match home_fs::list(parent) {
                Ok(entries) => entries,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e).with_context(|| parent.display().to_string()),
            };
            for entry in entries {
                let name = entry.name.to_string_lossy();
                let temporary = if parent == &vpn {
                    vpn_names::is_pointer_temporary(&name)
                } else {
                    vpn_names::is_flat_temporary(&name)
                };
                let old_generation = parent == &vpn
                    && entry.directory
                    && current.as_deref() != Some(name.as_ref())
                    && previous.as_deref() != Some(name.as_ref());
                if old_generation {
                    home_fs::remove_dir_all(&parent.join(&entry.name))?;
                } else if temporary {
                    home_fs::remove_file(&parent.join(&entry.name))?;
                }
            }
        }
        Ok(())
    }

    #[cfg(not(any(unix, windows)))]
    fn recover_vpn(&self) -> Result<()> {
        Ok(())
    }

    /// A file that must be there: a missing one names its path in the error.
    fn read_file(&self, name: &str) -> Result<Vec<u8>> {
        let path = self.file(name);
        home_fs::read(&path).with_context(|| format!("{}", path.display()))
    }

    fn read_text(&self, name: &str) -> Result<Option<String>> {
        let path = self.file(name);
        let text = home_fs::read(&path).and_then(|bytes| {
            String::from_utf8(bytes)
                .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
        });
        match text {
            Ok(text) => Ok(Some(text)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("{}", path.display())),
        }
    }

    /// The last checkpoint this device verified. It was verified when stored, so it is trusted as is.
    fn checkpoint(&self) -> Result<Option<Checkpoint>> {
        self.read_text(LOG_CHECKPOINT)?
            .map(|text| -> Result<Checkpoint> {
                let note = Note::parse(&text)?;
                Ok(Checkpoint::parse(&note.text)?)
            })
            .transpose()
            .with_context(|| format!("{}", self.file(LOG_CHECKPOINT).display()))
    }

    /// A v0.1.0 hash-chain head with no Merkle checkpoint next to it.
    fn has_legacy_log_head(&self) -> bool {
        self.file(LEGACY_LOG_HEAD).exists() && !self.file(LOG_CHECKPOINT).exists()
    }

    /// The manifest this owner signed: the stored text, checked against the signed hash.
    fn signed_manifest(&self) -> Result<Manifest> {
        self.manifest_signed_in(&self.enrolment()?)
    }

    /// `signed_manifest` for a caller that holds the enrolment already.
    fn manifest_signed_in(&self, enrolment: &Enrolment) -> Result<Manifest> {
        let manifest = Manifest::parse(&self.read_file("manifest.toml")?)?;
        if manifest.hash() != &enrolment.manifest {
            return Err(stored_manifest_mismatch(
                self,
                manifest.hash(),
                &enrolment.manifest,
            ));
        }
        Ok(manifest)
    }

    fn enrolment(&self) -> Result<Enrolment> {
        self.read_json("enrolment.json")?
            .context("not enrolled; run `open-pact-client join <invitation from IT>` first")
    }
}

/// Puts the marker file in a folder that the VPN writer made, so that uninstall can tell it from a
/// folder of the owner that has the same name. A marker that is there already stays.
fn mark_vpn_folder(folder: &Path) -> Result<()> {
    let marker = folder.join(vpn_names::MARKER);
    match home_fs::open(&marker, home_fs::Open::CreateNew) {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error).with_context(|| marker.display().to_string()),
    }
}

fn current_os() -> Result<Os> {
    match std::env::consts::OS {
        "macos" => Ok(Os::Macos),
        "windows" => Ok(Os::Windows),
        "linux" => Ok(Os::Linux),
        other => bail!("unsupported OS {other}"),
    }
}

fn virtualized() -> Virtualized {
    let probe = if cfg!(target_os = "macos") {
        std::process::Command::new("sysctl")
            .args(["-n", "kern.hv_vmm_present"])
            .output()
    } else {
        std::process::Command::new("systemd-detect-virt")
            .arg("--quiet")
            .output()
    };
    match probe {
        Ok(out) if cfg!(target_os = "macos") && out.stdout.trim_ascii() == b"1" => Virtualized::Yes,
        Ok(out) if !cfg!(target_os = "macos") && out.status.success() => Virtualized::Yes,
        _ => Virtualized::No,
    }
}

fn collect_results(
    manifest: &Manifest,
    os: Os,
    device_config: Option<&device_config::DeviceConfig>,
    run: checks::Run<'_>,
) -> BTreeMap<String, open_pact_core::ControlValue> {
    disclosable(
        manifest,
        os,
        checks::run(os, &manifest.body().controls, device_config, run),
    )
}

fn disclosable(
    manifest: &Manifest,
    _os: Os,
    mut all: BTreeMap<String, open_pact_core::ControlValue>,
) -> BTreeMap<String, open_pact_core::ControlValue> {
    manifest
        .body()
        .controls
        .iter()
        .filter_map(|c| {
            let value = all.remove(&c.id)?;
            if c.output.contains(&value) {
                return Some((c.id.clone(), value));
            }
            if value == "n/a" {
                let unknown = open_pact_core::ControlValue::from("unknown");
                if c.output.contains(&unknown) {
                    return Some((c.id.clone(), unknown));
                }
            }
            None
        })
        .collect()
}

/// Probes and sends `virtualized` only if the signed manifest discloses it.
fn disclosable_virtualized(
    manifest: &Manifest,
    probe: impl FnOnce() -> Virtualized,
) -> Option<Virtualized> {
    manifest.body().discloses(Metadata::Virtualized).then(probe)
}

/// The checkpoint goes into the claim only if the signed manifest discloses it.
fn disclosable_checkpoint(manifest: &Manifest, cp: Option<Checkpoint>) -> Option<LogCheckpoint> {
    cp.filter(|_| manifest.body().discloses(Metadata::LogCheckpoint))
        .map(|cp| LogCheckpoint {
            size: cp.size,
            root: cp.root,
        })
}

fn base(gateway: &str) -> &str {
    gateway.trim_end_matches('/')
}

fn check_scheme(gateway: &str, insecure_dev: bool) -> Result<()> {
    let url = reqwest::Url::parse(gateway).with_context(|| format!("gateway URL {gateway:?}"))?;
    let host = url.host_str().unwrap_or_default().trim_matches(['[', ']']);
    let local = host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    match url.scheme() {
        "https" => Ok(()),
        "http" if local || insecure_dev => Ok(()),
        "http" => bail!(
            "refusing plain http:// to {gateway}: the invitation code and claims would travel unencrypted. \
             Use https://, or --insecure-dev for a development gateway"
        ),
        other => bail!("unsupported gateway URL scheme {other:?}"),
    }
}

/// The TLS settings of every HTTPS client of this crate. The provider is aws-lc-rs, whose default
/// group list starts with the hybrid X25519MLKEM768 key exchange. The roots are the Mozilla set of
/// the webpki-roots crate plus `extra_roots`, the same trust as reqwest 0.12. The operating system
/// store plays no part: it is a different trust policy, and it can be empty.
fn tls_config(
    extra_roots: &[rustls::pki_types::CertificateDer<'static>],
) -> Result<rustls::ClientConfig> {
    let mut config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(root_store(extra_roots)?)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

fn root_store(
    extra_roots: &[rustls::pki_types::CertificateDer<'static>],
) -> Result<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for root in extra_roots {
        roots.add(root.clone())?;
    }
    Ok(roots)
}

/// A reqwest builder that uses [`tls_config`]. reqwest ignores roots added to a client with
/// preconfigured TLS, so a root goes in `extra_roots`.
pub(crate) fn client_builder(
    extra_roots: &[rustls::pki_types::CertificateDer<'static>],
) -> Result<reqwest::ClientBuilder> {
    Ok(reqwest::Client::builder().use_preconfigured_tls(tls_config(extra_roots)?))
}

const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// The API never redirects, so a redirect cannot move the client from https to http. A stalled
/// gateway ends the request, so a scheduled run cannot hang for ever.
fn http_client() -> Result<reqwest::Client> {
    http_client_with(HTTP_CONNECT_TIMEOUT, HTTP_REQUEST_TIMEOUT)
}

fn http_client_with(connect: Duration, request: Duration) -> Result<reqwest::Client> {
    Ok(client_builder(&[])?
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(connect)
        .timeout(request)
        .build()?)
}

async fn get_text(http: &reqwest::Client, url: String) -> Result<String> {
    http.get(&url)
        .send()
        .await
        .with_context(|| format!("GET {url}"))?
        .error_for_status()?
        .text()
        .await
        .with_context(|| format!("GET {url}"))
}

async fn get_json<T: for<'de> Deserialize<'de>>(http: &reqwest::Client, url: String) -> Result<T> {
    http.get(&url)
        .send()
        .await
        .with_context(|| format!("GET {url}"))?
        .error_for_status()?
        .json()
        .await
        .with_context(|| format!("GET {url}"))
}

fn write_summary(
    output: &mut impl Write,
    manifest: &Manifest,
    company_fingerprint: &str,
    os: Os,
) -> std::io::Result<()> {
    let b = manifest.body();
    let list = |set: &mut dyn Iterator<Item = String>| set.collect::<Vec<_>>().join(", ");
    writeln!(
        output,
        "  Issuer       {}, valid from {}",
        b.issuer, b.valid_from
    )?;
    writeln!(output, "  Controller   {}", b.data_controller)?;
    writeln!(
        output,
        "  Recipients   {}",
        list(&mut b.claim_recipients.iter().cloned())
    )?;
    writeln!(output, "  Retention    claims kept {}", b.claim_retention)?;
    writeln!(
        output,
        "  Metadata     {}",
        list(&mut b.disclosed_metadata.iter().map(ToString::to_string))
    )?;
    writeln!(
        output,
        "  Claims       valid {}, unknown results tolerated for {}, minimum trust {:?}",
        b.claim_max_age, b.unknown_grace, b.min_trust_level
    )?;
    writeln!(output, "  Manifest     {}", manifest.hash())?;
    match &b.schedule {
        Some(schedule) => writeln!(output, "  {schedule}")?,
        None => writeln!(
            output,
            "  Automatic claims: none. You send claims by hand with `check`"
        )?,
    }
    writeln!(
        output,
        "  Company key  {}  (matches your invitation)",
        company_fingerprint
    )?;
    if let Some(policy) = &b.log {
        let witnesses = list(&mut policy.witnesses.iter().map(|w| w.name.clone()));
        writeln!(
            output,
            "  Witnesses    {}",
            if witnesses.is_empty() {
                "none"
            } else {
                &witnesses
            }
        )?;
        writeln!(output, "  Quorum       {}", policy.witness_quorum)?;
        writeln!(
            output,
            "  Split views  {}",
            if policy.allow_split_views {
                "allowed"
            } else {
                "not allowed"
            }
        )?;
    }
    let required = |c: &&open_pact_core::Control| c.required.get(&os).map(ToString::to_string);
    let (not_applicable, applicable): (Vec<_>, Vec<_>) = b
        .controls
        .iter()
        .partition(|c| required(c).as_deref() == Some("n/a"));
    let (enforced, reported): (Vec<_>, Vec<_>) =
        applicable.into_iter().partition(|c| required(c).is_some());
    let width = b.controls.iter().map(|c| c.id.len()).max().unwrap_or(0);
    let ui = ui::styled();
    let mut show = |title: String, controls: &[&open_pact_core::Control]| -> std::io::Result<()> {
        if controls.is_empty() {
            return Ok(());
        }
        writeln!(output, "\n  {}", ui::bold(&title, ui))?;
        for c in controls {
            let rule = required(c).map_or(String::new(), |r| format!("must be {r}, "));
            writeln!(output, "    {:<width$}  {rule}grace {}", c.id, c.grace)?;
            if let Some(why) = c
                .description
                .as_deref()
                .or_else(|| open_pact_core::builtin_about(&c.check))
            {
                writeln!(output, "    {:<width$}  why: {why}", "")?;
            }
            writeln!(output, "    {:<width$}  reports: {}", "", c.output)?;
        }
        Ok(())
    };
    show(
        format!("Required on this {os} device ({})", enforced.len()),
        &enforced,
    )?;
    show(
        format!("Reported, not required ({})", reported.len()),
        &reported,
    )?;
    if !not_applicable.is_empty() {
        writeln!(
            output,
            "\n  {}\n    {}",
            ui::bold(
                &format!("Not checked on {os}, always n/a ({})", not_applicable.len()),
                ui
            ),
            list(&mut not_applicable.iter().map(|c| c.id.clone()))
        )?;
    }
    writeln!(output)?;
    Ok(())
}

/// Prints the manifest summary. Under `--json` it goes to the note buffer like any other text, so
/// stdout keeps only JSON.
fn print_summary(manifest: &Manifest, company_fingerprint: &str, os: Os) -> Result<()> {
    let mut text = Vec::new();
    write_summary(&mut text, manifest, company_fingerprint, os)?;
    print!("{}", String::from_utf8(text)?);
    Ok(())
}

/// One built-in check in `manifest builtins --json`. The fields print in this order.
#[derive(Serialize)]
struct BuiltinEntry<'a> {
    check: String,
    id: &'a str,
    about: &'a str,
}

/// The built-in checks this client runs with their default text, in BUILTINS order: one line per
/// check, or with `json` one array.
fn manifest_builtins(json: bool) -> Result<String> {
    let entries: Vec<BuiltinEntry> = open_pact_core::builtin_defaults()
        .map(|(id, version, about)| BuiltinEntry {
            check: format!("builtin:{id}@{version}"),
            id,
            about,
        })
        .collect();
    if json {
        return Ok(format!("{}\n", serde_json::to_string(&entries)?));
    }
    Ok(entries
        .iter()
        .map(|entry| format!("{}  {}\n", entry.check, entry.about))
        .collect())
}

fn manifest_show(home: &Home) -> Result<String> {
    let enrolment = home.enrolment()?;
    let manifest_path = std::path::absolute(home.file("manifest.toml"))?;
    let manifest = home.signed_manifest()?;
    let company = home.read_text(COMPANY_KEY)?.context(
        "this device has no pinned company key; run `open-pact-client join <invitation from IT>`",
    )?;
    let mut output = Vec::new();
    write_summary(&mut output, &manifest, company.trim(), current_os()?)?;
    writeln!(output, "Signed hash  {}", enrolment.manifest)?;
    writeln!(
        output,
        "Full text    {}  (open it and read all of it)",
        manifest_path.display()
    )?;
    if let Some(index) = enrolment.log_entries.map(|entries| entries.manifest) {
        writeln!(output, "Transparency log entry  #{index}")?;
    } else {
        writeln!(
            output,
            "Transparency log entry index is not stored locally. Verify it with: {} log prove",
            client_command(&home.0)
        )?;
    }
    Ok(String::from_utf8(output)?)
}

async fn confirm(question: &str) -> Result<bool> {
    let question = question.to_string();
    let input = host::input();
    let (send, receive) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let mut output = std::io::stdout();
        let result = confirm_from(question, &mut input(), &mut output);
        let _ = send.send(result);
    });
    Ok(receive.await.context("confirmation input stopped")??)
}

fn confirm_from(
    question: String,
    input: &mut impl std::io::BufRead,
    output: &mut impl Write,
) -> std::io::Result<bool> {
    loop {
        write!(output, "{question} [y/N] ")?;
        output.flush()?;
        let mut answer = String::new();
        if input.read_line(&mut answer)? == 0 {
            return Ok(false);
        }
        match answer.trim().to_ascii_lowercase().as_str() {
            "" | "n" | "no" => return Ok(false),
            "y" | "yes" => return Ok(true),
            _ => writeln!(output, "Answer y or n.")?,
        }
    }
}

enum LogSync {
    Verified(Checkpoint, OwnEntries),
    /// The gateway holds the acceptance of the manifest it enforces, which this device has not
    /// signed yet. The owner runs `accept`; nothing is wrong with the log.
    AcceptPending(ManifestHash),
    Alarm(String),
}

fn alarm(e: impl std::fmt::Display) -> LogSync {
    LogSync::Alarm(e.to_string())
}

fn read_optional_file(path: &Path) -> Result<Option<Vec<u8>>> {
    match home_fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("read {}", path.display())),
    }
}

fn write_temporary(
    path: &Path,
    bytes: &[u8],
    permissions: Option<std::fs::Permissions>,
) -> Result<PathBuf> {
    let parent = path.parent().context("file has no parent directory")?;
    home_fs::create_dir_all(parent)?;
    let name = path
        .file_name()
        .context("file has no name")?
        .to_string_lossy();
    let temporary = parent.join(format!("{name}.{}.tmp", uuid::Uuid::new_v4()));
    let result = (|| -> Result<PathBuf> {
        let mut file = home_fs::open(&temporary, home_fs::Open::CreateNew)
            .with_context(|| format!("create {}", temporary.display()))?;
        if let Some(permissions) = permissions {
            file.set_permissions(permissions)?;
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        Ok(temporary.clone())
    })();
    if result.is_err() {
        let _ = home_fs::remove_file(&temporary);
    }
    result
}

/// What the gateway says for an unknown, an expired, a used and someone else's invitation.
const INVALID_INVITATION_REASON: &str = "invalid or used invitation";

/// The last line of a refused invitation, the one an app shows. It does not tell the causes apart.
pub const INVITATION_REFUSED: &str = "The invitation was refused. It has expired or it was already used. Get a new invitation from the join page and try again.";

/// Whether the gateway refused the enrolment because of the invitation.
fn invitation_refused(status: reqwest::StatusCode, body: &Value) -> bool {
    status == reqwest::StatusCode::FORBIDDEN
        && body["reasons"].as_array().is_some_and(|reasons| {
            reasons
                .iter()
                .any(|reason| reason == INVALID_INVITATION_REASON)
        })
}

/// The client's folder inside the user's profile: `.config/open-pact`.
fn default_home_dir(profile: Option<PathBuf>) -> Result<PathBuf> {
    let profile = profile.context(if cfg!(windows) {
        "USERPROFILE is not set"
    } else {
        "HOME is not set"
    })?;
    Ok(profile.join(".config/open-pact"))
}

/// The folder of the user's own profile, where `~` points.
fn user_profile() -> Option<PathBuf> {
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from)
}

/// What the owner chose in wizard step 5.
#[derive(Clone, Debug, PartialEq)]
struct SetupChoices {
    auto_send: bool,
    run_as: device_config::RunAs,
    /// The job that step 5 stops, as the OS registers it. Only when sending is off.
    stop: Option<device_config::StoppedJob>,
}

/// What step 5 knows before it asks.
struct SetupContext {
    manifest: Manifest,
    os: Os,
    current: device_config::DeviceConfig,
    /// This process runs elevated on Windows.
    elevated: bool,
    /// The job that a join with sending off stops, from how the OS registers it now.
    stop: Option<device_config::StoppedJob>,
    /// Why the registration could not be read or told apart: a join with sending off refuses then.
    stop_error: Option<String>,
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
fn after_approval_actions(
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
struct PlanInputs<'a> {
    home: &'a Home,
    manifest: &'a Manifest,
    gateway: &'a str,
    os: Os,
    elevated: bool,
    software_key: bool,
    auto_send: bool,
    current: &'a device_config::DeviceConfig,
    /// The job that a join with sending off stops: the registration the OS has now.
    stop: Option<device_config::StoppedJob>,
    /// The command stays until IT approves the device (no `--no-wait`).
    waits: bool,
    /// The command goes on after the approval: it has a terminal or an app to ask. Else the rest
    /// of the list is for a later `join`.
    finishes: bool,
    /// Whether the TPM provider opens on this PC. A PC where it does not gets a key file.
    tpm_open: bool,
}

/// Everything joining does, in order: the list that the owner approves with one answer.
fn join_plan(inputs: &PlanInputs<'_>) -> Result<Vec<JoinAction>> {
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
fn join_approval(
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
fn approval_choices(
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
fn setup_answers(context: &SetupContext, answers: &json_out::Answers) -> SetupChoices {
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
fn install_failure(error: &anyhow::Error, system: bool, command: &str) -> SetupFailed {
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
fn failure_parts(error: &anyhow::Error) -> (String, Vec<String>) {
    if json_out::keeps_scripts_aside() {
        let failure = failure_of(error);
        (failure.cause, failure.scripts)
    } else {
        (format!("{error:#}"), Vec::new())
    }
}

/// A step 5 failure whose text has parts, see [`failure_parts`].
fn setup_failed(text: &ItText) -> SetupFailed {
    if json_out::keeps_scripts_aside() {
        SetupFailed(text.cause(), text.scripts())
    } else {
        SetupFailed(text.to_string(), Vec::new())
    }
}

#[cfg(test)]
thread_local! {
    /// A test sets it to make the job step of `apply_setup` fail without touching the OS.
    static FAIL_JOB_STEP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// A test sets it to make the job step succeed and save the choice, without touching the OS.
    static PRETEND_JOB_ON: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The job step that turns sending on, for `join` and for an `accept` that adds a schedule: the
/// same install as `schedule on`, with its output and its SYSTEM and Windows rules.
async fn turn_job_on(
    home: &Home,
    run_as: Option<device_config::RunAs>,
    executable: &Path,
) -> Result<()> {
    #[cfg(test)]
    {
        if FAIL_JOB_STEP.get() {
            bail!("the job step is made to fail by a test");
        }
        if PRETEND_JOB_ON.get() {
            // What `schedule on` saves, without the OS job.
            let _claim_lock = claim::lock(home).await?;
            let mut config = device_config::DeviceConfig::load_or_migrate(home, true)?;
            config.auto_send = true;
            config.owner_chose_off = false;
            config.run_as = run_as.unwrap_or(config.run_as);
            config.system_job_pending = false;
            return config.save(home);
        }
    }
    schedule::turn_on(home, run_as, false, executable, None).await
}

/// What the wizard says when the job did not go. What the owner approved stays, so `join` stops
/// it again.
fn removal_failure(error: &anyhow::Error, command: &str) -> SetupFailed {
    let (cause, scripts) = failure_parts(error);
    SetupFailed(
        format!(
            "The job was not removed: {cause}\nWhat you approved stays. Run `{command} join` to try again."
        ),
        scripts,
    )
}

/// The job that step 5 was to stop is not registered the way the approved list says: another
/// process registered, replaced or removed it since. Step 5 left it alone.
#[derive(Debug)]
struct JobChanged;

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

/// The executable that a read of the job registration names. The registration does not depend on
/// it: the id of the job comes from the home.
fn probe_executable() -> PathBuf {
    std::env::current_exe().unwrap_or_default()
}

/// The job that a join with sending off stops, from how the OS registers it now and not from the
/// flag of the device config. A user job that is loaded without a file cannot be told apart from
/// another one, so it is refused, not ignored. A SYSTEM task is a job whatever `auto_send` says: a
/// task that an administrator left after `schedule off` stays registered. This account reads
/// its registration only when it is elevated; else the job has no identity, and step 5 asks IT to
/// verify it before anything removes it (see `apply_setup`).
fn registered_job(home: &Home, os: Os) -> Result<Option<device_config::StoppedJob>> {
    let jobs = schedule::installed_jobs(home, &probe_executable())?;
    if let Some((id, _)) = jobs.user {
        let Some(identity) = jobs.user_identity else {
            bail!(
                "The job {id} is loaded but its file is missing, so this client cannot tell how it is registered. Nothing was changed. Run `{} schedule off` to remove it, then join again.",
                client_command(&home.0)
            );
        };
        return Ok(Some(device_config::StoppedJob {
            id,
            identity: Some(identity),
            system: false,
        }));
    }
    if let Some(registration) = jobs.system_registration {
        let (id, _) = schedule::job_description(&home.0, device_config::RunAs::System, os)?;
        return Ok(Some(device_config::StoppedJob {
            id,
            identity: match registration {
                schedule::SystemRegistration::Read(identity) => identity,
                schedule::SystemRegistration::Unreadable => None,
            },
            system: true,
        }));
    }
    Ok(None)
}

/// The job that signing with these answers stops: none when sending is on for this manifest.
fn stop_for_join(
    home: &Home,
    os: Os,
    manifest: &Manifest,
    auto_send: bool,
) -> Result<Option<device_config::StoppedJob>> {
    if auto_send && manifest.body().schedule.is_some() {
        return Ok(None);
    }
    registered_job(home, os)
}

/// The approval that the owner gives with these choices, for the manifest that is signed now.
fn approval_of(manifest: &Manifest, choices: &SetupChoices) -> device_config::JoinApproval {
    device_config::JoinApproval {
        manifest: Some(manifest.hash().clone()),
        auto_send: choices.auto_send,
        run_as: choices.run_as,
        stops_job: choices.stop.clone(),
        _legacy_folders: Default::default(),
    }
}

/// Saves the choices, installs or removes the job to match, and only then marks step 5 as done.
/// The approval stays until the first send (step 6) is done: a resume of step 6 asks again when
/// the signed manifest is another one by then (see `first_send_consent`). A job that fails to
/// install or to go ends the step with an error and keeps the approved choices, so the next
/// `join` does the same again. The caller holds the home
/// lock, so no other command of this client changes the job meanwhile; under it the job is read
/// again, and step 5 stops only the job that the approved list names.
async fn apply_setup(home: &Home, choices: SetupChoices, executable: &Path) -> Result<()> {
    // The job that this step stops: the approved one, while it is registered still.
    let mut to_stop = None;
    {
        let _claim_lock = claim::lock(home).await?;
        let mut config = device_config::DeviceConfig::load_or_migrate(home, true)?;
        if !choices.auto_send {
            let now = registered_job(home, current_os()?)?;
            // A job that is gone already is a step done. A job that is another one than the owner
            // approved, or that the list does not name, is not touched.
            if now.is_some() && now != choices.stop {
                return Err(JobChanged.into());
            }
            // A SYSTEM job that this account cannot read cannot be checked against the list. Only
            // IT, from an elevated prompt, verifies it and removes it. Nothing is changed.
            if let Some(job) = &now
                && job.system
                && job.identity.is_none()
            {
                let text = ItText::say(format!(
                    "The SYSTEM job {} runs for this device. This account cannot read it, so it cannot check that it is the job you approved, and it did not touch it.",
                    job.id
                ))
                .then_script(
                    "Ask IT to verify it and remove it from an elevated prompt:",
                    schedule::system_stop_text(&home.0),
                )
                .then_say("What you approved stays.");
                return Err(setup_failed(&text).into());
            }
            to_stop = now;
        }
        // A SYSTEM job needs the machine client, which can be missing. `run_as` changes only when
        // the job is installed, so an active user job keeps running while the owner fixes it.
        // `owner_chose_off` is not written here: only an explicit action of the owner writes it
        // (the join flag, `schedule off`, `schedule on`), never the effective choice of this step.
        let system = choices.auto_send && choices.run_as == device_config::RunAs::System;
        config.system_job_pending = system;
        if !system {
            config.run_as = choices.run_as;
        }
        config.save(home)?;
    }
    if choices.auto_send {
        if let Err(error) = turn_job_on(home, Some(choices.run_as), executable).await {
            return Err(install_failure(
                &error,
                choices.run_as == device_config::RunAs::System,
                &client_command(&home.0),
            )
            .into());
        }
    } else if let Some(stop) = &to_stop
        && let Err(error) = schedule::turn_off_approved(home, executable, stop).await
    {
        // Another process changed the job after the read under the claim lock: nothing was
        // removed, and the owner sees the list that is true now.
        if error.is::<JobChanged>() {
            return Err(error);
        }
        return Err(removal_failure(&error, &client_command(&home.0)).into());
    }
    let _claim_lock = claim::lock(home).await?;
    let mut config = device_config::DeviceConfig::load_or_migrate(home, true)?;
    config.setup_answered = true;
    config.join_unfinished = false;
    if !choices.auto_send {
        // The job is gone or was never there: the flag says so too.
        config.auto_send = false;
        config.system_job_pending = false;
    }
    config.save(home)?;
    Ok(())
}

/// What step 5 shows the owner and the choices it starts from.
fn setup_context(home: &Home) -> Result<SetupContext> {
    let manifest = home.signed_manifest()?;
    let os = current_os()?;
    let current = device_config::DeviceConfig::load_or_migrate(home, true)?;
    let (stop, stop_error) = match registered_job(home, os) {
        Ok(stop) => (stop, None),
        Err(error) => (None, Some(format!("{error:#}"))),
    };
    Ok(SetupContext {
        os,
        current,
        stop,
        stop_error,
        manifest,
        elevated: DeviceKey::process_is_elevated(),
    })
}

tokio::task_local! {
    /// What the owner passed to an interactive `join` with `--auto-send`.
    static JOIN_ANSWERS: json_out::Answers;
}

/// What an interactive join carries: the answers of its flags, on by default.
fn interactive_answers() -> json_out::Answers {
    JOIN_ANSWERS
        .try_with(Clone::clone)
        .unwrap_or_else(|_| json_out::Answers {
            auto_send: true,
            ..json_out::Answers::default()
        })
}

/// The owner's choices of step 5, and whether a saved approval is out of date. A join that waited
/// for IT does what the owner approved when they signed, not what the flags or the elevation of
/// this run would choose. The approval holds for the manifest the owner signed and for the job
/// it names: when the signed manifest is another one (`accept` ran meanwhile), or the job is
/// registered differently, it is out of date. The choices then keep the owner's intent and take
/// the job from the registration now, and the owner approves that list again.
fn setup_choices(context: &SetupContext) -> (SetupChoices, bool) {
    if let Some(approval) = &context.current.join_approval {
        let mut choices =
            approval_choices(approval, &context.manifest, context.current.owner_chose_off);
        let same_manifest = approval.manifest.as_ref() == Some(context.manifest.hash());
        // A job that is gone since the owner approved stopping it is a step done: a run that
        // stopped it and ended before it saved `setup_answered` resumes without asking again.
        let job_changed =
            !choices.auto_send && context.stop.is_some() && choices.stop != context.stop;
        let stale = !same_manifest || job_changed;
        if stale && !choices.auto_send {
            choices.stop = context.stop.clone();
        }
        return (choices, stale);
    }
    let choices = match json_out::answers() {
        Some(answers) => setup_answers(context, &answers),
        None => setup_answers(context, &interactive_answers()),
    };
    (choices, false)
}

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
fn setup_identity(context: &SetupContext, choices: &SetupChoices) -> SetupIdentity {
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

/// The steps of a list in words, the way the owner reads them.
fn action_lines(actions: &[JoinAction]) -> Vec<String> {
    actions.iter().map(ToString::to_string).collect()
}

/// Forgets an approval that no longer describes this device. The owner approves again.
async fn forget_join_approval(home: &Home) -> Result<()> {
    let _claim_lock = claim::lock(home).await?;
    let mut config = device_config::DeviceConfig::load_or_migrate(home, true)?;
    if config.join_approval.take().is_some() {
        // The forgotten approval leaves its join unfinished, also for a profile of an older client.
        config.join_unfinished = true;
        config.save(home)?;
    }
    Ok(())
}

/// Wizard step 5: the job that the owner approved, then the first check.
async fn setup_device(home: &Home, insecure_dev: bool, executable: &Path) -> Result<ExitCode> {
    wizard_step(5, "Set up this device");
    let context = setup_context(home)?;
    let (mut choices, stale) = setup_choices(&context);
    if !choices.auto_send
        && let Some(error) = &context.stop_error
    {
        bail!("{error}");
    }
    let saved = context.current.join_approval.is_some();
    let approved = saved && !stale;
    let lines = |choices: &SetupChoices| -> Result<Vec<String>> {
        Ok(action_lines(&after_approval_actions(
            home,
            &context.manifest,
            context.os,
            choices,
        )?))
    };
    if json_out::active() {
        let given = json_out::answers()
            .map(|answers| answers.approved)
            .unwrap_or_default();
        let planned = |now: &SetupChoices| -> Result<PlanChanged> {
            Ok(PlanChanged {
                steps: lines(now)?,
                auto_send: now.auto_send,
                identity: setup_identity(&context, now),
            })
        };
        match given {
            json_out::Approval::Shown(shown) => {
                // What the device would do now, from the state it is in now: the shown list is
                // done only when it is that list, for that manifest and that job. This holds when
                // a saved approval is still valid too: an explicit confirmation is the owner's
                // last word, and it is compared with what would run.
                let now = if approved {
                    choices.clone()
                } else {
                    setup_answers(
                        &context,
                        &json_out::Answers {
                            auto_send: shown.auto_send,
                            ..json_out::Answers::default()
                        },
                    )
                };
                if lines(&now)? != shown.steps || setup_identity(&context, &now) != shown.identity {
                    return Err(planned(&now)?.into());
                }
                choices = now;
            }
            // The saved approval is for this manifest and this job: it runs.
            _ if approved => {}
            json_out::Approval::Flags if stale => {
                // The flags ask for one thing and the saved approval holds another one for a
                // manifest or a job that is not this one. The saved approval does not run. It is
                // dropped, the caller gets the list that these flags would do, and the same flags
                // on the next call approve it.
                let now = setup_answers(&context, &json_out::answers().unwrap_or_default());
                let changed = planned(&now)?;
                forget_join_approval(home).await?;
                return Err(changed.into());
            }
            json_out::Approval::Flags => {}
            json_out::Approval::No => {
                return Err(ApprovalNeeded {
                    steps: lines(&choices)?,
                    auto_send: choices.auto_send,
                    identity: setup_identity(&context, &choices),
                }
                .into());
            }
        }
    }
    if !json_out::active() {
        println!(
            "  {}",
            if approved {
                "Doing what you approved when you signed:"
            } else if stale {
                "This device changed after you signed. It now has to do:"
            } else {
                "This device joined before the list was approved as a whole. It still has to do:"
            }
        );
        for (at, action) in after_approval_actions(home, &context.manifest, context.os, &choices)?
            .iter()
            .enumerate()
        {
            println!("    {}. {action}", at + 1);
        }
        if context.manifest.body().schedule.is_none() {
            println!(
                "    The company did not define automatic sending. You send claims by hand with `check`."
            );
        }
        if !approved && !confirm("Do all of this?").await? {
            println!("Nothing more was done. Run join again when you want to finish.");
            return Ok(ExitCode::FAILURE);
        }
    }
    if !approved {
        // The owner confirmed this list now. Keep it before the first write of step 5, so that a
        // step that fails is done again from this list, not from a question.
        // A join that stored no approval has no flag on record yet: its flag is the owner's word.
        // Only the owner's raw no is written here: a join that ends early never clears an older one.
        let owner_chose_off = context
            .current
            .join_approval
            .is_none()
            .then(owner_flag_says_off)
            .filter(|off| *off);
        save_join_approval(
            home,
            approval_of(&context.manifest, &choices),
            owner_chose_off,
        )
        .await?;
    }
    let detail = serde_json::json!({ "auto_send": choices.auto_send });
    if let Err(error) = Box::pin(apply_setup(home, choices.clone(), executable)).await {
        if error.is::<JobChanged>() {
            // Another process changed the job after the list was read. Nothing was done to it.
            let context = setup_context(home)?;
            let now = SetupChoices {
                stop: if choices.auto_send {
                    None
                } else {
                    context.stop.clone()
                },
                ..choices
            };
            return Err(PlanChanged {
                steps: action_lines(&after_approval_actions(
                    home,
                    &context.manifest,
                    context.os,
                    &now,
                )?),
                auto_send: now.auto_send,
                identity: setup_identity(&context, &now),
            }
            .into());
        }
        return Err(error);
    }
    json_out::step_done(5, Some(detail));
    Box::pin(first_claim(home, insecure_dev, executable)).await
}

/// Wizard step 6: the first check and claim, which the owner approved when they signed. The
/// approval is spent when the claim is accepted; until then it holds the manifest it was for.
async fn first_claim(home: &Home, insecure_dev: bool, executable: &Path) -> Result<ExitCode> {
    if !first_send_consent(home).await? {
        return Ok(ExitCode::FAILURE);
    }
    let code = Box::pin(send_first_claim(home, insecure_dev, executable)).await?;
    if code == ExitCode::SUCCESS {
        forget_join_approval(home).await?;
    }
    Ok(code)
}

/// The owner approved the first send for the manifest they signed. When `accept` signed another
/// one since (a first send that failed, then an `accept`), the send would go out under a manifest
/// they did not approve it for: they are asked again. An app gets [`ApprovalNeeded`] with the one
/// line it shows, and passes it back to approve it. No saved approval asks nothing.
async fn first_send_consent(home: &Home) -> Result<bool> {
    let config = device_config::DeviceConfig::load_or_migrate(home, false)?;
    let signed = home.signed_manifest()?.hash().clone();
    let answers = if json_out::active() {
        json_out::answers().unwrap_or_default()
    } else {
        json_out::Answers::default()
    };
    // A manifest hash that the caller gave names the manifest it confirms: when it is not the
    // signed one, no saved approval and no history lets the send go on under the signed one.
    let wrong_hash = answers
        .first_send
        .as_ref()
        .is_some_and(|given| given != &signed);
    let sent_before = claims_may_have_been_sent(home);
    let auto_send = match &config.join_approval {
        Some(approval) if !wrong_hash && approval.manifest.as_ref() == Some(&signed) => {
            return Ok(true);
        }
        Some(approval) => approval.auto_send,
        // A claim was accepted and its checkpoint verified: the first send is done, and nothing is
        // left to ask.
        None if !wrong_hash && config.verified_send => return Ok(true),
        // An older client finished step 5 and did not save what the owner approved: nothing says
        // that the owner approved this first send, so they are asked for the manifest of now.
        None => config.auto_send,
    };
    let not_sent = if sent_before {
        ""
    } else {
        " Nothing was sent yet."
    };
    let line = if wrong_hash {
        format!(
            "Send the first check under the manifest {signed}. The manifest hash that you gave differs from the signed manifest.{not_sent}"
        )
    } else if config.join_approval.is_some() {
        format!(
            "Send the first check under the manifest {signed}. You signed it after you approved the first send.{not_sent}"
        )
    } else {
        format!(
            "Send the first check under the manifest {signed}. No approval of the first send is saved for this device.{not_sent}"
        )
    };
    if json_out::active() {
        // An app passes back the line it showed. The CLI passes the manifest hash that the error
        // text named (`--confirm-first-send`): the line is fixed by the hash.
        let confirmed = !wrong_hash
            && (answers.first_send.as_ref() == Some(&signed)
                || matches!(
                    &answers.approved,
                    json_out::Approval::Shown(shown)
                        if shown.steps == [line.clone()] && shown.identity.manifest == signed
                ));
        if !confirmed {
            return Err(ApprovalNeeded {
                steps: vec![line],
                auto_send,
                identity: SetupIdentity {
                    manifest: signed,
                    job: None,
                },
            }
            .into());
        }
    } else {
        println!("  {line}");
        if !confirm("Send the first check now?").await? {
            println!("Nothing was sent. Run join again when you want to send it.");
            return Ok(false);
        }
    }
    // This consent holds for the manifest that is signed now, so a send that fails again does
    // not ask a second time (with a saved approval: an older client saved none).
    let _claim_lock = claim::lock(home).await?;
    let mut config = device_config::DeviceConfig::load_or_migrate(home, true)?;
    if let Some(approval) = config.join_approval.as_mut() {
        approval.manifest = Some(signed);
        config.save(home)?;
    }
    Ok(true)
}

/// Whether `claims.jsonl` holds a record of a send, or cannot be read. A history that does not
/// read, or holds a damaged record, counts as a send that may have happened. Only a missing file
/// or one without records says that nothing was sent.
fn claims_may_have_been_sent(home: &Home) -> bool {
    locallog::read_lenient(&home.file("claims.jsonl")).map_or(true, |(records, damaged)| {
        damaged > 0 || !records.is_empty()
    })
}

async fn send_first_claim(home: &Home, insecure_dev: bool, executable: &Path) -> Result<ExitCode> {
    set_wizard_step(6);
    if json_out::active() {
        wizard_step(6, "First check and claim");
        let outcome = check_run(home, insecure_dev, executable, false).await?;
        let detail = match json_out::claim() {
            Some(report) => serde_json::to_value(report)?,
            None => json_out::not_sent_detail(&outcome.failure_text()),
        };
        json_out::step_done(6, Some(detail));
        return Ok(outcome.exit_code());
    }
    wizard_step(6, "First check and claim");
    check_impl(home, insecure_dev, executable, false).await
}

async fn after_approval(
    home: &Home,
    insecure_dev: bool,
    executable: &Path,
    wizard: bool,
) -> Result<ExitCode> {
    if !wizard {
        print_approved_next_step(&client_command(&home.0), setup_pending(home));
        return Ok(ExitCode::SUCCESS);
    }
    match wizard_resume(home)? {
        WizardResume::Setup => return Box::pin(setup_device(home, insecure_dev, executable)).await,
        WizardResume::Complete => {
            println!("This device setup is complete.");
            json_out::steps_skipped(&[5, 6]);
            // The first send is done, so what the owner approved for it is spent.
            forget_join_approval(home).await?;
            return Ok(ExitCode::SUCCESS);
        }
        WizardResume::FirstCheck => json_out::steps_skipped(&[5]),
    }
    Box::pin(first_claim(home, insecure_dev, executable)).await
}

/// The last valid claim got the gateway's signed denial (403 with a reasons list). A refusal of
/// the nonce alone is no denial: the gateway looked at no result.
fn last_claim_denied(home: &Home) -> bool {
    locallog::read_tail(&home.file("claims.jsonl"), 1)
        .is_ok_and(|records| records.last().is_some_and(is_denial))
}

/// The gateway accepted this send: a successful send, unless a later record of the same bytes
/// marks it `unverified` (the log in its answer did not verify). That later record is no send of
/// its own and is no acceptance here; the reader that finds the first record must look for it.
pub(crate) fn is_acceptance(record: &locallog::Record) -> bool {
    !record.unverified
        && record
            .status
            .is_some_and(|status| (200..300).contains(&status))
        && record.response().is_ok_and(|response| {
            matches!(
                serde_json::from_slice::<Response>(&response),
                Ok(Response::Accepted { .. })
            )
        })
}

/// The gateway answered this send with its signed denial (see `last_claim_denied`).
pub(crate) fn is_denial(record: &locallog::Record) -> bool {
    record.status == Some(403)
        && record.response().is_ok_and(|response| {
            matches!(
                serde_json::from_slice::<Response>(&response),
                Ok(Response::Denied { reasons, .. }) if !open_pact_core::is_nonce_refusal(&reasons)
            )
        })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WizardResume {
    Setup,
    FirstCheck,
    Complete,
}

fn wizard_resume(home: &Home) -> Result<WizardResume> {
    // Only step 5 sets `setup_answered`. An import or a command can create the file without it. A file
    // that does not read counts as answered, because step 5 would only fail on it again.
    let configured = match device_config::DeviceConfig::load(home) {
        Ok(config) => config.setup_answered,
        Err(_) => true,
    };
    let (records, damaged) = match locallog::read_lenient(&home.file("claims.jsonl")) {
        Ok(history) => history,
        Err(error) => {
            println!(
                "warning: could not read claim history; wizard completion cannot be confirmed ({error})"
            );
            return Ok(if configured {
                WizardResume::FirstCheck
            } else {
                WizardResume::Setup
            });
        }
    };
    if damaged > 0 {
        println!(
            "warning: skipped {damaged} damaged claim history record(s); checked valid records for wizard completion"
        );
    }
    if !configured {
        return Ok(WizardResume::Setup);
    }
    let Some(record) = records.last() else {
        return Ok(WizardResume::FirstCheck);
    };
    if !record
        .status
        .is_some_and(|status| (200..300).contains(&status))
    {
        return Ok(WizardResume::FirstCheck);
    }
    let response = record.response()?;
    let Ok(Response::Accepted {
        certificate_pem: Some(certificate),
        ca_pem,
        ..
    }) = serde_json::from_slice::<Response>(&response)
    else {
        return Ok(WizardResume::FirstCheck);
    };
    let installed_certificate = read_optional_file(&home.file("vpn-cert.pem"))
        .ok()
        .flatten();
    let installed_ca = read_optional_file(&home.file("ca.pem")).ok().flatten();
    if installed_certificate.as_deref() == Some(certificate.as_bytes())
        && installed_ca.as_deref() == Some(ca_pem.as_bytes())
    {
        Ok(WizardResume::Complete)
    } else {
        Ok(WizardResume::FirstCheck)
    }
}
struct Pins {
    company: String,
    log: LogKey,
}

impl Pins {
    fn load(home: &Home) -> Result<Pins> {
        let (Some(company), Some(log)) = (home.read_text(COMPANY_KEY)?, home.read_text(LOG_KEY)?)
        else {
            bail!(
                "this device has no pinned company key and log key; run `open-pact-client join <invitation from IT>`"
            );
        };
        Ok(Pins {
            company: company.trim().to_string(),
            log: LogKey::parse(log.trim())?,
        })
    }

    fn save(&self, home: &Home) -> Result<()> {
        home.write(COMPANY_KEY, format!("{}\n", self.company).as_bytes())?;
        home.write(LOG_KEY, format!("{}\n", self.log.vkey()).as_bytes())?;
        Ok(())
    }

    /// What differs between the pinned keys and the ones a gateway serves, if anything.
    fn differs(&self, company: &str, log: &str) -> Option<String> {
        if company != self.company {
            return Some(format!(
                "the company key changed: pinned {}, gateway now shows {company}",
                self.company
            ));
        }
        if log.trim() != self.log.vkey() {
            return Some(format!(
                "the log key changed: pinned {}, gateway now shows {}",
                self.log.vkey(),
                log.trim()
            ));
        }
        None
    }

    async fn compare(&self, http: &reqwest::Client, gateway: &str) -> Result<Option<String>> {
        let published: PublishedManifest =
            get_json(http, format!("{}/v1/manifest", base(gateway))).await?;
        let log = get_text(http, format!("{}/v1/log/key", base(gateway))).await?;
        Ok(self.differs(&published.company.key.fingerprint(), &log))
    }
}

/// Fetches the gateway's checkpoint and verifies it against the one stored on this device.
async fn sync_checkpoint(
    http: &reqwest::Client,
    home: &Home,
    gateway: &str,
    policy: Option<&LogPolicy>,
) -> Result<Result<Checkpoint, String>> {
    sync_checkpoint_with(http, home, gateway, policy, true).await
}

/// `sync_checkpoint`, which with `store` false verifies the checkpoint and keeps nothing. It
/// warns on stderr when the policy allows split views.
async fn sync_checkpoint_with(
    http: &reqwest::Client,
    home: &Home,
    gateway: &str,
    policy: Option<&LogPolicy>,
    store: bool,
) -> Result<Result<Checkpoint, String>> {
    let checked = sync_checkpoint_quiet(http, home, gateway, policy, store).await?;
    if checked.is_ok() && rules::split_views_allowed(policy) {
        eprintln!(
            "\n!!! WARNING: SPLIT VIEWS ALLOWED !!!\n\
             The signed manifest sets allow_split_views = true and lists no witnesses. The gateway \
             could show this device another log history than other devices (a split view) and \
             nothing here would notice.\n"
        );
    }
    Ok(checked)
}

/// `sync_checkpoint_with` without the split-views warning, for a caller that says it in its own
/// output: the rules history adds its note to the text it prints.
async fn sync_checkpoint_quiet(
    http: &reqwest::Client,
    home: &Home,
    gateway: &str,
    policy: Option<&LogPolicy>,
    store: bool,
) -> Result<Result<Checkpoint, String>> {
    let pins = Pins::load(home)?;
    if let Some(changed) = pins.compare(http, gateway).await? {
        return Ok(Err(changed));
    }
    let prev = home.checkpoint()?;
    let text = get_checkpoint(http, gateway, policy).await?;
    let checked = if store {
        verify_checkpoint(http, home, gateway, &pins.log, policy, prev.as_ref(), &text).await?
    } else {
        verify_checkpoint_unstored(http, gateway, &pins.log, policy, prev.as_ref(), &text).await?
    };
    Ok(match checked {
        Ok(new) => Ok(new),
        Err(e) => Err(e.alarm_text()),
    })
}

/// Verifies a checkpoint note from the gateway: the pinned log key, the manifest's witness policy,
/// and that it extends `prev`, the last checkpoint this device verified. The first checkpoint
/// trusts the same signature and witness policy. Stores the note only if all hold.
async fn verify_checkpoint(
    http: &reqwest::Client,
    home: &Home,
    gateway: &str,
    key: &LogKey,
    policy: Option<&LogPolicy>,
    prev: Option<&Checkpoint>,
    text: &str,
) -> Result<Result<Checkpoint, CheckpointVerifyError>> {
    let checked = verify_checkpoint_unstored(http, gateway, key, policy, prev, text).await?;
    if checked.is_ok() {
        home.write(LOG_CHECKPOINT, text.as_bytes())?;
    }
    Ok(checked)
}

/// The checks of `verify_checkpoint` without storing the note.
async fn verify_checkpoint_unstored(
    http: &reqwest::Client,
    gateway: &str,
    key: &LogKey,
    policy: Option<&LogPolicy>,
    prev: Option<&Checkpoint>,
    text: &str,
) -> Result<Result<Checkpoint, CheckpointVerifyError>> {
    let now = u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).context("clock")?;
    let new = match Note::parse(text).and_then(|note| {
        let checkpoint = key.verify(&note)?;
        verify_cosignatures(policy, &checkpoint, &note, now)?;
        Ok(checkpoint)
    }) {
        Ok(checkpoint) => checkpoint,
        Err(e) => return Ok(Err(CheckpointVerifyError::Alarm(e.to_string()))),
    };
    let checked = match prev {
        None => Ok(()),
        Some(old) if old.size == new.size => {
            verify_consistency(old.size, new.size, &old.root, &new.root, &[])
                .map_err(|e| CheckpointVerifyError::Alarm(e.to_string()))
        }
        Some(old) => {
            let url = format!(
                "{}/v1/log/proof/consistency?from={}&to={}",
                base(gateway),
                old.size,
                new.size
            );
            let proof = async {
                let response = http.get(&url).send().await.map_err(|error| {
                    let error = anyhow::Error::from(error);
                    if error.chain().any(|cause| {
                        cause
                            .downcast_ref::<reqwest::Error>()
                            .is_some_and(is_retryable_http_error)
                    }) {
                        CheckpointVerifyError::Network(error)
                    } else {
                        CheckpointVerifyError::Alarm(error.to_string())
                    }
                })?;
                let response = response.error_for_status().map_err(|error| {
                    let error = anyhow::Error::from(error);
                    if error.chain().any(|cause| {
                        cause
                            .downcast_ref::<reqwest::Error>()
                            .is_some_and(is_retryable_http_error)
                    }) {
                        CheckpointVerifyError::Network(error)
                    } else {
                        CheckpointVerifyError::Alarm(error.to_string())
                    }
                })?;
                let bytes = response
                    .bytes()
                    .await
                    .map_err(|error| CheckpointVerifyError::Network(error.into()))?;
                serde_json::from_slice::<Proof>(&bytes).map_err(|error| {
                    CheckpointVerifyError::Alarm(format!(
                        "GET {url}: error decoding response body: {error}"
                    ))
                })
            }
            .await;
            match proof {
                Ok(p) => verify_consistency(old.size, new.size, &old.root, &new.root, &p.proof)
                    .map_err(|e| CheckpointVerifyError::Alarm(e.to_string())),
                Err(CheckpointVerifyError::Network(error)) => {
                    Err(CheckpointVerifyError::Network(error))
                }
                Err(CheckpointVerifyError::Alarm(message)) => Err(CheckpointVerifyError::Alarm(
                    format!("no consistency proof from the gateway: {message}"),
                )),
            }
        }
    };
    if let Err(e) = checked {
        return Ok(Err(e));
    }
    Ok(Ok(new))
}

fn signed_manifest_entry(enrolment: &Enrolment) -> impl Fn(&Entry) -> bool + '_ {
    |e: &Entry| {
        e.kind == EntryKind::ManifestPublished && e.data["manifest"] == enrolment.manifest.as_str()
    }
}

fn own_enrolment_entry(commitment: &str) -> impl Fn(&Entry) -> bool + '_ {
    move |e: &Entry| e.kind == EntryKind::DeviceEnrolled && e.data["commitment"] == commitment
}

/// The gateway answers 503 with Retry-After when it cannot give a note the client's policy would
/// accept. The wait is the header's whole seconds from 1 to 10, else 5 seconds.
fn retry_delay(response: &reqwest::Response) -> Duration {
    parse_retry_after(
        response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
    )
}

fn parse_retry_after(value: Option<&str>) -> Duration {
    value
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|s| (1..=10).contains(s))
        .map_or(Duration::from_secs(5), Duration::from_secs)
}

/// The `?policy=` query that tells the gateway which witness policy this client verifies with:
/// the policy as JSON in base64url, at most 4 KiB. A larger or missing policy sends no query.
fn policy_query(policy: Option<&LogPolicy>) -> String {
    use base64::Engine as _;
    let Some(policy) = policy else {
        return String::new();
    };
    let Ok(json) = serde_json::to_vec(policy) else {
        return String::new();
    };
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json);
    if encoded.len() > 4096 {
        return String::new();
    }
    format!("?policy={encoded}")
}

/// Fetches the checkpoint note. On 503 it waits as the gateway says and asks once more.
async fn get_checkpoint(
    http: &reqwest::Client,
    gateway: &str,
    policy: Option<&LogPolicy>,
) -> Result<String> {
    let url = format!(
        "{}/v1/log/checkpoint{}",
        base(gateway),
        policy_query(policy)
    );
    for attempt in 0..2 {
        let response = http
            .get(&url)
            .send()
            .await
            .with_context(|| format!("GET {url}"))?;
        if response.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE && attempt == 0 {
            tokio::time::sleep(retry_delay(&response)).await;
            continue;
        }
        return response
            .error_for_status()?
            .text()
            .await
            .with_context(|| format!("GET {url}"));
    }
    unreachable!("the second attempt returns")
}

/// `POST /v1/log/mine`. On 503 it waits as the gateway says and repeats the whole fetch with a
/// new nonce, once.
async fn fetch_my_entries(
    http: &reqwest::Client,
    home: &Home,
    enrolment: &Enrolment,
    policy: Option<&LogPolicy>,
) -> Result<MyEntries> {
    match fetch_my_entries_once(http, home, enrolment, policy).await? {
        Ok(entries) => Ok(entries),
        Err(delay) => {
            tokio::time::sleep(delay).await;
            fetch_my_entries_once(http, home, enrolment, policy)
                .await?
                .map_err(|_| anyhow::anyhow!("The gateway could not give a checkpoint your policy accepts (503). Try again shortly."))
        }
    }
}

/// One fetch; `Ok(Err(delay))` is a 503 with the wait to use.
async fn fetch_my_entries_once(
    http: &reqwest::Client,
    home: &Home,
    enrolment: &Enrolment,
    policy: Option<&LogPolicy>,
) -> Result<std::result::Result<MyEntries, Duration>> {
    let device = DeviceKey::load(&home.0)?;
    let gateway = base(&enrolment.gateway);
    let nonce: Nonce = http
        .post(format!("{gateway}/v1/nonce"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let statement =
        device_auth_statement(DeviceAuthPurpose::LogMine, &enrolment.device, &nonce.nonce);
    let request = MyEntriesRequest {
        pseudonym: enrolment.device.clone(),
        nonce: nonce.nonce,
        device_key: device.public_key(),
        signature: device.sign(&statement)?,
    };
    let response = http
        .post(format!("{gateway}/v1/log/mine{}", policy_query(policy)))
        .json(&request)
        .send()
        .await?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Err(anyhow::anyhow!(
            "The gateway does not support this client version. Ask IT to update the gateway to 0.4.0 or later."
        ));
    }
    if response.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE {
        return Ok(Err(retry_delay(&response)));
    }
    Ok(Ok(response.error_for_status()?.json().await?))
}

/// What the gateway owes the owner of a device under an older manifest: consent to the manifest it
/// enforces now. `deadline` is when access ends without it, as the gateway computed it, in RFC 3339;
/// it is None while no claim has started a grace.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct Consent {
    pub(crate) manifest: ManifestHash,
    pub(crate) deadline: Option<String>,
}

/// The answer of `/v1/device/status`. An old gateway sends no `consent`.
#[derive(Deserialize)]
pub(crate) struct DeviceAnswer {
    pub(crate) state: DeviceStatus,
    #[serde(default)]
    pub(crate) consent: Option<Consent>,
}

async fn status_after_log_denial(
    http: &reqwest::Client,
    home: &Home,
    enrolment: &Enrolment,
) -> Result<DeviceStatus> {
    Ok(device_answer(http, home, enrolment).await?.state)
}

async fn device_answer(
    http: &reqwest::Client,
    home: &Home,
    enrolment: &Enrolment,
) -> Result<DeviceAnswer> {
    let device = DeviceKey::load(&home.0)?;
    let gateway = base(&enrolment.gateway);
    let nonce: Nonce = http
        .post(format!("{gateway}/v1/nonce"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let statement = device_auth_statement(
        DeviceAuthPurpose::DeviceStatus,
        &enrolment.device,
        &nonce.nonce,
    );
    let request = MyEntriesRequest {
        pseudonym: enrolment.device.clone(),
        nonce: nonce.nonce,
        device_key: device.public_key(),
        signature: device.sign(&statement)?,
    };
    Ok(http
        .post(format!("{gateway}/v1/device/status"))
        .json(&request)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?)
}

async fn fetch_my_entries_for_wait(
    http: &reqwest::Client,
    home: &Home,
    enrolment: &Enrolment,
    policy: Option<&LogPolicy>,
) -> std::result::Result<MyEntries, WaitError> {
    match fetch_my_entries_for_wait_once(http, home, enrolment, policy).await? {
        Ok(entries) => Ok(entries),
        Err(delay) => {
            tokio::time::sleep(delay).await;
            fetch_my_entries_for_wait_once(http, home, enrolment, policy)
                .await?
                .map_err(|_| WaitError::Network)
        }
    }
}

async fn fetch_my_entries_for_wait_once(
    http: &reqwest::Client,
    home: &Home,
    enrolment: &Enrolment,
    policy: Option<&LogPolicy>,
) -> std::result::Result<std::result::Result<MyEntries, Duration>, WaitError> {
    let device = DeviceKey::load(&home.0).map_err(WaitError::Fatal)?;
    let gateway = base(&enrolment.gateway);
    let nonce_bytes = http
        .post(format!("{gateway}/v1/nonce"))
        .send()
        .await
        .map_err(|error| WaitError::from_error(error.into()))?
        .error_for_status()
        .map_err(|error| WaitError::from_error(error.into()))?
        .bytes()
        .await
        .map_err(WaitError::body_error)?;
    let nonce: Nonce =
        serde_json::from_slice(&nonce_bytes).map_err(|error| WaitError::Fatal(error.into()))?;
    let statement =
        device_auth_statement(DeviceAuthPurpose::LogMine, &enrolment.device, &nonce.nonce);
    let request = MyEntriesRequest {
        pseudonym: enrolment.device.clone(),
        nonce: nonce.nonce,
        device_key: device.public_key(),
        signature: device.sign(&statement).map_err(WaitError::Fatal)?,
    };
    let response = http
        .post(format!("{gateway}/v1/log/mine{}", policy_query(policy)))
        .json(&request)
        .send()
        .await
        .map_err(|error| WaitError::from_error(error.into()))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Err(WaitError::Fatal(anyhow::anyhow!(
            "The gateway does not support this client version. Ask IT to update the gateway to 0.4.0 or later."
        )));
    }
    if response.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE {
        return Ok(Err(retry_delay(&response)));
    }
    let bytes = response
        .error_for_status()
        .map_err(|error| WaitError::from_error(error.into()))?
        .bytes()
        .await
        .map_err(WaitError::body_error)?;
    serde_json::from_slice(&bytes)
        .map(Ok)
        .map_err(|error| WaitError::Fatal(error.into()))
}

fn verify_my_entries(
    response: &MyEntries,
    enrolment: &Enrolment,
    commitment: &str,
    cp: &Checkpoint,
    enforced: &ManifestHash,
) -> Result<OwnEntries, OwnEntriesError> {
    let alarm = |error: String| OwnEntriesError::Alarm(error);
    for item in std::iter::once(&response.manifest).chain(&response.device) {
        if item.entry.index >= cp.size {
            return Err(alarm("own entry is outside the checkpoint".into()));
        }
        verify_inclusion(
            &item.entry.leaf_hash(),
            item.entry.index,
            cp.size,
            &item.proof,
            &cp.root,
        )
        .map_err(|e| alarm(e.to_string()))?;
    }
    if response.device.iter().any(|item| {
        !matches!(
            item.entry.kind,
            EntryKind::DeviceEnrolled
                | EntryKind::DeviceApproved
                | EntryKind::DeviceRevoked
                | EntryKind::ManifestAccepted
        ) || item.entry.data["commitment"] != commitment
    }) {
        return Err(alarm("the gateway returned another device's entry".into()));
    }
    if !signed_manifest_entry(enrolment)(&response.manifest.entry) {
        // The operator's publish alone does not show an owner signed the enforced manifest. Only
        // this device's acceptance in the log does.
        let accepted_for_this_device = response.device.iter().any(|item| {
            item.entry.kind == EntryKind::ManifestAccepted
                && item.entry.data["commitment"] == commitment
                && item.entry.data["manifest"] == enforced.as_str()
        });
        let accepted_elsewhere = accepted_for_this_device
            && response.manifest.entry.kind == EntryKind::ManifestPublished
            && response.manifest.entry.data["manifest"] == enforced.as_str();
        return Err(if accepted_elsewhere {
            OwnEntriesError::AcceptPending
        } else {
            alarm("the gateway returned a different manifest entry".into())
        });
    }
    let enrolled = response
        .device
        .iter()
        .find(|item| own_enrolment_entry(commitment)(&item.entry))
        .ok_or_else(|| alarm("the log has no entry for this device's enrolment".into()))?;
    Ok(OwnEntries {
        manifest: response.manifest.entry.index,
        enrolment: enrolled.entry.index,
    })
}

/// Why this device's own log entries did not verify.
#[derive(Debug)]
enum OwnEntriesError {
    /// A fault the owner must see as a transparency log alarm.
    Alarm(String),
    /// The log holds an owner's acceptance of the manifest the gateway enforces, and this device has
    /// not signed it. The log is intact; the device is behind.
    AcceptPending,
}

impl std::fmt::Display for OwnEntriesError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OwnEntriesError::Alarm(error) => f.write_str(error),
            OwnEntriesError::AcceptPending => {
                f.write_str("the gateway holds an acceptance of the manifest it enforces")
            }
        }
    }
}

/// Verifies this device's entries against an authenticated checkpoint. `enforced` is the manifest
/// the gateway enforces; it differs from the signed one while an owner has not accepted it yet.
#[cfg(test)]
async fn check_own_entries(
    http: &reqwest::Client,
    home: &Home,
    enrolment: &mut Enrolment,
    enforced: &ManifestHash,
    cp: &mut Checkpoint,
) -> Result<Result<OwnEntries, OwnEntriesError>> {
    check_own_entries_with(http, home, enrolment, enforced, cp, true).await
}

/// `check_own_entries`. With `store` false it writes no file: the checkpoint and the enrolment
/// change only in memory.
async fn check_own_entries_with(
    http: &reqwest::Client,
    home: &Home,
    enrolment: &mut Enrolment,
    enforced: &ManifestHash,
    cp: &mut Checkpoint,
    store: bool,
) -> Result<Result<OwnEntries, OwnEntriesError>> {
    let manifest = Manifest::parse(&home.read_file("manifest.toml")?)?;
    let response = fetch_my_entries(http, home, enrolment, manifest.body().log.as_ref()).await?;
    let pins = Pins::load(home)?;
    let checked = if store {
        verify_checkpoint(
            http,
            home,
            &enrolment.gateway,
            &pins.log,
            manifest.body().log.as_ref(),
            Some(cp),
            &response.checkpoint,
        )
        .await?
    } else {
        verify_checkpoint_unstored(
            http,
            &enrolment.gateway,
            &pins.log,
            manifest.body().log.as_ref(),
            Some(cp),
            &response.checkpoint,
        )
        .await?
    };
    let next = match checked {
        Ok(next) => next,
        Err(error) => return Ok(Err(OwnEntriesError::Alarm(error.alarm_text()))),
    };
    let own = match verify_my_entries(
        &response,
        enrolment,
        &commitment(enrolment)?,
        &next,
        enforced,
    ) {
        Ok(own) => own,
        Err(error) => return Ok(Err(error)),
    };
    if enrolment
        .log_entries
        .is_some_and(|stored| stored.manifest != own.manifest || stored.enrolment != own.enrolment)
    {
        return Ok(Err(OwnEntriesError::Alarm(
            "the gateway changed this device's log entry indexes".into(),
        )));
    }
    *cp = next;
    enrolment.log_entries = Some(own);
    if store {
        home.write("enrolment.json", &serde_json::to_vec_pretty(&enrolment)?)?;
    }
    Ok(Ok(own))
}

/// Verifies the new checkpoint against the stored one, then this enrolment's entries in it.
/// `enforced` is the manifest the gateway enforces now.
async fn sync_log(
    http: &reqwest::Client,
    home: &Home,
    manifest: &Manifest,
    enforced: &ManifestHash,
    enrolment: &mut Enrolment,
) -> Result<LogSync> {
    sync_log_with(http, home, manifest, enforced, enrolment, true).await
}

/// `sync_log`. With `store` false the checkpoint and the enrolment stay as they are on disk.
async fn sync_log_with(
    http: &reqwest::Client,
    home: &Home,
    manifest: &Manifest,
    enforced: &ManifestHash,
    enrolment: &mut Enrolment,
    store: bool,
) -> Result<LogSync> {
    let gateway = enrolment.gateway.clone();
    let policy = manifest.body().log.as_ref();
    let mut cp = match sync_checkpoint_with(http, home, &gateway, policy, store).await? {
        Ok(cp) => cp,
        Err(e) => return Ok(alarm(e)),
    };
    Ok(
        match check_own_entries_with(http, home, enrolment, enforced, &mut cp, store).await? {
            Ok(own) => LogSync::Verified(cp, own),
            Err(OwnEntriesError::Alarm(e)) => alarm(e),
            Err(OwnEntriesError::AcceptPending) => LogSync::AcceptPending(enforced.clone()),
        },
    )
}

/// A root as the checkpoint text shows it.
fn b64(root: &LogHash) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(root.0)
}

fn report_log(sync: LogSync, home: &Home) -> bool {
    match sync {
        LogSync::Verified(cp, own) => {
            println!(
                "Transparency log verified: checkpoint size {} root {}",
                cp.size,
                b64(&cp.root)
            );
            println!(
                "Inclusion proofs verified: the manifest you signed (#{}) and your enrolment (#{})",
                own.manifest, own.enrolment
            );
            true
        }
        LogSync::AcceptPending(enforced) => {
            println!(
                "{}",
                manifest_change_notice(&enforced, &client_command(&home.0))
            );
            false
        }
        LogSync::Alarm(e) => {
            let bar = "!".repeat(72);
            eprintln!(
                "\n{bar}\n!! TRANSPARENCY LOG ALARM\n!! The gateway's keys or history do not match the copy on this device.\n!! {e}"
            );
            eprintln!(
                "!! Keep {}: it is the last checkpoint the gateway signed for you.\n!! Compare it with colleagues: open-pact-client log head\n{bar}\n",
                home.file(LOG_CHECKPOINT).display()
            );
            false
        }
    }
}

fn print_log_upgrade(home: &Home) {
    eprintln!(
        "The transparency log format was upgraded: it is now a Merkle tree with signed checkpoints.\n\
         {} holds a head in the old hash-chain format, which cannot be compared with a checkpoint.\n\
         This is not a log alarm. Run `open-pact-client join <invitation>` again to review the\n\
         manifest and pin the new log.",
        home.file(LEGACY_LOG_HEAD).display()
    );
}

async fn fetch_device_status(
    http: &reqwest::Client,
    home: &Home,
    enrolment: &Enrolment,
) -> std::result::Result<Approval, WaitError> {
    let device = DeviceKey::load(&home.0).map_err(WaitError::Fatal)?;
    let nonce_bytes = http
        .post(format!("{}/v1/nonce", base(&enrolment.gateway)))
        .send()
        .await
        .map_err(|e| WaitError::from_error(e.into()))?
        .error_for_status()
        .map_err(|e| WaitError::from_error(e.into()))?
        .bytes()
        .await
        .map_err(WaitError::body_error)?;
    let nonce: Nonce =
        serde_json::from_slice(&nonce_bytes).map_err(|e| WaitError::Fatal(e.into()))?;
    let statement = device_auth_statement(
        DeviceAuthPurpose::DeviceStatus,
        &enrolment.device,
        &nonce.nonce,
    );
    let request = MyEntriesRequest {
        pseudonym: enrolment.device.clone(),
        nonce: nonce.nonce,
        device_key: device.public_key(),
        signature: device.sign(&statement).map_err(WaitError::Fatal)?,
    };
    let bytes = http
        .post(format!("{}/v1/device/status", base(&enrolment.gateway)))
        .json(&request)
        .send()
        .await
        .map_err(|e| WaitError::from_error(e.into()))?
        .error_for_status()
        .map_err(|e| WaitError::from_error(e.into()))?
        .bytes()
        .await
        .map_err(WaitError::body_error)?;
    let response: DeviceStatusResponse =
        serde_json::from_slice(&bytes).map_err(|e| WaitError::Fatal(e.into()))?;
    Ok(response.state)
}

fn remember_device_status(home: &Home, status: DeviceStatus) -> Result<()> {
    let mut enrolment = home.enrolment()?;
    if enrolment.last_status == Some(status) {
        return Ok(());
    }
    enrolment.last_status = Some(status);
    home.write("enrolment.json", &serde_json::to_vec_pretty(&enrolment)?)?;
    Ok(())
}

/// Verifies the gateway checkpoint and every private entry before trusting an approval entry.
async fn verify_approval_entry(
    http: &reqwest::Client,
    home: &Home,
    enrolment: &Enrolment,
    manifest: &Manifest,
    writes: &mut PollWrites,
) -> std::result::Result<bool, WaitError> {
    let response =
        fetch_my_entries_for_wait(http, home, enrolment, manifest.body().log.as_ref()).await?;
    let pins = Pins::load(home).map_err(WaitError::Fatal)?;
    let prev = home.checkpoint().map_err(WaitError::Fatal)?;
    let checkpoint = match verify_checkpoint_unstored(
        http,
        &enrolment.gateway,
        &pins.log,
        manifest.body().log.as_ref(),
        prev.as_ref(),
        &response.checkpoint,
    )
    .await
    .map_err(WaitError::Fatal)?
    {
        Ok(checkpoint) => {
            // Kept for the write under the home lock, with the status.
            writes.checkpoint = Some(response.checkpoint.clone());
            checkpoint
        }
        Err(CheckpointVerifyError::Network(_)) => return Err(WaitError::Network),
        Err(CheckpointVerifyError::Alarm(error)) => return Err(WaitError::Alarm(error)),
    };
    let commitment = commitment(enrolment).map_err(WaitError::Fatal)?;
    if let Err(error) = verify_my_entries(
        &response,
        enrolment,
        &commitment,
        &checkpoint,
        &enrolment.manifest,
    ) {
        return Err(WaitError::Alarm(error.to_string()));
    }
    Ok(response.device.iter().any(|item| {
        item.entry.kind == EntryKind::DeviceApproved && item.entry.data["commitment"] == commitment
    }))
}

/// What one poll of the gateway learned and the join writes after it, under the home lock.
#[derive(Default)]
struct PollWrites {
    status: Option<DeviceStatus>,
    checkpoint: Option<String>,
}

/// The reads of one poll: the status, and for an approved device the entries and the checkpoint.
/// It holds no home lock and writes nothing: what it learned goes to `writes`.
async fn read_approval(
    http: &reqwest::Client,
    home: &Home,
    enrolment: &Enrolment,
    manifest: &Manifest,
    writes: &mut PollWrites,
) -> std::result::Result<ApprovalProgress, WaitError> {
    let status = fetch_device_status(http, home, enrolment).await?;
    writes.status = Some(match status {
        Approval::Pending => DeviceStatus::Pending,
        Approval::Approved => DeviceStatus::Approved,
        Approval::Revoked => DeviceStatus::Revoked,
    });
    match status {
        Approval::Pending => Ok(ApprovalProgress::Pending),
        Approval::Revoked => Ok(ApprovalProgress::Revoked),
        Approval::Approved => {
            match verify_approval_entry(http, home, enrolment, manifest, writes).await {
                Ok(true) => Ok(ApprovalProgress::Approved),
                Ok(false) => Ok(ApprovalProgress::ProofPending),
                Err(error) => Err(error),
            }
        }
    }
}

/// One poll of the gateway for the approval. The calls to the gateway run without the home lock,
/// so that an uninstall, a check or a tick of the job works meanwhile. The lock is taken up only
/// for the writes (the device status and the log checkpoint), after a check that the device on
/// disk is still the one that waited, for the manifest it waited for; else nothing is written and
/// the poll ends with that message.
async fn poll_approval(
    http: &reqwest::Client,
    home: &Home,
    enrolment: &Enrolment,
    manifest: &Manifest,
) -> std::result::Result<ApprovalProgress, WaitError> {
    let mut dropped = 0;
    loop {
        home_lock::set_down();
        let started = PollStart::read(home);
        let mut writes = PollWrites::default();
        let progress = read_approval(http, home, enrolment, manifest, &mut writes).await;
        // A read that failed for good may have failed because the home is gone: the check says so.
        let needs_lock = writes.status.is_some()
            || writes.checkpoint.is_some()
            || matches!(progress, Err(WaitError::Fatal(_)));
        if !needs_lock {
            return progress;
        }
        home_lock::take_up().await.map_err(WaitError::Fatal)?;
        let written = require_same_registration(home, enrolment).and_then(|()| {
            if PollStart::read(home) != started {
                // Another command saved a checkpoint or a status while the poll was on the
                // network. What this poll learned is older: it is dropped, nothing is written.
                return Ok(false);
            }
            if let Some(status) = writes.status {
                remember_device_status(home, status)?;
            }
            if let Some(text) = &writes.checkpoint {
                home.write(LOG_CHECKPOINT, text.as_bytes())?;
            }
            Ok(true)
        });
        home_lock::set_down();
        if written.map_err(WaitError::Fatal)? {
            return progress;
        }
        // Another process changes the saved state during every poll: without a limit the join
        // would ask the gateway again and again without a pause. It stops with an error, and a new
        // `join` resumes from the state on disk.
        dropped += 1;
        if dropped > MAX_IMMEDIATE_REPOLLS {
            return Err(WaitError::Fatal(anyhow::anyhow!(
                "Another command kept changing the saved state of this device while the join waited for IT. Nothing was lost. Run join again to continue."
            )));
        }
    }
}

/// How many polls in a row may start again at once because another command saved newer state.
const MAX_IMMEDIATE_REPOLLS: usize = 5;

/// The saved log checkpoint and device status that a poll starts from. The poll verifies the new
/// checkpoint against the first one and writes it later, under the home lock: it writes only while
/// both are still what it started from, else another command saved newer state meanwhile and the
/// poll starts again from it. An unreadable file reads as none, here and under the lock.
#[derive(PartialEq, Eq)]
struct PollStart {
    checkpoint: Option<String>,
    status: Option<DeviceStatus>,
}

impl PollStart {
    fn read(home: &Home) -> Self {
        Self {
            checkpoint: home.read_text(LOG_CHECKPOINT).ok().flatten(),
            status: home
                .read_json::<Enrolment>("enrolment.json")
                .ok()
                .flatten()
                .and_then(|enrolment| enrolment.last_status),
        }
    }
}

/// A wait for IT ran without the home lock. Before the join writes again, the device on disk must be
/// the one that waited, for the manifest that it waited for: an uninstall, a new join with another
/// invitation and an `accept` may have run meanwhile. Gives the error that ends the join, and the
/// caller writes nothing. The caller holds the home lock.
fn require_same_registration(home: &Home, waited: &Enrolment) -> Result<()> {
    let now: Option<Enrolment> = home.read_json("enrolment.json")?;
    match now {
        // The enrolment and the stored manifest are two files: an `accept` that stopped between its
        // two writes leaves them apart, and a join writes nothing into that.
        Some(now) if now.device == waited.device && now.manifest == waited.manifest => {
            home.signed_manifest().map(|_| ())
        }
        Some(now) if now.device == waited.device => bail!(
            "The manifest this device signed changed while the join waited for IT ({} is now {}). Nothing was written. Run join again to review it.",
            waited.manifest,
            now.manifest
        ),
        Some(_) => bail!(
            "This device was enrolled again while the join waited for IT, so this join stops. Nothing was changed. Run join again."
        ),
        None => bail!(
            "This device is not enrolled anymore: another command removed it while the join waited for IT. Nothing was changed. Run join again with the invitation."
        ),
    }
}

fn print_waiting_line(message: &str) {
    if json_out::active() {
        return;
    }
    let mut stdout = std::io::stdout().lock();
    if stdout.is_terminal() {
        let _ = write!(stdout, "\r\x1b[2K  {message}");
        let _ = stdout.flush();
    } else {
        println!("  {message}");
    }
}

#[cfg(test)]
async fn wait_for_approval(
    http: &reqwest::Client,
    home: &Home,
    enrolment: &Enrolment,
    manifest: &Manifest,
    poll_interval: Duration,
    interruptible: bool,
) -> Result<Result<ApprovalWait, String>> {
    wait_for_approval_with_status(
        http,
        home,
        enrolment,
        manifest,
        ApprovalWaitOptions {
            poll_interval,
            interruptible,
            show_waiting: true,
            initial: None,
        },
    )
    .await
}

async fn wait_for_approval_with_status(
    http: &reqwest::Client,
    home: &Home,
    enrolment: &Enrolment,
    manifest: &Manifest,
    options: ApprovalWaitOptions,
) -> Result<Result<ApprovalWait, String>> {
    let ApprovalWaitOptions {
        poll_interval,
        interruptible,
        show_waiting,
        initial,
    } = options;
    let first_message = match initial.as_ref() {
        Some(Ok(ApprovalProgress::ProofPending)) => {
            "IT approved the device. Waiting for the signed log proof..."
        }
        _ => "Waiting for IT approval...",
    };
    if show_waiting {
        print_waiting_line(first_message);
    }
    let mut warning_printed = false;
    let mut first_poll = true;
    let mut initial = initial;
    loop {
        if !first_poll {
            // The wait writes nothing: the home lock is set down for it, so that a check, an
            // accept, an uninstall or a tick of the job works while IT takes its time.
            home_lock::set_down();
            if interruptible {
                tokio::select! {
                    () = host::interrupted() => return Ok(Ok(ApprovalWait::Interrupted)),
                _ = tokio::time::sleep(poll_interval) => {}
                }
            } else {
                tokio::time::sleep(poll_interval).await;
            }
        }
        let first = first_poll;
        first_poll = false;
        let progress_result = if let Some(initial) = initial.take() {
            initial
        } else if interruptible {
            tokio::select! {
                () = host::interrupted() => return Ok(Ok(ApprovalWait::Interrupted)),
                result = poll_approval(http, home, enrolment, manifest) => result,
            }
        } else {
            poll_approval(http, home, enrolment, manifest).await
        };
        let progress = match progress_result {
            Ok(progress) => progress,
            Err(WaitError::Network) => {
                if !warning_printed {
                    eprintln!("warning: could not reach the gateway for IT approval; retrying");
                    warning_printed = true;
                }
                continue;
            }
            Err(WaitError::Alarm(error)) => return Ok(Err(error)),
            Err(WaitError::Fatal(error)) => return Err(error),
        };
        match progress {
            ApprovalProgress::Revoked => return Ok(Ok(ApprovalWait::Revoked)),
            ApprovalProgress::Approved => return Ok(Ok(ApprovalWait::Approved)),
            ApprovalProgress::Pending if !first && show_waiting => {
                print_waiting_line("Waiting for IT approval...")
            }
            ApprovalProgress::Pending => {}
            ApprovalProgress::ProofPending if show_waiting => {
                print_waiting_line("IT approved the device. Waiting for the signed log proof...")
            }
            ApprovalProgress::ProofPending => {}
        }
    }
}

fn print_approved_next_step(command: &str, setup_pending: bool) {
    println!("\n  {}", ui::bold(approval_confirmation(), ui::styled()));
    println!("\n{}", approved_next_hint(command, setup_pending));
}

/// Whether step 5 of the wizard has not run for this device: the job and the first claim
/// that the owner approved or still has to approve wait for `join`.
fn setup_pending(home: &Home) -> bool {
    device_config::DeviceConfig::load(home).is_ok_and(|config| !config.setup_answered)
}

/// What to run after IT approved the device. While step 5 is pending, `join` does it: `check` and
/// `schedule on` alone would skip the list that the owner approved when they signed.
fn approved_next_hint(command: &str, setup_pending: bool) -> String {
    if setup_pending {
        format!(
            "Next: {command} join, which does the rest of the list you approved when you signed and sends the first claim"
        )
    } else {
        format!(
            "Next: {command} check\nThen, if the company allows automatic sending: {command} schedule on"
        )
    }
}

fn approval_confirmation() -> &'static str {
    "This device is approved."
}

fn step_four_intro(progress: Option<ApprovalProgress>, device_code: &str) -> String {
    match progress {
        Some(ApprovalProgress::Approved) => "  This device is already approved.\n".to_string(),
        Some(ApprovalProgress::ProofPending) => String::new(),
        _ => {
            format!("  {device_code}\n\n  Read this code to IT. IT approves the device with it.\n")
        }
    }
}

fn approval_exit(wait: ApprovalWait, command: &str, setup_pending: bool) -> ExitCode {
    match wait {
        ApprovalWait::Approved => {
            print_approved_next_step(command, setup_pending);
            ExitCode::SUCCESS
        }
        ApprovalWait::Revoked => {
            println!("\nThis device was revoked. Contact IT before you continue.");
            ExitCode::FAILURE
        }
        ApprovalWait::Interrupted => {
            println!("\n{}", stopped_message(4, &format!("{command} join")));
            ExitCode::from(130)
        }
    }
}

async fn wait_after_join(
    http: &reqwest::Client,
    home: &Home,
    enrolment: &Enrolment,
    manifest: &Manifest,
    options: JoinOptions<'_>,
    wizard: bool,
) -> Result<ExitCode> {
    let command = client_command(&home.0);
    let wizard = wizard && !options.no_wait;
    if options.no_wait {
        wizard_step(4, "Wait for IT approval");
        json_out::step_waiting(
            serde_json::json!({ "device_code": device_code(&enrolment.device) }),
        );
        let code = ui::device_code_line(&device_code(&enrolment.device), ui::styled());
        print!("{}", step_four_intro(None, &code));
        println!("\nNext, after IT approves:");
        println!(
            "  1. {command} join, which does the rest of the list you approved when you signed and sends the first claim"
        );
        print_claim_log_status(home, None, Some("IT has not approved this device yet"));
        return Ok(ExitCode::SUCCESS);
    }

    let _ = WIZARD_APPROVAL_WAIT.try_with(|active| active.set(true));
    wizard_step(4, "Wait for IT approval");
    let result = tokio::select! {
        () = host::interrupted() => {
            println!("\n{}", stopped_message(4, &format!("{command} join")));
            return Err(Interrupted.into());
        }
        result = async {
            // A new enrolment reads its first status as a resume does, so a first answer that
            // ends the join shows no waiting status before it.
            let initial = Some(poll_approval(http, home, enrolment, manifest).await);
            let initial_progress = initial
                .as_ref()
                .and_then(|result| result.as_ref().ok().copied());
            // A first poll that ended for good (an uninstall, a changed registration, an alarm)
            // ends the join at once: no waiting status or device code is shown before it.
            // A network error keeps the retry of the wait.
            match initial {
                Some(Err(WaitError::Fatal(error))) => return Err(error),
                Some(Err(WaitError::Alarm(alarm))) => return Ok(Err(alarm)),
                _ => {}
            }
            let code = ui::device_code_line(&device_code(&enrolment.device), ui::styled());
            let intro_code = if matches!(
                initial_progress,
                Some(ApprovalProgress::Approved | ApprovalProgress::ProofPending)
            ) {
                ""
            } else {
                json_out::step_waiting(
                    serde_json::json!({ "device_code": device_code(&enrolment.device) }),
                );
                &code
            };
            print!("{}", step_four_intro(initial_progress, intro_code));
            let wait_message = if wizard {
                match initial_progress {
                    Some(ApprovalProgress::Approved | ApprovalProgress::Revoked) => None,
                    Some(ApprovalProgress::ProofPending) => {
                        Some("IT approved the device. Waiting for the signed log proof...")
                    }
                    _ => Some("The client is still waiting for IT approval. Keep this window open."),
                }
            } else {
                None
            };
            if let Some(message) = wait_message {
                println!("  {message}");
            }
            let approval = wait_for_approval_with_status(
                http,
                home,
                enrolment,
                manifest,
                ApprovalWaitOptions {
                    poll_interval: options.poll_interval,
                    interruptible: false,
                    show_waiting: !wizard
                        && !matches!(
                            initial_progress,
                            Some(ApprovalProgress::Approved | ApprovalProgress::Revoked)
                        ),
                    initial,
                },
            );
            approval.await
        } => result,
    };
    let _ = WIZARD_APPROVAL_WAIT.try_with(|active| active.set(false));
    let approval = result?;
    match approval {
        Ok(ApprovalWait::Approved) if wizard => {
            // Step 5 writes the home again: take the lock up, and check that the device is still
            // the one that waited, for the manifest it waited for.
            home_lock::take_up().await?;
            require_same_registration(home, enrolment)?;
            println!("\n  {}", ui::bold(approval_confirmation(), ui::styled()));
            json_out::step_done(4, Some(serde_json::json!({ "state": "approved" })));
            Box::pin(after_approval(
                home,
                options.insecure_dev,
                options.executable,
                true,
            ))
            .await
        }
        Ok(wait) => {
            let code = approval_exit(wait, &command, setup_pending(home));
            if wait == ApprovalWait::Interrupted && !wizard {
                return Ok(code);
            }
            match wait {
                ApprovalWait::Approved => {
                    print_claim_log_status(home, None, Some("setup and check have not run yet"))
                }
                ApprovalWait::Revoked => {
                    print_claim_log_status(home, None, Some("IT revoked this device"));
                }
                ApprovalWait::Interrupted => {}
            }
            Ok(code)
        }
        Err(error) => {
            eprintln!(
                "\nTRANSPARENCY LOG ALARM: the gateway's signed history or proof does not match.\n!! {error}"
            );
            print_claim_log_status(home, None, Some("the approval proof did not verify"));
            Ok(ExitCode::from(2))
        }
    }
}

fn wizard_enabled(no_wait: bool) -> bool {
    !no_wait && (json_out::active() || host::interactive())
}

/// Whether a join names the key file of the device key. Only Windows does: another system keeps a
/// file only as a fallback that the owner did not choose. A test names it on every system, so that it
/// can read what the join says.
const NAMES_KEY_FILE: bool = cfg!(windows) || cfg!(test);

/// The step 3 detail: what the join says about the device key, so an app shows the store and the
/// path of a key file.
fn key_detail(
    mut detail: serde_json::Value,
    store: Option<KeyStore>,
    key_file: Option<&Path>,
    reason: crate::device_key::KeyFileReason,
) -> serde_json::Value {
    detail["key_store"] = serde_json::json!(store);
    // A path that is not UTF-8 shows with replacement characters: it never ends the command.
    detail["key_file"] =
        serde_json::json!(key_file.map(|path| path.to_string_lossy().into_owned()));
    detail["key_file_reason"] = serde_json::json!(key_file.map(|_| reason));
    detail
}

fn key_file_line(path: &Path, reason: crate::device_key::KeyFileReason) -> String {
    format!(
        "  Device key   file: {}, {}.",
        path.to_string_lossy(),
        reason.words()
    )
}

/// A join that finds its enrolment skips steps 1 to 3. It still says where the device key is: the
/// key file of this home is the one it reuses.
fn report_saved_key(home: &Home) {
    let (detail, line) = saved_key(&home.0, NAMES_KEY_FILE);
    json_out::steps_skipped(&[1, 2]);
    json_out::step_skipped(3, Some(detail));
    if let Some(line) = line {
        println!("{line}");
    }
}

/// The step 3 detail and the CLI line for the key that `home` already holds. Only Windows names a
/// key file.
fn saved_key(home: &Path, windows: bool) -> (serde_json::Value, Option<String>) {
    let key_file = DeviceKey::key_file(home).filter(|_| windows);
    let reason = crate::device_key::KeyFileReason::ExistingFile;
    let detail = key_detail(
        serde_json::json!({}),
        DeviceKey::existing_store(home),
        key_file.as_deref(),
        reason,
    );
    (detail, key_file.map(|path| key_file_line(&path, reason)))
}

/// A resume without an invitation names the key file only when it is the key of the saved
/// enrolment: a replaced or damaged file with the same name is an error, not a reused key.
fn check_saved_key(home: &Home, enrolment: &Enrolment) -> Result<()> {
    if DeviceKey::existing_store(&home.0).is_none() {
        bail!(
            "This home has an enrolment but no device key. Run open-pact-client join with a new invitation after removing the old enrolment. Recovery command: `{}` delete-device-key",
            client_command(&home.0)
        );
    }
    if DeviceKey::existing_store(&home.0) != Some(KeyStore::File) {
        return Ok(());
    }
    let device = DeviceKey::load(&home.0)?;
    if Pseudonym::of(&device.public_key()) != enrolment.device {
        bail!(
            "This home has an enrolment for a different device key. Run open-pact-client join with a new invitation after removing the old enrolment. Recovery command: `{}` delete-device-key",
            client_command(&home.0)
        );
    }
    Ok(())
}

async fn continue_saved_join(
    http: &reqwest::Client,
    home: &Home,
    enrolment: &Enrolment,
    manifest: &Manifest,
    options: JoinOptions<'_>,
) -> Result<ExitCode> {
    let wizard = wizard_enabled(options.no_wait);
    Box::pin(wait_after_join(
        http, home, enrolment, manifest, options, wizard,
    ))
    .await
}

async fn resume_join(
    home: &Home,
    insecure_dev: bool,
    executable: &Path,
    no_wait: bool,
    poll_interval: Duration,
) -> Result<ExitCode> {
    let enrolment: Enrolment = home
        .read_json("enrolment.json")?
        .context("join needs the invitation until this device is enrolled")?;
    check_scheme(&enrolment.gateway, insecure_dev)?;
    Pins::load(home)
        .context("this device has no pinned gateway keys; run join with the invitation")?;
    let http = http_client()?;
    let published: PublishedManifest =
        match get_json(&http, format!("{}/v1/manifest", base(&enrolment.gateway))).await {
            Ok(published) => published,
            Err(error) => return Err(error),
        };
    let manifest = Manifest::parse(published.toml.as_bytes())?;
    if !published.company.verify(manifest.hash()) {
        bail!("the company signature does not match this manifest; refusing to resume");
    }
    if manifest.hash() != &enrolment.manifest {
        bail!("the gateway manifest no longer matches this device's enrolment");
    }
    let stored_manifest = Manifest::parse(&home.read_file("manifest.toml")?)?;
    if stored_manifest.hash() != &enrolment.manifest {
        bail!("manifest.toml no longer matches the hash you signed");
    }
    let checkpoint = match sync_checkpoint(
        &http,
        home,
        &enrolment.gateway,
        manifest.body().log.as_ref(),
    )
    .await
    {
        Ok(checkpoint) => checkpoint,
        Err(error) => return Err(error),
    };
    if let Err(error) = checkpoint {
        report_log(alarm(error), home);
        print_claim_log_status(home, None, Some("the log checkpoint did not verify"));
        return Ok(ExitCode::from(2));
    }
    check_saved_key(home, &enrolment)?;
    report_saved_key(home);
    continue_saved_join(
        &http,
        home,
        &enrolment,
        &manifest,
        JoinOptions {
            insecure_dev,
            executable,
            no_wait,
            poll_interval,
        },
    )
    .await
}

/// What the owner approves when a caller gives the answers up front (`join --json`, an app): the
/// list that the caller showed.
fn answered_join_approval(
    home: &Home,
    manifest: &Manifest,
    os: Os,
    current: &device_config::DeviceConfig,
    answers: &json_out::Answers,
) -> Result<device_config::JoinApproval> {
    let stop = stop_for_join(home, os, manifest, answers.auto_send)?;
    Ok(join_approval(
        manifest,
        os,
        DeviceKey::process_is_elevated(),
        current,
        answers.auto_send,
        stop.as_ref(),
    ))
}

/// The join flag as given (`--auto-send off`, an unchecked box), whatever the manifest defines.
fn owner_flag_says_off() -> bool {
    !if json_out::active() {
        json_out::answers().unwrap_or_default().auto_send
    } else {
        interactive_answers().auto_send
    }
}

/// Keeps what the owner approved when they signed, so that a join that waits for IT and resumes
/// later does exactly that.
async fn save_join_approval(
    home: &Home,
    approval: device_config::JoinApproval,
    owner_chose_off: Option<bool>,
) -> Result<()> {
    let _claim_lock = claim::lock(home).await?;
    let mut config = device_config::DeviceConfig::load_or_migrate(home, true)?;
    config.join_approval = Some(approval);
    config.join_unfinished = true;
    // The owner's no is kept with the first stored choice, so an `accept` that runs before the
    // join finishes cannot turn sending on against it.
    if let Some(off) = owner_chose_off {
        config.owner_chose_off = off;
    }
    config.save(home)
}

/// Keeps the signed join: the approved list first, then the enrolment. A process that ends between
/// the two writes leaves an approval and no enrolment, which the next join replaces. The other
/// order would leave an enrolment that resumes without the list the owner approved.
async fn keep_enrolment(
    home: &Home,
    approval: device_config::JoinApproval,
    owner_chose_off: bool,
    enrolment: &Enrolment,
) -> Result<()> {
    save_join_approval(home, approval, Some(owner_chose_off)).await?;
    home.write("enrolment.json", &serde_json::to_vec_pretty(enrolment)?)?;
    Ok(())
}

/// What joining does, as a list: shown before the one question that approves it. Gives what the
/// owner approves with it. `waits` and `finishes` say what this run does after the enrolment.
async fn print_join_plan(
    home: &Home,
    manifest: &Manifest,
    gateway: &str,
    os: Os,
    software_key: bool,
    tpm_open: bool,
    no_wait: bool,
) -> Result<device_config::JoinApproval> {
    let current = device_config::DeviceConfig::load_or_migrate(home, false)?;
    let answers = interactive_answers();
    let elevated = DeviceKey::process_is_elevated();
    let stop = stop_for_join(home, os, manifest, answers.auto_send)?;
    let plan = join_plan(&PlanInputs {
        home,
        manifest,
        gateway,
        os,
        elevated,
        software_key,
        tpm_open,
        auto_send: answers.auto_send,
        current: &current,
        stop: stop.clone(),
        waits: !no_wait,
        finishes: wizard_enabled(no_wait),
    })?;
    println!("Joining does all of this:");
    for (at, action) in plan.iter().enumerate() {
        println!("  {}. {action}", at + 1);
    }
    if manifest.body().schedule.is_none() {
        println!(
            "  The company did not define automatic sending. You send claims by hand with `check`."
        );
    } else if answers.auto_send {
        println!(
            "  You can turn automatic sending off later with `{} schedule off`.",
            client_command(&home.0)
        );
    } else {
        println!("  You asked for no automatic sending, so no job is turned on.");
    }
    println!();
    Ok(join_approval(
        manifest,
        os,
        elevated,
        &current,
        answers.auto_send,
        stop.as_ref(),
    ))
}

async fn join(
    home: &Home,
    invitation: &str,
    yes: bool,
    software_key: bool,
    options: JoinOptions<'_>,
) -> Result<ExitCode> {
    let JoinOptions {
        insecure_dev,
        executable,
        no_wait,
        poll_interval,
    } = options;
    let invitation = Invitation::decode(invitation)?;
    let gateway = invitation.gateway.as_str();
    check_scheme(gateway, insecure_dev)?;
    // The home lock is held here. Before any key is made or loaded, and before the elevation check
    // and the saved enrolment, the key state of the home must still be the one that the approved
    // plan showed.
    if let Some(answers) = json_out::answers() {
        let holds_key = DeviceKey::existing_store(&home.0).is_some();
        if (answers.key_store.is_some() && holds_key) || (answers.key_reuse && !holds_key) {
            bail!(
                "the device key of this home changed after you reviewed the join, so the plan you approved no longer holds: nothing was registered, review the join again"
            );
        }
    }
    // A new device on Windows needs the TPM key and the SYSTEM job: both need an elevated process.
    // Stop before any request, so that the refusal leaves nothing on the gateway.
    #[cfg(windows)]
    if DeviceKey::join_needs_elevation(&home.0, software_key)? {
        return Err(NeedsElevation.into());
    }
    #[cfg(unix)]
    if unsafe { libc::geteuid() } == 0 {
        println!(
            "You are running join as root, for example with sudo. The client would then check \
             root's settings instead of yours and keep its keys in root's home. Run join without \
             sudo, as the account that uses this device."
        );
        if !yes && !confirm("Continue as root anyway?").await? {
            if !wizard_enabled(no_wait) {
                println!("Stopped. Nothing was sent.");
            }
            return Ok(ExitCode::FAILURE);
        }
    }
    let wanted = Pins {
        company: invitation.company.clone(),
        log: invitation.log_key(),
    };
    if let Ok(pinned) = Pins::load(home)
        && let Some(changed) = pinned.differs(&wanted.company, &wanted.log.vkey())
    {
        report_log(
            alarm(format!(
                "{changed} (the new invitation). Use a separate --home for another company"
            )),
            home,
        );
        return Ok(ExitCode::from(2));
    }
    let saved_enrolment = home.read_json::<Enrolment>("enrolment.json")?;
    let same_gateway_enrolment = saved_enrolment
        .as_ref()
        .is_some_and(|saved| saved.gateway == gateway);
    let invitation_step_shown = !same_gateway_enrolment;
    if invitation_step_shown {
        wizard_step(1, "Check the invitation");
    }
    let http = http_client()?;
    let published: PublishedManifest =
        match get_json(&http, format!("{}/v1/manifest", base(gateway))).await {
            Ok(published) => published,
            Err(error) => return Err(error),
        };
    let manifest = Manifest::parse(published.toml.as_bytes())?;
    if !published.company.verify(manifest.hash()) {
        bail!("the company signature does not match this manifest; refusing to show it");
    }
    let log = match get_text(&http, format!("{}/v1/log/key", base(gateway))).await {
        Ok(log) => log,
        Err(error) => return Err(error),
    };
    if let Some(mismatch) = wanted.differs(&published.company.key.fingerprint(), &log) {
        bail!(
            "{gateway} is not the gateway in your invitation: {}. Nothing was sent. \
             Ask IT for a new invitation and report this",
            mismatch.replace(" changed: pinned ", " differs: the invitation names ")
        );
    }
    open_pact_core::check_supported(&manifest).map_err(|e| {
        anyhow::anyhow!("{e}; refusing to show or sign this manifest. Nothing was sent")
    })?;
    // An app shows the manifest, then asks. The company may publish another one between the two.
    if let Some(approved) = json_out::answers().and_then(|answers| answers.manifest)
        && approved != *manifest.hash()
    {
        return Err(ManifestChanged {
            approved,
            now: manifest.hash().clone(),
        }
        .into());
    }
    let saved_enrolment_matches = saved_enrolment
        .as_ref()
        .is_some_and(|saved| saved.gateway == gateway && saved.manifest == *manifest.hash());
    if !saved_enrolment_matches && !invitation_step_shown {
        wizard_step(1, "Check the invitation");
    }
    wanted.save(home)?;
    json_out::step_done(
        1,
        Some(serde_json::json!({
            "gateway": gateway,
            "company_key_fingerprint": published.company.key.fingerprint(),
        })),
    );
    if !saved_enrolment_matches {
        println!("  The gateway keys match your invitation.");
        for line in invitation.describe().lines() {
            println!("  {line}");
        }
    }
    if home.has_legacy_log_head() {
        std::fs::remove_file(home.file(LEGACY_LOG_HEAD))?;
        println!("Removed the old hash-chain log head; this device now pins the Merkle log.");
    }
    let checkpoint = match sync_checkpoint(&http, home, gateway, manifest.body().log.as_ref()).await
    {
        Ok(checkpoint) => checkpoint,
        Err(error) => return Err(error),
    };
    if let Err(e) = checkpoint {
        report_log(alarm(e), home);
        print_claim_log_status(home, None, Some("the log checkpoint did not verify"));
        return Ok(ExitCode::from(2));
    }
    if let Some(existing) = saved_enrolment
        .filter(|existing| existing.gateway == gateway && existing.manifest == *manifest.hash())
    {
        match DeviceKey::load(&home.0) {
            Ok(device) if Pseudonym::of(&device.public_key()) == existing.device => {
                report_saved_key(home);
                return continue_saved_join(
                    &http,
                    home,
                    &existing,
                    &manifest,
                    JoinOptions {
                        insecure_dev,
                        executable,
                        no_wait,
                        poll_interval,
                    },
                )
                .await;
            }
            Ok(_) => bail!(
                "This home has an enrolment for a different device key. Run open-pact-client join with a new invitation after removing the old enrolment. Recovery command: `{}` delete-device-key",
                client_command(&home.0)
            ),
            Err(error)
                if error.chain().any(|cause| {
                    cause
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound)
                }) => {}
            Err(error) => return Err(error),
        }
    }
    let os = current_os()?;
    wizard_step(2, "Review and sign the manifest");
    let reading = ReadingCopy::write(home, &published.toml)?;
    print_summary(&manifest, &published.company.key.fingerprint(), os)?;
    println!(
        "  Read the whole manifest before you sign: {}\n",
        reading.0.display()
    );
    // The device key store of the plan that the owner approves. The key of step 3 follows this
    // value, so the owner never gets another store than the one in the list.
    // A caller that showed the plan names the store it showed (an app, through `key_store`): the
    // join then asks the TPM nothing and plans nothing. Else the plan of this run is the one shown.
    // The home lock is held here. Before any key is made or loaded, the key state of the home must
    // still be the one that the approved plan showed.
    let approved_store = json_out::answers()
        .and_then(|answers| answers.key_store)
        .filter(|_| DeviceKey::existing_store(&home.0).is_none());
    let tpm_open = approved_store.is_none() && DeviceKey::tpm_provider_opens(&home.0, software_key);
    let planned = approved_store.or_else(|| {
        DeviceKey::planned_store(
            &home.0,
            software_key,
            os,
            DeviceKey::process_is_elevated(),
            tpm_open,
        )
    });
    let approval = if json_out::active() {
        let current = device_config::DeviceConfig::load_or_migrate(home, false)?;
        answered_join_approval(
            home,
            &manifest,
            os,
            &current,
            &json_out::answers().unwrap_or_default(),
        )?
    } else {
        print_join_plan(
            home,
            &manifest,
            gateway,
            os,
            software_key,
            tpm_open,
            no_wait,
        )
        .await?
    };
    if !yes && !confirm("Sign the manifest and do all of this?").await? {
        if !wizard_enabled(no_wait) {
            println!("Not signed. Nothing was sent. Run join again when you want to enrol.");
        }
        return Ok(ExitCode::FAILURE);
    }
    drop(reading);
    json_out::step_done(
        2,
        Some(serde_json::json!({ "manifest_hash": manifest.hash() })),
    );
    wizard_step(3, "Enrol this device");
    let owner = dev_key::load_or_create(&home.file("owner-dev.pem"))?;
    // The key file names its own reason: an existing file, the flag, or no usable TPM.
    let key_file_reason = if DeviceKey::existing_store(&home.0) == Some(KeyStore::File) {
        crate::device_key::KeyFileReason::ExistingFile
    } else if software_key {
        crate::device_key::KeyFileReason::SoftwareKeyAsked
    } else {
        crate::device_key::KeyFileReason::NoUsableTpm
    };
    let device = DeviceKey::load_or_create_planned(&home.0, software_key, planned)?;
    let signed = SignedManifest {
        toml: published.toml.clone(),
        company: published.company,
        owner: Endorsement::sign(&owner, manifest.hash()),
    };
    let request = EnrolRequest::sign_with(
        signed,
        invitation.code.clone(),
        &owner,
        &device.public_key(),
        |statement| device.sign(statement),
    )?;
    let resp = match http
        .post(format!("{}/v1/enroll", base(gateway)))
        .json(&request)
        .send()
        .await
    {
        Ok(response) => response,
        Err(error) => return Err(error.into()),
    };
    let status = resp.status();
    // A refusal whose body breaks off is still a refusal: the body counts as empty, and the keys
    // line still comes. Only a success needs the whole body.
    let text = match resp.text().await {
        Ok(text) => text,
        Err(_) if !status.is_success() => String::new(),
        Err(error) => return Err(error.into()),
    };
    let parsed = serde_json::from_str::<Value>(&text);
    if !status.is_success() {
        // A gateway in front of the server can refuse with text or HTML: the keys line still comes.
        let body = parsed.unwrap_or(Value::String(text));
        // Only a revoked device makes the keys useless: the gateway refuses its pseudonym for
        // good, so the next join needs a new device key. Any other refusal keeps the keys. One
        // message, so that the JSON error line carries the refusal and what happened to the keys.
        let note = if refused_as_revoked(&body) {
            drop(device);
            match DeviceKey::delete(&home.0) {
                Ok(()) => "The gateway revoked this device, so its device key was deleted. The next join makes a new one.".to_string(),
                Err(error) => format!(
                    "The gateway revoked this device. Its device key could not be deleted: {error:#} Run `{} delete-device-key` to delete it.",
                    client_command(&home.0)
                ),
            }
        } else {
            keys_stay_line(&home.0)
        };
        if invitation_refused(status, &body) {
            // One text for an unknown, an expired and a used invitation, as the gateway answers
            // them alike. The last line is what an app shows. The raw answer goes to IT: an app
            // keeps it for the details, the command line prints it above the advice.
            let answer = format!("Gateway answer ({status}): {body} {note}");
            if json_out::keeps_scripts_aside() {
                json_out::keep_for_it(answer);
            } else {
                println!("{answer}");
            }
            println!("{INVITATION_REFUSED} {note}");
        } else {
            println!("Enrolment refused ({status}): {body} {note}");
        }
        return Ok(ExitCode::FAILURE);
    }
    let body: Value = parsed.context("decode the enrolment response")?;
    home.write("manifest.toml", published.toml.as_bytes())?;
    let log_entries = match (
        body["manifest_log_index"].as_u64(),
        body["log_index"].as_u64(),
    ) {
        (Some(manifest), Some(enrolment)) => Some(OwnEntries {
            manifest,
            enrolment,
        }),
        _ => None,
    };
    let enrolment = Enrolment {
        gateway: gateway.to_string(),
        manifest: manifest.hash().clone(),
        device: Pseudonym::of(&device.public_key()),
        salt: body["salt"].as_str().context("salt")?.to_string(),
        log_entries,
        last_status: match body["state"].as_str() {
            Some("pending") => Some(DeviceStatus::Pending),
            Some("approved") => Some(DeviceStatus::Approved),
            Some("revoked") => Some(DeviceStatus::Revoked),
            _ => None,
        },
    };
    // The flag as given, whatever the manifest defines: a manifest without a schedule can get one.
    let owner_chose_off = owner_flag_says_off();
    keep_enrolment(home, approval, owner_chose_off, &enrolment).await?;
    let client_home = std::path::absolute(&home.0).unwrap_or_else(|_| home.0.clone());
    println!("  Signed       {}  (the manifest above)", manifest.hash());
    println!("  Enrolled as  {}", enrolment.device);
    let key_file = DeviceKey::key_file(&home.0).filter(|_| NAMES_KEY_FILE);
    json_out::step_done(
        3,
        Some(key_detail(
            serde_json::json!({ "device": enrolment.device, "state": body["state"] }),
            Some(device.store()),
            key_file.as_deref(),
            key_file_reason,
        )),
    );
    println!(
        "  Device key   {}, trust level {:?} (asserted by this client; without attestation the gateway counts it as L0)",
        device.describe(),
        device.trust_level()
    );
    if let Some(path) = &key_file {
        println!("{}", key_file_line(path, key_file_reason));
    }
    if let Some(index) = body["log_index"].as_u64() {
        println!(
            "  Public log   enrolment is entry #{index}. Prove it with: open-pact-client log prove"
        );
    }
    println!(
        "               The log records only sha256(salt || pseudonym). The salt stays in enrolment.json."
    );
    println!("  Client home  {}", client_home.display());
    let state = body["state"].as_str();
    if state == Some("revoked") {
        println!("This device was revoked. Contact IT before you continue.");
        return Ok(ExitCode::FAILURE);
    }
    if matches!(state, Some("pending" | "approved")) {
        return continue_saved_join(
            &http,
            home,
            &enrolment,
            &manifest,
            JoinOptions {
                insecure_dev,
                executable,
                no_wait,
                poll_interval,
            },
        )
        .await;
    }
    Ok(ExitCode::SUCCESS)
}

fn device_code(device: &Pseudonym) -> String {
    device.as_str().trim_start_matches("pseudonym:")[..12].to_string()
}

/// Whether the gateway refused an enrolment because the device is revoked.
fn refused_as_revoked(body: &Value) -> bool {
    body["reasons"]
        .as_array()
        .is_some_and(|reasons| reasons.iter().any(|reason| reason == "device revoked"))
}

/// The line after a refused enrolment that keeps the keys: nothing was registered, and the next
/// join uses the keys that are in the home.
fn keys_stay_line(home: &Path) -> String {
    format!(
        "Nothing was registered. The keys stay in {}; the next join uses them again. To remove them, run `{} uninstall`.",
        uninstall::shown(home),
        client_command(home)
    )
}

/// The JSON result of an uninstall, the same object for an empty list and for a list that ran.
/// `removed` holds what was really removed. `kept` is what is in the home now, as a new read of
/// the disk says it. `verified` is false when that read failed: `kept` is then the list from
/// before the run, and the result is not confirmed.
fn uninstall_report(
    removed: &[uninstall::Step],
    plan: &uninstall::Plan,
    kept: &[PathBuf],
    verified: bool,
    after: Option<&uninstall::Plan>,
) -> Value {
    // What is still to do comes from the read after the run. The gateway note comes from the list
    // before it: the run deletes the enrolment, and that list names the device IT removes.
    let after = after.unwrap_or(plan);
    serde_json::json!({
        "removed": removed,
        "remaining": after.steps,
        "verified": verified,
        "kept": kept.iter().map(|path| uninstall::shown(path)).collect::<Vec<_>>(),
        "gateway": plan.gateway,
        "system_job": after.system_job.clone().or_else(|| plan.system_job.clone()),
        // The lock file stays next to the home: the final list names it, the first one backs it up.
        "lock_file": after
            .lock_file
            .as_ref()
            .or(plan.lock_file.as_ref())
            .map(|path| uninstall::shown(path)),
        "key_note": after.key_note,
        "package": plan.package,
    })
}

/// `uninstall`: the list of what removes this device from open-pact, and the removal after one
/// approval of the whole list. It removes only what this user's client owns, and never elevates.
async fn uninstall_command(
    home: &Home,
    dry_run: bool,
    yes: bool,
    json: bool,
    executable: &Path,
) -> Result<ExitCode> {
    if json && !dry_run && !yes {
        bail!("uninstall --json asks nothing, so it needs --dry-run or --yes");
    }
    let plan = uninstall::plan(home, executable)?;
    if json && dry_run {
        println!("{}", serde_json::to_string_pretty(&plan)?);
        return Ok(ExitCode::SUCCESS);
    }
    if plan.steps.is_empty() {
        if json {
            let mut report = uninstall_report(&[], &plan, &plan.kept, true, None);
            report["failed"] = serde_json::json!([]);
            println!("{report}");
        } else {
            println!("Nothing of open-pact is left in {}.", home.0.display());
            for note in plan.notes() {
                println!("  - {note}");
            }
        }
        return Ok(ExitCode::SUCCESS);
    }
    if !json {
        println!("Uninstall does all of this:");
        print!("{}", plan.text());
    }
    if dry_run {
        return Ok(ExitCode::SUCCESS);
    }
    if !yes {
        if !host::interactive() {
            bail!(
                "uninstall asks before it removes anything. Read the list with --dry-run, then run it with --yes."
            );
        }
        if !confirm("Remove all of this?").await? {
            println!("Nothing was removed.");
            return Ok(ExitCode::FAILURE);
        }
    }
    let run = if json {
        // The job removal prints text. Under --json that text is kept, so stdout holds one document.
        json_out::scope(
            json_out::Json::observed(json_out::Answers::default(), |_| {}),
            uninstall::run(home, &plan, executable),
        )
        .await?
    } else {
        uninstall::run(home, &plan, executable).await?
    };
    let removed = run.done;
    let failed = run.failed;
    // What is in the home now comes from a new read, not from the list before the run. A folder
    // that the run left because it was swapped stays where it is, and the report says so.
    let after = uninstall::plan(home, executable);
    let (kept, verified) = match &after {
        Ok(after) => {
            let mut kept = after.kept.clone();
            for path in &run.kept {
                if !kept.contains(path) {
                    kept.push(path.clone());
                }
            }
            (kept, true)
        }
        Err(_) => (plan.kept.clone(), false),
    };
    if json {
        let mut report = uninstall_report(&removed, &plan, &kept, verified, after.as_ref().ok());
        report["failed"] = failed_report(&failed, &client_command(&home.0));
        println!("{report}");
    } else {
        for step in &removed {
            println!("Done. {step}");
        }
        if removed.is_empty() {
            println!("Nothing was removed: what the list names was gone already.");
        }
        match &after {
            Ok(after) => {
                for path in &run.kept {
                    println!(
                        "  - Kept {}: it is not the folder of the list you approved anymore.",
                        uninstall::shown(path)
                    );
                }
                // The gateway note is the one of the list before the run, as in the JSON result: the
                // run deleted the enrolment, and a device that another process enrolled meanwhile
                // is not the one that was uninstalled.
                for note in after.notes_for(plan.gateway_note()) {
                    println!("  - {note}");
                }
            }
            Err(error) => {
                println!(
                    "  - The home could not be read again, so the result is not confirmed: {error:#}"
                );
                for note in plan.notes() {
                    println!("  - {note}");
                }
            }
        }
        if !failed.is_empty() {
            println!("Not everything was removed. What is left:");
            let client = client_command(&home.0);
            for failure in &failed {
                println!("  - {}", failure.left);
                println!("    Why: {}", failure.error);
                if let Some(next) = failure.next_step(&client) {
                    println!("    Next: {next}");
                }
            }
        }
    }
    // Something is left: the exit code says so, also under --json.
    Ok(if failed.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// The `failed` array of the JSON result of an uninstall: each step that stopped on an error,
/// what is left of it, why, and the next step of the owner. Empty when every step finished.
fn failed_report(failed: &[uninstall::Failure], client: &str) -> Value {
    Value::Array(
        failed
            .iter()
            .map(|failure| {
                serde_json::json!({
                    "left": failure.left,
                    "error": failure.error,
                    "next": failure.next_step(client),
                })
            })
            .collect(),
    )
}

/// The command prefix the owner types next: with `--home` only when join used another home.
fn client_command(home: &Path) -> String {
    match Home::new(None) {
        Ok(default) if default.0 == home => "open-pact-client".to_string(),
        _ => format!(
            "open-pact-client --home {}",
            shell_quote_arg(&home.display().to_string())
        ),
    }
}

#[cfg(windows)]
fn shell_quote_arg(argument: &str) -> String {
    format!("'{}'", argument.replace('\'', "''"))
}

#[cfg(not(windows))]
fn shell_quote_arg(argument: &str) -> String {
    format!("'{}'", argument.replace('\'', "'\\''"))
}

/// A certificate request for the VPN key with an empty subject and no attributes: it carries the
/// public key and nothing else. Returns the PEM and the DER.
fn vpn_csr(home: &Home) -> Result<(String, Vec<u8>)> {
    let path = home.file("vpn-key.pem");
    let key = if path.exists() {
        KeyPair::from_pem(std::str::from_utf8(&home_fs::read(&path)?)?)?
    } else {
        let key = KeyPair::generate()?;
        home_fs::create_dir_all(&home.0)?;
        home_fs::open(&path, home_fs::Open::CreateNew)?
            .write_all(key.serialize_pem().as_bytes())?;
        key
    };
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    let csr = params.serialize_request(&key)?;
    Ok((csr.pem()?, csr.der().to_vec()))
}

/// Checks the VPN CA and client certificate that will replace the installed pair, so a pair a
/// VPN client could not use never replaces a working one (R6-L1, R7-L1). Each must be exactly
/// one DER certificate, valid now, with no critical extension this check does not know. The CA
/// must be a CA that may sign certificates. The certificate must carry this device's VPN key,
/// name the CA as its issuer, verify under the CA's key, and be a client certificate that is
/// not a CA, may sign, and is for client authentication. Returns a description of the
/// certificate.
fn check_vpn_pair(ca_pem: &str, cert_pem: &str, vpn_key: &KeyPair) -> Result<String> {
    let ca_der = pem_certificate(ca_pem).context("ca_pem")?;
    let ca = whole_certificate(&ca_der).context("ca_pem")?;
    if !ca.is_ca() || !ca.validity().is_valid() {
        bail!("ca_pem is not a CA certificate valid now");
    }
    if !ca.key_usage()?.is_some_and(|ku| ku.value.key_cert_sign()) {
        bail!("ca_pem may not sign certificates");
    }
    let cert_der = pem_certificate(cert_pem).context("certificate_pem")?;
    let cert = whole_certificate(&cert_der).context("certificate_pem")?;
    if !cert.validity().is_valid() {
        bail!("certificate_pem is not valid now");
    }
    if cert.public_key().raw != rcgen::PublicKeyData::subject_public_key_info(vpn_key).as_slice() {
        bail!("certificate_pem is not for this device's VPN key");
    }
    if cert.issuer().as_raw() != ca.subject().as_raw() {
        bail!("certificate_pem names another issuer than ca_pem");
    }
    cert.verify_signature(Some(ca.public_key()))
        .map_err(|e| anyhow::anyhow!("certificate_pem was not issued by ca_pem: {e}"))?;
    if cert.is_ca() {
        bail!("certificate_pem is a CA certificate");
    }
    if !cert
        .key_usage()?
        .is_some_and(|ku| ku.value.digital_signature())
    {
        bail!("certificate_pem may not sign");
    }
    if !cert
        .extended_key_usage()?
        .is_some_and(|eku| eku.value.client_auth)
    {
        bail!("certificate_pem is not for client authentication");
    }
    Ok(format!(
        "subject {}, expires {}",
        cert.subject(),
        cert.validity().not_after
    ))
}

/// A certificate that is all of `der`, with no critical extension other than the basic
/// constraints, key usages and subject names that `check_vpn_pair` reads or allows.
fn whole_certificate(der: &[u8]) -> Result<x509_parser::certificate::X509Certificate<'_>> {
    use x509_parser::oid_registry::{
        OID_X509_EXT_BASIC_CONSTRAINTS, OID_X509_EXT_EXTENDED_KEY_USAGE, OID_X509_EXT_KEY_USAGE,
        OID_X509_EXT_SUBJECT_ALT_NAME,
    };
    let (rest, cert) = x509_parser::parse_x509_certificate(der)?;
    if !rest.is_empty() {
        bail!("{} bytes follow the certificate", rest.len());
    }
    let known = [
        OID_X509_EXT_BASIC_CONSTRAINTS,
        OID_X509_EXT_KEY_USAGE,
        OID_X509_EXT_EXTENDED_KEY_USAGE,
        OID_X509_EXT_SUBJECT_ALT_NAME,
    ];
    if let Some(ext) = cert
        .extensions()
        .iter()
        .find(|ext| ext.critical && !known.contains(&ext.oid))
    {
        bail!("unknown critical extension {}", ext.oid);
    }
    Ok(cert)
}

/// The DER of a text that is exactly one PEM certificate block.
fn pem_certificate(text: &str) -> Result<Vec<u8>> {
    let (rest, pem) = x509_parser::pem::parse_x509_pem(text.as_bytes())?;
    if pem.label != "CERTIFICATE" || !rest.iter().all(u8::is_ascii_whitespace) {
        bail!("not a single PEM certificate");
    }
    Ok(pem.contents)
}

fn print_hints(
    manifest: &Manifest,
    results: &BTreeMap<String, open_pact_core::ControlValue>,
    os: Os,
) {
    for line in hint_lines(manifest, results, os) {
        println!("{line}");
    }
}

/// One `  fix <id>: <hint>` line per failing control. The hint follows the rule version.
fn hint_lines(
    manifest: &Manifest,
    results: &BTreeMap<String, open_pact_core::ControlValue>,
    os: Os,
) -> Vec<String> {
    let mut lines = Vec::new();
    for c in &manifest.body().controls {
        let (Some(required), Some(value)) = (c.required.get(&os), results.get(&c.id)) else {
            continue;
        };
        if required.contains(value) {
            continue;
        }
        if let Some(hint) = checks::fix_hint_for_rule_requiring(
            &c.check,
            &c.id,
            &value.to_string(),
            os,
            Some(required),
        ) {
            lines.push(format!("  fix {}: {hint}", c.id));
        }
    }
    lines
}

async fn check(home: &Home, insecure_dev: bool, executable: &Path) -> Result<ExitCode> {
    check_impl(home, insecure_dev, executable, true).await
}

/// Shows the request `check` would send now. It makes GET requests only and writes no file.
async fn check_dry_run(home: &Home, insecure_dev: bool) -> Result<ExitCode> {
    let preview = match check_preview(home, insecure_dev).await {
        Ok(preview) => preview,
        Err(error) if error.is::<claim::LegacyLogHead>() => {
            print_log_upgrade(home);
            return Ok(ExitCode::FAILURE);
        }
        Err(error) => return Err(error),
    };
    match preview {
        claim::Preview::Request {
            request,
            last_status,
        } => {
            eprintln!(
                "Dry run: GET requests only. No signed request was sent and no file was written. This is the claim that `check` \
                 would send now. The nonce, the time and the VPN certificate request are filled in when it is sent."
            );
            println!("{}", serde_json::to_string_pretty(&request)?);
            if let Some(status) = last_status {
                println!(
                    "Last known status: {status}. check asks the gateway again; if the status still holds, check sends nothing."
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        claim::Preview::NotSent(outcome) => {
            let why = outcome
                .why_nothing_is_sent()
                .unwrap_or_else(|| "the gateway turned the claim away".to_owned());
            eprintln!("Dry run: `check` would send no claim now, because {why}.");
            Ok(outcome.exit_code())
        }
    }
}

async fn check_preview(home: &Home, insecure_dev: bool) -> Result<claim::Preview> {
    claim::prepare(home, true, insecure_dev, device_config::Surface::Check)
        .await?
        .dry_run(home)
        .await
}

async fn check_impl(
    home: &Home,
    insecure_dev: bool,
    executable: &Path,
    show_resume_hint: bool,
) -> Result<ExitCode> {
    match check_run(home, insecure_dev, executable, show_resume_hint).await {
        Ok(outcome) => Ok(outcome.exit_code()),
        Err(error) if error.is::<claim::LegacyLogHead>() => {
            print_log_upgrade(home);
            Ok(ExitCode::FAILURE)
        }
        Err(error) => Err(error),
    }
}

/// What one `check` came to: the exit code of the CLI, and either the claim the gateway answered
/// or the reason there is none.
struct CheckRun {
    code: ExitCode,
    report: Result<json_out::ClaimReport, String>,
}

/// Sends the claim like `check`. It runs under [`json_out::scope`], which keeps the claim.
async fn check_report(home: &Home, insecure_dev: bool, executable: &Path) -> Result<CheckRun> {
    let outcome = check_run(home, insecure_dev, executable, false).await?;
    Ok(CheckRun {
        code: outcome.exit_code(),
        report: json_out::claim().ok_or_else(|| outcome.failure_text()),
    })
}

/// `check --json`: sends the claim like `check` and prints what happened as one JSON document.
async fn check_json(
    home: &Home,
    insecure_dev: bool,
    executable: &Path,
    json: std::sync::Arc<json_out::Json>,
) -> ExitCode {
    json_out::scope(json, async {
        match check_report(home, insecure_dev, executable).await {
            Ok(run) => {
                match &run.report {
                    Ok(report) => json_out::document(report),
                    Err(text) => json_out::error(text),
                }
                json_out::settle(run.code)
            }
            Err(error) => json_out::settle(json_out::failed(&format!("{error:#}"))),
        }
    })
    .await
}

async fn check_run(
    home: &Home,
    insecure_dev: bool,
    executable: &Path,
    show_resume_hint: bool,
) -> Result<claim::Outcome> {
    let _claim_lock = claim::lock(home).await?;
    let prepared = claim::prepare(home, false, insecure_dev, device_config::Surface::Check).await?;
    if let Some(notice) = device_config::legacy_notice(
        home,
        device_config::Surface::Check,
        &client_command(&home.0),
        &device_config::DeviceConfig::load(home).unwrap_or_default(),
    ) {
        println!("{notice}\n");
    }
    prepared.print_local_report();
    if show_resume_hint {
        let config = device_config::DeviceConfig::load(home).unwrap_or_default();
        if let Some(line) = schedule::outdated_job_notice(home, &config, executable) {
            println!("{line}");
        }
        let command = client_command(&home.0);
        match wizard_resume(home)? {
            WizardResume::Setup => {
                println!("Wizard step [5/6] is unfinished. Continue with: {command} join");
            }
            // A denied claim already answered the first check: the report above lists what to fix,
            // and join would only send the same claim again.
            WizardResume::FirstCheck if !last_claim_denied(home) => {
                println!("Wizard step [6/6] is unfinished. Continue with: {command} join");
            }
            WizardResume::FirstCheck => {}
            WizardResume::Complete => {}
        }
    }
    let outcome = prepared
        .send(home, || std::future::ready(true), |_, _| {})
        .await?;
    if matches!(outcome, claim::Outcome::Accepted { .. })
        && let Err(error) = record_verified_send(home)
    {
        eprintln!("warning: could not clear the saved approval of the first send: {error:#}");
    }
    Ok(outcome)
}

/// A claim is accepted and its log checkpoint verified: the first send is done, whichever command
/// sent it. One write marks it (`verified_send`) and spends what the owner approved for the first
/// send. Step 5 keeps its approval until it ran. The caller holds the claim lock.
fn record_verified_send(home: &Home) -> Result<()> {
    let mut config = device_config::DeviceConfig::load_or_migrate(home, true)?;
    let spent = config.setup_answered && config.join_approval.take().is_some();
    if spent || !config.verified_send {
        config.verified_send = true;
        config.save(home)?;
    }
    Ok(())
}

/// The hash of the manifest the gateway enforces now.
async fn enforced_manifest(http: &reqwest::Client, gateway: &str) -> Result<ManifestHash> {
    let published: PublishedManifest =
        get_json(http, format!("{}/v1/manifest", base(gateway))).await?;
    Ok(ManifestHash::of(published.toml.as_bytes()))
}

fn manifest_change_notice(enforced: &ManifestHash, command: &str) -> String {
    format!(
        "The manifest changed: the gateway now enforces {enforced}. Run `{command} accept` to \
         review and sign it. Controls the new manifest adds or tightens fail now, and access ends \
         when their grace runs out."
    )
}

/// The error when `manifest.toml` is not the text `enrolment.json` signed. An accept that stopped
/// after it wrote one of the two files leaves exactly this state.
pub(crate) fn stored_manifest_mismatch(
    home: &Home,
    stored: &ManifestHash,
    signed: &ManifestHash,
) -> anyhow::Error {
    anyhow::anyhow!(
        "manifest.toml ({stored}) and enrolment.json (signed {signed}) disagree. An accept may have \
         stopped part way. Run `{} accept` to finish it.",
        client_command(&home.0)
    )
}

/// The requirement of a control on every operating system, its grace and its output. Operating
/// systems with the same requirement share one clause.
fn control_rule(c: &open_pact_core::Control) -> String {
    let mut clauses: Vec<(String, Vec<String>)> = Vec::new();
    for os in Os::ALL {
        let requirement = match c.required.get(&os) {
            Some(required) => format!("must be {required}"),
            None => "not required".into(),
        };
        match clauses.iter_mut().find(|(text, _)| *text == requirement) {
            Some((_, systems)) => systems.push(os.to_string()),
            None => clauses.push((requirement, vec![os.to_string()])),
        }
    }
    let clauses = clauses
        .iter()
        .map(|(text, systems)| format!("{text} on {}", systems.join(", ")))
        .collect::<Vec<_>>()
        .join("; ");
    format!("{clauses} (grace {}, reports {})", c.grace, c.output)
}

/// One difference between the manifest a device signed and the one the gateway enforces now.
/// `before` or `after` is null for a control that was added or removed.
#[derive(Debug, PartialEq, Serialize)]
pub struct ManifestChange {
    pub id: String,
    pub before: Option<String>,
    pub after: Option<String>,
    #[serde(skip)]
    line: String,
}

impl ManifestChange {
    /// A change of one id from `before` to `after`, for an app that shows a sample.
    pub fn new(id: impl Into<String>, before: Option<String>, after: Option<String>) -> Self {
        let id = id.into();
        ManifestChange {
            line: format!("changed control {id}"),
            id,
            before,
            after,
        }
    }
}

/// A control as the owner reads it in a change: its rule and its check.
fn control_state(c: &open_pact_core::Control) -> String {
    format!("{}; check {}", control_rule(c), c.check)
}

/// What `new` changes against `old`, the manifest this device signed, one line per change.
fn manifest_changes(old: &Manifest, new: &Manifest) -> Vec<String> {
    manifest_change_list(old, new)
        .into_iter()
        .map(|change| change.line)
        .collect()
}

fn manifest_change_list(old: &Manifest, new: &Manifest) -> Vec<ManifestChange> {
    let (was, now) = (old.body(), new.body());
    let mut changes = Vec::new();
    for c in &now.controls {
        match was.control(&c.id) {
            None => changes.push(ManifestChange {
                id: c.id.clone(),
                before: None,
                after: Some(control_state(c)),
                line: format!("added control {}: {}", c.id, control_rule(c)),
            }),
            Some(before) if control_rule(before) != control_rule(c) || before.check != c.check => {
                let mut line = format!("changed control {}:", c.id);
                if control_rule(before) != control_rule(c) {
                    line += &format!(" {} (was {})", control_rule(c), control_rule(before));
                }
                if before.check != c.check {
                    line += &format!(" check {} (was {})", c.check, before.check);
                }
                changes.push(ManifestChange {
                    id: c.id.clone(),
                    before: Some(control_state(before)),
                    after: Some(control_state(c)),
                    line,
                });
            }
            Some(_) => {}
        }
    }
    for c in &was.controls {
        if now.control(&c.id).is_none() {
            changes.push(ManifestChange {
                id: c.id.clone(),
                before: Some(control_state(c)),
                after: None,
                line: format!("removed control {}", c.id),
            });
        }
    }
    let list = |items: Vec<String>| items.join(", ");
    let mut term = |id: &str, name: &str, before: String, after: String| {
        if before != after {
            changes.push(ManifestChange {
                id: id.to_owned(),
                line: format!("{name}: {after} (was {before})"),
                before: Some(before),
                after: Some(after),
            });
        }
    };
    term(
        "disclosed_metadata",
        "disclosed metadata",
        list(
            was.disclosed_metadata
                .iter()
                .map(ToString::to_string)
                .collect(),
        ),
        list(
            now.disclosed_metadata
                .iter()
                .map(ToString::to_string)
                .collect(),
        ),
    );
    term(
        "claim_retention",
        "claim retention",
        was.claim_retention.to_string(),
        now.claim_retention.to_string(),
    );
    term(
        "claim_recipients",
        "claim recipients",
        list(was.claim_recipients.iter().cloned().collect()),
        list(now.claim_recipients.iter().cloned().collect()),
    );
    term(
        "data_controller",
        "data controller",
        was.data_controller.clone(),
        now.data_controller.clone(),
    );
    term("issuer", "issuer", was.issuer.clone(), now.issuer.clone());
    term(
        "valid_from",
        "valid from",
        was.valid_from.to_string(),
        now.valid_from.to_string(),
    );
    term(
        "claim_max_age",
        "claims valid for",
        was.claim_max_age.to_string(),
        now.claim_max_age.to_string(),
    );
    term(
        "unknown_grace",
        "unknown results tolerated for",
        was.unknown_grace.to_string(),
        now.unknown_grace.to_string(),
    );
    term(
        "min_trust_level",
        "minimum trust level",
        format!("{:?}", was.min_trust_level),
        format!("{:?}", now.min_trust_level),
    );
    let minimum_words = |manifest: &open_pact_core::ManifestBody| {
        manifest.min_client.as_ref().map_or_else(
            || "none".to_owned(),
            |min| format!("{} by {}", min.version, min.by.as_str()),
        )
    };
    term(
        "min_client",
        "minimum client version",
        minimum_words(was),
        minimum_words(now),
    );
    let schedule_words = |manifest: &open_pact_core::ManifestBody| {
        schedule_policy(manifest).unwrap_or_else(|| "none".to_owned())
    };
    term(
        "schedule",
        "automatic claims",
        schedule_words(was),
        schedule_words(now),
    );
    // A parsed manifest always has its log policy.
    let (was_log, now_log) = (
        was.log
            .as_ref()
            .expect("a parsed manifest has a log policy"),
        now.log
            .as_ref()
            .expect("a parsed manifest has a log policy"),
    );
    let witnesses = |log: &open_pact_core::LogPolicy| {
        log.witnesses
            .iter()
            .map(|w| w.name.clone())
            .collect::<Vec<_>>()
    };
    term(
        "log_witnesses",
        "log witnesses",
        list(witnesses(was_log)),
        list(witnesses(now_log)),
    );
    term(
        "log_witness_quorum",
        "log witness quorum",
        was_log.witness_quorum.to_string(),
        now_log.witness_quorum.to_string(),
    );
    term(
        "log_allows_split_views",
        "log allows split views",
        was_log.allow_split_views.to_string(),
        now_log.allow_split_views.to_string(),
    );
    term(
        "log_checkpoint_max_age",
        "log checkpoint max age",
        was_log.checkpoint_max_age.to_string(),
        now_log.checkpoint_max_age.to_string(),
    );
    changes
}

/// Shows the manifest the gateway enforces and what it changes, asks the owner, and sends the
/// owner's and the device's signatures. The device keeps its approval; no invitation is needed.
#[cfg(test)]
async fn accept(home: &Home, yes: bool, insecure_dev: bool, executable: &Path) -> Result<ExitCode> {
    accept_expecting(home, yes, insecure_dev, executable, None).await
}

/// What `accept` says when the manifest it was asked to sign is not the one the owner read.
pub const MANIFEST_CHANGED: &str =
    "The manifest changed since you read it. Nothing was signed or sent. Read it again.";

/// Whether signing the manifest `new` turns automatic sending on. One rule for the fresh sign,
/// the resumed sign, the already-signed retry and the review screens, so a retry after a crash or
/// a failed install finishes the job.
fn sending_turns_on(home: &Home, new: &Manifest) -> bool {
    let config = device_config::DeviceConfig::load(home).unwrap_or_default();
    signing_turns_sending_on(&config, new.body().schedule.is_some())
}

/// The one rule: a schedule is defined, sending is off, and no join is unfinished
/// (`join_unfinished`, which only step 5 clears; or an approval that an older client stored and no
/// answered step 5). A join that waits for IT or has a SYSTEM job pending finishes those by itself.
/// The company sets the schedule and accepting the rules is the owner's consent to it (decision
/// C1), so an earlier `schedule off` does not hold: `owner_chose_off` is the same flag whether the
/// owner or IT ran the command, so it cannot be told apart and is not read here.
fn signing_turns_sending_on(config: &device_config::DeviceConfig, schedule_defined: bool) -> bool {
    schedule_defined
        && !config.auto_send
        && !config.system_job_pending
        && !config.join_is_unfinished()
}

/// What `accept` says when only an unfinished join stops it from turning sending on: the owner
/// finishes the join first.
fn finish_join_first(
    config: &device_config::DeviceConfig,
    schedule_defined: bool,
    command: &str,
) -> Option<String> {
    (config.join_is_unfinished()
        && signing_turns_sending_on(
            &device_config::DeviceConfig {
                join_approval: None,
                join_unfinished: false,
                setup_answered: true,
                ..config.clone()
            },
            schedule_defined,
        ))
    .then(|| format!("Finish joining first: run {command} join."))
}

/// Forgets the owner's earlier no: the choice that signing the schedule replaces.
async fn forget_owner_off(home: &Home) -> Result<()> {
    let _claim_lock = claim::lock(home).await?;
    let mut config = device_config::DeviceConfig::load_or_migrate(home, true)?;
    if config.owner_chose_off {
        config.owner_chose_off = false;
        config.save(home)?;
    }
    Ok(())
}

/// Turns sending on when `sending_turns_on` says so. A failure is printed with the command to
/// run again, and kept as a warning for a caller that shows it. Gives whether it tried.
async fn turn_sending_on_after_accept(
    home: &Home,
    new: &Manifest,
    command: &str,
    executable: &Path,
) -> bool {
    if !sending_turns_on(home, new) {
        let config = device_config::DeviceConfig::load(home).unwrap_or_default();
        if let Some(text) = finish_join_first(&config, new.body().schedule.is_some(), command) {
            println!("{text}");
        }
        return false;
    }
    // Signing the schedule overrules an earlier `schedule off` (decision C1). Save that before the
    // install, so an install that fails is a setup to finish, not the owner's off.
    if let Err(error) = forget_owner_off(home).await {
        println!("warning: could not save your choice: {error:#}");
    }
    if let Err(error) = turn_job_on(home, None, executable).await {
        let retry = match device_config::DeviceConfig::load(home).map(|config| config.run_as) {
            Ok(device_config::RunAs::System) => format!(
                "Run this from an elevated PowerShell prompt:\n{}",
                schedule::system_on_text(&home.0)
            ),
            _ => format!("Run `{command} schedule on` to try again."),
        };
        let text = format!(
            "Automatic sending is not on: {error:#}\nThe signed manifest is stored. {retry}"
        );
        println!("{text}");
        json_out::set_warning(text);
    }
    true
}

/// `accept`, refusing before any write or request when `expected` is not the manifest that the
/// gateway enforces now.
async fn accept_expecting(
    home: &Home,
    yes: bool,
    insecure_dev: bool,
    executable: &Path,
    expected: Option<&ManifestHash>,
) -> Result<ExitCode> {
    let claim_lock = claim::lock(home).await?;
    let mut enrolment = home.enrolment()?;
    check_scheme(&enrolment.gateway, insecure_dev)?;
    let gateway = base(&enrolment.gateway).to_string();
    let command = client_command(&home.0);
    let http = http_client()?;
    let published: PublishedManifest = get_json(&http, format!("{gateway}/v1/manifest")).await?;
    let new = Manifest::parse(published.toml.as_bytes())?;
    if !published.company.verify(new.hash()) {
        bail!("the company signature does not match this manifest; refusing to show it");
    }
    if expected.is_some_and(|hash| hash != new.hash()) {
        println!("{MANIFEST_CHANGED}");
        return Ok(ExitCode::FAILURE);
    }
    let log = get_text(&http, format!("{gateway}/v1/log/key")).await?;
    let company = published.company.key.fingerprint();
    if let Some(changed) = Pins::load(home)?.differs(&company, &log) {
        report_log(alarm(changed), home);
        return Ok(ExitCode::from(2));
    }
    if new.hash() == &enrolment.manifest {
        if home_fs::read(&home.file("manifest.toml"))
            .map_or(true, |bytes| ManifestHash::of(&bytes) != enrolment.manifest)
        {
            home.write("manifest.toml", published.toml.as_bytes())?;
            println!("Restored manifest.toml from the gateway ({}).", new.hash());
            // A restore after a failed install ends the retry here without the same rule.
            drop(claim_lock);
            turn_sending_on_after_accept(home, &new, &command, executable).await;
            return Ok(ExitCode::SUCCESS);
        }
        println!(
            "This device already signed the manifest the gateway enforces ({}). Nothing to accept.",
            new.hash()
        );
        // An accept that stopped after the manifest was stored, or a failed install, ends here.
        drop(claim_lock);
        turn_sending_on_after_accept(home, &new, &command, executable).await;
        return Ok(ExitCode::SUCCESS);
    }
    let old = Manifest::parse(&home.read_file("manifest.toml")?)?;
    // A stored new manifest means an earlier accept stopped after the gateway confirmed it.
    let resumed = old.hash() == new.hash();
    if old.hash() != &enrolment.manifest && !resumed {
        bail!("manifest.toml no longer matches the hash you signed");
    }
    open_pact_core::check_supported(&new).map_err(|e| {
        anyhow::anyhow!("{e}; refusing to show or sign this manifest. Nothing was sent")
    })?;
    let checkpoint =
        sync_checkpoint(&http, home, &enrolment.gateway, new.body().log.as_ref()).await?;
    if let Err(error) = checkpoint {
        report_log(alarm(error), home);
        return Ok(ExitCode::from(2));
    }
    let widened = schedule_widened(old.body().schedule.as_ref(), new.body().schedule.as_ref());
    // Agreeing to a manifest with a schedule turns sending on, also after a `schedule off`: the
    // company sets the schedule and the signature agrees to it. Sending that is on stays on and
    // follows the new manifest.
    let config_now = device_config::DeviceConfig::load(home).unwrap_or_default();
    let turn_on_sending = signing_turns_sending_on(&config_now, new.body().schedule.is_some());
    let sending_was_on = config_now.auto_send;
    let _reading;
    if !resumed {
        let os = current_os()?;
        let reading = ReadingCopy::write(home, &published.toml)?;
        println!("The gateway now enforces a new manifest:\n");
        print_summary(&new, &company, os)?;
        println!("Changes against the manifest you signed ({}):", old.hash());
        let changes = manifest_changes(&old, &new);
        if changes.is_empty() {
            println!(
                "  none in controls, disclosed metadata, retention, recipients, controller or automatic claims"
            );
        }
        for change in changes {
            println!("  {change}");
        }
        println!(
            "Read the whole new manifest before you sign: {}\n",
            reading.0.display()
        );
        if turn_on_sending && let Some(schedule) = &new.body().schedule {
            // The schedule is shown whether or not it changed: the signature turns it on.
            println!("{schedule}");
            println!(
                "Signing turns automatic sending on with this schedule. `{command} schedule off` turns it off. The next `accept` of a manifest with a schedule turns it on again."
            );
        } else if let Some(text) =
            finish_join_first(&config_now, new.body().schedule.is_some(), &command)
        {
            println!("{text}");
        } else if widened && sending_was_on {
            println!("The new schedule takes effect when you sign. Automatic sending stays on.");
        } else if widened {
            println!(
                "The new schedule takes effect when you sign. Automatic sending is off. Run `{command} schedule on` to turn it on."
            );
        }
        _reading = reading;
        if !yes && !confirm("Sign the new manifest as the device owner?").await? {
            println!("Not signed. Nothing was sent. Run {command} accept when you are ready.");
            return Ok(ExitCode::FAILURE);
        }
    }
    let owner = dev_key::load(&home.file("owner-dev.pem"))?;
    let device = DeviceKey::load(&home.0)?;
    let nonce: Nonce = http
        .post(format!("{gateway}/v1/nonce"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let request = AcceptRequest::sign_with(
        enrolment.manifest.clone(),
        new.hash().clone(),
        nonce.nonce,
        &owner,
        &device.public_key(),
        |statement| device.sign(statement),
    )?;
    let response = http
        .post(format!("{gateway}/v1/device/accept"))
        .json(&request)
        .send()
        .await?;
    let status = response.status();
    let body: Value = response.json().await.unwrap_or(Value::Null);
    if !status.is_success() {
        println!("Acceptance refused ({status}): {body}");
        return Ok(ExitCode::FAILURE);
    }
    home.write("manifest.toml", published.toml.as_bytes())?;
    enrolment.manifest = new.hash().clone();
    enrolment.log_entries = None;
    home.write("enrolment.json", &serde_json::to_vec_pretty(&enrolment)?)?;
    println!("  Signed       {}  (the manifest above)", new.hash());
    if let Some(state) = body["state"].as_str() {
        println!("  Device       {state}");
    }
    // The job install takes the claim lock itself.
    drop(claim_lock);
    let schedule_printed = turn_sending_on_after_accept(home, &new, &command, executable).await;
    if let Some(schedule) = &new.body().schedule
        && let Ok(config) = device_config::DeviceConfig::load(home)
        && config.auto_send
    {
        if !schedule_printed {
            println!("{schedule}");
        }
        for line in schedule::next_due_text(home, config.run_as, schedule, executable) {
            println!("{line}");
        }
    }
    println!("Next: run {command} check to send a claim under the new manifest.");
    Ok(ExitCode::SUCCESS)
}

/// What `accept --preview` prints.
#[derive(Debug, Serialize)]
pub struct AcceptPreview {
    pub signed_hash: ManifestHash,
    pub published_hash: ManifestHash,
    pub changes: Vec<ManifestChange>,
    pub schedule_widened: bool,
    /// The schedule of the published manifest in words, none when it defines no schedule. The
    /// review shows it whenever agreeing turns sending on. Not part of the JSON document.
    #[serde(skip)]
    pub schedule: Option<String>,
}

/// The schedule of a manifest in words, without its first words ("Automatic claims: ").
pub(crate) fn schedule_policy(manifest: &open_pact_core::ManifestBody) -> Option<String> {
    manifest.schedule.as_ref().map(|schedule| {
        let line = schedule.to_string();
        line.strip_prefix("Automatic claims: ")
            .unwrap_or(&line)
            .to_owned()
    })
}

/// Whether agreeing to this change turns automatic sending on, by the rule of `accept`: the new
/// manifest has a schedule and sending is off, whatever the owner chose before.
pub(crate) fn agreeing_turns_sending_on(home: &Home, preview: &AcceptPreview) -> bool {
    let config = device_config::DeviceConfig::load(home).unwrap_or_default();
    signing_turns_sending_on(&config, preview.schedule.is_some())
}

/// `accept --preview`: the changes of the manifest the gateway enforces against the one this
/// device signed. It makes GET requests only, signs nothing and writes no file.
async fn accept_preview(home: &Home, insecure_dev: bool) -> Result<AcceptPreview> {
    let enrolment = home.enrolment()?;
    check_scheme(&enrolment.gateway, insecure_dev)?;
    let gateway = base(&enrolment.gateway).to_string();
    let http = http_client()?;
    let published: PublishedManifest = get_json(&http, format!("{gateway}/v1/manifest")).await?;
    let new = Manifest::parse(published.toml.as_bytes())?;
    if !published.company.verify(new.hash()) {
        bail!("the company signature does not match this manifest; refusing to show it");
    }
    let log = get_text(&http, format!("{gateway}/v1/log/key")).await?;
    if let Some(changed) = Pins::load(home)?.differs(&published.company.key.fingerprint(), &log) {
        bail!("{changed}");
    }
    let unchanged = |changes| AcceptPreview {
        signed_hash: enrolment.manifest.clone(),
        published_hash: new.hash().clone(),
        changes,
        schedule_widened: false,
        schedule: schedule_policy(new.body()),
    };
    if new.hash() == &enrolment.manifest {
        return Ok(unchanged(Vec::new()));
    }
    let old = Manifest::parse(&home.read_file("manifest.toml")?)?;
    if old.hash() == new.hash() {
        // An earlier accept stopped after the gateway confirmed it. Nothing is left to compare.
        return Ok(unchanged(Vec::new()));
    }
    if old.hash() != &enrolment.manifest {
        bail!("manifest.toml no longer matches the hash you signed");
    }
    open_pact_core::check_supported(&new).map_err(|e| {
        anyhow::anyhow!("{e}; refusing to show or sign this manifest. Nothing was sent")
    })?;
    if let Err(error) = sync_checkpoint_with(
        &http,
        home,
        &enrolment.gateway,
        new.body().log.as_ref(),
        false,
    )
    .await?
    {
        bail!("{error}");
    }
    let widened = schedule_widened(old.body().schedule.as_ref(), new.body().schedule.as_ref());
    Ok(AcceptPreview {
        signed_hash: enrolment.manifest.clone(),
        published_hash: new.hash().clone(),
        changes: manifest_change_list(&old, &new),
        schedule_widened: widened,
        schedule: schedule_policy(new.body()),
    })
}

/// Runs `accept --preview` and prints its document, or its error.
async fn accept_preview_json(
    home: &Home,
    insecure_dev: bool,
    json: std::sync::Arc<json_out::Json>,
) -> ExitCode {
    json_out::scope(json, async {
        match accept_preview(home, insecure_dev).await {
            Ok(preview) => {
                json_out::document(&preview);
                json_out::settle(ExitCode::SUCCESS)
            }
            Err(error) => json_out::settle(json_out::failed(&format!("{error:#}"))),
        }
    })
    .await
}

/// `manifest history`: the signed manifest and the company's stored versions, each checked against
/// the log. Writes no file.
async fn company_rules(home: &Home, insecure_dev: bool) -> Result<CompanyRules> {
    let enrolment = home.enrolment()?;
    check_scheme(&enrolment.gateway, insecure_dev)?;
    let local = Manifest::parse(&home.read_file("manifest.toml")?)?;
    if local.hash() != &enrolment.manifest {
        bail!("manifest.toml no longer matches the hash you signed");
    }
    let os = current_os()?;
    let current = preview_controls(local.body(), os);
    let terms = rules::terms_of(local.body(), &enrolment.gateway, os);
    let history = match fetch_history(home, &enrolment, &local).await {
        Ok(history) => history,
        Err(error) => History::NotChecked {
            reason: format!("{error:#}"),
        },
    };
    Ok(CompanyRules {
        signed_hash: enrolment.manifest.clone(),
        current,
        terms,
        history,
        split_views_allowed: rules::split_views_allowed(local.body().log.as_ref()),
    })
}

/// The network part of `company_rules`: one checkpoint, one history fetch, and the grading. A
/// failed check of the log is an alarm; any other failure returns as an error. The route is
/// probed by the fetch itself, after the checkpoint: an older gateway that cannot give a
/// checkpoint (503) ends as `NotChecked` before its 404 is seen.
async fn fetch_history(home: &Home, enrolment: &Enrolment, local: &Manifest) -> Result<History> {
    let http = http_client()?;
    let policy = local.body().log.as_ref();
    let verified =
        match sync_checkpoint_quiet(&http, home, &enrolment.gateway, policy, false).await? {
            Ok(checkpoint) => checkpoint,
            Err(changed) => return Ok(History::Alarm { reason: changed }),
        };
    let body = match history_once(&http, home, enrolment, policy).await? {
        HistoryReply::Body(body) => body,
        HistoryReply::Missing => return Ok(History::Unavailable),
        HistoryReply::Busy(delay) => {
            tokio::time::sleep(delay).await;
            match history_once(&http, home, enrolment, policy).await? {
                HistoryReply::Body(body) => body,
                HistoryReply::Missing => return Ok(History::Unavailable),
                HistoryReply::Busy(_) => bail!(
                    "The gateway could not give a checkpoint your policy accepts (503). Try again shortly."
                ),
            }
        }
    };
    let response: ManifestHistory =
        serde_json::from_slice(&body).context("the history is not readable JSON")?;
    let pins = Pins::load(home)?;
    let checkpoint = match verify_checkpoint_unstored(
        &http,
        &enrolment.gateway,
        &pins.log,
        policy,
        Some(&verified),
        &response.checkpoint,
    )
    .await?
    {
        Ok(checkpoint) => checkpoint,
        Err(error) => {
            return Ok(History::Alarm {
                reason: error.alarm_text(),
            });
        }
    };
    let commitment_text = commitment(enrolment)?;
    Ok(rules::verify_history(
        &response,
        local,
        &commitment_text,
        &checkpoint,
    ))
}

/// The largest `/v1/manifest/history` body the client reads.
const MAX_HISTORY_BYTES: usize = 8 * 1024 * 1024;

/// What one POST to `/v1/manifest/history` answered.
enum HistoryReply {
    Body(Vec<u8>),
    /// 404: a gateway that has no history route.
    Missing,
    /// 503: the wait to use before one more try.
    Busy(Duration),
}

/// One fetch with a new nonce, as `fetch_my_entries_once` makes it.
async fn history_once(
    http: &reqwest::Client,
    home: &Home,
    enrolment: &Enrolment,
    policy: Option<&LogPolicy>,
) -> Result<HistoryReply> {
    let device = DeviceKey::load(&home.0)?;
    let gateway = base(&enrolment.gateway);
    let nonce: Nonce = http
        .post(format!("{gateway}/v1/nonce"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let statement = device_auth_statement(
        DeviceAuthPurpose::ManifestHistory,
        &enrolment.device,
        &nonce.nonce,
    );
    let request = MyEntriesRequest {
        pseudonym: enrolment.device.clone(),
        nonce: nonce.nonce,
        device_key: device.public_key(),
        signature: device.sign(&statement)?,
    };
    let response = http
        .post(format!(
            "{gateway}/v1/manifest/history{}",
            policy_query(policy)
        ))
        .json(&request)
        .send()
        .await?;
    match response.status() {
        reqwest::StatusCode::NOT_FOUND => Ok(HistoryReply::Missing),
        reqwest::StatusCode::SERVICE_UNAVAILABLE => Ok(HistoryReply::Busy(retry_delay(&response))),
        _ => {
            let body = read_limited(response.error_for_status()?, MAX_HISTORY_BYTES).await?;
            Ok(HistoryReply::Body(body))
        }
    }
}

/// The body of `response`, read chunk by chunk. It stops with an error at the first chunk that
/// takes the body over `limit`, so a gateway that sends more never fills this device's memory.
async fn read_limited(mut response: reqwest::Response, limit: usize) -> Result<Vec<u8>> {
    let too_large = || anyhow::anyhow!("the history is larger than {} MiB", limit >> 20);
    if response
        .content_length()
        .is_some_and(|length| length > limit as u64)
    {
        return Err(too_large());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > limit {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Runs `manifest history --json` and prints its document, or its error.
async fn company_rules_json(
    home: &Home,
    insecure_dev: bool,
    json: std::sync::Arc<json_out::Json>,
) -> ExitCode {
    json_out::scope(json, async {
        match company_rules(home, insecure_dev).await {
            Ok(rules) => {
                json_out::document(&rules);
                json_out::settle(ExitCode::SUCCESS)
            }
            Err(error) => json_out::settle(json_out::failed(&format!("{error:#}"))),
        }
    })
    .await
}

/// Runs `manifest history` and prints its text. An alarm is reported as the log check reports
/// one, and exits 2; a history that could not be checked is an error.
async fn company_rules_text(home: &Home, insecure_dev: bool) -> Result<ExitCode> {
    let rules = company_rules(home, insecure_dev).await?;
    match &rules.history {
        History::Unavailable => {
            for line in rules::unavailable_lines(rules.split_views_allowed) {
                println!("{line}");
            }
            Ok(ExitCode::SUCCESS)
        }
        History::Alarm { reason } => {
            report_log(alarm(reason), home);
            Ok(ExitCode::from(2))
        }
        History::NotChecked { reason } => {
            for line in rules::not_checked_lines(rules.split_views_allowed) {
                println!("{line}");
            }
            bail!("{reason}")
        }
        History::Checked { .. } => {
            for line in rules::history_lines(&rules) {
                println!("{line}");
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

#[derive(Debug, Serialize)]
pub struct PreviewCompany {
    pub name: String,
    pub key_fingerprint: String,
    pub matches_invitation: bool,
}

#[derive(Debug, Serialize)]
pub struct PreviewControl {
    pub id: String,
    pub title: String,
    pub requirement: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rationale: Option<String>,
}

/// What `join --preview` prints: the manifest as the owner would sign it.
#[derive(Debug, Serialize)]
pub struct JoinPreview {
    pub company: PreviewCompany,
    pub gateway: String,
    pub manifest_hash: ManifestHash,
    pub controls: Vec<PreviewControl>,
    pub disclosed_metadata: Vec<String>,
    pub schedule: Option<open_pact_core::Schedule>,
    /// Everything joining does, in order. Signing approves all of it.
    pub plan: Vec<JoinAction>,
}

impl JoinPreview {
    /// Whether the plan shows no new device key, because the home holds one already. A join that
    /// gets it in `JoinChoices::key_reuse` stops when that key is gone.
    #[must_use]
    pub fn key_reuse(&self) -> bool {
        self.key_store().is_none()
    }

    /// The store of the new device key that the plan shows, or `None` when the home holds a key
    /// already. A join that gets it in `JoinChoices::key_store` makes the key there.
    #[must_use]
    pub fn key_store(&self) -> Option<KeyStore> {
        self.plan.iter().find_map(|action| match action {
            JoinAction::CreateDeviceKey { store, .. } => Some(*store),
            _ => None,
        })
    }
}

/// The id of a control in words: `password_min_length` is "Password min length".
/// The controls of a manifest as the owner reads them. `join --preview` and `manifest history` show them.
fn preview_controls(body: &open_pact_core::ManifestBody, os: Os) -> Vec<PreviewControl> {
    body.controls
        .iter()
        .map(|control| PreviewControl {
            id: control.id.clone(),
            title: control_title(&control.id),
            requirement: requirement_text(control, os),
            rationale: control.description.clone(),
        })
        .collect()
}

fn control_title(id: &str) -> String {
    let mut words = id.replace('_', " ");
    if let Some(first) = words.get_mut(..1) {
        first.make_ascii_uppercase();
    }
    words
}

/// What a control asks of this system: its rule, `n/a`, or `report only`.
fn requirement_text(control: &open_pact_core::Control, os: Os) -> String {
    control
        .required
        .get(&os)
        .map_or_else(|| "report only".into(), ToString::to_string)
}

/// `join --preview`: everything join does up to showing the manifest, and then nothing. It makes
/// GET requests only, signs nothing and writes no file. A gateway that does not match the
/// invitation is reported in `matches_invitation`, and the exit code is 1.
/// What the owner chose, besides the invitation, that changes the list `join --preview` shows.
#[derive(Clone, Debug)]
pub(crate) struct PreviewChoices {
    pub(crate) software_key: bool,
    pub(crate) auto_send: bool,
    /// `--no-wait`: the command ends after the enrolment.
    pub(crate) no_wait: bool,
    /// The run it previews has no terminal and no `--json`: it stops after the enrolment, as with
    /// `--no-wait`, and a later `join` does the rest.
    pub(crate) unattended: bool,
}

impl Default for PreviewChoices {
    fn default() -> Self {
        Self {
            software_key: false,
            auto_send: true,
            no_wait: false,
            unattended: false,
        }
    }
}

async fn join_preview(
    home: &Home,
    invitation: &str,
    insecure_dev: bool,
    choices: &PreviewChoices,
) -> Result<(JoinPreview, bool)> {
    let invitation = Invitation::decode(invitation)?;
    let gateway = invitation.gateway.as_str();
    check_scheme(gateway, insecure_dev)?;
    let wanted = Pins {
        company: invitation.company.clone(),
        log: invitation.log_key(),
    };
    if let Ok(pinned) = Pins::load(home)
        && let Some(changed) = pinned.differs(&wanted.company, &wanted.log.vkey())
    {
        bail!("{changed} (the new invitation). Use a separate --home for another company");
    }
    let http = http_client()?;
    let published: PublishedManifest =
        get_json(&http, format!("{}/v1/manifest", base(gateway))).await?;
    let manifest = Manifest::parse(published.toml.as_bytes())?;
    if !published.company.verify(manifest.hash()) {
        bail!("the company signature does not match this manifest; refusing to show it");
    }
    let log = get_text(&http, format!("{}/v1/log/key", base(gateway))).await?;
    let fingerprint = published.company.key.fingerprint();
    let matches = wanted.differs(&fingerprint, &log).is_none();
    open_pact_core::check_supported(&manifest).map_err(|e| {
        anyhow::anyhow!("{e}; refusing to show or sign this manifest. Nothing was sent")
    })?;
    let os = current_os()?;
    let body = manifest.body();
    let current = device_config::DeviceConfig::load_or_migrate(home, false).unwrap_or_default();
    let stop = stop_for_join(home, os, &manifest, choices.auto_send)?;
    let plan = join_plan(&PlanInputs {
        home,
        manifest: &manifest,
        gateway: &invitation.gateway,
        os,
        elevated: DeviceKey::process_is_elevated(),
        software_key: choices.software_key,
        tpm_open: DeviceKey::tpm_provider_opens(&home.0, choices.software_key),
        auto_send: choices.auto_send,
        current: &current,
        stop,
        waits: !choices.no_wait,
        finishes: !choices.no_wait && !choices.unattended,
    })?;
    let preview = JoinPreview {
        company: PreviewCompany {
            name: body.issuer.clone(),
            key_fingerprint: fingerprint,
            matches_invitation: matches,
        },
        gateway: invitation.gateway.clone(),
        manifest_hash: manifest.hash().clone(),
        controls: preview_controls(body, os),
        disclosed_metadata: body
            .disclosed_metadata
            .iter()
            .map(ToString::to_string)
            .collect(),
        schedule: body.schedule.clone(),
        plan,
    };
    Ok((preview, matches))
}

async fn join_preview_json(
    home: &Home,
    invitation: &str,
    insecure_dev: bool,
    choices: &PreviewChoices,
    json: std::sync::Arc<json_out::Json>,
) -> ExitCode {
    json_out::scope(json, async {
        match join_preview(home, invitation, insecure_dev, choices).await {
            Ok((preview, matches)) => {
                json_out::document(&preview);
                json_out::settle(if matches {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                })
            }
            Err(error) => json_out::settle(json_out::failed(&format!("{error:#}"))),
        }
    })
    .await
}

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
struct JoinRun {
    code: ExitCode,
    finished: Result<JoinResult, anyhow::Error>,
}

/// The wizard with its questions answered by the caller. It runs under [`json_out::scope`] and
/// ends the step it left open: with the result line when it finished, with the error line when it
/// did not.
async fn join_run(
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
fn join_json_answers(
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
async fn join_json(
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

fn print_claim_log_status(
    home: &Home,
    claim: Option<(String, ClaimResult, usize)>,
    reason: Option<&str>,
) {
    println!("{}", claim_log_status_text(home, claim, reason));
}

fn claim_log_status_text(
    home: &Home,
    claim: Option<(String, ClaimResult, usize)>,
    reason: Option<&str>,
) -> String {
    let path = home.file("claims.jsonl");
    let command = client_command(&home.0);
    let summary = match claim {
        Some((time, result, controls)) => {
            let outcome = match result {
                ClaimResult::Accepted => "accepted",
                ClaimResult::Denied => "denied",
                ClaimResult::ResponseUnverified => "accepted response not verified",
            };
            format!("  Last claim: {time}, {outcome}, {controls} controls.")
        }
        None => format!(
            "  No claim was sent because {}.",
            reason.unwrap_or("the check stopped before it sent a claim")
        ),
    };
    format!(
        "\nLocal claim log: {}\n  It holds every claim this device sent and each response, byte for byte.\n  Show it with: {command} log show\n{summary}",
        path.display()
    )
}

fn log_head(home: &Home) -> Result<()> {
    if home.has_legacy_log_head() {
        print_log_upgrade(home);
    }
    let text = home
        .read_text(LOG_CHECKPOINT)?
        .context("no log checkpoint yet; run join or check")?;
    print!("{text}");
    if let Ok(pins) = Pins::load(home) {
        println!("\npinned company key {}", pins.company);
        println!("pinned log key {}", pins.log.vkey());
    }
    Ok(())
}

fn commitment(enrolment: &Enrolment) -> Result<String> {
    let mut h = Sha256::new();
    h.update(hex::decode(&enrolment.salt).context("salt in enrolment.json")?);
    h.update(enrolment.device.as_str());
    Ok(format!("sha256:{}", hex::encode(h.finalize())))
}

async fn log_prove(home: &Home, index: Option<u64>, insecure_dev: bool) -> Result<ExitCode> {
    let mut enrolment = home.enrolment()?;
    check_scheme(&enrolment.gateway, insecure_dev)?;
    if home.has_legacy_log_head() {
        print_log_upgrade(home);
        return Ok(ExitCode::FAILURE);
    }
    let manifest = Manifest::parse(&std::fs::read(home.file("manifest.toml"))?)?;
    if manifest.hash() != &enrolment.manifest {
        bail!("manifest.toml no longer matches the hash you signed");
    }
    let http = http_client()?;
    let enforced = enrolment.manifest.clone();
    let sync = sync_log(&http, home, &manifest, &enforced, &mut enrolment).await?;
    let LogSync::Verified(cp, own) = sync else {
        report_log(sync, home);
        return Ok(ExitCode::from(2));
    };
    let index = index.unwrap_or(own.enrolment);
    let response = fetch_my_entries(&http, home, &enrolment, manifest.body().log.as_ref()).await?;
    let pins = Pins::load(home)?;
    let cp = match verify_checkpoint(
        &http,
        home,
        &enrolment.gateway,
        &pins.log,
        manifest.body().log.as_ref(),
        Some(&cp),
        &response.checkpoint,
    )
    .await?
    {
        Ok(cp) => cp,
        Err(error) => {
            report_log(alarm(error.alarm_text()), home);
            return Ok(ExitCode::from(2));
        }
    };
    let signed = enrolment.manifest.clone();
    if let Err(error) = verify_my_entries(
        &response,
        &enrolment,
        &commitment(&enrolment)?,
        &cp,
        &signed,
    ) {
        report_log(alarm(error.to_string()), home);
        return Ok(ExitCode::from(2));
    }
    let item = std::iter::once(&response.manifest)
        .chain(response.device.iter())
        .find(|item| item.entry.index == index)
        .context("that entry is not available to this device")?;
    let (entry, proof) = (&item.entry, &item.proof);
    println!("Entry #{} {}", entry.index, serde_json::to_string(&entry)?);
    println!(
        "Leaf hash  {}  (sha256 of 0x00 || JCS({{kind, data}}))",
        entry.leaf_hash()
    );
    println!("Proof      {} hashes", proof.len());
    for h in proof {
        println!("           {h}");
    }
    println!(
        "INCLUDED in the checkpoint this device verified: size {} root {}",
        cp.size,
        b64(&cp.root)
    );
    if index == own.enrolment {
        println!(
            "This entry is your enrolment: sha256(salt || pseudonym) from enrolment.json matches."
        );
    }
    Ok(ExitCode::SUCCESS)
}

/// Runs `log show --json`: one document with the sends, or the error document.
async fn log_show_json(home: &Home, limit: Option<usize>) -> ExitCode {
    json_out::scope(
        json_out::Json::new(std::io::stdout(), json_out::Answers::default()),
        async {
            match sent_data::read(home, limit) {
                Ok(data) => {
                    json_out::document(&data);
                    json_out::settle(ExitCode::SUCCESS)
                }
                Err(error) => json_out::settle(json_out::failed(&format!("{error:#}"))),
            }
        },
    )
    .await
}

fn log_show(path: &Path) -> Result<()> {
    print!("{}", log_show_text(path)?);
    Ok(())
}

/// One block per send. The `unverified` twin of a send is the same send, so it has no block.
fn log_show_text(path: &Path) -> Result<String> {
    let records = locallog::read(path)?;
    let mut text = String::new();
    if records.is_empty() {
        text.push_str("No claims sent yet.\n");
    }
    for r in records.iter().filter(|record| !record.unverified) {
        text.push_str(&format!("== {}  sent sha256:{}\n", r.time, r.sent_sha256));
        let sent: Value = serde_json::from_slice(&r.sent()?)?;
        match sent["jws"].as_str().map(verify_claim) {
            Some(Ok(verified)) => {
                text.push_str(&serde_json::to_string_pretty(verified.claim())?);
                text.push('\n');
            }
            _ => text.push_str(&format!("{sent}\n")),
        }
        text.push_str("-- response\n");
        text.push_str(&format!("{}\n\n", String::from_utf8_lossy(&r.response()?)));
    }
    Ok(text)
}

/// What a command does to the client home, and so which home lock it takes (see `home_lock`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HomeAccess {
    /// Reads only, or writes nothing because of `--dry-run` or `--preview`: no lock, and no lock
    /// file is created.
    Reads,
    /// Writes the home: the dispatch takes the lock for the whole command and waits for it.
    Writes,
    /// A tick of the user job: the dispatch takes the lock, and skips the run when it is held.
    Tick,
    /// Takes its own lock, or has no home to protect: the uninstall holds the lock itself once it
    /// has verified its list, and a SYSTEM tick keeps its state under the machine folders.
    Own,
}

/// The one table of what each command does to the home. It matches every command with no
/// wildcard, so a new command or flag does not compile until it chooses a row here.
pub(crate) fn home_access(command: &Command) -> HomeAccess {
    match command {
        Command::Status(_) => HomeAccess::Reads,
        Command::Join { preview: true, .. } => HomeAccess::Reads,
        Command::Join { preview: false, .. } => HomeAccess::Writes,
        // `check --json` always sends a claim.
        Command::Check { json: true, .. } => HomeAccess::Writes,
        Command::Check { dry_run: true, .. } => HomeAccess::Reads,
        Command::Check { dry_run: false, .. } => HomeAccess::Writes,
        Command::Accept { preview: true, .. } => HomeAccess::Reads,
        Command::Accept { preview: false, .. } => HomeAccess::Writes,
        Command::Manifest { command } => match command {
            ManifestCommand::Show
            | ManifestCommand::Check { .. }
            | ManifestCommand::Builtins { .. }
            | ManifestCommand::History { .. } => HomeAccess::Reads,
        },
        Command::Schedule { command } => match command {
            schedule::Command::On { dry_run: true, .. }
            | schedule::Command::Off { dry_run: true, .. } => HomeAccess::Reads,
            schedule::Command::On { dry_run: false, .. }
            | schedule::Command::Off { dry_run: false, .. } => HomeAccess::Writes,
            schedule::Command::Status | schedule::Command::Probe { .. } => HomeAccess::Reads,
            schedule::Command::Run { system: true, .. } => HomeAccess::Own,
            schedule::Command::Run { system: false, .. } => HomeAccess::Tick,
        },
        Command::Log { command } => match command {
            LogCommand::Head | LogCommand::Show { .. } => HomeAccess::Reads,
            LogCommand::Prove { .. } => HomeAccess::Writes,
        },
        Command::Uninstall { dry_run: true, .. } => HomeAccess::Reads,
        Command::Uninstall { dry_run: false, .. } => HomeAccess::Own,
        Command::DeleteDeviceKey => HomeAccess::Writes,
    }
}

/// Runs one command of the CLI. A caller that wants Ctrl-C and the standard input wraps this in
/// [`with_host`]. An interrupt ends the command with an [`Interrupted`] error.
pub async fn run(cli: Invocation, executable: &Path) -> Result<ExitCode> {
    if let Command::Schedule {
        command: schedule::Command::Probe { address, name },
    } = &cli.command
    {
        schedule::probe_command(address, name.as_deref()).await?;
        return Ok(ExitCode::SUCCESS);
    }
    if let Command::Manifest {
        command: ManifestCommand::Check { json },
    } = &cli.command
    {
        return manifest_check::run(*json);
    }
    if let Command::Manifest {
        command: ManifestCommand::Builtins { json },
    } = &cli.command
    {
        std::io::stdout().write_all(manifest_builtins(*json)?.as_bytes())?;
        return Ok(ExitCode::SUCCESS);
    }
    let home = Home::new(cli.home)?;
    let (insecure_dev, command) = (cli.insecure_dev, cli.command);
    // The home lock comes first: before the VPN recovery of Windows and before every lock of one
    // operation (`claim.lock`, the schedule lock). Nothing below takes it again, except a join
    // that waits for IT: it sets the lock down for the wait through the lease (see `home_lock`).
    let lock = match home_access(&command) {
        HomeAccess::Writes => Some(home_lock::writer(&home.0).await?),
        HomeAccess::Tick => {
            // The wake is marked before the lock: a tick that finds the home busy is still a wake.
            schedule::touch_wake(&home, &home);
            match home_lock::tick(&home.0)? {
                Some(lock) => Some(lock),
                // Another command writes the home: this tick does nothing, the next one runs.
                None => return Ok(ExitCode::SUCCESS),
            }
        }
        HomeAccess::Reads | HomeAccess::Own => None,
    };
    // The dispatch future is large: it lives on the heap, not on the caller's stack.
    let dispatched = Box::pin(dispatch(&home, insecure_dev, command, executable));
    match lock {
        Some(lock) => home_lock::scoped(home_lock::Lease::new(&home.0, lock), dispatched).await,
        None => dispatched.await,
    }
}

/// Runs `command` after the entry took the home lock the command needs.
async fn dispatch(
    home: &Home,
    insecure_dev: bool,
    command: Command,
    executable: &Path,
) -> Result<ExitCode> {
    // The VPN recovery of Windows writes the VPN files, so only a command that holds the home lock
    // runs it: one that reads, one that promises to write no file, one that holds its own lock and
    // the SYSTEM job never do.
    #[cfg(windows)]
    if recovers_vpn_first(&command) {
        match home.recover_vpn_at_startup() {
            Ok(true) => {}
            Ok(false) => {
                eprintln!(
                    "warning: VPN recovery skipped because another process holds the VPN lock"
                )
            }
            Err(error) => eprintln!("warning: VPN recovery failed: {error:#}"),
        }
    }
    match command {
        Command::Status(options) => status::run(home, options, insecure_dev, executable).await,
        Command::Join {
            invitation,
            preview: true,
            software_key,
            no_wait,
            json,
            auto_send,
            ..
        } => Ok(join_preview_json(
            home,
            invitation
                .as_deref()
                .expect("a preview needs the invitation"),
            insecure_dev,
            &PreviewChoices {
                software_key,
                auto_send: auto_send != Some(Toggle::Off),
                no_wait,
                unattended: !json && !host::interactive(),
            },
            json_out::Json::new(std::io::stdout(), json_out::Answers::default()),
        )
        .await),
        Command::Join {
            invitation,
            software_key,
            no_wait,
            json: true,
            auto_send,
            confirm_first_send,
            ..
        } => Ok(join_json(
            home,
            invitation.as_deref(),
            software_key,
            JoinOptions {
                insecure_dev,
                executable,
                no_wait,
                poll_interval: APPROVAL_POLL_INTERVAL,
            },
            json_out::Json::new(
                std::io::stdout(),
                join_json_answers(auto_send, confirm_first_send)?,
            ),
        )
        .await),
        Command::Join {
            invitation,
            yes,
            software_key,
            no_wait,
            auto_send,
            ..
        } => {
            let answers = json_out::Answers {
                auto_send: auto_send != Some(Toggle::Off),
                ..json_out::Answers::default()
            };
            JOIN_ANSWERS
                .scope(answers, async {
                    match invitation {
                        Some(invitation) => {
                            run_wizard(
                                home,
                                Some(&invitation),
                                no_wait,
                                join(
                                    home,
                                    &invitation,
                                    yes,
                                    software_key,
                                    JoinOptions {
                                        insecure_dev,
                                        executable,
                                        no_wait,
                                        poll_interval: APPROVAL_POLL_INTERVAL,
                                    },
                                ),
                            )
                            .await
                        }
                        None => {
                            run_wizard(
                                home,
                                None,
                                no_wait,
                                resume_join(
                                    home,
                                    insecure_dev,
                                    executable,
                                    no_wait,
                                    APPROVAL_POLL_INTERVAL,
                                ),
                            )
                            .await
                        }
                    }
                })
                .await
        }
        Command::Check { json: true, .. } => Ok(check_json(
            home,
            insecure_dev,
            executable,
            json_out::Json::new(std::io::stdout(), json_out::Answers::default()),
        )
        .await),
        Command::Check { dry_run: false, .. } => check(home, insecure_dev, executable).await,
        Command::Check {
            dry_run: true,
            timings,
            ..
        } => {
            let started = std::time::Instant::now();
            let result = check_dry_run(home, insecure_dev).await;
            if timings {
                eprintln!("{}", timings::measure(started.elapsed()));
            }
            result
        }
        Command::Accept { preview: true, .. } => Ok(accept_preview_json(
            home,
            insecure_dev,
            json_out::Json::new(std::io::stdout(), json_out::Answers::default()),
        )
        .await),
        Command::Accept { yes, hash, .. } => {
            let expected = hash
                .map(|text| {
                    ManifestHash::try_from(text).map_err(|error| anyhow::anyhow!("--hash: {error}"))
                })
                .transpose()?;
            accept_expecting(home, yes, insecure_dev, executable, expected.as_ref()).await
        }
        Command::Manifest {
            command: ManifestCommand::Show,
        } => {
            print!("{}", manifest_show(home)?);
            Ok(ExitCode::SUCCESS)
        }
        Command::Manifest {
            command: ManifestCommand::History { json: true },
        } => Ok(company_rules_json(
            home,
            insecure_dev,
            json_out::Json::new(std::io::stdout(), json_out::Answers::default()),
        )
        .await),
        Command::Manifest {
            command: ManifestCommand::History { json: false },
        } => company_rules_text(home, insecure_dev).await,
        Command::Manifest {
            command: ManifestCommand::Check { .. } | ManifestCommand::Builtins { .. },
        } => unreachable!("handled before the home is read"),
        Command::Schedule { command } => {
            schedule::run(home, command, executable).await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Log {
            command: LogCommand::Head,
        } => log_head(home).map(|()| ExitCode::SUCCESS),
        Command::Log {
            command: LogCommand::Prove { index },
        } => log_prove(home, index, insecure_dev).await,
        Command::Log {
            command: LogCommand::Show { json: false, .. },
        } => log_show(&home.file("claims.jsonl")).map(|()| ExitCode::SUCCESS),
        Command::Log {
            command: LogCommand::Show { json: true, limit },
        } => Ok(log_show_json(home, limit).await),
        Command::DeleteDeviceKey => {
            DeviceKey::delete(&home.0)?;
            println!("Device key deleted.");
            Ok(ExitCode::SUCCESS)
        }
        Command::Uninstall { dry_run, yes, json } => {
            uninstall_command(home, dry_run, yes, json, executable).await
        }
    }
}

/// Whether the command repairs an interrupted VPN installation before it runs. The repair writes the
/// VPN files and takes the VPN lock, so only a command that holds the home lock does it
/// (`HomeAccess::Writes` and `Tick`): the same table that takes the lock decides, so a command that
/// reads, a `--dry-run` or `--preview`, the uninstall and the SYSTEM job never create a VPN lock, a
/// marker or a file, and the repair never runs beside an uninstall.
pub fn recovers_vpn_first(command: &Command) -> bool {
    matches!(home_access(command), HomeAccess::Writes | HomeAccess::Tick)
}

/// Polls `future` so that a panic in it comes back as an error.
pub async fn catch_panic(future: impl Future<Output = Result<ExitCode>>) -> Result<ExitCode> {
    let mut future = std::pin::pin!(future);
    std::future::poll_fn(|cx| {
        let polled =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| future.as_mut().poll(cx)));
        match polled {
            Ok(poll) => poll,
            Err(payload) => {
                let text = payload
                    .downcast_ref::<&str>()
                    .map(|text| (*text).to_owned())
                    .or_else(|| payload.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "unknown cause".to_owned());
                std::task::Poll::Ready(Err(anyhow::anyhow!("internal error: {text}")))
            }
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device_config::DeviceConfig;

    #[cfg(unix)]
    #[test]
    fn a_key_file_path_that_is_not_utf8_never_stops_the_command() {
        use std::os::unix::ffi::OsStrExt;
        let path = Path::new(std::ffi::OsStr::from_bytes(b"/home/\xff/device-dev.pem"));
        let detail = key_detail(
            serde_json::json!({}),
            Some(KeyStore::File),
            Some(path),
            crate::device_key::KeyFileReason::NoUsableTpm,
        );
        assert_eq!(detail["key_file"], "/home/\u{fffd}/device-dev.pem");
        let line = key_file_line(path, crate::device_key::KeyFileReason::NoUsableTpm);
        assert!(line.contains("/home/\u{fffd}/device-dev.pem"), "{line}");
    }

    #[test]
    fn a_resumed_join_names_the_key_file_it_reuses() {
        let dir = tempfile::tempdir().unwrap();
        let file = DeviceKey::key_file_path(dir.path());
        std::fs::write(&file, b"key").unwrap();
        let (detail, line) = saved_key(dir.path(), true);
        assert_eq!(detail["key_store"], "file");
        assert_eq!(detail["key_file"], file.display().to_string());
        assert_eq!(detail["key_file_reason"], "existing_file");
        assert_eq!(
            line.unwrap(),
            format!(
                "  Device key   file: {}, because this home already had this key file.",
                file.display()
            )
        );
        let (detail, line) = saved_key(dir.path(), false);
        assert_eq!(detail["key_store"], "file");
        assert!(detail["key_file"].is_null(), "only Windows names the file");
        assert_eq!(line, None);
    }

    #[test]
    fn the_check_hint_of_a_macos_screen_lock_follows_the_rule_version() {
        let demo = include_str!("../../../examples/manifest.toml");
        let hint_of = |version: u8, value: open_pact_core::ControlValue| {
            let manifest = Manifest::parse(
                demo.replace(
                    "builtin:screen_lock@1",
                    &format!("builtin:screen_lock@{version}"),
                )
                .as_bytes(),
            )
            .unwrap();
            let results = BTreeMap::from([("screen_lock".to_owned(), value)]);
            hint_lines(&manifest, &results, Os::Macos)
                .into_iter()
                .find(|line| line.starts_with("  fix screen_lock: "))
                .expect("a screen_lock hint")
        };
        let v1 = hint_of(1, open_pact_core::ControlValue::Text("gt_15min".into()));
        assert!(v1.contains("Require password after"), "{v1}");
        assert!(
            !v1.contains("Turn display off") && !v1.contains("add up"),
            "{v1}"
        );
        let v2 = hint_of(2, open_pact_core::ControlValue::Integer(10));
        assert!(
            v2.contains("Turn display off") && v2.contains("Require password after"),
            "{v2}"
        );
        assert!(v2.contains("add up"), "{v2}");
    }

    #[test]
    fn the_uninstall_report_has_one_shape_for_an_empty_and_a_full_removal() {
        let plan = uninstall::Plan {
            identity: Default::default(),
            steps: Vec::new(),
            kept: vec![PathBuf::from("/home/example/.config/open-pact/notes.txt")],
            gateway: None,
            system_job: None,
            key_note: None,
            package: Some("brew uninstall open-pact".into()),
            lock_file: None,
        };
        let empty = uninstall_report(&[], &plan, &plan.kept, true, None);
        let step = uninstall::Step::RemoveHome {
            home: PathBuf::from("/home/example/.config/open-pact"),
        };
        let full = uninstall_report(&[step], &plan, &plan.kept, true, None);
        let keys =
            |value: &Value| -> Vec<String> { value.as_object().unwrap().keys().cloned().collect() };
        assert_eq!(keys(&empty), keys(&full));
        assert_eq!(
            keys(&empty),
            [
                "gateway",
                "kept",
                "key_note",
                "lock_file",
                "package",
                "remaining",
                "removed",
                "system_job",
                "verified"
            ]
        );
        assert_eq!(empty["removed"], serde_json::json!([]));
        assert_eq!(full["removed"][0]["action"], "remove_home");
        assert_eq!(full["package"], "brew uninstall open-pact");
        assert!(empty["lock_file"].is_null(), "no lock file, no name");
    }

    #[test]
    fn the_uninstall_report_names_the_lock_file_from_the_final_list_or_the_earlier_one() {
        let lock = |name: &str| PathBuf::from(format!("/home/example/.config/{name}"));
        let with = |name: Option<&str>| uninstall::Plan {
            lock_file: name.map(lock),
            ..uninstall::Plan::default()
        };
        // The list after the run is the one that counts.
        let report = uninstall_report(
            &[],
            &with(Some(".open-pact-home-before.lock")),
            &[],
            true,
            Some(&with(Some(".open-pact-home-after.lock"))),
        );
        assert_eq!(
            report["lock_file"],
            uninstall::shown(&lock(".open-pact-home-after.lock"))
        );
        // The run took the home, and the read after it names no lock file: the earlier list does.
        let report = uninstall_report(
            &[],
            &with(Some(".open-pact-home-before.lock")),
            &[],
            true,
            Some(&with(None)),
        );
        assert_eq!(
            report["lock_file"],
            uninstall::shown(&lock(".open-pact-home-before.lock"))
        );
        // A read after the run that failed leaves the earlier list.
        let report = uninstall_report(
            &[],
            &with(Some(".open-pact-home-before.lock")),
            &[],
            false,
            None,
        );
        assert_eq!(
            report["lock_file"],
            uninstall::shown(&lock(".open-pact-home-before.lock"))
        );
    }

    #[test]
    fn the_uninstall_report_after_a_run_keeps_the_gateway_the_key_note_and_what_remains() {
        let before = uninstall::Plan {
            gateway: Some(uninstall::Enrolled {
                gateway: "https://pact.example.com".into(),
                device: "pseudonym:7bfd0e4453f4".into(),
            }),
            ..uninstall::Plan::default()
        };
        // The run deleted the enrolment, so the list after it names no device. It still holds a
        // TPM key that this account cannot delete, and a folder to remove.
        let after = uninstall::Plan {
            steps: vec![uninstall::Step::RemoveHome {
                home: PathBuf::from("/home/example/.config/open-pact"),
            }],
            key_note: Some("The TPM key stays.".into()),
            ..uninstall::Plan::default()
        };
        let report = uninstall_report(&[], &before, &[], true, Some(&after));
        assert_eq!(report["gateway"]["device"], "pseudonym:7bfd0e4453f4");
        assert_eq!(report["key_note"], "The TPM key stays.");
        assert_eq!(report["remaining"][0]["action"], "remove_home");
        assert!(
            before
                .gateway_note()
                .unwrap()
                .contains("pseudonym:7bfd0e4453f4")
        );
        assert!(after.gateway_note().is_none());
    }

    #[test]
    fn default_home_is_the_config_folder_of_the_profile() {
        let profile = PathBuf::from(r"C:\Users\example");
        assert_eq!(
            default_home_dir(Some(profile.clone())).unwrap(),
            profile.join(".config").join("open-pact")
        );
        assert!(default_home_dir(None).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn default_home_uses_userprofile_when_home_is_unset() {
        const CHILD: &str = "OPEN_PACT_TEST_DEFAULT_HOME_CHILD";
        if std::env::var_os(CHILD).is_some() {
            assert!(std::env::var_os("HOME").is_none());
            assert_eq!(
                Home::new(None).unwrap().0,
                PathBuf::from(r"C:\Users\example")
                    .join(".config")
                    .join("open-pact")
            );
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::default_home_uses_userprofile_when_home_is_unset",
                "--nocapture",
            ])
            .env_remove("HOME")
            .env("USERPROFILE", r"C:\Users\example")
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout}{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn confirmation_reprompts_until_it_gets_a_valid_yes_or_no() {
        let mut input = std::io::Cursor::new(b"  asi y  \n YES \n".as_slice());
        let mut output = Vec::new();

        assert!(confirm_from("Write open-pact.toml?".into(), &mut input, &mut output).unwrap());
        let output = String::from_utf8(output).unwrap();
        assert_eq!(output.matches("Write open-pact.toml? [y/N] ").count(), 2);
        assert_eq!(output.matches("Answer y or n.\n").count(), 1);
    }

    #[test]
    fn confirmation_accepts_no_and_keeps_empty_input_as_the_default() {
        for (answer, expected) in [(" N \n", false), ("No\n", false), ("\n", false)] {
            let mut input = std::io::Cursor::new(answer.as_bytes());
            let mut output = Vec::new();
            assert_eq!(
                confirm_from("Write open-pact.toml?".into(), &mut input, &mut output).unwrap(),
                expected,
                "{answer:?}"
            );
            assert!(
                !String::from_utf8(output)
                    .unwrap()
                    .contains("Answer y or n.")
            );
        }
    }

    #[test]
    fn review_stop_message_names_step_six() {
        assert_eq!(
            stopped_message(6, "open-pact-client join"),
            "Stopped at [6/6]. Continue with: open-pact-client join"
        );
    }

    #[test]
    fn local_claim_log_summary_explains_the_file_and_last_claim() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        let text = claim_log_status_text(
            &home,
            Some(("2026-11-05T12:00:00Z".into(), ClaimResult::Accepted, 21)),
            None,
        );
        assert!(text.contains(&home.file("claims.jsonl").display().to_string()));
        assert!(text.contains("every claim this device sent"));
        assert!(text.contains("log show"));
        assert!(text.contains("2026-11-05T12:00:00Z, accepted, 21 controls"));
        let unverified = claim_log_status_text(
            &home,
            Some((
                "2026-11-05T12:00:00Z".into(),
                ClaimResult::ResponseUnverified,
                21,
            )),
            None,
        );
        assert!(unverified.contains("Local claim log:"));
        assert!(unverified.contains("Show it with:"));
        assert!(unverified.contains("accepted response not verified"));
        assert!(!unverified.contains("No claim was sent"));
        let empty =
            claim_log_status_text(&home, None, Some("the device is waiting for IT approval"));
        assert!(empty.contains("No claim was sent because the device is waiting for IT approval."));
    }

    #[test]
    fn approval_interruption_uses_the_interrupt_exit_status() {
        assert_eq!(
            approval_exit(ApprovalWait::Interrupted, "open-pact-client", false),
            ExitCode::from(130)
        );
    }

    #[test]
    fn approval_interruption_names_step_four_and_its_continuation() {
        assert_eq!(
            stopped_message(4, "open-pact-client join"),
            "Stopped at [4/6]. Continue with: open-pact-client join"
        );
    }

    #[test]
    fn step_four_intro_distinguishes_approved_resume_from_pending_approval() {
        let approved = step_four_intro(Some(ApprovalProgress::Approved), "CODE");
        assert!(approved.contains("This device is already approved."));
        assert!(!approved.contains("Read this code to IT"));
        assert!(!approved.contains("Keep this window open"));

        let pending = step_four_intro(Some(ApprovalProgress::Pending), "CODE");
        assert!(pending.contains("CODE"));
        assert!(pending.contains("Read this code to IT. IT approves the device with it."));
    }

    #[tokio::test]
    async fn a_system_choice_that_cannot_be_installed_waits_and_keeps_the_user_job() {
        let company = Company::new();
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), "", &company, &always_schedule());
        // An active user job is on while the owner switches to SYSTEM.
        home.write(
            device_config::FILE,
            br#"{"auto_send": true, "run_as": "user"}"#,
        )
        .unwrap();
        let choices = SetupChoices {
            auto_send: true,
            run_as: device_config::RunAs::System,
            stop: None,
        };
        // Only Windows can install a SYSTEM job, so the install fails here. Step 5 fails with it, and
        // it is not marked as done, so the next join does it again.
        let error = apply_setup(&home, choices, &std::env::current_exe().unwrap())
            .await
            .unwrap_err();
        assert!(error.is::<SetupFailed>(), "{error:#}");
        let config = device_config::DeviceConfig::load(&home).unwrap();
        assert!(config.system_job_pending && !config.setup_answered);
        assert!(config.auto_send);
        assert_eq!(config.run_as, device_config::RunAs::User);
        // The resumed wizard does step 5 again: nothing says that it was done.
        assert_eq!(wizard_resume(&home).unwrap(), WizardResume::Setup);
        // A choice that is not SYSTEM clears the pending state.
        let choices = SetupChoices {
            auto_send: false,
            run_as: device_config::RunAs::User,
            stop: None,
        };
        let _ = apply_setup(&home, choices, &std::env::current_exe().unwrap()).await;
        assert!(
            !device_config::DeviceConfig::load(&home)
                .unwrap()
                .system_job_pending
        );
        let saved = std::fs::read_to_string(home.file(device_config::FILE)).unwrap();
        assert!(!saved.contains("system_job_pending"), "{saved}");
    }

    #[test]
    fn a_failed_user_job_install_names_the_retry_and_a_failed_system_install_names_status() {
        let error = anyhow::anyhow!("access is denied");
        let user = install_failure(&error, false, "open-pact-client").0;
        assert!(
            user.starts_with("The job was not installed: access is denied\n"),
            "{user}"
        );
        assert!(
            user.ends_with("Run `open-pact-client join` to try again."),
            "{user}"
        );
        assert!(!user.contains("Status shows"), "{user}");
        let system = install_failure(&error, true, "open-pact-client").0;
        assert!(
            system.ends_with("Status shows what is left to fix."),
            "{system}"
        );
        assert!(!system.contains("join"), "{system}");
    }

    /// The command line prints the whole text. A session that an app runs gets the cause, and the
    /// scripts for IT apart.
    #[tokio::test]
    async fn a_failed_step_gives_an_app_the_cause_and_the_scripts_apart() {
        let error = ItText::say("The machine client is not installed.")
            .then_script_inline("Install it from an elevated prompt:", "& {\nBLOCK\n}")
            .into_error();
        let cli = install_failure(&error, true, "open-pact-client");
        assert!(cli.0.contains("BLOCK"), "{}", cli.0);
        assert!(cli.1.is_empty());
        let app = json_out::scope(
            json_out::Json::observed(json_out::Answers::default(), |_| {}),
            async { Ok::<_, anyhow::Error>(install_failure(&error, true, "open-pact-client")) },
        )
        .await
        .unwrap();
        assert_eq!(
            app.0,
            "The job was not installed: The machine client is not installed.\nWhat you approved stays. Status shows what is left to fix."
        );
        assert_eq!(
            app.1,
            ["Install it from an elevated prompt:\n& {\nBLOCK\n}"]
        );
        let removal = json_out::scope(
            json_out::Json::observed(json_out::Answers::default(), |_| {}),
            async { Ok::<_, anyhow::Error>(removal_failure(&error, "open-pact-client")) },
        )
        .await
        .unwrap();
        assert!(!removal.0.contains("BLOCK"), "{}", removal.0);
        assert_eq!(removal.1.len(), 1);
    }

    #[test]
    fn a_nonce_refusal_is_not_a_denial_of_the_first_check() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        let refusal = serde_json::to_vec(&json!({
            "status": "denied",
            "reasons": ["expired nonce"]
        }))
        .unwrap();
        locallog::append_with_status(&home.file("claims.jsonl"), b"claim", &refusal, Some(403))
            .unwrap();
        assert!(
            !last_claim_denied(&home),
            "the gateway looked at no result, so the join hint stays"
        );
    }

    #[test]
    fn wizard_resume_requires_a_verified_first_check() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        assert_eq!(wizard_resume(&home).unwrap(), WizardResume::Setup);
        fs::write(home.file(device_config::FILE), "{}").unwrap();
        assert_eq!(
            wizard_resume(&home).unwrap(),
            WizardResume::Setup,
            "a device.json that step 5 never answered does not skip step 5"
        );
        fs::write(
            home.file(device_config::FILE),
            r#"{"setup_answered": true}"#,
        )
        .unwrap();
        assert_eq!(wizard_resume(&home).unwrap(), WizardResume::FirstCheck);
        locallog::append(&home.file("claims.jsonl"), b"sent", b"upstream unavailable").unwrap();
        assert_eq!(wizard_resume(&home).unwrap(), WizardResume::FirstCheck);
        assert!(!last_claim_denied(&home), "a lost response is not a denial");
        let denied = serde_json::to_vec(&json!({
            "status": "denied",
            "reasons": ["screen_lock = none, le_5min required, grace 1d ended"]
        }))
        .unwrap();
        locallog::append_with_status(
            &home.file("claims.jsonl"),
            b"denied claim",
            &denied,
            Some(403),
        )
        .unwrap();
        assert_eq!(wizard_resume(&home).unwrap(), WizardResume::FirstCheck);
        assert!(
            last_claim_denied(&home),
            "check leaves out the join hint after a denial"
        );

        let certificate = "fictional certificate";
        let ca = "fictional certificate authority";
        let response = serde_json::to_vec(&json!({
            "status": "accepted",
            "warnings": [],
            "certificate_pem": certificate,
            "ca_pem": ca,
            "log_checkpoint": "fictional verified checkpoint"
        }))
        .unwrap();
        locallog::append_with_status(
            &home.file("claims.jsonl"),
            b"failed HTTP exchange",
            &response,
            Some(502),
        )
        .unwrap();
        assert_eq!(wizard_resume(&home).unwrap(), WizardResume::FirstCheck);
        locallog::append_with_status(
            &home.file("claims.jsonl"),
            b"verified claim",
            &response,
            Some(200),
        )
        .unwrap();
        assert_eq!(wizard_resume(&home).unwrap(), WizardResume::FirstCheck);
        fs::write(home.file("vpn-cert.pem"), certificate).unwrap();
        fs::write(home.file("ca.pem"), ca).unwrap();
        assert_eq!(wizard_resume(&home).unwrap(), WizardResume::Complete);

        let valid = fs::read_to_string(home.file("claims.jsonl"))
            .unwrap()
            .lines()
            .last()
            .unwrap()
            .as_bytes()
            .to_vec();
        let mut bad_hash: Value = serde_json::from_slice(&valid).unwrap();
        bad_hash["sent_sha256"] = json!("00".repeat(32));
        let mut history = serde_json::to_vec(&bad_hash).unwrap();
        history.push(b'\n');
        history.extend_from_slice(&valid);
        history.push(b'\n');
        history.extend_from_slice(b"{\"time\":\n");
        fs::write(home.file("claims.jsonl"), &history).unwrap();
        let (valid_records, damaged) = locallog::read_lenient(&home.file("claims.jsonl")).unwrap();
        assert_eq!(valid_records.len(), 1);
        assert_eq!(damaged, 2);
        assert_eq!(wizard_resume(&home).unwrap(), WizardResume::Complete);
        assert_eq!(fs::read(home.file("claims.jsonl")).unwrap(), history);
    }

    #[cfg(unix)]
    #[test]
    fn printed_home_argument_survives_posix_shell_parsing() {
        let path = Path::new("/tmp/client home's;$(fictional)");
        let quoted = shell_quote_arg(&path.display().to_string());
        let output = std::process::Command::new("sh")
            .args(["-c", &format!("printf %s {quoted}")])
            .output()
            .unwrap();
        assert!(output.status.success());
        let expected = path.to_string_lossy();
        assert_eq!(output.stdout, expected.as_bytes());
    }

    #[cfg(windows)]
    #[test]
    fn printed_home_argument_uses_powershell_quoting() {
        assert_eq!(shell_quote_arg("C:\\client home's"), "'C:\\client home''s'");
    }
    use std::fs;

    #[test]
    fn plain_http_only_to_this_machine_unless_insecure_dev() {
        for ok in [
            "https://pact.example.com",
            "http://localhost:8080",
            "http://127.0.0.1:8080/",
            "http://[::1]:8080",
        ] {
            assert!(check_scheme(ok, false).is_ok(), "{ok}");
        }
        for bad in [
            "http://pact.example.com",
            "http://localhost.pact.example.com",
            "http://10.0.0.1",
        ] {
            assert!(check_scheme(bad, false).is_err(), "{bad}");
            assert!(check_scheme(bad, true).is_ok(), "{bad}");
        }
        assert!(check_scheme("ftp://pact.example.com", true).is_err());
    }

    #[test]
    fn a_changed_company_key_or_log_key_is_reported() {
        let fingerprint = || PublicKey::from(&dev_key::generate()).fingerprint();
        let log = |k: &PublicKey| LogKey::new("pact.example.com/log", k);
        let (log_a, log_b) = (
            log(&PublicKey::from(&dev_key::generate())),
            log(&PublicKey::from(&dev_key::generate())),
        );
        let company = fingerprint();
        let pins = Pins {
            company: company.clone(),
            log: log_a.clone(),
        };
        assert_eq!(pins.differs(&company, &format!("{}\n", log_a.vkey())), None);
        let other = fingerprint();
        assert!(
            pins.differs(&other, &log_a.vkey())
                .unwrap()
                .starts_with("the company key changed")
        );
        assert!(
            pins.differs(&company, &log_b.vkey())
                .unwrap()
                .starts_with("the log key changed")
        );
    }

    #[test]
    fn sends_declared_results_even_without_an_os_requirement() {
        let toml = include_str!("../../../examples/manifest.toml").replace(
            r#"required = { macos = "on", windows = "on", linux = "on" }"#,
            r#"required = { macos = "on" }"#,
        );
        let manifest = Manifest::parse(toml.as_bytes()).unwrap();
        let all = BTreeMap::from(
            [
                ("disk_encryption", "full"),
                ("firewall", "on"),
                ("screen_lock", "le_5min"),
                ("os_supported", "unknown"),
                ("antimalware_active", "yes"),
            ]
            .map(|(k, v)| (k.to_string(), v.into())),
        );
        let ids = |os| -> Vec<String> {
            disclosable(&manifest, os, all.clone())
                .into_keys()
                .collect()
        };
        assert_eq!(
            ids(Os::Macos),
            [
                "antimalware_active",
                "disk_encryption",
                "firewall",
                "os_supported",
                "screen_lock"
            ]
        );
        assert_eq!(
            ids(Os::Linux),
            [
                "antimalware_active",
                "disk_encryption",
                "firewall",
                "os_supported",
                "screen_lock"
            ]
        );
    }

    #[test]
    fn sends_numeric_results_only_within_declared_bounds() {
        use open_pact_core::ControlValue;
        let manifest = Manifest::parse(include_bytes!("../../../examples/manifest.toml")).unwrap();
        for (value, expected) in [
            (ControlValue::Integer(0), true),
            (ControlValue::Integer(3650), true),
            (ControlValue::Integer(-1), false),
            (ControlValue::Integer(3651), false),
            ("unknown".into(), true),
            ("30".into(), false),
        ] {
            let all = BTreeMap::from([("os_patch_age_days".into(), value.clone())]);
            let sent = disclosable(&manifest, Os::Linux, all);
            assert_eq!(sent.get("os_patch_age_days"), expected.then_some(&value));
        }
    }

    #[test]
    fn substitutes_unknown_when_na_is_not_disclosed_but_unknown_is() {
        let template = include_str!("../../../examples/manifest.toml");
        let (body, log) = template.split_once("[log]").unwrap();
        let mut fixture = body.split("[[control]]").next().unwrap().to_string();
        for id in [
            "antimalware_active_threats",
            "antimalware_full_scan_age_days",
        ] {
            fixture.push_str(&format!("\n[[control]]\nid = \"{id}\"\nsource = \"company_policy\"\ncheck = \"builtin:{id}@1\"\noutput = {{ integer = {{ min = 0, max = 3650 }} }}\nrequired = {{ macos = {{ max = 0 }} }}\ngrace = \"1d\"\n"));
        }
        fixture.push_str("\n[[control]]\nid = \"web_protection\"\nsource = \"company_policy\"\ncheck = \"builtin:web_protection@1\"\noutput = [\"on\", \"off\", \"unknown\"]\nrequired = {}\ngrace = \"1d\"\n");
        fixture.push_str(&format!("\n[log]{log}"));
        let manifest = Manifest::parse(fixture.as_bytes()).unwrap();
        let all = BTreeMap::from([
            ("antimalware_active_threats".into(), "n/a".into()),
            ("antimalware_full_scan_age_days".into(), "n/a".into()),
            ("web_protection".into(), "n/a".into()),
        ]);

        let sent = disclosable(&manifest, Os::Macos, all);

        assert_eq!(sent["antimalware_active_threats"], "unknown");
        assert_eq!(sent["antimalware_full_scan_age_days"], "unknown");
        assert_eq!(sent["web_protection"], "unknown");

        let key = PublicKey::from(&dev_key::generate());
        let time = open_pact_core::timestamp::parse_rfc3339("2026-10-20T12:00:00Z").unwrap();
        let claim = Claim {
            manifest: manifest.hash().clone(),
            device: Pseudonym::of(&key),
            device_key: key,
            nonce: "n".into(),
            time,
            client: "open-pact-client 0.0.1".into(),
            os: Os::Macos,
            trust_level: open_pact_core::TrustLevel::L0,
            virtualized: Some(Virtualized::No),
            results: sent,
            csr_sha256: None,
            log_checkpoint: None,
        };
        let decision = open_pact_core::evaluate(
            &manifest,
            &claim,
            time,
            &open_pact_core::FirstFailures::new(),
        )
        .decision;
        let open_pact_core::Decision::Allow { warnings } = decision else {
            panic!("unknown detection results should receive unknown_grace");
        };
        let warnings = warnings.iter().map(ToString::to_string).collect::<Vec<_>>();
        assert_eq!(warnings.len(), 2);
        assert!(warnings.iter().any(|warning| {
            warning.starts_with("antimalware_active_threats = unknown")
                && warning.ends_with("access ends in 7d")
        }));
        assert!(warnings.iter().any(|warning| {
            warning.starts_with("antimalware_full_scan_age_days = unknown")
                && warning.ends_with("access ends in 7d")
        }));
    }

    #[test]
    fn keeps_na_when_declared_and_omits_na_when_unknown_is_not_declared() {
        let template = include_str!("../../../examples/manifest.toml").replace("\r\n", "\n");
        let manifest = Manifest::parse(template.as_bytes()).unwrap();
        let all = BTreeMap::from([
            ("antimalware_active_threats".into(), "n/a".into()),
            ("antimalware_full_scan_age_days".into(), "n/a".into()),
        ]);
        let sent = disclosable(&manifest, Os::Macos, all);
        assert_eq!(sent["antimalware_active_threats"], "n/a");
        assert_eq!(sent["antimalware_full_scan_age_days"], "n/a");

        let no_fallback = template
            .split("[[control]]")
            .map(|block| {
                if block.starts_with("\nid = \"antimalware_active_threats\"")
                    || block.starts_with("\nid = \"antimalware_full_scan_age_days\"")
                {
                    block
                        .lines()
                        .map(|line| {
                            if line.starts_with("output = ") {
                                "output = [\"0\", \"1\"]"
                            } else if line.starts_with("required = ") {
                                "required = {}"
                            } else {
                                line
                            }
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                        + "\n"
                } else {
                    block.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("[[control]]");
        let manifest = Manifest::parse(no_fallback.as_bytes()).unwrap();
        let all = BTreeMap::from([
            ("antimalware_active_threats".into(), "n/a".into()),
            ("antimalware_full_scan_age_days".into(), "n/a".into()),
        ]);
        assert!(disclosable(&manifest, Os::Macos, all).is_empty());
    }

    #[test]
    fn sends_log_checkpoint_only_if_the_manifest_discloses_it() {
        let toml = include_str!("../../../examples/manifest.toml");
        let cp = Checkpoint {
            origin: "pact.example.com/log".into(),
            size: 3,
            root: LogHash([1; 32]),
        };
        let listed = Manifest::parse(toml.as_bytes()).unwrap();
        assert_eq!(
            disclosable_checkpoint(&listed, Some(cp.clone())),
            Some(LogCheckpoint {
                size: 3,
                root: LogHash([1; 32])
            })
        );
        let unlisted = toml.replace(r#", "log_checkpoint"]"#, "]");
        assert_ne!(unlisted, toml);
        let unlisted = Manifest::parse(unlisted.as_bytes()).unwrap();
        assert_eq!(disclosable_checkpoint(&unlisted, Some(cp)), None);
    }

    use fake_gateway::{
        Company, DEMO_MANIFEST, FakeGateway, Reply, Witness, checkpoint_of, not_found, serve_log,
        snapshot,
    };

    fn approval_fixture(
        home: &Home,
        company: &Company,
        witness: &Witness,
    ) -> (Manifest, Enrolment, Vec<Entry>, String, String) {
        let manifest = Manifest::parse(&fs::read(home.file("manifest.toml")).unwrap()).unwrap();
        let enrolment = home.enrolment().unwrap();
        let entries = vec![
            Entry {
                index: 0,
                kind: EntryKind::ManifestPublished,
                data: json!({"manifest": enrolment.manifest.as_str()}),
            },
            Entry {
                index: 1,
                kind: EntryKind::DeviceEnrolled,
                data: json!({"commitment": commitment(&enrolment).unwrap()}),
            },
            Entry {
                index: 2,
                kind: EntryKind::DeviceApproved,
                data: json!({"commitment": commitment(&enrolment).unwrap()}),
            },
        ];
        let mut before_approval = company.sign(&checkpoint_of(company.log.origin(), &entries, 2));
        let now = u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap();
        witness.cosign(&mut before_approval, now);
        let before_approval = before_approval.to_string();
        home.write(LOG_CHECKPOINT, before_approval.as_bytes())
            .unwrap();
        let mut approved = company.sign(&checkpoint_of(company.log.origin(), &entries, 3));
        witness.cosign(&mut approved, now);
        let approved = approved.to_string();
        (manifest, enrolment, entries, before_approval, approved)
    }

    fn my_entries_response(checkpoint: &str, entries: &[Entry], size: usize) -> String {
        let leaves: Vec<_> = entries.iter().map(Entry::leaf_hash).collect();
        serde_json::to_string(&MyEntries {
            checkpoint: checkpoint.into(),
            manifest: open_pact_core::EntryWithProof {
                entry: entries[0].clone(),
                proof: open_pact_core::inclusion_proof(&leaves[..size], 0).unwrap(),
            },
            device: entries[1..size]
                .iter()
                .map(|entry| open_pact_core::EntryWithProof {
                    entry: entry.clone(),
                    proof: open_pact_core::inclusion_proof(&leaves[..size], entry.index).unwrap(),
                })
                .collect(),
        })
        .unwrap()
    }

    fn put_gateway_in_enrolment(home: &Home, enrolment: &mut Enrolment, url: &str) {
        enrolment.gateway = url.to_string();
        home.write("enrolment.json", &serde_json::to_vec(enrolment).unwrap())
            .unwrap();
    }

    #[test]
    fn a_missing_home_file_names_its_path_in_the_error() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        let error = home.read_file("manifest.toml").unwrap_err();
        let shown = format!("{error:#}");
        assert!(
            shown.contains(&home.file("manifest.toml").display().to_string()),
            "{shown}"
        );
    }

    #[test]
    fn home_reader_returns_file_bytes_and_missing_errors() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("data");
        std::fs::write(&path, b"fixture").unwrap();
        assert_eq!(home_fs::read(&path).unwrap(), b"fixture");
        assert_eq!(
            home_fs::read(&dir.path().join("missing"))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::NotFound
        );
    }

    #[test]
    fn manifest_show_prints_the_signed_summary_and_does_not_change_the_home() {
        let company = Company::new();
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home(dir.path(), "https://gateway.example", &company);
        let output_without_index = manifest_show(&home).unwrap();
        assert!(output_without_index.contains("log prove"));
        let mut enrolment = home.enrolment().unwrap();
        enrolment.log_entries = Some(OwnEntries {
            manifest: 12,
            enrolment: 13,
        });
        home.write("enrolment.json", &serde_json::to_vec(&enrolment).unwrap())
            .unwrap();
        let before = home_files(&home);

        let output = manifest_show(&home).unwrap();

        assert!(output.contains("Issuer       company.example"));
        assert!(output.contains("Company key  "));
        assert!(output.contains(&format!("Signed hash  {}", enrolment.manifest)));
        assert!(output.contains(&format!(
            "Full text    {}  (open it and read all of it)",
            std::path::absolute(home.file("manifest.toml"))
                .unwrap()
                .display()
        )));
        assert!(output.contains(
            "Automatic claims: only while vpn.example.org answers at 10.0.0.1:443, every 55 minutes, and at once when a result gets worse or a failing control passes again"
        ));
        assert!(output.contains("Transparency log entry  #12"));
        assert_eq!(home_files(&home), before);
    }

    /// The rules that `company_rules` returns when the gateway answers `/v1/manifest/history` with
    /// `status` and `body`, after a good checkpoint. The call writes no file.
    async fn rules_from_history_answer(status: u16, body: String) -> (CompanyRules, ManifestHash) {
        let company = Company::new();
        let witness = Witness::new();
        let toml = witnessed_manifest(&witness);
        let manifest = Manifest::parse(toml.as_bytes()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), "", &company, &toml);
        let cp = checkpoint_of(
            company.log.origin(),
            &[Entry {
                index: 0,
                kind: EntryKind::ManifestPublished,
                data: json!({"manifest": manifest.hash()}),
            }],
            1,
        );
        let mut note = company.sign(&cp);
        witness.cosign(
            &mut note,
            u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap(),
        );
        let published = Company::published(&toml, &company.key);
        let log = company.log.vkey();
        let note = note.to_string();
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => (200, published.clone()),
            "GET /v1/log/key" => (200, log.clone()),
            "GET /v1/log/checkpoint" => (200, note.clone()),
            "POST /v1/nonce" => (200, json!({"nonce": "history-nonce"}).to_string()),
            "POST /v1/manifest/history" => (status, body.clone()),
            _ => not_found(),
        })
        .await;
        let mut enrolment = home.enrolment().unwrap();
        enrolment.gateway = gateway.url.clone();
        home.write("enrolment.json", &serde_json::to_vec(&enrolment).unwrap())
            .unwrap();
        let before = home_files(&home);

        let rules = company_rules(&home, true).await.unwrap();

        assert_eq!(home_files(&home), before, "the history writes no file");
        assert_eq!(rules.signed_hash, enrolment.manifest);
        (rules, enrolment.manifest)
    }

    #[tokio::test]
    async fn manifest_history_is_unavailable_on_an_older_gateway_and_writes_nothing() {
        let (rules, _) = rules_from_history_answer(404, String::new()).await;

        assert!(
            matches!(rules.history, History::Unavailable),
            "{:?}",
            rules.history
        );
        // The witnessed manifest of the test needs a cosignature, so it allows no split view.
        assert!(!rules.split_views_allowed);
    }

    #[tokio::test]
    async fn a_history_larger_than_the_limit_is_not_checked() {
        let body = "x".repeat(MAX_HISTORY_BYTES + 1);

        let (rules, _) = rules_from_history_answer(200, body).await;

        let History::NotChecked { reason } = rules.history else {
            panic!("expected an unchecked history, got {:?}", rules.history);
        };
        assert!(reason.contains("larger than 8 MiB"), "{reason}");
    }

    /// A gateway that answers one request with a chunked body, `chunks` of 64 KiB, or with no end
    /// at all when `chunks` is None. Returns its URL and the count of bytes it wrote.
    async fn chunked_body(
        chunks: Option<usize>,
    ) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let written = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sent = written.clone();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 1024];
            let _ = stream.read(&mut request).await;
            if stream
                .write_all(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n")
                .await
                .is_err()
            {
                return;
            }
            let mut chunk = b"10000\r\n".to_vec();
            chunk.extend(std::iter::repeat_n(b'x', 0x10000));
            chunk.extend_from_slice(b"\r\n");
            for _ in 0..chunks.unwrap_or(usize::MAX) {
                if stream.write_all(&chunk).await.is_err() {
                    return;
                }
                sent.fetch_add(0x10000, std::sync::atomic::Ordering::SeqCst);
            }
            let _ = stream.write_all(b"0\r\n\r\n").await;
        });
        (url, written)
    }

    #[tokio::test]
    async fn a_body_with_no_length_is_read_in_chunks_and_stops_at_the_limit() {
        let (url, _) = chunked_body(None).await;
        let response = http_client().unwrap().get(&url).send().await.unwrap();

        // A reader that buffers the whole body never returns from a body that has no end.
        let error = tokio::time::timeout(Duration::from_secs(20), read_limited(response, 1 << 20))
            .await
            .expect("the read stops at the limit")
            .unwrap_err();

        assert!(error.to_string().contains("larger than 1 MiB"), "{error}");
    }

    #[tokio::test]
    async fn a_body_within_the_limit_is_read_whole() {
        let (url, written) = chunked_body(Some(3)).await;
        let response = http_client().unwrap().get(&url).send().await.unwrap();

        let body = read_limited(response, 1 << 20).await.unwrap();

        assert_eq!(body.len(), 3 * 0x10000);
        assert_eq!(
            written.load(std::sync::atomic::Ordering::SeqCst),
            body.len()
        );
    }

    #[test]
    fn manifest_history_json_prints_json_and_the_text_form_does_not() {
        assert!(prints_json(&Command::Manifest {
            command: ManifestCommand::History { json: true }
        }));
        assert!(!prints_json(&Command::Manifest {
            command: ManifestCommand::History { json: false }
        }));
    }

    #[test]
    fn manifest_show_rejects_a_manifest_that_differs_from_the_signed_hash() {
        let company = Company::new();
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home(dir.path(), "https://gateway.example", &company);
        let changed =
            DEMO_MANIFEST.replace("issuer = \"company.example\"", "issuer = \"other.example\"");
        assert_ne!(
            Manifest::parse(changed.as_bytes()).unwrap().hash(),
            &home.enrolment().unwrap().manifest
        );
        fs::write(home.file("manifest.toml"), changed).unwrap();

        let error = manifest_show(&home).unwrap_err();

        assert!(
            error.to_string().contains("disagree") && error.to_string().contains("accept"),
            "{error}"
        );
    }

    #[test]
    fn manifest_show_without_enrolment_points_to_join() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());

        let error = manifest_show(&home).unwrap_err();

        assert!(error.to_string().contains("run `open-pact-client join"));
    }

    fn home_files(home: &Home) -> Vec<(String, Vec<u8>)> {
        let mut files = fs::read_dir(&home.0)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                (
                    path.file_name().unwrap().to_string_lossy().into_owned(),
                    fs::read(path).unwrap(),
                )
            })
            .collect::<Vec<_>>();
        files.sort_by(|left, right| left.0.cmp(&right.0));
        files
    }

    #[cfg(windows)]
    #[test]
    fn an_unprotected_home_reader_follows_a_symbolic_link_like_std_fs() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        let link = dir.path().join("link");
        std::fs::write(&file, b"fixture").unwrap();
        std::os::windows::fs::symlink_file(&file, &link).unwrap();
        assert_eq!(home_fs::read(&link).unwrap(), b"fixture");
    }

    /// A device enrolled at `gateway` under the demo manifest, with a certificate from an earlier check.
    fn enrolled_home(dir: &Path, gateway: &str, company: &Company) -> Home {
        enrolled_home_with(dir, gateway, company, DEMO_MANIFEST)
    }

    fn enrolled_home_with(dir: &Path, gateway: &str, company: &Company, toml: &str) -> Home {
        let home = Home(dir.to_path_buf());
        let manifest = Manifest::parse(toml.as_bytes()).unwrap();
        let device = DeviceKey::load_or_create(dir, true).unwrap();
        let enrolment = Enrolment {
            gateway: gateway.into(),
            manifest: manifest.hash().clone(),
            device: Pseudonym::of(&device.public_key()),
            salt: "00".repeat(32),
            log_entries: None,
            last_status: None,
        };
        home.write("enrolment.json", &serde_json::to_vec(&enrolment).unwrap())
            .unwrap();
        home.write("manifest.toml", toml.as_bytes()).unwrap();
        Pins {
            company: company.fingerprint(),
            log: company.log.clone(),
        }
        .save(&home)
        .unwrap();
        home.write("ca.pem", b"earlier CA").unwrap();
        home.write("vpn-cert.pem", b"earlier certificate").unwrap();
        home
    }

    #[tokio::test]
    async fn check_reports_device_state_after_private_log_denial_under_path_prefix() {
        for state in ["pending", "revoked"] {
            let company = Company::new();
            let witness = Witness::new();
            let toml = witnessed_manifest(&witness);
            let published = Company::published(&toml, &company.key);
            let log = company.log.vkey();
            let mut checkpoint = Note::parse(&company.empty_checkpoint()).unwrap();
            witness.cosign(
                &mut checkpoint,
                u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap(),
            );
            let checkpoint = checkpoint.to_string();
            let gateway = FakeGateway::start(move |line, _| match line {
                "GET /api/v1/manifest" => (200, published.clone()),
                "GET /api/v1/log/key" => (200, log.clone()),
                "GET /api/v1/log/checkpoint" => (200, checkpoint.clone()),
                "POST /api/v1/nonce" => (200, json!({"nonce":"state-nonce"}).to_string()),
                "POST /api/v1/log/mine" => (403, json!({"status":"denied"}).to_string()),
                "POST /api/v1/device/status" => (200, json!({"state":state}).to_string()),
                _ => not_found(),
            })
            .await;
            let dir = tempfile::tempdir().unwrap();
            let gateway_url = format!("{}/api", gateway.url);
            let home = enrolled_home_with(dir.path(), &gateway_url, &company, &toml);
            fs::write(home.file("claims.jsonl"), b"{\"time\":\n").unwrap();
            assert_eq!(
                check(&home, true, &std::env::current_exe().unwrap())
                    .await
                    .unwrap(),
                ExitCode::FAILURE,
                "{state}"
            );
            assert_eq!(
                gateway.posts(),
                [
                    "POST /api/v1/nonce",
                    "POST /api/v1/log/mine",
                    "POST /api/v1/nonce",
                    "POST /api/v1/device/status"
                ]
            );
            assert!(!home.file("vpn-key.pem").exists());
        }
    }

    #[tokio::test]
    async fn first_checkpoint_requires_gateway_and_witness_signatures_without_public_entries() {
        for case in ["valid", "wrong gateway", "missing witness", "wrong witness"] {
            let company = Company::new();
            let witness = Witness::new();
            let toml = witnessed_manifest(&witness);
            let manifest = Manifest::parse(toml.as_bytes()).unwrap();
            let dir = tempfile::tempdir().unwrap();
            let home = enrolled_home_with(dir.path(), "", &company, &toml);
            let cp = checkpoint_of(
                company.log.origin(),
                &[Entry {
                    index: 0,
                    kind: EntryKind::ManifestPublished,
                    data: json!({"manifest": manifest.hash()}),
                }],
                1,
            );
            let mut note = if case == "wrong gateway" {
                Company::new().sign(&cp)
            } else {
                company.sign(&cp)
            };
            let now = u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap();
            if case != "missing witness" {
                witness.cosign(&mut note, now);
            }
            if case == "wrong witness" {
                note.signatures.last_mut().unwrap().payload[12] ^= 1;
            }
            let published = Company::published(&toml, &company.key);
            let log = company.log.vkey();
            let note = note.to_string();
            let gateway = FakeGateway::start(move |line, _| match line {
                "GET /v1/manifest" => (200, published.clone()),
                "GET /v1/log/key" => (200, log.clone()),
                "GET /v1/log/checkpoint" => (200, note.clone()),
                _ => not_found(),
            })
            .await;
            let result = sync_checkpoint(
                &http_client().unwrap(),
                &home,
                &gateway.url,
                manifest.body().log.as_ref(),
            )
            .await
            .unwrap();
            assert_eq!(result.is_ok(), case == "valid", "{case}: {result:?}");
            assert_eq!(home.checkpoint().unwrap().is_some(), case == "valid");
            assert_eq!(
                gateway.requests(),
                [
                    "GET /v1/manifest",
                    "GET /v1/log/key",
                    "GET /v1/log/checkpoint"
                ]
            );
        }
    }

    fn decode_policy(query: &str) -> LogPolicy {
        use base64::Engine as _;
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(query)
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[test]
    fn the_policy_query_round_trips_and_stays_small() {
        assert_eq!(policy_query(None), "");
        let toml = witnessed_manifest(&Witness::new());
        let manifest = Manifest::parse(toml.as_bytes()).unwrap();
        let policy = manifest.body().log.clone().unwrap();
        let query = policy_query(Some(&policy));
        let value = query.strip_prefix("?policy=").unwrap();
        assert_eq!(
            serde_json::to_value(decode_policy(value)).unwrap(),
            serde_json::to_value(&policy).unwrap()
        );
        assert!(!value.contains(['+', '/', '=']));
        let mut big = policy.clone();
        let witness = big.witnesses[0].clone();
        big.witnesses = vec![witness; 200];
        assert_eq!(policy_query(Some(&big)), "");
    }

    #[test]
    fn retry_after_is_a_whole_number_of_seconds_from_1_to_10() {
        for (value, secs) in [
            (Some("1"), 1),
            (Some(" 10 "), 10),
            (Some("0"), 5),
            (Some("11"), 5),
            (Some("2.5"), 5),
            (Some("Wed, 21 Oct 2026 07:28:00 GMT"), 5),
            (Some("-1"), 5),
            (None, 5),
        ] {
            assert_eq!(
                parse_retry_after(value),
                Duration::from_secs(secs),
                "{value:?}"
            );
        }
    }

    /// A gateway whose first checkpoint answer is a 503 with this Retry-After, then `second`.
    async fn busy_then(
        note: String,
        second: u16,
        retry_after: &str,
    ) -> (FakeGateway, std::time::Instant) {
        let retry_after = retry_after.to_string();
        let gateway = FakeGateway::start_with(move |line, nth| match line {
            "GET /v1/log/checkpoint" if nth == 0 => {
                fake_gateway::Reply::new(503, "busy").header("retry-after", &retry_after)
            }
            "GET /v1/log/checkpoint" => fake_gateway::Reply::new(second, note.clone()),
            _ => fake_gateway::Reply::new(404, "{}"),
        })
        .await;
        (gateway, std::time::Instant::now())
    }

    #[tokio::test]
    async fn a_503_checkpoint_is_retried_once_after_retry_after() {
        let company = Company::new();
        let note = company.empty_checkpoint();
        let (gateway, start) = busy_then(note.clone(), 200, "1").await;
        let text = get_checkpoint(&http_client().unwrap(), &gateway.url, None)
            .await
            .unwrap();
        assert_eq!(text, note);
        assert!(start.elapsed() >= Duration::from_secs(1));
        assert_eq!(
            gateway.requests(),
            ["GET /v1/log/checkpoint", "GET /v1/log/checkpoint"]
        );
    }

    #[tokio::test]
    async fn a_second_503_checkpoint_is_an_error() {
        let (gateway, _) = busy_then("x".into(), 503, "1").await;
        let error = get_checkpoint(&http_client().unwrap(), &gateway.url, None)
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("503"), "{error:#}");
        assert_eq!(gateway.requests().len(), 2);
    }

    #[tokio::test]
    async fn another_error_status_is_not_retried() {
        let gateway = FakeGateway::start(|_, _| (500, "no".into())).await;
        get_checkpoint(&http_client().unwrap(), &gateway.url, None)
            .await
            .unwrap_err();
        assert_eq!(gateway.requests().len(), 1);
    }

    #[tokio::test]
    async fn the_checkpoint_request_carries_the_verifying_policy_and_both_tries_agree() {
        let witness = Witness::new();
        let toml = witnessed_manifest(&witness);
        let manifest = Manifest::parse(toml.as_bytes()).unwrap();
        let policy = manifest.body().log.clone().unwrap();
        let (gateway, _) = busy_then("x".into(), 200, "1").await;
        get_checkpoint(&http_client().unwrap(), &gateway.url, Some(&policy))
            .await
            .unwrap();
        let sent = gateway.policies();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0], sent[1]);
        assert_eq!(
            serde_json::to_value(decode_policy(&sent[0])).unwrap(),
            serde_json::to_value(&policy).unwrap()
        );
        assert!(gateway.targets()[0].starts_with("GET /v1/log/checkpoint?policy="));
        assert!(
            gateway
                .requests()
                .iter()
                .all(|l| l == "GET /v1/log/checkpoint")
        );
    }

    #[tokio::test]
    async fn a_mine_503_repeats_the_whole_fetch_with_a_new_nonce_once() {
        let company = Company::new();
        let witness = Witness::new();
        let toml = witnessed_manifest(&witness);
        let manifest = Manifest::parse(toml.as_bytes()).unwrap();
        let policy = manifest.body().log.clone().unwrap();
        for (second, expected) in [(404, "does not support"), (503, "503")] {
            let gateway = FakeGateway::start_with(move |line, nth| match line {
                "POST /v1/nonce" => fake_gateway::Reply::new(
                    200,
                    json!({"nonce": format!("{nth:064x}")}).to_string(),
                ),
                "POST /v1/log/mine" if nth == 0 => {
                    fake_gateway::Reply::new(503, "busy").header("retry-after", "1")
                }
                "POST /v1/log/mine" => fake_gateway::Reply::new(second, "{}"),
                _ => fake_gateway::Reply::new(404, "{}"),
            })
            .await;
            let dir = tempfile::tempdir().unwrap();
            let home = enrolled_home_with(dir.path(), &gateway.url, &company, &toml);
            let enrolment = home.enrolment().unwrap();
            let error = fetch_my_entries(&http_client().unwrap(), &home, &enrolment, Some(&policy))
                .await
                .unwrap_err();
            assert!(format!("{error:#}").contains(expected), "{error:#}");
            assert_eq!(
                gateway.requests(),
                [
                    "POST /v1/nonce",
                    "POST /v1/log/mine",
                    "POST /v1/nonce",
                    "POST /v1/log/mine"
                ]
            );
            let sent = gateway.policies();
            assert_eq!(sent.len(), 2);
            assert_eq!(sent[0], sent[1]);
            let nonces: Vec<String> = gateway
                .bodies("POST /v1/log/mine")
                .iter()
                .map(|b| serde_json::from_str::<serde_json::Value>(b).unwrap()["nonce"].to_string())
                .collect();
            assert_ne!(nonces[0], nonces[1]);
        }
    }

    #[tokio::test]
    async fn own_entries_use_private_endpoint_and_reject_bad_proofs() {
        for (corrupt, stored) in [(false, false), (false, true), (true, false)] {
            let company = Company::new();
            let witness = Witness::new();
            let toml = witnessed_manifest(&witness);
            let dir = tempfile::tempdir().unwrap();
            let home = enrolled_home_with(dir.path(), "", &company, &toml);
            let mut enrolment = home.enrolment().unwrap();
            if stored {
                enrolment.log_entries = Some(OwnEntries {
                    manifest: 0,
                    enrolment: 1,
                });
            }
            let mine = commitment(&enrolment).unwrap();
            let entries = vec![
                Entry {
                    index: 0,
                    kind: EntryKind::ManifestPublished,
                    data: json!({"manifest": enrolment.manifest}),
                },
                Entry {
                    index: 1,
                    kind: EntryKind::DeviceEnrolled,
                    data: json!({"commitment": mine}),
                },
                Entry {
                    index: 2,
                    kind: EntryKind::DeviceApproved,
                    data: json!({"commitment": mine}),
                },
            ];
            let mut cp = checkpoint_of(company.log.origin(), &entries, 3);
            let leaves: Vec<_> = entries.iter().map(Entry::leaf_hash).collect();
            let mut note = company.sign(&cp);
            witness.cosign(
                &mut note,
                u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap(),
            );
            let mut response = MyEntries {
                checkpoint: note.to_string(),
                manifest: open_pact_core::EntryWithProof {
                    entry: entries[0].clone(),
                    proof: open_pact_core::inclusion_proof(&leaves, 0).unwrap(),
                },
                device: entries[1..]
                    .iter()
                    .map(|entry| open_pact_core::EntryWithProof {
                        entry: entry.clone(),
                        proof: open_pact_core::inclusion_proof(&leaves, entry.index).unwrap(),
                    })
                    .collect(),
            };
            if corrupt {
                response.device[1].proof[0] = LogHash([0; 32]);
            }
            let response = serde_json::to_string(&response).unwrap();
            let gateway = FakeGateway::start(move |line, _| match line {
                "POST /v1/nonce" => (200, json!({"nonce":"own-entry-nonce"}).to_string()),
                "POST /v1/log/mine" => (200, response.clone()),
                _ => not_found(),
            })
            .await;
            enrolment.gateway = gateway.url.clone();
            let enforced = enrolment.manifest.clone();
            let result = check_own_entries(
                &http_client().unwrap(),
                &home,
                &mut enrolment,
                &enforced,
                &mut cp,
            )
            .await
            .unwrap();
            assert_eq!(result.is_ok(), !corrupt, "{result:?}");
            assert_eq!(gateway.requests(), ["POST /v1/nonce", "POST /v1/log/mine"]);
            assert_eq!(enrolment.log_entries.is_some(), !corrupt);
        }
    }

    #[tokio::test]
    async fn join_retries_a_dropped_or_truncated_status_response() {
        for (first_status, first_body) in
            [(0, String::new()), (598, r#"{"state":"pending""#.into())]
        {
            let company = Company::new();
            let dir = tempfile::tempdir().unwrap();
            let home = enrolled_home(dir.path(), "", &company);
            let enrolment = home.enrolment().unwrap();
            let manifest = Manifest::parse(DEMO_MANIFEST.as_bytes()).unwrap();
            let gateway = FakeGateway::start(move |line, nth| match line {
                "POST /v1/nonce" => (200, json!({"nonce":format!("network-{nth}")}).to_string()),
                "POST /v1/device/status" if nth == 0 => (first_status, first_body.clone()),
                "POST /v1/device/status" => (200, r#"{"state":"revoked"}"#.into()),
                _ => not_found(),
            })
            .await;
            let mut enrolment = enrolment;
            put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);

            let waited = wait_for_approval(
                &http_client().unwrap(),
                &home,
                &enrolment,
                &manifest,
                Duration::from_millis(1),
                false,
            )
            .await
            .unwrap()
            .unwrap();

            assert_eq!(waited, ApprovalWait::Revoked);
            assert_eq!(
                gateway
                    .requests()
                    .iter()
                    .filter(|request| request.as_str() == "POST /v1/device/status")
                    .count(),
                2
            );
            assert!(
                !gateway
                    .requests()
                    .iter()
                    .any(|request| request == "POST /v1/log/mine")
            );
        }
    }

    #[tokio::test]
    async fn join_stops_on_a_complete_malformed_status_response() {
        let company = Company::new();
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home(dir.path(), "", &company);
        let mut enrolment = home.enrolment().unwrap();
        let manifest = Manifest::parse(DEMO_MANIFEST.as_bytes()).unwrap();
        let gateway = FakeGateway::start(|line, nth| match line {
            "POST /v1/nonce" => (200, json!({"nonce":format!("malformed-{nth}")}).to_string()),
            "POST /v1/device/status" => (200, "not json".into()),
            _ => not_found(),
        })
        .await;
        put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);

        let error = wait_for_approval(
            &http_client().unwrap(),
            &home,
            &enrolment,
            &manifest,
            Duration::from_millis(1),
            false,
        )
        .await
        .unwrap_err()
        .to_string();

        assert!(error.contains("expected ident"), "{error}");
        assert_eq!(
            gateway
                .requests()
                .iter()
                .filter(|request| request.as_str() == "POST /v1/device/status")
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn join_retries_a_transient_consistency_proof_fetch_failure() {
        let company = Company::new();
        let witness = Witness::new();
        let toml = witnessed_manifest(&witness);
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), "", &company, &toml);
        let (manifest, mut enrolment, entries, _, approved_checkpoint) =
            approval_fixture(&home, &company, &witness);
        let response = my_entries_response(&approved_checkpoint, &entries, 3);
        let gateway = FakeGateway::start(move |line, nth| match line {
            "POST /v1/nonce" => (200, json!({"nonce":format!("proof-{nth}")}).to_string()),
            "POST /v1/device/status" => (200, r#"{"state":"approved"}"#.into()),
            "POST /v1/log/mine" => (200, response.clone()),
            line if line.starts_with("GET /v1/log/proof/consistency?") && nth == 0 => {
                (503, "{}".into())
            }
            line => serve_log(&entries, line).unwrap_or_else(not_found),
        })
        .await;
        put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);

        let waited = wait_for_approval(
            &http_client().unwrap(),
            &home,
            &enrolment,
            &manifest,
            Duration::from_millis(1),
            false,
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(waited, ApprovalWait::Approved);
        assert_eq!(
            gateway
                .requests()
                .iter()
                .filter(|request| request.as_str() == "POST /v1/device/status")
                .count(),
            2
        );
        assert_eq!(
            gateway
                .requests()
                .iter()
                .filter(|request| request.starts_with("GET /v1/log/proof/consistency?"))
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn join_refuses_to_resume_an_enrolment_with_another_device_key() {
        let company = Company::new();
        let witness = Witness::new();
        let manifest = witnessed_manifest(&witness);
        let published = Company::published(&manifest, &company.key);
        let log = company.log.vkey();
        let mut checkpoint = Note::parse(&company.empty_checkpoint()).unwrap();
        witness.cosign(
            &mut checkpoint,
            u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap(),
        );
        let checkpoint = checkpoint.to_string();
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => (200, published.clone()),
            "GET /v1/log/key" => (200, format!("{log}\n")),
            "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
            _ => not_found(),
        })
        .await;
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), &gateway.url, &company, &manifest);
        DeviceKey::delete(dir.path()).unwrap();
        DeviceKey::load_or_create(dir.path(), true).unwrap();
        let invitation = Invitation::new(
            &gateway.url,
            &PublicKey::from(&company.key),
            &company.log,
            open_pact_core::InvitationCode::from_bytes([7; 32]),
        )
        .encode();

        let error = join(
            &home,
            &invitation,
            true,
            true,
            JoinOptions {
                insecure_dev: false,
                executable: &std::env::current_exe().unwrap(),
                no_wait: true,
                poll_interval: APPROVAL_POLL_INTERVAL,
            },
        )
        .await
        .unwrap_err()
        .to_string();

        assert!(error.contains("This home has an enrolment for a different device key."));
        assert!(error.contains("delete-device-key"));
        assert!(
            !gateway
                .requests()
                .iter()
                .any(|request| request == "POST /v1/enroll" || request == "POST /v1/device/status")
        );
    }

    #[tokio::test]
    async fn join_reenrols_after_the_saved_device_key_is_deleted() {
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
        let checkpoint_for_gateway = checkpoint.clone();
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => (200, published.clone()),
            "GET /v1/log/key" => (200, format!("{log}\n")),
            "GET /v1/log/checkpoint" => (200, checkpoint_for_gateway.clone()),
            "POST /v1/enroll" => (
                200,
                json!({"salt":"11".repeat(32),"state":"pending"}).to_string(),
            ),
            _ => not_found(),
        })
        .await;
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), &gateway.url, &company, &toml);
        home.write(LOG_CHECKPOINT, checkpoint.as_bytes()).unwrap();
        let original = home.enrolment().unwrap();
        let old_invitation = Invitation::new(
            &gateway.url,
            &PublicKey::from(&company.key),
            &company.log,
            open_pact_core::InvitationCode::from_bytes([7; 32]),
        )
        .encode();

        DeviceKey::delete(dir.path()).unwrap();
        DeviceKey::load_or_create(dir.path(), true).unwrap();
        let mismatch = join(
            &home,
            &old_invitation,
            true,
            true,
            JoinOptions {
                insecure_dev: false,
                executable: &std::env::current_exe().unwrap(),
                no_wait: true,
                poll_interval: APPROVAL_POLL_INTERVAL,
            },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(mismatch.contains("This home has an enrolment for a different device key."));
        assert!(gateway.posts().is_empty(), "mismatch must not enrol");

        DeviceKey::delete(dir.path()).unwrap();
        let new_invitation = Invitation::new(
            &gateway.url,
            &PublicKey::from(&company.key),
            &company.log,
            open_pact_core::InvitationCode::from_bytes([8; 32]),
        )
        .encode();
        let exit = join(
            &home,
            &new_invitation,
            true,
            true,
            JoinOptions {
                insecure_dev: false,
                executable: &std::env::current_exe().unwrap(),
                no_wait: true,
                poll_interval: APPROVAL_POLL_INTERVAL,
            },
        )
        .await
        .unwrap();

        assert_eq!(exit, ExitCode::SUCCESS);
        assert_eq!(gateway.posts(), vec!["POST /v1/enroll"]);
        let replacement = home.enrolment().unwrap();
        assert_ne!(replacement.device, original.device);
        assert!(dir.path().join("device-dev.pem").exists());
    }

    #[tokio::test]
    async fn check_reports_consistency_proof_url_and_json_error() {
        let company = Company::new();
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home(dir.path(), "", &company);
        let new = Checkpoint {
            origin: company.log.origin().into(),
            size: 2,
            root: LogHash([1; 32]),
        };
        let new_note = company.sign(&new).to_string();
        let old = Checkpoint {
            origin: company.log.origin().into(),
            size: 1,
            root: LogHash([2; 32]),
        };
        let gateway = FakeGateway::start(|line, _| {
            if line.starts_with("GET /v1/log/proof/consistency?") {
                (200, "not json".into())
            } else {
                not_found()
            }
        })
        .await;
        let error = verify_checkpoint(
            &http_client().unwrap(),
            &home,
            &gateway.url,
            &company.log,
            None,
            Some(&old),
            &new_note,
        )
        .await
        .unwrap()
        .unwrap_err()
        .alarm_text();

        assert!(error.contains(&format!(
            "GET {}/v1/log/proof/consistency?from=1&to=2",
            gateway.url
        )));
        assert!(
            error.contains("expected ident at line 1 column 2"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn join_waits_for_approval_and_verifies_its_log_entry() {
        let company = Company::new();
        let witness = Witness::new();
        let toml = witnessed_manifest(&witness);
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), "", &company, &toml);
        let (_manifest, mut enrolment, entries, before_approval, approved_checkpoint) =
            approval_fixture(&home, &company, &witness);
        let response = my_entries_response(&approved_checkpoint, &entries, 3);
        let entries_for_log = entries.clone();
        let published = Company::published(&toml, &company.key);
        let log_key = company.log.vkey();
        // The approved device's first two mine calls answer 503: the wait keeps polling.
        let gateway = FakeGateway::start_with(move |line, nth| match line {
            "POST /v1/log/mine" if nth < 2 => Reply::new(503, "{}").header("Retry-After", "1"),
            "POST /v1/log/mine" => Reply::new(200, response.clone()),
            "GET /v1/manifest" => Reply::new(200, published.clone()),
            "GET /v1/log/key" => Reply::new(200, format!("{log_key}\n")),
            "GET /v1/log/checkpoint" => Reply::new(
                200,
                if nth == 0 {
                    before_approval.clone()
                } else {
                    approved_checkpoint.clone()
                },
            ),
            "POST /v1/nonce" => {
                Reply::new(200, json!({"nonce":format!("approval-{nth}")}).to_string())
            }
            "POST /v1/device/status" => Reply::new(
                200,
                json!({"state": if nth == 0 { "pending" } else { "approved" }}).to_string(),
            ),
            _ => {
                let (status, body) = serve_log(&entries_for_log, line).unwrap_or_else(not_found);
                Reply::new(status, body)
            }
        })
        .await;
        put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);
        let invitation = Invitation::new(
            &gateway.url,
            &PublicKey::from(&company.key),
            &company.log,
            open_pact_core::InvitationCode::from_bytes([7; 32]),
        )
        .encode();

        let code = join(
            &home,
            &invitation,
            true,
            true,
            JoinOptions {
                insecure_dev: false,
                executable: &std::env::current_exe().unwrap(),
                no_wait: false,
                poll_interval: Duration::from_millis(1),
            },
        )
        .await
        .unwrap();

        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(approval_confirmation(), "This device is approved.");
        assert_eq!(
            approved_next_hint("open-pact-client", false),
            "Next: open-pact-client check\nThen, if the company allows automatic sending: open-pact-client schedule on"
        );
        let pending = approved_next_hint("open-pact-client", true);
        assert!(pending.contains("open-pact-client join"), "{pending}");
        assert!(!pending.contains("schedule on"), "{pending}");
        let requests = gateway.requests();
        assert!(!requests.iter().any(|request| request == "POST /v1/enroll"));
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.as_str() == "POST /v1/device/status")
                .count(),
            3,
            "the wait polls the status again after the second mine 503"
        );
        let second_status = requests
            .iter()
            .enumerate()
            .filter(|(_, request)| request.as_str() == "POST /v1/device/status")
            .nth(1)
            .unwrap()
            .0;
        let log_read = requests
            .iter()
            .position(|request| request == "POST /v1/log/mine")
            .unwrap();
        assert!(
            second_status < log_read,
            "approval status precedes private log read"
        );
        let mines = gateway.bodies("POST /v1/log/mine");
        assert_eq!(mines.len(), 3, "two 503 answers, then the proof");
        let nonces: std::collections::BTreeSet<String> = mines
            .iter()
            .map(|body| {
                serde_json::from_str::<serde_json::Value>(body).unwrap()["nonce"]
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect();
        assert_eq!(nonces.len(), 3, "every mine call signs a fresh nonce");
        assert!(
            !requests.iter().any(|request| request == "POST /v1/claim"),
            "a non-terminal join stops before finish and check"
        );
        let resumed = resume_join(
            &home,
            false,
            &std::env::current_exe().unwrap(),
            false,
            Duration::from_millis(1),
        )
        .await
        .unwrap();
        assert_eq!(resumed, ExitCode::SUCCESS);
        let resumed_requests = gateway.requests();
        assert!(
            !resumed_requests
                .iter()
                .any(|request| request == "POST /v1/enroll")
        );
        assert!(
            !resumed_requests
                .iter()
                .any(|request| request == "POST /v1/claim")
        );
    }

    #[tokio::test]
    async fn approved_resume_checks_status_when_wizard_is_disabled() {
        const CHILD: &str = "OPEN_PACT_APPROVED_RESUME_TEST_CHILD";

        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "tests::approved_resume_checks_status_when_wizard_is_disabled",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "{stdout}\n{stderr}");
            assert!(
                stdout.contains("This device is already approved."),
                "{stdout}\n{stderr}"
            );
            assert!(
                !stdout.contains("Read this code to IT"),
                "{stdout}\n{stderr}"
            );
            assert!(
                stdout.contains("Next: open-pact-client --home "),
                "{stdout}\n{stderr}"
            );
            assert!(stdout.contains("Local claim log:"), "{stdout}\n{stderr}");
            return;
        }

        let company = Company::new();
        let witness = Witness::new();
        let toml = witnessed_manifest(&witness);
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), "", &company, &toml);
        let (manifest, mut enrolment, entries, _, approved_checkpoint) =
            approval_fixture(&home, &company, &witness);
        let response = my_entries_response(&approved_checkpoint, &entries, 3);
        let entries_for_log = entries.clone();
        let log_key = company.log.vkey();
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/log/key" => (200, format!("{log_key}\n")),
            "GET /v1/log/checkpoint" => (200, approved_checkpoint.clone()),
            "POST /v1/nonce" => (200, json!({"nonce":"resume"}).to_string()),
            "POST /v1/device/status" => (200, json!({"state":"approved"}).to_string()),
            "POST /v1/log/mine" => (200, response.clone()),
            _ => serve_log(&entries_for_log, line).unwrap_or_else(not_found),
        })
        .await;
        put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);
        home.write(device_config::FILE, br#"{"setup_answered": true}"#)
            .unwrap();
        let accepted_claim = serde_json::to_vec(&json!({
            "status": "accepted",
            "warnings": [],
            "certificate_pem": "earlier certificate",
            "ca_pem": "earlier CA",
            "log_checkpoint": "fictional verified checkpoint"
        }))
        .unwrap();
        locallog::append_with_status(
            &home.file("claims.jsonl"),
            b"completed setup",
            &accepted_claim,
            Some(200),
        )
        .unwrap();
        assert_eq!(wizard_resume(&home).unwrap(), WizardResume::Complete);

        let code = wait_after_join(
            &http_client().unwrap(),
            &home,
            &enrolment,
            &manifest,
            JoinOptions {
                insecure_dev: true,
                executable: &std::env::current_exe().unwrap(),
                no_wait: false,
                poll_interval: APPROVAL_POLL_INTERVAL,
            },
            false,
        )
        .await
        .unwrap();

        assert_eq!(code, ExitCode::SUCCESS);
        let requests = gateway.requests();
        let status = requests
            .iter()
            .position(|request| request == "POST /v1/device/status")
            .unwrap();
        let proof = requests
            .iter()
            .position(|request| request == "POST /v1/log/mine")
            .unwrap();
        assert!(status < proof, "status is checked before its signed proof");
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.as_str() == "POST /v1/device/status")
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn join_waits_until_the_approval_entry_reaches_the_signed_checkpoint() {
        let company = Company::new();
        let witness = Witness::new();
        let toml = witnessed_manifest(&witness);
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), "", &company, &toml);
        let (manifest, mut enrolment, entries, before_approval, approved_checkpoint) =
            approval_fixture(&home, &company, &witness);
        let lagging_response = my_entries_response(&before_approval, &entries, 2);
        let approved_response = my_entries_response(&approved_checkpoint, &entries, 3);
        let entries_for_log = entries.clone();
        let gateway = FakeGateway::start(move |line, nth| match line {
            "POST /v1/nonce" => (200, json!({"nonce":format!("lag-{nth}")}).to_string()),
            "POST /v1/device/status" => (200, r#"{"state":"approved"}"#.into()),
            "POST /v1/log/mine" if nth == 0 => (200, lagging_response.clone()),
            "POST /v1/log/mine" => (200, approved_response.clone()),
            _ => serve_log(&entries_for_log, line).unwrap_or_else(not_found),
        })
        .await;
        put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);

        let waited = wait_for_approval(
            &http_client().unwrap(),
            &home,
            &enrolment,
            &manifest,
            Duration::from_millis(1),
            false,
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(waited, ApprovalWait::Approved);
        assert_eq!(
            gateway
                .requests()
                .iter()
                .filter(|request| request.as_str() == "POST /v1/log/mine")
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn join_stops_when_it_revokes_a_waiting_device() {
        let company = Company::new();
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home(dir.path(), "", &company);
        let manifest = Manifest::parse(DEMO_MANIFEST.as_bytes()).unwrap();
        let mut enrolment = home.enrolment().unwrap();
        let gateway = FakeGateway::start(|line, nth| match line {
            "POST /v1/nonce" => (200, json!({"nonce":format!("revoked-{nth}")}).to_string()),
            "POST /v1/device/status" => (
                200,
                json!({"state": if nth == 0 { "pending" } else { "revoked" }}).to_string(),
            ),
            _ => not_found(),
        })
        .await;
        put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);

        let waited = wait_for_approval(
            &http_client().unwrap(),
            &home,
            &enrolment,
            &manifest,
            Duration::from_millis(1),
            false,
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(waited, ApprovalWait::Revoked);
        assert_eq!(
            approval_exit(waited, "open-pact-client", false),
            ExitCode::FAILURE
        );
        assert!(
            !gateway
                .requests()
                .iter()
                .any(|request| request == "POST /v1/log/mine")
        );
    }

    #[tokio::test]
    async fn join_no_wait_does_not_poll_status() {
        let company = Company::new();
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home(dir.path(), "", &company);
        let mut enrolment = home.enrolment().unwrap();
        let manifest = Manifest::parse(DEMO_MANIFEST.as_bytes()).unwrap();
        let gateway = FakeGateway::start(|_, _| not_found()).await;
        put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);

        let code = wait_after_join(
            &http_client().unwrap(),
            &home,
            &enrolment,
            &manifest,
            JoinOptions {
                insecure_dev: true,
                executable: &std::env::current_exe().unwrap(),
                no_wait: true,
                poll_interval: APPROVAL_POLL_INTERVAL,
            },
            false,
        )
        .await
        .unwrap();

        assert_eq!(code, ExitCode::SUCCESS);
        assert!(gateway.posts().is_empty());
    }

    #[tokio::test]
    async fn old_gateway_returns_a_clear_version_error_without_fetching_the_full_log() {
        let company = Company::new();
        let toml = witnessed_manifest(&Witness::new());
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), "", &company, &toml);
        let mut enrolment = home.enrolment().unwrap();
        let mut cp = Checkpoint {
            origin: company.log.origin().into(),
            size: 1,
            root: LogHash([0; 32]),
        };
        let gateway = FakeGateway::start(|line, _| match line {
            "POST /v1/nonce" => (200, json!({"nonce":"old-gateway-nonce"}).to_string()),
            "POST /v1/log/mine" => not_found(),
            _ => not_found(),
        })
        .await;
        enrolment.gateway = gateway.url.clone();

        let enforced = enrolment.manifest.clone();
        let error = check_own_entries(
            &http_client().unwrap(),
            &home,
            &mut enrolment,
            &enforced,
            &mut cp,
        )
        .await
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "The gateway does not support this client version. Ask IT to update the gateway to 0.4.0 or later."
        );
        assert_eq!(gateway.requests(), ["POST /v1/nonce", "POST /v1/log/mine"]);
    }

    #[tokio::test]
    async fn http_client_gives_up_on_a_gateway_that_never_answers() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/v1/manifest", listener.local_addr().unwrap());
        let _silent = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        let http = http_client_with(Duration::from_secs(5), Duration::from_millis(300)).unwrap();
        let started = std::time::Instant::now();
        let error = http.get(&url).send().await.unwrap_err();
        assert!(error.is_timeout(), "{error}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn check_after_a_log_alarm_sends_nothing_and_writes_no_file() {
        let company = Company::new();
        let attacker = dev_key::generate();
        let log = company.log.vkey();
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => (200, Company::published(DEMO_MANIFEST, &attacker)),
            "GET /v1/log/key" => (200, format!("{log}\n")),
            "POST /v1/nonce" => (200, r#"{"nonce":"n"}"#.into()),
            "POST /v1/claim" => (
                200,
                r#"{"status":"accepted","warnings":[],"certificate_pem":null,"ca_pem":"attacker CA"}"#
                    .into(),
            ),
            _ => not_found(),
        })
        .await;
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home(dir.path(), &gateway.url, &company);
        let before = snapshot(dir.path());

        let code = check(&home, false, &std::env::current_exe().unwrap()).await;

        assert_eq!(gateway.posts(), Vec::<String>::new(), "no nonce, no claim");
        let after = snapshot(dir.path());
        assert_eq!(after, before, "no CA, certificate, key or log written");
        assert_eq!(code.unwrap(), ExitCode::from(2));
    }

    /// The demo manifest with only the cheap `os_supported` check and `witness` as its one witness.
    fn witnessed_manifest(witness: &Witness) -> String {
        let manifest = DEMO_MANIFEST.replace("\r\n", "\n");
        let first = manifest.find("[[control]]").unwrap();
        let kept = manifest.find("[[control]]\nid = \"os_supported\"").unwrap();
        let log = manifest.find("[log]").unwrap();
        let end = manifest[kept + 1..log]
            .find("[[control]]")
            .map_or(log, |next| kept + 1 + next);
        let toml = format!(
            "{}{}{}",
            &manifest[..first],
            &manifest[kept..end],
            &manifest[log..]
        );
        let demo = toml
            .lines()
            .find(|l| l.starts_with("witnesses = "))
            .unwrap();
        toml.replace(
            demo,
            &format!(
                r#"witnesses = [{{ name = "witness.example.org/test", key = "{}" }}]"#,
                witness.key.vkey()
            ),
        )
    }

    /// Runs `check` against a gateway with an honest, witnessed log of the device's manifest and
    /// enrolment that grows by one entry while the claim is processed. `response` gives the
    /// `log_checkpoint` of the accepted claim response from the log's entries.
    /// Returns the exit code, the files before the check, the files after it and the certificate
    /// the response carried.
    async fn check_with_response_checkpoint(
        response: impl FnOnce(&Company, &Witness, &[Entry], u64) -> Option<String>,
        pair: impl FnOnce(&KeyPair) -> VpnPair,
        device_config: Option<&str>,
    ) -> (
        Result<ExitCode>,
        BTreeMap<String, Vec<u8>>,
        BTreeMap<String, Vec<u8>>,
        VpnPair,
    ) {
        let (code, before, after, pair, _) =
            check_under(|signed| signed.to_string(), response, pair, device_config).await;
        (code, before, after, pair)
    }

    /// `check_with_response_checkpoint` for a gateway that enforces `enforced(signed manifest)`.
    /// Also returns the body of the claim request.
    async fn check_under(
        enforced: impl FnOnce(&str) -> String,
        response: impl FnOnce(&Company, &Witness, &[Entry], u64) -> Option<String>,
        pair: impl FnOnce(&KeyPair) -> VpnPair,
        device_config: Option<&str>,
    ) -> (
        Result<ExitCode>,
        BTreeMap<String, Vec<u8>>,
        BTreeMap<String, Vec<u8>>,
        VpnPair,
        String,
    ) {
        let (code, before, after, pair, claim, _) =
            check_under_previewed(false, enforced, response, pair, device_config).await;
        (code, before, after, pair, claim)
    }

    /// A device enrolled at a gateway with an honest, witnessed log. The claim sits in the gateway's
    /// reply to `POST /v1/claim` unless `reply` gives another body.
    struct ClaimFixture {
        dir: tempfile::TempDir,
        home: Home,
        gateway: FakeGateway,
        pair: VpnPair,
    }

    async fn claim_fixture_replying(
        reply: Option<&str>,
        enforced: impl FnOnce(&str) -> String,
        response: impl FnOnce(&Company, &Witness, &[Entry], u64) -> Option<String>,
        pair: impl FnOnce(&KeyPair) -> VpnPair,
        device_config: Option<&str>,
        schedule: Option<&str>,
    ) -> ClaimFixture {
        claim_fixture_slow(
            reply,
            enforced,
            response,
            pair,
            device_config,
            schedule,
            (Duration::ZERO, json!([])),
        )
        .await
    }

    /// `claim_fixture_replying`, whose gateway answers a consistency proof only after
    /// `proof_delay`. The gateway also accepts a device's `accept`.
    async fn claim_fixture_slow(
        reply: Option<&str>,
        enforced: impl FnOnce(&str) -> String,
        response: impl FnOnce(&Company, &Witness, &[Entry], u64) -> Option<String>,
        pair: impl FnOnce(&KeyPair) -> VpnPair,
        device_config: Option<&str>,
        schedule: Option<&str>,
        (proof_delay, warnings): (Duration, Value),
    ) -> ClaimFixture {
        let (company, witness) = (Company::new(), Witness::new());
        let toml = witnessed_manifest(&witness);
        let toml = match schedule {
            Some(table) => with_schedule(&toml, table),
            None => toml,
        };
        let manifest = Manifest::parse(toml.as_bytes()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let device = DeviceKey::load_or_create(dir.path(), true).unwrap();
        let mine = commitment(&Enrolment {
            gateway: String::new(),
            manifest: manifest.hash().clone(),
            device: Pseudonym::of(&device.public_key()),
            salt: "00".repeat(32),
            log_entries: None,
            last_status: None,
        })
        .unwrap();
        let entries = vec![
            Entry {
                index: 0,
                kind: EntryKind::ManifestPublished,
                data: json!({ "manifest": manifest.hash().as_str() }),
            },
            Entry {
                index: 1,
                kind: EntryKind::DeviceEnrolled,
                data: json!({ "commitment": mine }),
            },
            Entry {
                index: 2,
                kind: EntryKind::DeviceApproved,
                data: json!({ "device": "another" }),
            },
        ];
        let now = u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap();
        let mut before_claim = company.sign(&checkpoint_of(company.log.origin(), &entries, 2));
        witness.cosign(&mut before_claim, now);
        let before_claim = before_claim.to_string();
        let vpn_key = KeyPair::generate().unwrap();
        std::fs::write(dir.path().join("vpn-key.pem"), vpn_key.serialize_pem()).unwrap();
        let pair = pair(&vpn_key);
        let mut claim = json!({
            "status": "accepted",
            "warnings": warnings,
            "certificate_pem": pair.cert,
            "ca_pem": pair.ca,
        });
        if let Some(text) = response(&company, &witness, &entries, now) {
            claim["log_checkpoint"] = text.into();
        }
        let (published, log) = (
            Company::published(&enforced(&toml), &company.key),
            company.log.vkey(),
        );
        let (claim, stored) = (
            reply.map_or_else(|| claim.to_string(), str::to_owned),
            before_claim.clone(),
        );
        let leaves: Vec<_> = entries[..2].iter().map(Entry::leaf_hash).collect();
        let mine_response = serde_json::to_string(&MyEntries {
            checkpoint: before_claim.clone(),
            manifest: open_pact_core::EntryWithProof {
                entry: entries[0].clone(),
                proof: open_pact_core::inclusion_proof(&leaves, 0).unwrap(),
            },
            device: vec![open_pact_core::EntryWithProof {
                entry: entries[1].clone(),
                proof: open_pact_core::inclusion_proof(&leaves, 1).unwrap(),
            }],
        })
        .unwrap();
        let gateway = FakeGateway::start_with(move |line, _| {
            let (status, body) = match line {
                "GET /v1/manifest" => (200, published.clone()),
                "GET /v1/log/key" => (200, format!("{log}\n")),
                "GET /v1/log/checkpoint" => (200, stored.clone()),
                "POST /v1/nonce" => (200, r#"{"nonce":"n"}"#.into()),
                // The real gateway answers a denial with 403.
                "POST /v1/claim" => (
                    if claim.contains(r#""status":"denied""#) {
                        403
                    } else {
                        200
                    },
                    claim.clone(),
                ),
                "POST /v1/log/mine" => (200, mine_response.clone()),
                "POST /v1/device/accept" => {
                    (200, r#"{"status":"accepted","state":"approved"}"#.into())
                }
                _ => serve_log(&entries, line).unwrap_or_else(not_found),
            };
            let reply = Reply::new(status, body);
            if line.starts_with("GET /v1/log/proof/consistency") {
                reply.delayed(proof_delay)
            } else {
                reply
            }
        })
        .await;
        let home = enrolled_home_with(dir.path(), &gateway.url, &company, &toml);
        home.write(LOG_CHECKPOINT, before_claim.as_bytes()).unwrap();
        if let Some(config) = device_config {
            home.write(crate::device_config::FILE, config.as_bytes())
                .unwrap();
        }
        ClaimFixture {
            dir,
            home,
            gateway,
            pair,
        }
    }

    /// `check_under`, which also runs `check --dry-run` first when `preview` is set. The dry run
    /// sends GET requests only and leaves the home as it was. Returns its request as the last value.
    async fn check_under_previewed(
        preview: bool,
        enforced: impl FnOnce(&str) -> String,
        response: impl FnOnce(&Company, &Witness, &[Entry], u64) -> Option<String>,
        pair: impl FnOnce(&KeyPair) -> VpnPair,
        device_config: Option<&str>,
    ) -> (
        Result<ExitCode>,
        BTreeMap<String, Vec<u8>>,
        BTreeMap<String, Vec<u8>>,
        VpnPair,
        String,
        Option<Value>,
    ) {
        let ClaimFixture {
            dir,
            home,
            gateway,
            pair,
        } = claim_fixture_replying(None, enforced, response, pair, device_config, None).await;
        let mut expected_posts: Vec<&str> = Vec::new();
        let previewed = if preview {
            let before_preview = snapshot(dir.path());
            let claim::Preview::Request { request, .. } =
                check_preview(&home, false).await.unwrap()
            else {
                panic!("the dry run stopped where check would send");
            };
            assert_eq!(
                gateway.posts(),
                expected_posts,
                "the dry run sends no signed request"
            );
            assert!(
                gateway
                    .requests()
                    .iter()
                    .all(|request| request.starts_with("GET ")),
                "the dry run sends GET requests only: {:?}",
                gateway.requests()
            );
            assert_eq!(snapshot(dir.path()), before_preview, "no file written");
            Some(request)
        } else {
            None
        };
        let before = snapshot(dir.path());

        let code = check(&home, false, &std::env::current_exe().unwrap()).await;
        #[cfg(windows)]
        if code.as_ref().is_err() || code.as_ref().is_ok_and(|code| *code != ExitCode::SUCCESS) {
            assert!(
                !home.file(VPN_DIR).exists(),
                "rejected response wrote VPN state"
            );
        }

        let posts = gateway.posts();
        expected_posts.extend([
            "POST /v1/nonce",
            "POST /v1/log/mine",
            "POST /v1/nonce",
            "POST /v1/claim",
        ]);
        assert_eq!(posts, expected_posts, "the claim was sent");
        let claim = gateway.bodies("POST /v1/claim").remove(0);
        (code, before, snapshot(dir.path()), pair, claim, previewed)
    }

    /// What the claim of `request`, the body `check` posted, says apart from the fields the
    /// sender fills in at sending time.
    fn sent_claim(request: &Value) -> Value {
        let jws = verify_claim(request["jws"].as_str().unwrap()).unwrap();
        let mut claim = serde_json::to_value(jws.claim()).unwrap();
        for field in ["nonce", "time", "csr_sha256"] {
            claim.as_object_mut().unwrap().remove(field);
        }
        claim
    }

    fn previewed_claim(preview: &Value) -> Value {
        let mut claim = preview["claim"].clone();
        for field in ["nonce", "time", "csr_sha256"] {
            assert!(
                claim[field]
                    .as_str()
                    .is_some_and(|text| text.starts_with('<')),
                "{field} is a placeholder"
            );
            claim.as_object_mut().unwrap().remove(field);
        }
        claim
    }

    #[tokio::test]
    async fn check_dry_run_shows_the_claim_check_sends_and_changes_nothing() {
        for (manifest_changed, enforced) in [
            (
                false,
                (|signed: &str| signed.to_string()) as fn(&str) -> String,
            ),
            (true, with_password_rule),
        ] {
            let (code, _, _, _, sent, preview) =
                check_under_previewed(true, enforced, grown_checkpoint, valid_pair, None).await;
            assert_eq!(code.unwrap(), ExitCode::SUCCESS);
            let (sent, preview) = (
                serde_json::from_str::<Value>(&sent).unwrap(),
                preview.unwrap(),
            );
            let claim = sent_claim(&sent);
            assert!(!claim["results"].as_object().unwrap().is_empty());
            assert!(
                claim["log_checkpoint"].is_object(),
                "the comparison covers the log checkpoint"
            );
            assert_eq!(previewed_claim(&preview), claim);
            assert_eq!(preview.get("manifest_toml"), sent.get("manifest_toml"));
            assert_eq!(preview.get("manifest_toml").is_some(), manifest_changed);
            assert!(preview.get("jws").is_none());
        }
    }

    const EARLIER_PAIR: [&[u8]; 2] = [b"earlier CA", b"earlier certificate"];

    fn earlier_pair(fixture: &ClaimFixture) -> [Vec<u8>; 2] {
        ["ca.pem", "vpn-cert.pem"].map(|name| std::fs::read(fixture.home.file(name)).unwrap())
    }

    /// `toml` with its `[schedule]` table replaced by `table`.
    fn with_schedule(toml: &str, table: &str) -> String {
        format!("{}\n{table}\n", &toml[..toml.find("\n[schedule]").unwrap()])
    }

    fn every_55_minutes() -> open_pact_core::Interval {
        open_pact_core::Interval::try_from("55m".to_owned()).unwrap()
    }

    fn always_every_55_minutes() -> open_pact_core::Schedule {
        open_pact_core::Schedule::legacy_always(every_55_minutes())
    }

    fn vpn_schedule(probe: &str) -> open_pact_core::Schedule {
        open_pact_core::Schedule::legacy_vpn(
            open_pact_core::Probe {
                address: open_pact_core::ProbeAddress::try_from(probe.to_owned()).unwrap(),
                name: None,
            },
            every_55_minutes(),
        )
    }

    /// An address that accepts connections while the listener lives.
    fn open_probe() -> (std::net::TcpListener, String) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        (listener, address)
    }

    /// An address that refuses connections while the socket lives.
    fn refused_probe() -> (tokio::net::TcpSocket, String) {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = socket.local_addr().unwrap().to_string();
        (socket, address)
    }

    /// The owner's saved agreement to automatic sending.
    const AGREED: &str = r#"{"auto_send": true}"#;

    fn vpn_table(probe: &str) -> String {
        format!("[schedule]\nmode = \"vpn\"\nvpn_probe = \"{probe}\"\ninterval = \"55m\"")
    }

    async fn tick_once(fixture: &ClaimFixture, probe: &str) -> Result<()> {
        tick_under(fixture, &vpn_schedule(probe)).await
    }

    async fn tick_under(fixture: &ClaimFixture, schedule: &open_pact_core::Schedule) -> Result<()> {
        let mut config = DeviceConfig::load(&fixture.home)?;
        config.auto_send = true;
        config.save(&fixture.home)?;
        let authorization = schedule::ScheduleAuthorization {
            manifest_hash: fixture.home.enrolment()?.manifest,
            schedule: schedule.clone(),
            owner_consented: config.auto_send,
            self_removal: false,
        };
        schedule::tick(
            &fixture.home,
            &Home(fixture.dir.path().to_path_buf()),
            &authorization,
            &std::env::current_exe().unwrap(),
            checks::EventMarkerReads::default,
        )
        .await
    }

    fn schedule_state(fixture: &ClaimFixture) -> Value {
        fixture
            .home
            .read_json("report-state.json")
            .unwrap()
            .expect("the tick saved its state")
    }

    fn claim_posts(fixture: &ClaimFixture) -> usize {
        fixture
            .gateway
            .posts()
            .iter()
            .filter(|line| *line == "POST /v1/claim")
            .count()
    }

    fn job_log_text(fixture: &ClaimFixture) -> String {
        std::fs::read_to_string(fixture.home.file("schedule.log")).unwrap_or_default()
    }

    async fn scheduled_fixture(
        reply: Option<&str>,
        enforced: impl FnOnce(&str) -> String,
        response: impl FnOnce(&Company, &Witness, &[Entry], u64) -> Option<String>,
    ) -> ClaimFixture {
        claim_fixture_replying(reply, enforced, response, valid_pair, None, None).await
    }

    fn unchanged(signed: &str) -> String {
        signed.to_string()
    }

    #[tokio::test]
    async fn a_scheduled_claim_that_is_accepted_spends_the_approval_of_the_first_send() {
        // Step 5 is done: the first send is what is left, and the job sends it.
        let sent = first_send_pending(Some(ManifestHash::of(b"x\n"))).await;
        let (_probe, address) = open_probe();
        tick_once(&sent, &address).await.unwrap();
        assert_eq!(claim_posts(&sent), 1);
        assert!(
            DeviceConfig::load(&sent.home)
                .unwrap()
                .join_approval
                .is_none(),
            "the approval is spent when the job's claim is accepted"
        );
        // Step 5 has not run: its approval stays for step 5.
        let waiting = first_send_pending(Some(ManifestHash::of(b"x\n"))).await;
        let mut config = DeviceConfig::load(&waiting.home).unwrap();
        config.setup_answered = false;
        config.save(&waiting.home).unwrap();
        tick_once(&waiting, &address).await.unwrap();
        assert_eq!(claim_posts(&waiting), 1);
        assert!(
            DeviceConfig::load(&waiting.home)
                .unwrap()
                .join_approval
                .is_some()
        );
    }

    #[tokio::test]
    async fn a_scheduled_tick_on_the_vpn_sends_one_claim_and_installs_the_pair() {
        let fixture = scheduled_fixture(None, unchanged, grown_checkpoint).await;
        let (_probe, address) = open_probe();
        tick_once(&fixture, &address).await.unwrap();
        assert_eq!(claim_posts(&fixture), 1);
        let records = locallog::read(&fixture.home.file("claims.jsonl")).unwrap();
        assert_eq!(records.len(), 1);
        let gateway = fixture.home.enrolment().unwrap().gateway;
        assert!(records[0].destination.is_some());
        assert_eq!(
            records[0].destination,
            sent_data::origin_of(&gateway),
            "the log records the gateway the claim went to"
        );
        assert_eq!(
            records[0].device.as_deref(),
            Some(fixture.home.enrolment().unwrap().device.as_str()),
            "the log records the pseudonym that signed the claim"
        );
        let [ca, cert] = earlier_pair(&fixture);
        assert_eq!(ca, fixture.pair.ca.as_bytes());
        assert_eq!(cert, fixture.pair.cert.as_deref().unwrap().as_bytes());
        let state = schedule_state(&fixture);
        assert!(state["last_success"].is_number());
        assert_eq!(state["reconnect_pending"], false);
        assert_eq!(job_log_text(&fixture), "", "nothing needs the owner");

        tick_once(&fixture, &address).await.unwrap();
        assert_eq!(claim_posts(&fixture), 1, "no trigger is due again so soon");
    }

    #[tokio::test]
    async fn a_scheduled_tick_off_the_vpn_contacts_no_gateway() {
        let fixture = scheduled_fixture(None, unchanged, grown_checkpoint).await;
        let (_socket, address) = refused_probe();
        tick_once(&fixture, &address).await.unwrap();
        assert_eq!(fixture.gateway.requests(), Vec::<String>::new());
        assert!(!fixture.home.file("claims.jsonl").exists());
        assert!(schedule_state(&fixture)["last_success"].is_null());
    }

    /// A probe address that accepts `answers` connections and then refuses.
    fn probe_answering(answers: usize) -> (std::thread::JoinHandle<()>, String) {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = probe.local_addr().unwrap().to_string();
        let closed = std::thread::spawn(move || {
            for _ in 0..answers {
                drop(probe.accept().unwrap().0);
            }
            drop(probe);
        });
        (closed, address)
    }

    #[tokio::test]
    async fn a_scheduled_tick_whose_probe_fails_at_send_start_contacts_no_gateway() {
        let fixture = scheduled_fixture(None, unchanged, grown_checkpoint).await;
        let (closed, address) = probe_answering(1);
        tick_once(&fixture, &address).await.unwrap();
        closed.join().unwrap();
        assert_eq!(
            fixture.gateway.requests(),
            Vec::<String>::new(),
            "no manifest, checkpoint, nonce or log request leaves the device off the VPN"
        );
        assert!(!fixture.home.file("claims.jsonl").exists());
        assert_eq!(earlier_pair(&fixture), EARLIER_PAIR);
        let state = schedule_state(&fixture);
        assert_eq!(state["vpn_up"], false);
        assert_eq!(state["reconnect_pending"], true, "the reconnect stays due");
    }

    #[tokio::test]
    async fn a_scheduled_tick_sends_no_claim_when_the_vpn_drops_before_the_post() {
        let fixture = scheduled_fixture(None, unchanged, grown_checkpoint).await;
        let (closed, address) = probe_answering(2);
        tick_once(&fixture, &address).await.unwrap();
        closed.join().unwrap();
        assert_eq!(claim_posts(&fixture), 0);
        assert_eq!(
            fixture.gateway.posts(),
            ["POST /v1/nonce", "POST /v1/log/mine"],
            "only the log question went out before the last probe"
        );
        assert!(!fixture.home.file("claims.jsonl").exists());
        assert_eq!(earlier_pair(&fixture), EARLIER_PAIR);
        let state = schedule_state(&fixture);
        assert_eq!(state["vpn_up"], false);
        assert_eq!(state["reconnect_pending"], true, "the reconnect stays due");
    }

    #[tokio::test]
    async fn a_reconnect_inside_the_interval_sends_no_second_claim() {
        let fixture = scheduled_fixture(None, unchanged, grown_checkpoint).await;
        let (_open, open) = open_probe();
        let (_socket, refused) = refused_probe();
        tick_once(&fixture, &open).await.unwrap();
        assert_eq!(claim_posts(&fixture), 1);
        for _ in 0..3 {
            tick_once(&fixture, &refused).await.unwrap();
            tick_once(&fixture, &open).await.unwrap();
        }
        assert_eq!(
            claim_posts(&fixture),
            1,
            "the probe came back three times and no claim went out"
        );
        assert_eq!(schedule_state(&fixture)["reconnect_pending"], true);
    }

    #[tokio::test]
    async fn a_waiting_device_is_not_asked_again_before_the_interval() {
        let company = Company::new();
        let witness = Witness::new();
        let toml = witnessed_manifest(&witness);
        let published = Company::published(&toml, &company.key);
        let log = company.log.vkey();
        let checkpoint = cosigned_empty_checkpoint(&company, &witness);
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => (200, published.clone()),
            "GET /v1/log/key" => (200, log.clone()),
            "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
            "POST /v1/nonce" => (200, json!({"nonce":"n"}).to_string()),
            "POST /v1/log/mine" => (403, json!({"status":"denied"}).to_string()),
            "POST /v1/device/status" => (200, json!({"state":"revoked"}).to_string()),
            _ => not_found(),
        })
        .await;
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), &gateway.url, &company, &toml);
        home.write(device_config::FILE, AGREED.as_bytes()).unwrap();
        let (_open, address) = open_probe();
        let schedule = vpn_schedule(&address);
        let authorization = schedule::ScheduleAuthorization {
            manifest_hash: home.enrolment().unwrap().manifest,
            schedule,
            owner_consented: true,
            self_removal: false,
        };
        let executable = std::env::current_exe().unwrap();
        let tick = || {
            schedule::tick(
                &home,
                &home,
                &authorization,
                &executable,
                checks::EventMarkerReads::default,
            )
        };
        tick().await.unwrap();
        let first = gateway.requests().len();
        assert!(first > 0);
        for _ in 0..3 {
            tick().await.unwrap();
        }
        assert_eq!(
            gateway.requests().len(),
            first,
            "no second attempt inside the interval"
        );
        let log = std::fs::read_to_string(home.file("schedule.log")).unwrap();
        assert_eq!(log.matches("IT revoked this device").count(), 1, "{log}");
    }

    #[tokio::test]
    async fn a_scheduled_run_skips_its_tick_while_another_command_holds_the_claim_lock() {
        let (_probe, address) = open_probe();
        let fixture = claim_fixture_replying(
            None,
            unchanged,
            grown_checkpoint,
            valid_pair,
            Some(AGREED),
            Some(&vpn_table(&address)),
        )
        .await;
        let executable = std::env::current_exe().unwrap();
        let run = || {
            schedule::run(
                &fixture.home,
                schedule::Command::Run {
                    system: false,
                    user_home: None,
                },
                &executable,
            )
        };
        let held = claim::try_lock(&fixture.home).unwrap().unwrap();
        run().await.unwrap();
        assert_eq!(fixture.gateway.requests(), Vec::<String>::new());
        assert!(!fixture.home.file("report-state.json").exists());
        drop(held);
        run().await.unwrap();
        assert_eq!(claim_posts(&fixture), 1);
    }

    /// A manual `check` shares nothing with the job: it writes no job state and no record of its
    /// claim. The job compares only with the last claim the gateway answered to the job itself, so
    /// it may send one claim more after a manual check.
    #[tokio::test]
    async fn a_manual_check_leaves_the_job_state_untouched() {
        let fixture = scheduled_fixture(None, unchanged, grown_checkpoint).await;
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        // The job's claim showed a failing control, and the job's last check saw it too.
        let state = serde_json::to_vec(&json!({
            "vpn_up": true,
            "format": 1,
            "last_success": now - 100,
            "last_compliance": { "os_supported": false },
            "last_observed_compliance": { "os_supported": false },
        }))
        .unwrap();
        fixture.home.write("report-state.json", &state).unwrap();

        // The owner fixes it and sends the pass by hand.
        let executable = std::env::current_exe().unwrap();
        let outcome = check_run(&fixture.home, false, &executable, false)
            .await
            .unwrap();
        assert!(outcome.delivered());
        assert_eq!(claim_posts(&fixture), 1);
        assert_eq!(
            std::fs::read(fixture.home.file("report-state.json")).unwrap(),
            state
        );
        assert!(!fixture.home.file("last-claim.json").exists());
    }

    #[tokio::test]
    async fn a_manual_check_creates_no_job_state() {
        let fixture = scheduled_fixture(None, unchanged, grown_checkpoint).await;
        let executable = std::env::current_exe().unwrap();
        let outcome = check_run(&fixture.home, false, &executable, false)
            .await
            .unwrap();
        assert!(outcome.delivered());
        assert!(!fixture.home.file("last-claim.json").exists());
        assert!(!fixture.home.file("report-state.json").exists());
    }

    /// A control for the fixture's manifest. TOML lets a control table follow `[log]`, so the
    /// fixture takes it where it puts a schedule.
    #[cfg(target_os = "macos")]
    const WEB_PROTECTION_CONTROL: &str = "[[control]]\nid = \"web_protection\"\nsource = \"company_policy\"\ncheck = \"builtin:web_protection@1\"\noutput = [\"on\", \"off\", \"unknown\"]\nrequired = {}\ngrace = \"1d\"";

    #[cfg(target_os = "macos")]
    async fn web_protection_fixture(reply: Option<&str>) -> ClaimFixture {
        claim_fixture_replying(
            reply,
            unchanged,
            grown_checkpoint,
            valid_pair,
            None,
            Some(WEB_PROTECTION_CONTROL),
        )
        .await
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn an_accepted_foreground_check_keeps_its_value_for_the_job() {
        let fixture = web_protection_fixture(None).await;
        let executable = std::env::current_exe().unwrap();
        let outcome = check_run(&fixture.home, false, &executable, false)
            .await
            .unwrap();
        assert!(outcome.delivered());
        assert!(fixture.home.file(foreground_value::FILE).exists());
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn a_denied_foreground_check_keeps_no_value_for_the_job() {
        let reply = r#"{"status":"denied","reasons":["a fictional reason"]}"#;
        let fixture = web_protection_fixture(Some(reply)).await;
        let executable = std::env::current_exe().unwrap();
        check_run(&fixture.home, false, &executable, false)
            .await
            .unwrap();
        assert_eq!(claim_posts(&fixture), 1);
        assert!(!fixture.home.file(foreground_value::FILE).exists());
    }

    /// The nonce came, and the check failed before the claim went out: the gateway heard of no
    /// claim, so the job keeps the value it had.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn a_foreground_check_that_fails_before_the_send_keeps_no_value_for_the_job() {
        let fixture = web_protection_fixture(None).await;
        foreground_value::store(&fixture.home, "on", 1_000).unwrap();
        let before = std::fs::read(fixture.home.file(foreground_value::FILE)).unwrap();
        std::fs::write(fixture.home.file("vpn-key.pem"), "not a key").unwrap();
        let executable = std::env::current_exe().unwrap();
        check_run(&fixture.home, false, &executable, false)
            .await
            .err()
            .expect("an unusable VPN key stops the check");
        assert_eq!(claim_posts(&fixture), 0);
        assert!(
            fixture
                .gateway
                .posts()
                .contains(&"POST /v1/nonce".to_owned()),
            "the failure comes after the nonce"
        );
        assert_eq!(
            std::fs::read(fixture.home.file(foreground_value::FILE)).unwrap(),
            before
        );
    }

    /// The value ages from the checks, not from the send that waited for the gateway.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn the_kept_value_carries_the_time_of_the_checks() {
        let fixture = web_protection_fixture(None).await;
        let prepared = claim::prepare(&fixture.home, false, false, device_config::Surface::Check)
            .await
            .unwrap();
        std::thread::sleep(Duration::from_millis(2100));
        let before_send = time::OffsetDateTime::now_utc().unix_timestamp();
        prepared
            .send(&fixture.home, || std::future::ready(true), |_, _| {})
            .await
            .unwrap();
        let kept: Value = fixture
            .home
            .read_json(foreground_value::FILE)
            .unwrap()
            .expect("the accepted send kept its value");
        let measured_at = kept["measured_at"].as_i64().unwrap();
        assert!(
            measured_at <= before_send - 2,
            "{measured_at} is not from before the wait ({before_send})"
        );
    }

    #[tokio::test]
    async fn a_manual_check_leaves_a_state_that_does_not_read_as_it_is() {
        let fixture = scheduled_fixture(None, unchanged, grown_checkpoint).await;
        fixture
            .home
            .write("report-state.json", b"{ not json")
            .unwrap();
        let executable = std::env::current_exe().unwrap();
        let outcome = check_run(&fixture.home, false, &executable, false)
            .await
            .unwrap();
        assert!(outcome.delivered());
        assert_eq!(
            std::fs::read(fixture.home.file("report-state.json")).unwrap(),
            b"{ not json"
        );
    }

    /// A tick keeps the state lock while it collects the results. The manual check needs only
    /// the claim lock, so it ends at once.
    #[tokio::test]
    async fn a_manual_check_does_not_wait_for_the_state_lock_of_a_tick() {
        let fixture = scheduled_fixture(None, unchanged, grown_checkpoint).await;
        fixture
            .home
            .write(
                "report-state.json",
                br#"{"vpn_up":true,"last_success":1000}"#,
            )
            .unwrap();
        let held = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(fixture.home.file("report-schedule.lock"))
            .unwrap();
        held.try_lock().unwrap();
        let started = std::time::Instant::now();
        let executable = std::env::current_exe().unwrap();
        let outcome = check_run(&fixture.home, false, &executable, false)
            .await
            .unwrap();
        assert!(outcome.delivered());
        assert!(started.elapsed() < std::time::Duration::from_secs(20));
    }

    /// The gateway refused the nonce before it looked at a result: that is no verdict. A manual
    /// check fails, and the job keeps what it owes and asks again.
    #[tokio::test]
    async fn a_nonce_refusal_is_no_verdict_for_the_check_or_the_job() {
        let reply = r#"{"status":"denied","reasons":["expired nonce"]}"#;
        let fixture = scheduled_fixture(Some(reply), unchanged, grown_checkpoint).await;
        let executable = std::env::current_exe().unwrap();
        let error = check_run(&fixture.home, false, &executable, false)
            .await
            .err()
            .expect("a refused nonce is an error");
        assert!(
            format!("{error:#}").contains("refused the nonce"),
            "{error:#}"
        );

        let (_probe, address) = open_probe();
        for round in 1..=2 {
            let error = tick_once(&fixture, &address).await.unwrap_err();
            assert!(
                format!("{error:#}").contains("refused the nonce"),
                "{error:#}"
            );
            let state = schedule_state(&fixture);
            assert_eq!(state["last_success"], Value::Null, "round {round}");
            assert_eq!(state["last_attempt"], Value::Null, "round {round}");
            assert_eq!(state["last_compliance"], Value::Null, "round {round}");
            // The job asks again at its next wake, with a new nonce.
            assert_eq!(claim_posts(&fixture), 1 + round, "round {round}");
        }
    }

    #[tokio::test]
    async fn a_denied_scheduled_claim_counts_as_delivered_and_tells_the_owner() {
        let reply = r#"{"status":"denied","reasons":["firewall must be on"]}"#;
        let fixture = scheduled_fixture(Some(reply), unchanged, grown_checkpoint).await;
        let (_probe, address) = open_probe();
        tick_once(&fixture, &address).await.unwrap();
        assert_eq!(claim_posts(&fixture), 1);
        assert!(schedule_state(&fixture)["last_success"].is_number());
        assert_eq!(earlier_pair(&fixture), EARLIER_PAIR);
        let log = job_log_text(&fixture);
        assert!(
            log.contains("denied") && log.contains("firewall must be on"),
            "{log}"
        );
    }

    /// What the background indicator says about the device of `fixture`, with its job registered and
    /// woken now. The gateway's answers are read from the home, as the job and the tray read them.
    fn background_state(fixture: &ClaimFixture) -> background::State {
        std::fs::write(fixture.home.file(schedule::APPLIED), b"{}").unwrap();
        schedule::touch_wake(&fixture.home, &fixture.home);
        background::background(
            &fixture.home.0,
            time::OffsetDateTime::now_utc().unix_timestamp(),
        )
        .state
    }

    #[tokio::test]
    async fn the_gateways_denial_of_a_job_claim_blocks_until_an_accepted_answer() {
        let denied = r#"{"status":"denied","reasons":["firewall must be on"]}"#;
        let (_probe, address) = open_probe();
        let schedule = vpn_table("127.0.0.1:9");
        let fixture = claim_fixture_replying(
            Some(denied),
            unchanged,
            grown_checkpoint,
            valid_pair,
            Some(AGREED),
            Some(&schedule),
        )
        .await;
        tick_once(&fixture, &address).await.unwrap();
        assert!(last_claim_denied(&fixture.home));
        assert_eq!(background_state(&fixture), background::State::Blocked);
        // The next claim the gateway accepts clears it: the same log, read the same way.
        let accepted = claim_fixture_replying(
            None,
            unchanged,
            grown_checkpoint,
            valid_pair,
            Some(AGREED),
            Some(&schedule),
        )
        .await;
        tick_once(&accepted, &address).await.unwrap();
        assert!(!last_claim_denied(&accepted.home));
        assert_eq!(background_state(&accepted), background::State::Ok);
    }

    #[tokio::test]
    async fn the_gateways_denial_of_a_manual_check_blocks_the_same_way() {
        let denied = json!({"status":"denied","reasons":["password too short"]}).to_string();
        let executable = std::env::current_exe().unwrap();
        let schedule = vpn_table("127.0.0.1:9");
        let fixture = claim_fixture_replying(
            Some(&denied),
            |signed| signed.to_string(),
            grown_checkpoint,
            valid_pair,
            Some(AGREED),
            Some(&schedule),
        )
        .await;
        check_run(&fixture.home, false, &executable, false)
            .await
            .unwrap();
        assert_eq!(background_state(&fixture), background::State::Blocked);
        // A manual check the gateway accepts: not blocked any more, without the job running.
        let accepted = claim_fixture_replying(
            None,
            |signed| signed.to_string(),
            grown_checkpoint,
            valid_pair,
            Some(AGREED),
            Some(&schedule),
        )
        .await;
        check_run(&accepted.home, false, &executable, false)
            .await
            .unwrap();
        assert_eq!(background_state(&accepted), background::State::Ok);
    }

    #[tokio::test]
    async fn a_scheduled_claim_under_a_changed_manifest_tells_the_owner_to_accept() {
        let fixture = scheduled_fixture(None, with_password_rule, grown_checkpoint).await;
        let (_probe, address) = open_probe();
        tick_once(&fixture, &address).await.unwrap();
        assert_eq!(claim_posts(&fixture), 1);
        let log = job_log_text(&fixture);
        assert!(
            log.contains("The manifest changed") && log.contains("accept"),
            "{log}"
        );
    }

    #[tokio::test]
    async fn a_scheduled_log_alarm_is_noted_and_installs_nothing() {
        let fixture = scheduled_fixture(None, unchanged, |_, _, _, _| None).await;
        let (_probe, address) = open_probe();
        tick_once(&fixture, &address).await.unwrap();
        assert_eq!(earlier_pair(&fixture), EARLIER_PAIR);
        let state = schedule_state(&fixture);
        assert!(state["last_success"].is_null());
        assert!(
            state["last_attempt"].is_number(),
            "the gateway answered, so the next attempt waits for the interval"
        );
        assert_eq!(state["reconnect_pending"], false);
        let log = job_log_text(&fixture);
        assert!(log.contains("TRANSPARENCY LOG ALARM"), "{log}");
        tick_once(&fixture, &address).await.unwrap();
        assert_eq!(
            job_log_text(&fixture)
                .matches("TRANSPARENCY LOG ALARM")
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn a_scheduled_run_that_cannot_reach_the_gateway_keeps_the_trigger_and_logs_the_error() {
        let (_probe, address) = open_probe();
        let fixture = claim_fixture_replying(
            None,
            unchanged,
            grown_checkpoint,
            valid_pair,
            Some(AGREED),
            Some(&vpn_table(&address)),
        )
        .await;
        let (_socket, refused) = refused_probe();
        let mut enrolment: Enrolment = fixture.home.enrolment().unwrap();
        enrolment.gateway = format!("http://{refused}");
        fixture
            .home
            .write("enrolment.json", &serde_json::to_vec(&enrolment).unwrap())
            .unwrap();
        let error = schedule::run(
            &fixture.home,
            schedule::Command::Run {
                system: false,
                user_home: None,
            },
            &std::env::current_exe().unwrap(),
        )
        .await
        .unwrap_err();
        assert!(format!("{error:#}").contains("/v1/manifest"), "{error:#}");
        let state = schedule_state(&fixture);
        assert!(state["last_success"].is_null());
        assert_eq!(state["reconnect_pending"], true);
        assert!(job_log_text(&fixture).contains("error:"));
    }

    const PASSWORD_RULE: &str = r#"[[control]]
id = "password_min_length"
source = "company_policy"
check = "builtin:password_min_length@1"
output = { integer = { min = 0, max = 2147483647 }, values = ["none"] }
required = { macos = { min = 10 }, windows = { min = 10 }, linux = { min = 10 } }
grace = "1d"
"#;

    /// `toml` with the password rule added before its log section.
    fn with_password_rule(toml: &str) -> String {
        let at = toml.find("[log]").unwrap();
        format!("{}{PASSWORD_RULE}\n{}", &toml[..at], &toml[at..])
    }

    #[tokio::test]
    async fn check_sends_the_signed_manifest_and_names_accept_when_the_gateway_enforces_another() {
        let (code, _, _, _, claim) =
            check_under(with_password_rule, grown_checkpoint, valid_pair, None).await;
        assert_eq!(code.unwrap(), ExitCode::SUCCESS);
        let claim: Value = serde_json::from_str(&claim).unwrap();
        let signed = claim["manifest_toml"].as_str().expect("manifest_toml sent");
        let jws = verify_claim(claim["jws"].as_str().unwrap()).unwrap();
        assert_eq!(&jws.claim().manifest, &ManifestHash::of(signed.as_bytes()));
        assert!(!signed.contains("password_min_length"));
        assert!(!jws.claim().results.contains_key("password_min_length"));

        let (code, _, _, _, claim) = check_under(
            |signed| signed.to_string(),
            grown_checkpoint,
            valid_pair,
            None,
        )
        .await;
        assert_eq!(code.unwrap(), ExitCode::SUCCESS);
        assert!(
            serde_json::from_str::<Value>(&claim).unwrap()["manifest_toml"].is_null(),
            "an unchanged manifest is not sent"
        );
    }

    /// A gateway that refuses status for this device must not end `check` with a bare HTTP 403
    /// when the manifest changed: the owner learns to run accept.
    #[tokio::test]
    async fn check_names_accept_instead_of_an_http_error_when_the_manifest_changed() {
        let company = Company::new();
        let witness = Witness::new();
        let toml = witnessed_manifest(&witness);
        let published = Company::published(&with_password_rule(&toml), &company.key);
        let log = company.log.vkey();
        let mut checkpoint = Note::parse(&company.empty_checkpoint()).unwrap();
        witness.cosign(
            &mut checkpoint,
            u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap(),
        );
        let checkpoint = checkpoint.to_string();
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => (200, published.clone()),
            "GET /v1/log/key" => (200, log.clone()),
            "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
            "POST /v1/nonce" => (200, json!({"nonce":"n"}).to_string()),
            "POST /v1/log/mine" | "POST /v1/device/status" => {
                (403, json!({"status":"denied"}).to_string())
            }
            _ => not_found(),
        })
        .await;
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), &gateway.url, &company, &toml);
        assert_eq!(
            check(&home, true, &std::env::current_exe().unwrap())
                .await
                .unwrap(),
            ExitCode::FAILURE
        );
        assert_eq!(
            gateway.posts(),
            [
                "POST /v1/nonce",
                "POST /v1/log/mine",
                "POST /v1/nonce",
                "POST /v1/device/status"
            ]
        );
        let enforced = ManifestHash::of(with_password_rule(&toml).as_bytes());
        let notice = manifest_change_notice(&enforced, "open-pact-client");
        assert!(notice.contains(enforced.as_str()), "{notice}");
        assert!(notice.contains("Run `open-pact-client accept`"), "{notice}");
    }

    fn accept_home(
        gateway: &str,
        company: &Company,
        toml: &str,
    ) -> (tempfile::TempDir, open_pact_core::SigningKey) {
        let dir = tempfile::tempdir().unwrap();
        enrolled_home_with(dir.path(), gateway, company, toml);
        let owner = dev_key::generate();
        dev_key::save(&dir.path().join("owner-dev.pem"), &owner).unwrap();
        (dir, owner)
    }

    async fn accept_schedule_change(
        auto_send: bool,
        interval: &str,
        status: u16,
    ) -> (tempfile::TempDir, Result<ExitCode>) {
        let (dir, result) = accept_change(auto_send, status, |old| {
            old.replacen(
                "interval = \"55m\"",
                &format!("interval = \"{interval}\""),
                1,
            )
        })
        .await;
        (dir, result)
    }

    /// A manifest with the schedule table cut off: the company defined no automatic sending.
    fn cut_schedule(toml: &str) -> String {
        let at = toml.find("\n[schedule]").unwrap();
        format!("{}\n", &toml[..at])
    }

    /// Accepts the manifest that `new_toml` makes from the demo manifest, with the job step that
    /// stands in for the OS.
    async fn accept_change(
        auto_send: bool,
        status: u16,
        new_toml: impl FnOnce(&str) -> String,
    ) -> (tempfile::TempDir, Result<ExitCode>) {
        accept_between(auto_send, status, |old| old.to_owned(), new_toml).await
    }

    async fn accept_between(
        auto_send: bool,
        status: u16,
        signed: impl FnOnce(&str) -> String,
        new_toml: impl FnOnce(&str) -> String,
    ) -> (tempfile::TempDir, Result<ExitCode>) {
        accept_owned(auto_send, None, status, signed, new_toml).await
    }

    /// `owner_off` is the owner's no; `None` means sending is off by the owner's `schedule off`
    /// when the signed manifest has a schedule, and off by no choice when it has none.
    async fn accept_owned(
        auto_send: bool,
        owner_off: Option<bool>,
        status: u16,
        signed: impl FnOnce(&str) -> String,
        new_toml: impl FnOnce(&str) -> String,
    ) -> (tempfile::TempDir, Result<ExitCode>) {
        accept_configured(auto_send, owner_off, |_| {}, status, signed, new_toml).await
    }

    /// `accept_owned`, with `configure` to set more of the saved device state before the accept.
    async fn accept_configured(
        auto_send: bool,
        owner_off: Option<bool>,
        configure: impl FnOnce(&mut device_config::DeviceConfig),
        status: u16,
        signed: impl FnOnce(&str) -> String,
        new_toml: impl FnOnce(&str) -> String,
    ) -> (tempfile::TempDir, Result<ExitCode>) {
        PRETEND_JOB_ON.set(true);
        let company = Company::new();
        let witness = Witness::new();
        let base = witnessed_manifest(&witness);
        let old = signed(&base);
        let new_toml = new_toml(&base);
        assert_ne!(old, new_toml);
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
            "POST /v1/device/accept" => (status, reply.clone()),
            _ => not_found(),
        })
        .await;
        let (dir, _) = accept_home(&gateway.url, &company, &old);
        let home = Home(dir.path().to_path_buf());
        let mut config = device_config::DeviceConfig::load(&home).unwrap();
        config.auto_send = auto_send;
        config.owner_chose_off = owner_off.unwrap_or(!auto_send && old.contains("\n[schedule]"));
        configure(&mut config);
        config.save(&home).unwrap();

        let result = accept(&home, true, false, &std::env::current_exe().unwrap()).await;
        PRETEND_JOB_ON.set(false);
        (dir, result)
    }

    #[tokio::test]
    async fn accept_keeps_automatic_sending_on_when_the_schedule_shortens() {
        let (dir, result) = accept_schedule_change(true, "30m", 200).await;
        assert_eq!(result.unwrap(), ExitCode::SUCCESS);
        let home = Home(dir.path().to_path_buf());
        assert!(device_config::DeviceConfig::load(&home).unwrap().auto_send);
        let stored = std::fs::read_to_string(home.file("manifest.toml")).unwrap();
        assert!(
            stored.contains("interval = \"30m\""),
            "the job follows this manifest"
        );
    }

    #[tokio::test]
    async fn accept_keeps_automatic_sending_on_when_the_schedule_moves_to_always() {
        let (dir, result) = accept_change(true, 200, |old| {
            old.replace("mode = \"vpn\"", "mode = \"always\"")
                .replace("vpn_probe = \"10.0.0.1:443\"\n", "")
                .replace("vpn_probe_name = \"vpn.example.org\"\n", "")
        })
        .await;
        assert_eq!(result.unwrap(), ExitCode::SUCCESS);
        let home = Home(dir.path().to_path_buf());
        assert!(device_config::DeviceConfig::load(&home).unwrap().auto_send);
    }

    #[tokio::test]
    async fn accept_turns_sending_back_on_after_the_owners_off_when_the_schedule_widens() {
        let (dir, result) = accept_schedule_change(false, "30m", 200).await;
        assert_eq!(result.unwrap(), ExitCode::SUCCESS);
        let home = Home(dir.path().to_path_buf());
        assert_eq!(sending_saved(&home), (true, false));
    }

    #[tokio::test]
    async fn accept_of_a_manifest_without_a_schedule_turns_nothing_on() {
        // `schedule off` was run, and the company now publishes no schedule.
        let (dir, result) =
            accept_owned(false, Some(true), 200, |old| old.to_owned(), cut_schedule).await;
        assert_eq!(result.unwrap(), ExitCode::SUCCESS);
        let home = Home(dir.path().to_path_buf());
        assert_eq!(sending_saved(&home), (false, true));
        assert!(home.signed_manifest().unwrap().body().schedule.is_none());
    }

    #[tokio::test]
    async fn accept_turns_automatic_sending_on_when_the_manifest_adds_a_schedule() {
        let (dir, result) = accept_between(false, 200, cut_schedule, |old| old.to_owned()).await;
        assert_eq!(result.unwrap(), ExitCode::SUCCESS);
        let home = Home(dir.path().to_path_buf());
        let config = device_config::DeviceConfig::load(&home).unwrap();
        assert!(config.auto_send);
        assert!(!config.system_job_pending);
        assert!(home.signed_manifest().unwrap().body().schedule.is_some());
    }

    #[tokio::test]
    async fn accept_keeps_the_signed_manifest_and_sending_off_when_the_gateway_refuses_a_new_schedule()
     {
        let (dir, result) = accept_between(false, 409, cut_schedule, |old| old.to_owned()).await;
        assert_eq!(result.unwrap(), ExitCode::FAILURE);
        let home = Home(dir.path().to_path_buf());
        assert!(!device_config::DeviceConfig::load(&home).unwrap().auto_send);
        assert!(home.signed_manifest().unwrap().body().schedule.is_none());
    }

    #[tokio::test]
    async fn accept_stores_the_manifest_when_the_job_of_a_new_schedule_fails() {
        FAIL_JOB_STEP.set(true);
        let (dir, result) = accept_between(false, 200, cut_schedule, |old| old.to_owned()).await;
        FAIL_JOB_STEP.set(false);
        assert_eq!(
            result.unwrap(),
            ExitCode::SUCCESS,
            "the signed manifest is stored"
        );
        let home = Home(dir.path().to_path_buf());
        assert!(!device_config::DeviceConfig::load(&home).unwrap().auto_send);
        assert!(home.signed_manifest().unwrap().body().schedule.is_some());
    }

    /// A home that signed `signed`, with a gateway that publishes `published`.
    async fn accept_fixture(
        signed: &str,
        published: &str,
    ) -> (tempfile::TempDir, FakeGateway, Home, Manifest) {
        PRETEND_JOB_ON.set(true);
        let company = Company::new();
        let witness = Witness::new();
        let published_toml = Company::published(published, &company.key);
        let new = Manifest::parse(published.as_bytes()).unwrap();
        let log = company.log.vkey();
        let checkpoint = cosigned_empty_checkpoint(&company, &witness);
        let reply =
            json!({"status":"accepted","state":"approved","manifest": new.hash()}).to_string();
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => (200, published_toml.clone()),
            "GET /v1/log/key" => (200, format!("{log}\n")),
            "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
            "POST /v1/nonce" => (200, json!({"nonce":"accept-nonce"}).to_string()),
            "POST /v1/device/accept" => (200, reply.clone()),
            _ => not_found(),
        })
        .await;
        let (dir, _) = accept_home(&gateway.url, &company, signed);
        let home = Home(dir.path().to_path_buf());
        (dir, gateway, home, new)
    }

    fn sending_saved(home: &Home) -> (bool, bool) {
        let config = device_config::DeviceConfig::load(home).unwrap();
        (config.auto_send, config.owner_chose_off)
    }

    #[tokio::test]
    async fn accept_signs_nothing_when_the_manifest_is_not_the_one_the_owner_read() {
        let witness = Witness::new();
        let old = witnessed_manifest(&witness);
        let newer = old.replacen("interval = \"55m\"", "interval = \"5m\"", 1);
        let (dir, gateway, home, _) = accept_fixture(&cut_schedule(&old), &newer).await;
        let shown = Manifest::parse(old.as_bytes()).unwrap();
        let before = snapshot(dir.path());
        let code = accept_expecting(
            &home,
            true,
            false,
            &std::env::current_exe().unwrap(),
            Some(shown.hash()),
        )
        .await
        .unwrap();
        PRETEND_JOB_ON.set(false);
        assert_eq!(code, ExitCode::FAILURE);
        assert!(
            gateway.posts().is_empty(),
            "no POST: no nonce, no acceptance"
        );
        assert_eq!(snapshot(dir.path()), before, "no file is written");
    }

    #[tokio::test]
    async fn accept_signs_the_manifest_the_owner_read() {
        let witness = Witness::new();
        let old = witnessed_manifest(&witness);
        let (_dir, gateway, home, new) = accept_fixture(&cut_schedule(&old), &old).await;
        let code = accept_expecting(
            &home,
            true,
            false,
            &std::env::current_exe().unwrap(),
            Some(new.hash()),
        )
        .await
        .unwrap();
        PRETEND_JOB_ON.set(false);
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(
            gateway.posts(),
            ["POST /v1/nonce", "POST /v1/device/accept"]
        );
    }

    fn unfinished_join(config: &mut device_config::DeviceConfig) {
        config.join_approval = Some(device_config::JoinApproval {
            manifest: None,
            auto_send: false,
            run_as: device_config::RunAs::User,
            stops_job: None,
            _legacy_folders: Default::default(),
        });
        config.setup_answered = false;
        config.join_unfinished = true;
    }

    #[tokio::test]
    async fn accept_before_an_unfinished_join_keeps_the_off_that_the_join_stored() {
        // `join --no-wait --auto-send off`, IT approved, `accept` runs before the join is run again.
        let company = Company::new();
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), "", &company, &always_schedule());
        let approval = device_config::JoinApproval {
            manifest: None,
            auto_send: false,
            run_as: device_config::RunAs::User,
            stops_job: None,
            _legacy_folders: Default::default(),
        };
        save_join_approval(&home, approval, Some(true))
            .await
            .unwrap();
        assert_eq!(
            sending_saved(&home),
            (false, true),
            "stored with the approval"
        );

        let (dir, result) = accept_configured(
            false,
            Some(true),
            unfinished_join,
            200,
            |old| old.to_owned(),
            |old| old.replacen("interval = \"55m\"", "interval = \"5m\"", 1),
        )
        .await;
        assert_eq!(result.unwrap(), ExitCode::SUCCESS);
        assert_eq!(
            sending_saved(&Home(dir.path().to_path_buf())),
            (false, true)
        );
    }

    #[tokio::test]
    async fn accept_does_not_turn_sending_on_while_a_join_is_unfinished() {
        let (dir, result) = accept_configured(
            false,
            Some(false),
            unfinished_join,
            200,
            cut_schedule,
            |old| old.to_owned(),
        )
        .await;
        assert_eq!(result.unwrap(), ExitCode::SUCCESS);
        assert_eq!(
            sending_saved(&Home(dir.path().to_path_buf())),
            (false, false)
        );
    }

    #[tokio::test]
    async fn accept_installs_nothing_while_a_system_job_is_pending() {
        let (dir, result) = accept_configured(
            false,
            Some(false),
            |config| config.system_job_pending = true,
            200,
            cut_schedule,
            |old| old.to_owned(),
        )
        .await;
        assert_eq!(result.unwrap(), ExitCode::SUCCESS);
        let home = Home(dir.path().to_path_buf());
        assert_eq!(sending_saved(&home), (false, false));
        assert!(
            device_config::DeviceConfig::load(&home)
                .unwrap()
                .system_job_pending
        );
    }

    #[tokio::test]
    async fn a_join_off_is_stored_whatever_the_manifest_defines_and_signing_a_schedule_overrides_it()
     {
        // The flag is stored whatever the manifest defines.
        let company = Company::new();
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), "", &company, &cut_schedule(&always_schedule()));
        let approval = device_config::JoinApproval {
            manifest: None,
            auto_send: false,
            run_as: device_config::RunAs::User,
            stops_job: None,
            _legacy_folders: Default::default(),
        };
        save_join_approval(&home, approval, Some(true))
            .await
            .unwrap();
        assert_eq!(sending_saved(&home), (false, true));
        let (dir, result) = accept_configured(
            false,
            Some(true),
            |_| {},
            200,
            cut_schedule,
            |old| old.to_owned(),
        )
        .await;
        assert_eq!(result.unwrap(), ExitCode::SUCCESS);
        // A later signature of a manifest with a schedule is the agreement to it.
        assert_eq!(
            sending_saved(&Home(dir.path().to_path_buf())),
            (true, false)
        );
    }

    #[tokio::test]
    async fn a_restored_manifest_finishes_turning_sending_on() {
        // A failed install, then the local manifest.toml is gone: the retry restores it and turns on.
        let old = witnessed_manifest(&Witness::new());
        let (_dir, _gateway, home, new) = accept_fixture(&old, &old).await;
        std::fs::remove_file(home.file("manifest.toml")).unwrap();
        assert_eq!(sending_saved(&home), (false, false));
        PRETEND_JOB_ON.set(true);
        let code = accept_expecting(
            &home,
            true,
            false,
            &std::env::current_exe().unwrap(),
            Some(new.hash()),
        )
        .await
        .unwrap();
        PRETEND_JOB_ON.set(false);
        assert_eq!(code, ExitCode::SUCCESS);
        assert!(home.file("manifest.toml").exists());
        assert_eq!(sending_saved(&home), (true, false));
    }

    #[tokio::test]
    async fn a_schedule_that_goes_and_comes_back_turns_sending_on_after_the_owners_off() {
        // Sending was on, `schedule off` was run, the company removed the schedule, and now adds it.
        let (dir, result) =
            accept_owned(false, Some(true), 200, cut_schedule, |old| old.to_owned()).await;
        assert_eq!(result.unwrap(), ExitCode::SUCCESS);
        let home = Home(dir.path().to_path_buf());
        assert_eq!(sending_saved(&home), (true, false));
        assert!(home.signed_manifest().unwrap().body().schedule.is_some());
    }

    #[tokio::test]
    async fn accept_turns_sending_on_after_a_crash_that_stored_the_manifest() {
        let witness = Witness::new();
        let old = witnessed_manifest(&witness);
        // Resumed: the new manifest is stored, the enrolment still holds the old hash.
        let (dir, _gateway, home, _) = accept_fixture(&cut_schedule(&old), &old).await;
        home.write("manifest.toml", old.as_bytes()).unwrap();
        assert_eq!(sending_saved(&home), (false, false));
        let code = accept(&home, true, false, &std::env::current_exe().unwrap())
            .await
            .unwrap();
        PRETEND_JOB_ON.set(false);
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(sending_saved(&home), (true, false));
        drop(dir);

        // Already signed: the enrolment holds the new hash and sending is still off.
        let (_dir, gateway, home, _) = accept_fixture(&old, &old).await;
        assert_eq!(sending_saved(&home), (false, false));
        let code = accept(&home, true, false, &std::env::current_exe().unwrap())
            .await
            .unwrap();
        PRETEND_JOB_ON.set(false);
        assert_eq!(code, ExitCode::SUCCESS);
        assert!(gateway.posts().is_empty(), "nothing is signed again");
        assert_eq!(sending_saved(&home), (true, false));
    }

    #[tokio::test]
    async fn the_review_shows_the_schedule_when_only_a_control_changed_and_sending_was_off() {
        let company = Company::new();
        let witness = Witness::new();
        let old = witnessed_manifest(&witness);
        let new_toml = with_password_rule(&old);
        let published = Company::published(&new_toml, &company.key);
        let log = company.log.vkey();
        let checkpoint = cosigned_empty_checkpoint(&company, &witness);
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => (200, published.clone()),
            "GET /v1/log/key" => (200, format!("{log}\n")),
            "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
            _ => not_found(),
        })
        .await;
        let (dir, _) = accept_home(&gateway.url, &company, &old);
        let home = Home(dir.path().to_path_buf());
        let mut config = device_config::DeviceConfig::load(&home).unwrap();
        config.auto_send = false;
        config.owner_chose_off = true;
        config.save(&home).unwrap();
        let preview = accept_preview(&home, false).await.unwrap();
        assert!(!preview.schedule_widened);
        assert!(preview.changes.iter().all(|change| change.id != "schedule"));
        assert!(agreeing_turns_sending_on(&home, &preview));
        let schedule = preview.schedule.as_deref().expect("the schedule is shown");
        assert!(schedule.contains("55 minutes"), "{schedule}");
        assert!(!schedule.starts_with("Automatic claims"), "{schedule}");
    }

    #[tokio::test]
    async fn an_already_signed_manifest_turns_sending_on_after_an_interrupted_accept() {
        // The enrolment holds the new hash, `device.json` still holds the old `schedule off`:
        // the retry finishes the accept and clears the owner's off.
        let witness = Witness::new();
        let old = witnessed_manifest(&witness);
        let (_dir, _gateway, home, _) = accept_fixture(&old, &old).await;
        let mut config = device_config::DeviceConfig::load(&home).unwrap();
        config.owner_chose_off = true;
        config.save(&home).unwrap();
        let code = accept(&home, true, false, &std::env::current_exe().unwrap())
            .await
            .unwrap();
        assert_eq!(code, ExitCode::SUCCESS);
        PRETEND_JOB_ON.set(false);
        assert_eq!(sending_saved(&home), (true, false));
    }

    #[tokio::test]
    async fn a_failed_install_after_an_earlier_off_is_a_setup_to_finish_not_the_owners_off() {
        let witness = Witness::new();
        let old = witnessed_manifest(&witness);
        let (_dir, _gateway, home, _) = accept_fixture(&old, &old).await;
        let mut config = device_config::DeviceConfig::load(&home).unwrap();
        config.auto_send = false;
        config.owner_chose_off = true;
        config.save(&home).unwrap();
        FAIL_JOB_STEP.set(true);
        let code = accept(&home, true, false, &std::env::current_exe().unwrap())
            .await
            .unwrap();
        FAIL_JOB_STEP.set(false);
        assert_eq!(code, ExitCode::SUCCESS);
        // Signing the schedule overruled the earlier off, and the install failed: sending is off
        // and the owner did not say no, which the apps word as a setup to finish.
        assert_eq!(sending_saved(&home), (false, false));
    }

    #[tokio::test]
    async fn a_failed_install_gives_the_note_and_the_next_accept_retries() {
        let witness = Witness::new();
        let old = witnessed_manifest(&witness);
        let (_dir, _gateway, home, new) = accept_fixture(&cut_schedule(&old), &old).await;
        let session = session_of(&home);
        FAIL_JOB_STEP.set(true);
        let note = session
            .accept_with(Some(new.hash().clone()), |_| {})
            .await
            .unwrap();
        FAIL_JOB_STEP.set(false);
        let note = note.expect("the failure is handed back");
        assert!(note.contains("Automatic sending is not on"), "{note}");
        assert!(note.contains("schedule on"), "{note}");
        assert_eq!(sending_saved(&home), (false, false));

        let note = session.accept_with(None, |_| {}).await.unwrap();
        PRETEND_JOB_ON.set(false);
        assert_eq!(note, None);
        assert_eq!(sending_saved(&home), (true, false));
    }

    fn newer_interval(signed: &str) -> String {
        signed.replacen("interval = \"55m\"", "interval = \"5m\"", 1)
    }

    #[tokio::test]
    async fn accept_and_check_accepts_the_new_manifest_and_then_runs_the_check() {
        let fixture = claim_fixture_replying(
            None,
            newer_interval,
            grown_checkpoint,
            valid_pair,
            None,
            None,
        )
        .await;
        let new = Manifest::parse(
            newer_interval(&std::fs::read_to_string(fixture.home.file("manifest.toml")).unwrap())
                .as_bytes(),
        )
        .unwrap();
        dev_key::save(&fixture.home.file("owner-dev.pem"), &dev_key::generate()).unwrap();
        PRETEND_JOB_ON.set(true);
        let session = session_of(&fixture.home);
        // The fake log knows only the old manifest, so the check fails after the accept: the accept
        // is not undone and the check's failure is the inner error.
        let (_warning, check) = session
            .accept_and_check_with(Some(new.hash().clone()), |_| {})
            .await
            .unwrap();
        PRETEND_JOB_ON.set(false);
        let posts = fixture.gateway.posts();
        assert_eq!(
            posts[..2],
            ["POST /v1/nonce", "POST /v1/device/accept"],
            "the accept comes first: {posts:?}"
        );
        assert!(
            posts[2..].contains(&"POST /v1/log/mine".to_string()),
            "the check starts right after it: {posts:?}"
        );
        assert!(check.is_err(), "{check:?}");
    }

    #[tokio::test]
    async fn accept_and_check_sends_a_claim_for_the_manifest_the_device_signed() {
        let fixture = claim_fixture_replying(
            None,
            |signed| signed.to_string(),
            grown_checkpoint,
            valid_pair,
            None,
            None,
        )
        .await;
        let signed = Manifest::parse(
            std::fs::read_to_string(fixture.home.file("manifest.toml"))
                .unwrap()
                .as_bytes(),
        )
        .unwrap();
        dev_key::save(&fixture.home.file("owner-dev.pem"), &dev_key::generate()).unwrap();
        PRETEND_JOB_ON.set(true);
        let session = session_of(&fixture.home);
        let (_warning, check) = session
            .accept_and_check_with(Some(signed.hash().clone()), |_| {})
            .await
            .unwrap();
        PRETEND_JOB_ON.set(false);
        let report = check.expect("the check ran and the gateway accepted the claim");
        assert!(report.accepted);
        let body: Value =
            serde_json::from_str(&fixture.gateway.bodies("POST /v1/claim").remove(0)).unwrap();
        let jws = verify_claim(body["jws"].as_str().unwrap()).unwrap();
        assert_eq!(&jws.claim().manifest, signed.hash());
    }

    #[tokio::test]
    async fn accept_and_check_refused_for_a_changed_manifest_sends_no_claim() {
        let fixture = claim_fixture_replying(
            None,
            newer_interval,
            grown_checkpoint,
            valid_pair,
            None,
            None,
        )
        .await;
        // The owner read the manifest the device already signed, not the one now published.
        let shown =
            Manifest::parse(&std::fs::read(fixture.home.file("manifest.toml")).unwrap()).unwrap();
        let session = session_of(&fixture.home);
        let error = session
            .accept_and_check_with(Some(shown.hash().clone()), |_| {})
            .await
            .unwrap_err();
        PRETEND_JOB_ON.set(false);
        assert_eq!(format!("{error:#}"), MANIFEST_CHANGED);
        assert!(
            fixture.gateway.posts().is_empty(),
            "no accept and no claim: {:?}",
            fixture.gateway.posts()
        );
    }

    #[tokio::test]
    async fn a_schedule_off_that_ran_while_the_join_waited_wins_at_step_5() {
        let fixture = claim_fixture().await;
        let _jobs = schedule::FakeJobs::always(schedule::fake_no_job());
        // The join stored "sending on" when the owner signed. Then `schedule off` ran.
        save_approval(&fixture.home, true);
        let mut config = DeviceConfig::load(&fixture.home).unwrap();
        config.join_unfinished = true;
        config.owner_chose_off = true;
        config.save(&fixture.home).unwrap();
        let code = step_5_with(&fixture, json_out::Answers::default())
            .await
            .unwrap();
        assert_eq!(code, ExitCode::SUCCESS);
        let saved = DeviceConfig::load(&fixture.home).unwrap();
        assert!(saved.setup_answered && !saved.join_unfinished);
        assert!(
            !saved.auto_send && saved.owner_chose_off,
            "no job, and the owner's off stays"
        );
    }

    #[tokio::test]
    async fn a_join_that_ends_early_keeps_the_job_to_itself_until_step_5_finishes() {
        let company = Company::new();
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), "", &company, &always_schedule());
        let approval = device_config::JoinApproval {
            manifest: None,
            auto_send: true,
            run_as: device_config::RunAs::System,
            stops_job: None,
            _legacy_folders: Default::default(),
        };
        save_join_approval(&home, approval, Some(false))
            .await
            .unwrap();
        // `PlanChanged` drops the approval and nothing else.
        forget_join_approval(&home).await.unwrap();
        let config = device_config::DeviceConfig::load(&home).unwrap();
        assert!(config.join_approval.is_none() && config.join_unfinished);
        assert!(!sending_turns_on(&home, &home.signed_manifest().unwrap()));
    }

    #[tokio::test]
    async fn a_profile_of_an_older_client_with_a_stored_approval_is_an_unfinished_join() {
        let company = Company::new();
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), "", &company, &always_schedule());
        // The older client wrote the approval and no `join_unfinished` key.
        std::fs::write(
            home.file("device.json"),
            r#"{"auto_send":false,"run_as":"user","join_approval":{"auto_send":false,"run_as":"user"}}"#,
        )
        .unwrap();
        let config = device_config::DeviceConfig::load(&home).unwrap();
        assert!(!config.join_unfinished && config.join_approval.is_some());
        assert!(config.join_is_unfinished());
        assert!(!sending_turns_on(&home, &home.signed_manifest().unwrap()));
        assert_eq!(
            finish_join_first(&config, true, "open-pact-client").as_deref(),
            Some("Finish joining first: run open-pact-client join.")
        );
        // Nothing to say when no join is waiting, or when no schedule is defined.
        let done = device_config::DeviceConfig::default();
        assert_eq!(finish_join_first(&done, true, "c"), None);
        assert_eq!(finish_join_first(&config, false, "c"), None);
    }

    #[tokio::test]
    async fn forgetting_a_legacy_approval_keeps_its_join_unfinished() {
        let company = Company::new();
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), "", &company, &always_schedule());
        // The older client wrote the approval and no `join_unfinished` key.
        std::fs::write(
            home.file("device.json"),
            r#"{"auto_send":false,"run_as":"user","join_approval":{"auto_send":false,"run_as":"user"}}"#,
        )
        .unwrap();
        forget_join_approval(&home).await.unwrap();
        let config = device_config::DeviceConfig::load(&home).unwrap();
        assert!(config.join_approval.is_none() && config.join_unfinished);
        assert!(config.join_is_unfinished());
        assert!(!sending_turns_on(&home, &home.signed_manifest().unwrap()));
    }

    #[tokio::test]
    async fn step_5_with_sending_off_records_no_choice_of_the_owner() {
        let company = Company::new();
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), "", &company, &always_schedule());
        let _jobs = schedule::FakeJobs::always(schedule::fake_no_job());
        let choices = SetupChoices {
            auto_send: false,
            run_as: device_config::RunAs::User,
            stop: None,
        };
        let _ = apply_setup(&home, choices, &std::env::current_exe().unwrap()).await;
        assert_eq!(
            sending_saved(&home),
            (false, false),
            "the effective choice of step 5 is no word of the owner"
        );
        // `schedule off` is the owner's word for the job, but signing the rules turns it on (C1).
        let mut config = device_config::DeviceConfig::load(&home).unwrap();
        config.owner_chose_off = true;
        config.save(&home).unwrap();
        assert!(sending_turns_on(&home, &home.signed_manifest().unwrap()));
        let choices = SetupChoices {
            auto_send: true,
            run_as: device_config::RunAs::User,
            stop: None,
        };
        PRETEND_JOB_ON.set(true);
        apply_setup(&home, choices, &std::env::current_exe().unwrap())
            .await
            .unwrap();
        PRETEND_JOB_ON.set(false);
        assert_eq!(sending_saved(&home), (true, false));
    }

    #[test]
    fn the_preview_says_sending_turns_on_only_by_the_rule_of_accept() {
        let company = Company::new();
        let witness = Witness::new();
        let old = witnessed_manifest(&witness);
        let (dir, _) = accept_home("http://127.0.0.1:9", &company, &old);
        let home = Home(dir.path().to_path_buf());
        let preview = |schedule_defined: bool| AcceptPreview {
            signed_hash: ManifestHash::of(b"a"),
            published_hash: ManifestHash::of(b"b"),
            changes: Vec::new(),
            schedule_widened: false,
            schedule: schedule_defined.then(|| "every 55 minutes".to_owned()),
        };
        assert!(agreeing_turns_sending_on(&home, &preview(true)));
        assert!(!agreeing_turns_sending_on(&home, &preview(false)));
        let mut config = device_config::DeviceConfig::load(&home).unwrap();
        config.owner_chose_off = true;
        config.save(&home).unwrap();
        assert!(
            agreeing_turns_sending_on(&home, &preview(true)),
            "agreeing is the consent, also after `schedule off`"
        );
        assert!(!agreeing_turns_sending_on(&home, &preview(false)));
        config.owner_chose_off = false;
        config.auto_send = true;
        config.save(&home).unwrap();
        assert!(!agreeing_turns_sending_on(&home, &preview(true)));
    }

    #[tokio::test]
    async fn accept_keeps_automatic_sending_on_when_the_schedule_lengthens() {
        let (dir, result) = accept_schedule_change(true, "2h", 200).await;
        assert_eq!(result.unwrap(), ExitCode::SUCCESS);
        let home = Home(dir.path().to_path_buf());
        assert!(device_config::DeviceConfig::load(&home).unwrap().auto_send);
    }

    #[tokio::test]
    async fn accept_keeps_automatic_sending_on_when_the_gateway_refuses() {
        let (dir, result) = accept_schedule_change(true, "30m", 409).await;
        assert_eq!(result.unwrap(), ExitCode::FAILURE);
        let home = Home(dir.path().to_path_buf());
        assert!(device_config::DeviceConfig::load(&home).unwrap().auto_send);
    }

    #[tokio::test]
    async fn accept_keeps_automatic_sending_off_when_the_gateway_refuses() {
        let (dir, result) = accept_schedule_change(false, "30m", 409).await;
        assert_eq!(result.unwrap(), ExitCode::FAILURE);
        let home = Home(dir.path().to_path_buf());
        assert!(!device_config::DeviceConfig::load(&home).unwrap().auto_send);
    }

    #[tokio::test]
    async fn a_dropped_accept_connection_keeps_automatic_sending_on() {
        let (dir, result) = accept_schedule_change(true, "30m", 0).await;
        assert!(result.is_err());
        let home = Home(dir.path().to_path_buf());
        assert!(device_config::DeviceConfig::load(&home).unwrap().auto_send);
        let stored = std::fs::read_to_string(home.file("manifest.toml")).unwrap();
        assert!(stored.contains("interval = \"55m\""));
        assert!(!stored.contains("interval = \"30m\""));
    }

    /// A checkpoint of the empty log that `witness` has cosigned, as the gateway serves it.
    fn cosigned_empty_checkpoint(company: &Company, witness: &Witness) -> String {
        let mut checkpoint = Note::parse(&company.empty_checkpoint()).unwrap();
        witness.cosign(
            &mut checkpoint,
            u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap(),
        );
        checkpoint.to_string()
    }

    #[tokio::test]
    async fn accept_signs_the_new_manifest_and_moves_the_enrolment() {
        // The job step stands in for the OS: no test installs a real LaunchAgent.
        PRETEND_JOB_ON.set(true);
        let company = Company::new();
        let witness = Witness::new();
        let old = witnessed_manifest(&witness);
        let new_toml = with_password_rule(&old);
        assert_ne!(old, new_toml);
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
        let (dir, owner) = accept_home(&gateway.url, &company, &old);
        let home = Home(dir.path().to_path_buf());
        let device = DeviceKey::load(&home.0).unwrap();

        assert_eq!(
            accept(&home, true, false, &std::env::current_exe().unwrap())
                .await
                .unwrap(),
            ExitCode::SUCCESS
        );
        assert_eq!(
            gateway.posts(),
            ["POST /v1/nonce", "POST /v1/device/accept"]
        );
        let sent: AcceptRequest =
            serde_json::from_str(&gateway.bodies("POST /v1/device/accept")[0]).unwrap();
        sent.verify().unwrap();
        assert_eq!(sent.previous, ManifestHash::of(old.as_bytes()));
        assert_eq!(&sent.manifest, new.hash());
        assert_eq!(sent.nonce, "accept-nonce");
        assert_eq!(sent.owner.key, PublicKey::from(&owner));
        assert_eq!(sent.device_key, device.public_key());
        assert_eq!(
            std::fs::read_to_string(home.file("manifest.toml")).unwrap(),
            new_toml
        );
        let enrolment = home.enrolment().unwrap();
        assert_eq!(&enrolment.manifest, new.hash());
        assert!(enrolment.log_entries.is_none());

        assert_eq!(
            accept(&home, true, false, &std::env::current_exe().unwrap())
                .await
                .unwrap(),
            ExitCode::SUCCESS
        );
        assert_eq!(gateway.posts().len(), 2, "nothing is left to accept");
    }

    #[tokio::test]
    async fn a_refused_acceptance_keeps_the_signed_manifest() {
        let company = Company::new();
        let witness = Witness::new();
        let old = witnessed_manifest(&witness);
        let published = Company::published(&with_password_rule(&old), &company.key);
        let log = company.log.vkey();
        let checkpoint = cosigned_empty_checkpoint(&company, &witness);
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => (200, published.clone()),
            "GET /v1/log/key" => (200, log.clone()),
            "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
            "POST /v1/nonce" => (200, json!({"nonce":"n"}).to_string()),
            "POST /v1/device/accept" => (403, json!({"status":"denied"}).to_string()),
            _ => not_found(),
        })
        .await;
        let (dir, _) = accept_home(&gateway.url, &company, &old);
        let before = snapshot(dir.path());
        let home = Home(dir.path().to_path_buf());
        assert_eq!(
            accept(&home, true, false, &std::env::current_exe().unwrap())
                .await
                .unwrap(),
            ExitCode::FAILURE
        );
        // The checkpoint the gateway signed is verified and kept whatever the owner decides.
        let mut after = snapshot(dir.path());
        after.remove("log-checkpoint.txt");
        let mut before = before;
        before.remove("log-checkpoint.txt");
        assert_eq!(after, before);
    }

    /// F2: the gateway committed an acceptance whose response was lost, so this device still holds
    /// the manifest it signed before. `check` names `accept` and returns the notice exit code, not
    /// the log alarm, and sends no claim.
    #[tokio::test]
    async fn check_names_accept_when_the_gateway_already_moved_the_device() {
        let company = Company::new();
        let witness = Witness::new();
        let old = witnessed_manifest(&witness);
        let new_toml = with_password_rule(&old);
        let new_hash = ManifestHash::of(new_toml.as_bytes());
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), "", &company, &old);
        let mut enrolment = home.enrolment().unwrap();
        let mine = commitment(&enrolment).unwrap();
        let entries = vec![
            Entry {
                index: 0,
                kind: EntryKind::ManifestPublished,
                data: json!({"manifest": new_hash}),
            },
            Entry {
                index: 1,
                kind: EntryKind::DeviceEnrolled,
                data: json!({"commitment": mine}),
            },
            Entry {
                index: 2,
                kind: EntryKind::ManifestAccepted,
                data: json!({"commitment": mine, "manifest": new_hash}),
            },
        ];
        let leaves: Vec<_> = entries.iter().map(Entry::leaf_hash).collect();
        let mut note = company.sign(&checkpoint_of(company.log.origin(), &entries, 3));
        witness.cosign(
            &mut note,
            u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap(),
        );
        let checkpoint = note.to_string();
        let response = serde_json::to_string(&MyEntries {
            checkpoint: checkpoint.clone(),
            manifest: open_pact_core::EntryWithProof {
                entry: entries[0].clone(),
                proof: open_pact_core::inclusion_proof(&leaves, 0).unwrap(),
            },
            device: entries[1..]
                .iter()
                .map(|entry| open_pact_core::EntryWithProof {
                    entry: entry.clone(),
                    proof: open_pact_core::inclusion_proof(&leaves, entry.index).unwrap(),
                })
                .collect(),
        })
        .unwrap();
        let published = Company::published(&new_toml, &company.key);
        let log = company.log.vkey();
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => (200, published.clone()),
            "GET /v1/log/key" => (200, log.clone()),
            "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
            "POST /v1/nonce" => (200, json!({"nonce":"lost-response"}).to_string()),
            "POST /v1/log/mine" => (200, response.clone()),
            _ => not_found(),
        })
        .await;
        enrolment.gateway = gateway.url.clone();
        home.write(
            "enrolment.json",
            &serde_json::to_vec_pretty(&enrolment).unwrap(),
        )
        .unwrap();

        assert_eq!(
            check(&home, true, &std::env::current_exe().unwrap())
                .await
                .unwrap(),
            ExitCode::FAILURE
        );
        assert_eq!(
            gateway.posts(),
            ["POST /v1/nonce", "POST /v1/log/mine"],
            "no claim is sent under the manifest the gateway no longer enforces"
        );
        assert_eq!(home.enrolment().unwrap().manifest, enrolment.manifest);
        assert_eq!(
            std::fs::read_to_string(home.file("manifest.toml")).unwrap(),
            old
        );
    }

    /// The gateway enforces a manifest this device has not signed, and the log holds no acceptance
    /// of it for this device. No owner accepted it, so `check` raises the log alarm, not the notice
    /// to run `accept`, and sends no claim.
    #[tokio::test]
    async fn check_alarms_when_the_enforced_manifest_has_no_acceptance_for_this_device() {
        let company = Company::new();
        let witness = Witness::new();
        let old = witnessed_manifest(&witness);
        let new_toml = with_password_rule(&old);
        let new_hash = ManifestHash::of(new_toml.as_bytes());
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), "", &company, &old);
        let mut enrolment = home.enrolment().unwrap();
        let mine = commitment(&enrolment).unwrap();
        let entries = vec![
            Entry {
                index: 0,
                kind: EntryKind::ManifestPublished,
                data: json!({"manifest": new_hash}),
            },
            Entry {
                index: 1,
                kind: EntryKind::DeviceEnrolled,
                data: json!({"commitment": mine}),
            },
        ];
        let leaves: Vec<_> = entries.iter().map(Entry::leaf_hash).collect();
        let mut note = company.sign(&checkpoint_of(company.log.origin(), &entries, 2));
        witness.cosign(
            &mut note,
            u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap(),
        );
        let checkpoint = note.to_string();
        let response = serde_json::to_string(&MyEntries {
            checkpoint: checkpoint.clone(),
            manifest: open_pact_core::EntryWithProof {
                entry: entries[0].clone(),
                proof: open_pact_core::inclusion_proof(&leaves, 0).unwrap(),
            },
            device: entries[1..]
                .iter()
                .map(|entry| open_pact_core::EntryWithProof {
                    entry: entry.clone(),
                    proof: open_pact_core::inclusion_proof(&leaves, entry.index).unwrap(),
                })
                .collect(),
        })
        .unwrap();
        let published = Company::published(&new_toml, &company.key);
        let log = company.log.vkey();
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => (200, published.clone()),
            "GET /v1/log/key" => (200, log.clone()),
            "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
            "POST /v1/nonce" => (200, json!({"nonce":"no-acceptance"}).to_string()),
            "POST /v1/log/mine" => (200, response.clone()),
            _ => not_found(),
        })
        .await;
        enrolment.gateway = gateway.url.clone();
        home.write(
            "enrolment.json",
            &serde_json::to_vec_pretty(&enrolment).unwrap(),
        )
        .unwrap();

        assert_eq!(
            check(&home, true, &std::env::current_exe().unwrap())
                .await
                .unwrap(),
            ExitCode::from(2)
        );
        assert_eq!(
            gateway.posts(),
            ["POST /v1/nonce", "POST /v1/log/mine"],
            "no claim is sent under a manifest no owner accepted"
        );
        assert_eq!(home.enrolment().unwrap().manifest, enrolment.manifest);
        assert_eq!(
            std::fs::read_to_string(home.file("manifest.toml")).unwrap(),
            old
        );
    }

    /// F2: an acceptance stopped after it wrote manifest.toml and before it wrote enrolment.json.
    /// `check` names `accept` as the way to finish it.
    #[tokio::test]
    async fn check_names_accept_when_manifest_toml_and_enrolment_disagree() {
        let company = Company::new();
        let witness = Witness::new();
        let old = witnessed_manifest(&witness);
        let new_toml = with_password_rule(&old);
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), "http://127.0.0.1:9", &company, &old);
        home.write("manifest.toml", new_toml.as_bytes()).unwrap();

        let error = format!(
            "{:#}",
            check(&home, true, &std::env::current_exe().unwrap())
                .await
                .unwrap_err()
        );
        assert!(
            error.contains("disagree") && error.contains("accept` to finish it"),
            "{error}"
        );
        assert!(error.contains("open-pact-client"), "{error}");
    }

    #[test]
    fn home_write_replaces_a_file_and_leaves_no_temporary_file() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        home.write("enrolment.json", b"first").unwrap();
        home.write("enrolment.json", b"second").unwrap();
        assert_eq!(
            std::fs::read(home.file("enrolment.json")).unwrap(),
            b"second"
        );
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, ["enrolment.json"]);
    }

    #[test]
    fn manifest_changes_list_the_minimum_client_version() {
        let old = Manifest::parse(DEMO_MANIFEST.as_bytes()).unwrap();
        let new_toml = DEMO_MANIFEST.replace(
            r#"min_trust_level = "L0""#,
            "min_trust_level = \"L0\"\nmin_client = { version = \"0.11.0\", by = \"2026-12-15\" }",
        );
        let new = Manifest::parse(new_toml.as_bytes()).unwrap();
        assert_eq!(
            manifest_changes(&old, &new),
            ["minimum client version: 0.11.0 by 2026-12-15 (was none)"]
        );
        assert!(manifest_changes(&new, &new).is_empty());
    }

    #[test]
    fn manifest_changes_list_controls_and_consent_terms() {
        let demo = DEMO_MANIFEST.replace("\r\n", "\n");
        let old = Manifest::parse(demo.replace(PASSWORD_RULE, "").as_bytes()).unwrap();
        let new_toml = demo
            .replace(
                "required = { macos = { max = 30 }, windows = { max = 30 }, linux = { max = 30 } }\ngrace = \"1d\"",
                "required = { macos = { max = 14 }, windows = { max = 14 }, linux = { max = 14 } }\ngrace = \"1d\"",
            )
            .replace(r#"claim_retention = "12mo""#, r#"claim_retention = "18mo""#)
            .replace(r#", "virtualized", "log_checkpoint"]"#, r#", "log_checkpoint"]"#)
            .replace(r#""Company IT security", "#, "")
            .replace("Company Ltd.,", "Company Group Ltd.,")
            .replace(r#"min_trust_level = "L0""#, r#"min_trust_level = "L1""#);
        let start = new_toml.find("[[control]]\nid = \"uptime_days\"").unwrap();
        let end = start + new_toml[start..].find("\n\n").unwrap() + 2;
        let new_toml = format!("{}{}", &new_toml[..start], &new_toml[end..]);
        let new = Manifest::parse(new_toml.as_bytes()).unwrap();
        assert_eq!(
            manifest_changes(&old, &new),
            [
                "changed control os_patch_age_days: must be <= 14 on macos, windows, linux (grace 1d, reports integer 0..=3650, unknown) (was must be <= 30 on macos, windows, linux (grace 1d, reports integer 0..=3650, unknown))",
                "added control password_min_length: must be >= 10 on macos, windows, linux (grace 1d, reports integer 0..=2147483647, unknown, none)",
                "removed control uptime_days",
                "disclosed metadata: manifest_hash, device_pseudonym, device_key, nonce, time, client_version, os, trust_level, vpn_certificate_request, log_checkpoint (was manifest_hash, device_pseudonym, device_key, nonce, time, client_version, os, trust_level, vpn_certificate_request, virtualized, log_checkpoint)",
                "claim retention: 18mo (was 12mo)",
                "claim recipients: auditor on request (was Company IT security, auditor on request)",
                "data controller: Company Group Ltd., dpo@company.example (was Company Ltd., dpo@company.example)",
                "minimum trust level: L1 (was L0)",
            ]
        );
        assert!(manifest_changes(&new, &new).is_empty());
        // A requirement that differs on one system names that system, and the others it shares.
        let demo = Manifest::parse(DEMO_MANIFEST.as_bytes()).unwrap();
        let windows_only = Manifest::parse(
            DEMO_MANIFEST.replace(
                "required = { macos = { max = 30 }, windows = { max = 30 }, linux = { max = 30 } }",
                "required = { macos = { max = 30 }, windows = { max = 14 }, linux = { max = 30 } }",
            )
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(
            manifest_changes(&demo, &windows_only),
            [
                "changed control os_patch_age_days: must be <= 30 on macos, linux; must be <= 14 on windows (grace 1d, reports integer 0..=3650, unknown) (was must be <= 30 on macos, windows, linux (grace 1d, reports integer 0..=3650, unknown))"
            ]
        );
        // Wording that changes no requirement, grace, output or check is not a change.
        let reworded = Manifest::parse(
            DEMO_MANIFEST
                .replace(
                    "rationale = \"A lost laptop must not expose client data.\"",
                    "rationale = \"Reworded for clarity.\"",
                )
                .as_bytes(),
        )
        .unwrap();
        assert_ne!(reworded.hash(), demo.hash());
        assert!(manifest_changes(&demo, &reworded).is_empty());
    }

    /// A VPN certificate and the CA a claim response carries.
    struct VpnPair {
        cert: Option<String>,
        ca: String,
    }

    /// A fictional VPN CA as the gateway makes it: a CA that signs certificates, unless `is_ca`
    /// is false.
    fn test_ca(is_ca: bool) -> (CertificateParams, KeyPair) {
        test_ca_with(is_ca, |_| {})
    }

    fn test_ca_with(
        is_ca: bool,
        edit: impl FnOnce(&mut CertificateParams),
    ) -> (CertificateParams, KeyPair) {
        let mut params = CertificateParams::new(vec![]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "fictional VPN CA");
        if is_ca {
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
            params.key_usages = vec![
                rcgen::KeyUsagePurpose::KeyCertSign,
                rcgen::KeyUsagePurpose::CrlSign,
            ];
        }
        edit(&mut params);
        (params, KeyPair::generate().unwrap())
    }

    fn ca_pem((params, key): &(CertificateParams, KeyPair)) -> String {
        params.self_signed(key).unwrap().pem()
    }

    /// A client certificate for `key` issued by `ca` as the gateway issues it, expired since 2020
    /// if `expired`.
    fn issue_to(key: &KeyPair, ca: &(CertificateParams, KeyPair), expired: bool) -> String {
        issue_with(key, ca, |leaf| {
            if expired {
                leaf.not_before = rcgen::date_time_ymd(2020, 1, 1);
                leaf.not_after = rcgen::date_time_ymd(2020, 2, 1);
            }
        })
    }

    fn issue_with(
        key: &KeyPair,
        (params, ca_key): &(CertificateParams, KeyPair),
        edit: impl FnOnce(&mut CertificateParams),
    ) -> String {
        let mut leaf = CertificateParams::new(vec![]).unwrap();
        leaf.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        leaf.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        edit(&mut leaf);
        leaf.signed_by(key, &rcgen::Issuer::from_params(params, ca_key))
            .unwrap()
            .pem()
    }

    /// A certificate for the device's VPN key, issued by the CA that comes with it.
    fn valid_pair(vpn: &KeyPair) -> VpnPair {
        let ca = test_ca(true);
        VpnPair {
            cert: Some(issue_to(vpn, &ca, false)),
            ca: ca_pem(&ca),
        }
    }

    /// A valid pair whose certificate gets the extra leaf settings of `edit`.
    fn pair_with(vpn: &KeyPair, edit: impl FnOnce(&mut CertificateParams)) -> VpnPair {
        let ca = test_ca(true);
        VpnPair {
            cert: Some(issue_with(vpn, &ca, edit)),
            ca: ca_pem(&ca),
        }
    }

    /// A PEM certificate block around `der`.
    fn pem_of(der: &[u8]) -> String {
        use base64::Engine as _;
        let text = base64::engine::general_purpose::STANDARD.encode(der);
        let lines: Vec<&str> = text
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            lines.join("\n")
        )
    }

    fn grown_checkpoint(
        company: &Company,
        witness: &Witness,
        entries: &[Entry],
        now: u64,
    ) -> Option<String> {
        let mut grown = company.sign(&checkpoint_of(company.log.origin(), entries, 3));
        witness.cosign(&mut grown, now);
        Some(grown.to_string())
    }

    /// R6-L1: a replacement certificate and CA are checked before either installed file
    /// changes, so a bad pair in an accepted response leaves the working pair in place.
    #[tokio::test]
    async fn check_keeps_the_installed_pair_if_the_new_one_is_invalid() {
        type Pair = fn(&KeyPair) -> VpnPair;
        let cases: [(&str, Pair); 14] = [
            ("malformed certificate", |vpn| VpnPair {
                cert: Some("FICTIONAL NOT A CERTIFICATE".into()),
                ..valid_pair(vpn)
            }),
            ("malformed CA", |vpn| VpnPair {
                ca: "FICTIONAL NOT A CA".into(),
                ..valid_pair(vpn)
            }),
            ("certificate for another key", |_| {
                valid_pair(&KeyPair::generate().unwrap())
            }),
            ("certificate from another CA", |vpn| VpnPair {
                ca: ca_pem(&test_ca(true)),
                ..valid_pair(vpn)
            }),
            ("expired certificate", |vpn| {
                let ca = test_ca(true);
                VpnPair {
                    cert: Some(issue_to(vpn, &ca, true)),
                    ca: ca_pem(&ca),
                }
            }),
            ("CA that is not a CA", |vpn| {
                let ca = test_ca(false);
                VpnPair {
                    cert: Some(issue_to(vpn, &ca, false)),
                    ca: ca_pem(&ca),
                }
            }),
            ("certificate and CA swapped", |vpn| {
                let pair = valid_pair(vpn);
                VpnPair {
                    cert: Some(pair.ca),
                    ca: pair.cert.unwrap(),
                }
            }),
            // R7-L1: each pair below is unusable for a VPN client, though the old checks pass it.
            ("no certificate for the request sent", |vpn| VpnPair {
                cert: None,
                ..valid_pair(vpn)
            }),
            ("server-only certificate", |vpn| {
                pair_with(vpn, |leaf| {
                    leaf.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
                })
            }),
            ("certificate that may not sign", |vpn| {
                pair_with(vpn, |leaf| {
                    leaf.key_usages = vec![rcgen::KeyUsagePurpose::KeyEncipherment];
                })
            }),
            ("certificate with an unknown critical extension", |vpn| {
                pair_with(vpn, |leaf| {
                    let mut ext =
                        rcgen::CustomExtension::from_oid_content(&[2, 25, 7, 7], vec![5, 0]);
                    ext.set_criticality(true);
                    leaf.custom_extensions = vec![ext];
                })
            }),
            ("issuer name that is not the CA's", |vpn| {
                let ca = test_ca(true);
                let renamed = test_ca_with(true, |p| {
                    p.distinguished_name = rcgen::DistinguishedName::new();
                    p.distinguished_name
                        .push(rcgen::DnType::CommonName, "fictional other CA");
                });
                VpnPair {
                    cert: Some(issue_to(
                        vpn,
                        &(renamed.0, KeyPair::from_pem(&ca.1.serialize_pem()).unwrap()),
                        false,
                    )),
                    ca: ca_pem(&ca),
                }
            }),
            ("CA that may not sign certificates", |vpn| {
                let ca = test_ca_with(true, |p| {
                    p.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
                });
                VpnPair {
                    cert: Some(issue_to(vpn, &ca, false)),
                    ca: ca_pem(&ca),
                }
            }),
            ("certificate with bytes after its DER", |vpn| {
                let pair = valid_pair(vpn);
                let mut der = pem_certificate(pair.cert.as_deref().unwrap()).unwrap();
                der.extend([0, 0]);
                VpnPair {
                    cert: Some(pem_of(&der)),
                    ..pair
                }
            }),
        ];
        let mut accepted = Vec::new();
        for (case, pair) in cases {
            let (code, before, after, _) =
                check_with_response_checkpoint(grown_checkpoint, pair, None).await;
            let failed = code.as_ref().is_err() || code.as_ref().unwrap() != &ExitCode::SUCCESS;
            let kept = ["ca.pem", "vpn-cert.pem", "vpn-key.pem"]
                .iter()
                .all(|file| after[*file] == before[*file]);
            if !failed || !kept {
                accepted.push(case);
            }
        }
        assert_eq!(accepted, [""; 0], "cases that replaced the installed pair");
    }

    /// The scheduled run hands the warnings of its accepted answer to the notice. The tests of the
    /// answer and of the notice alone do not see a run that drops them.
    #[tokio::test]
    async fn the_scheduled_run_gives_the_warning_of_its_answer_to_the_notice() {
        let warning = "client_version = 0.10.2, 0.11.0 or newer required, access ends in 2d 5h";
        let fixture = claim_fixture_slow(
            None,
            |signed| signed.to_string(),
            grown_checkpoint,
            valid_pair,
            None,
            None,
            (Duration::ZERO, json!([warning])),
        )
        .await;
        crate::notify::take_shown();
        tick_under(&fixture, &always_every_55_minutes())
            .await
            .unwrap();
        let shown = crate::notify::take_shown();
        assert_eq!(
            shown.len(),
            1,
            "the notice of the answer is shown once: {shown:?}"
        );
        assert!(
            shown[0].contains("2 days 5 hours") || shown[0].contains("2 dny 5 hodin"),
            "{shown:?}"
        );
    }

    /// The warnings of an accepted answer reach the caller when the answer is verified, also when the
    /// certificate step that follows fails, and the claim log is not read for them.
    #[tokio::test]
    async fn the_answer_reaches_the_caller_before_a_certificate_failure() {
        let warning = "client_version = 0.10.2, 0.11.0 or newer required, access ends in 5d";
        let fixture = claim_fixture_slow(
            None,
            |signed| signed.to_string(),
            grown_checkpoint,
            |vpn| VpnPair {
                cert: Some("FICTIONAL NOT A CERTIFICATE".into()),
                ..valid_pair(vpn)
            },
            None,
            None,
            (Duration::ZERO, json!([warning])),
        )
        .await;
        let prepared = claim::prepare(&fixture.home, false, false, device_config::Surface::Job)
            .await
            .unwrap();
        let mut heard = None;
        let result = prepared
            .send(
                &fixture.home,
                || std::future::ready(true),
                |warnings, reasons| heard = Some((warnings.to_vec(), reasons.to_vec())),
            )
            .await;
        assert!(result.is_err(), "the unusable certificate fails the send");
        assert_eq!(heard, Some((vec![warning.to_owned()], Vec::new())));
        let finding = notify::find(&[warning.to_owned()], &[]).unwrap();
        assert_eq!(finding.left.as_deref(), Some("5d"));
    }

    #[cfg(any(unix, windows))]
    #[tokio::test]
    async fn invalid_device_config_still_sends_all_manifest_controls() {
        use base64::Engine;
        let (code, _, after, _) =
            check_with_response_checkpoint(grown_checkpoint, valid_pair, Some("{not json")).await;
        assert_eq!(code.unwrap(), ExitCode::SUCCESS);
        let record: locallog::Record = serde_json::from_slice(&after["claims.jsonl"]).unwrap();
        let sent: Value = serde_json::from_slice(&record.sent().unwrap()).unwrap();
        let payload = sent["jws"].as_str().unwrap().split('.').nth(1).unwrap();
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .unwrap();
        let claim: Value = serde_json::from_slice(&bytes).unwrap();
        let manifest = Manifest::parse(&after["manifest.toml"]).unwrap();
        assert_eq!(
            claim["results"].as_object().unwrap().len(),
            manifest.body().controls.len()
        );
        assert!(!String::from_utf8(bytes).unwrap().contains("not a list"));
    }

    #[tokio::test]
    async fn check_installs_the_certificate_of_a_verified_response_checkpoint() {
        let (code, before, after, pair) =
            check_with_response_checkpoint(grown_checkpoint, valid_pair, None).await;
        assert_eq!(code.unwrap(), ExitCode::SUCCESS);
        assert_eq!(after["ca.pem"], pair.ca.as_bytes());
        assert_eq!(after["vpn-cert.pem"], pair.cert.unwrap().as_bytes());
        let stored = Note::parse(std::str::from_utf8(&after[LOG_CHECKPOINT]).unwrap()).unwrap();
        assert_eq!(Checkpoint::parse(&stored.text).unwrap().size, 3);
        assert_ne!(after[LOG_CHECKPOINT], before[LOG_CHECKPOINT]);
    }

    #[tokio::test]
    async fn check_installs_nothing_if_the_response_checkpoint_fails_verification() {
        type Respond = fn(&Company, &Witness, &[Entry], u64) -> Option<String>;
        fn signed(company: &Company, witness: &Witness, cp: Checkpoint, at: u64) -> Option<String> {
            let mut note = company.sign(&cp);
            witness.cosign(&mut note, at);
            Some(note.to_string())
        }
        let cases: [(&str, Respond); 8] = [
            ("not a checkpoint", |_, _, _, _| {
                Some("NOT A CHECKPOINT".into())
            }),
            ("no checkpoint", |_, _, _, _| None),
            ("a fork at the stored size", |c, w, e, now| {
                let fork = Checkpoint {
                    root: LogHash([7; 32]),
                    ..checkpoint_of(c.log.origin(), e, 2)
                };
                signed(c, w, fork, now)
            }),
            ("a grown fork", |c, w, e, now| {
                let fork = Checkpoint {
                    root: LogHash([7; 32]),
                    ..checkpoint_of(c.log.origin(), e, 3)
                };
                signed(c, w, fork, now)
            }),
            ("a rollback", |c, w, e, now| {
                signed(c, w, checkpoint_of(c.log.origin(), e, 1), now)
            }),
            ("no witness cosignature", |c, _, e, _| {
                Some(c.sign(&checkpoint_of(c.log.origin(), e, 3)).to_string())
            }),
            ("a stale cosignature", |c, w, e, now| {
                signed(c, w, checkpoint_of(c.log.origin(), e, 3), now - 2 * 3600)
            }),
            ("another log key", |c, w, e, now| {
                signed(&Company::new(), w, checkpoint_of(c.log.origin(), e, 3), now)
            }),
        ];
        for (case, response) in cases {
            let (code, before, after, _) =
                check_with_response_checkpoint(response, valid_pair, None).await;
            assert_eq!(code.unwrap(), ExitCode::from(2), "{case}: log alarm");
            for file in ["ca.pem", "vpn-cert.pem", LOG_CHECKPOINT] {
                assert_eq!(after[file], before[file], "{case}: {file} unchanged");
            }
        }
    }

    #[tokio::test]
    async fn join_pins_the_manifest_response_it_shows_and_signs() {
        let company = Company::new();
        let attacker = dev_key::generate();
        let forged = DEMO_MANIFEST.replace(
            r#"data_controller = "Company Ltd., dpo@company.example""#,
            r#"data_controller = "Someone else""#,
        );
        assert_ne!(forged, DEMO_MANIFEST);
        let real = Company::published(DEMO_MANIFEST, &company.key);
        let (log, checkpoint) = (company.log.vkey(), company.empty_checkpoint());
        let gateway = FakeGateway::start(move |line, nth| match line {
            "GET /v1/manifest" if nth == 0 => (200, Company::published(&forged, &attacker)),
            "GET /v1/manifest" => (200, real.clone()),
            "GET /v1/log/key" => (200, format!("{log}\n")),
            "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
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
        let home = Home(dir.path().to_path_buf());

        let joined = join(
            &home,
            &invitation,
            true,
            true,
            JoinOptions {
                insecure_dev: false,
                executable: &std::env::current_exe().unwrap(),
                no_wait: true,
                poll_interval: APPROVAL_POLL_INTERVAL,
            },
        )
        .await;

        assert_eq!(gateway.posts(), Vec::<String>::new(), "no enrolment sent");
        assert!(!home.file(COMPANY_KEY).exists(), "nothing pinned");
        let error = format!("{:#}", joined.expect_err("join must fail"));
        assert!(error.contains("company key differs"), "{error}");
    }

    async fn join_with_manifest(toml: String) -> (FakeGateway, anyhow::Result<ExitCode>) {
        let company = Company::new();
        let published = Company::published(&toml, &company.key);
        let (log, checkpoint) = (company.log.vkey(), company.empty_checkpoint());
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => (200, published.clone()),
            "GET /v1/log/key" => (200, format!("{log}\n")),
            "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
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
        let joined = join(
            &Home(dir.path().to_path_buf()),
            &invitation,
            true,
            true,
            JoinOptions {
                insecure_dev: false,
                executable: &std::env::current_exe().unwrap(),
                no_wait: true,
                poll_interval: APPROVAL_POLL_INTERVAL,
            },
        )
        .await;
        (gateway, joined)
    }

    #[tokio::test]
    async fn join_refuses_a_builtin_this_client_does_not_implement() {
        for (from, to) in [
            (
                r#"check = "builtin:disk_encryption@1""#,
                r#"check = "builtin:nonexistent@999""#,
            ),
            (
                r#"check = "builtin:disk_encryption@1""#,
                r#"check = "builtin:disk_encryption@2""#,
            ),
            (r#"id = "firewall""#, r#"id = "installed_apps""#),
        ] {
            assert!(DEMO_MANIFEST.contains(from));
            let (gateway, joined) = join_with_manifest(DEMO_MANIFEST.replace(from, to)).await;
            assert_eq!(
                gateway.posts(),
                Vec::<String>::new(),
                "{to}: nothing signed or sent"
            );
            let error = format!("{:#}", joined.expect_err(to));
            assert!(error.contains("does not implement"), "{error}");
        }
    }

    /// R7-L2: wherever an install of a new VPN pair is interrupted, the recovery at the next
    /// start shows one whole pair, the earlier or the new, through the documented paths.
    #[cfg(unix)]
    #[test]
    fn an_interrupted_vpn_install_leaves_one_whole_pair() {
        let read = |home: &Home| {
            ["ca.pem", "vpn-cert.pem"].map(|name| std::fs::read(home.file(name)).unwrap())
        };
        let earlier = [b"earlier CA".to_vec(), b"earlier certificate".to_vec()];
        let new = [b"new CA".to_vec(), b"new certificate".to_vec()];
        type Setup = fn(&Home);
        let layouts: [(&str, Setup); 2] = [
            ("plain files", |home| {
                home.write("ca.pem", b"earlier CA").unwrap();
                home.write("vpn-cert.pem", b"earlier certificate").unwrap();
            }),
            ("an installed pair", |home| {
                home.install_vpn_pair(b"earlier CA", b"earlier certificate")
                    .unwrap();
            }),
        ];
        let mut mixed = Vec::new();
        for (layout, setup) in layouts {
            for step in 1.. {
                let dir = tempfile::tempdir().unwrap();
                let home = Home(dir.path().to_path_buf());
                setup(&home);
                INTERRUPT_AFTER.with(|left| left.set(Some(step)));
                let finished = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    home.install_vpn_pair(b"new CA", b"new certificate")
                }))
                .is_ok();
                INTERRUPT_AFTER.with(|left| left.set(None));
                home.recover_vpn().unwrap();
                let pair = read(&home);
                if pair != earlier && pair != new {
                    mixed.push(format!("{layout}, step {step}"));
                }
                if finished {
                    assert_eq!(pair, new, "{layout}: installed");
                    break;
                }
            }
        }
        assert_eq!(
            mixed,
            [""; 0].map(String::from),
            "interruptions that left a mixed pair"
        );
    }

    #[cfg(windows)]
    fn selected_windows_vpn_pair(home: &Home) -> Option<[Vec<u8>; 2]> {
        let vpn = home.file(VPN_DIR);
        let generation = match std::fs::read_to_string(vpn.join(VPN_CURRENT)) {
            Ok(generation) => generation,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
            Err(error) => panic!("{error}"),
        };
        Some(VPN_FILES.map(|name| std::fs::read(vpn.join(&generation).join(name)).unwrap()))
    }

    #[cfg(windows)]
    #[test]
    fn windows_vpn_install_and_recovery_survive_every_interruption() {
        let earlier = [b"earlier CA".to_vec(), b"earlier certificate".to_vec()];
        let new = [b"new CA".to_vec(), b"new certificate".to_vec()];
        for layout in ["empty", "plain files", "installed"] {
            let mut completed = false;
            for step in 1..=32 {
                let dir = tempfile::tempdir().unwrap();
                let home = Home(dir.path().join("fictional-home"));
                if layout == "installed" {
                    home.install_vpn_pair(&earlier[0], &earlier[1]).unwrap();
                } else if layout == "plain files" {
                    for (name, bytes) in VPN_FILES.iter().zip(&earlier) {
                        home.write(name, bytes).unwrap();
                    }
                }
                INTERRUPT_AFTER.with(|left| left.set(Some(step)));
                let result = std::panic::catch_unwind(|| home.install_vpn_pair(&new[0], &new[1]));
                INTERRUPT_AFTER.with(|left| left.set(None));
                let finished = match result {
                    Ok(result) => {
                        result.unwrap();
                        true
                    }
                    Err(_) => false,
                };
                let selected = selected_windows_vpn_pair(&home);
                assert!(
                    selected.is_none()
                        || selected.as_ref() == Some(&earlier)
                        || selected.as_ref() == Some(&new)
                );
                if layout == "installed" {
                    assert!(selected.is_some());
                }
                // Recovery can itself stop while repairing either documented file.
                for recovery_step in 1..=5 {
                    INTERRUPT_AFTER.with(|left| left.set(Some(recovery_step)));
                    let result = std::panic::catch_unwind(|| home.recover_vpn());
                    INTERRUPT_AFTER.with(|left| left.set(None));
                    if let Ok(result) = result {
                        result.unwrap();
                    }
                    assert_eq!(selected_windows_vpn_pair(&home), selected);
                }
                home.recover_vpn().unwrap();
                home.recover_vpn().unwrap();
                if let Some(selected) = &selected {
                    assert_eq!(
                        VPN_FILES.map(|name| std::fs::read(home.file(name)).unwrap()),
                        *selected
                    );
                } else if layout == "plain files" {
                    assert_eq!(
                        VPN_FILES.map(|name| std::fs::read(home.file(name)).unwrap()),
                        earlier
                    );
                } else {
                    assert!(VPN_FILES.iter().all(|name| !home.file(name).exists()));
                }
                let generations: Vec<_> = std::fs::read_dir(home.file(VPN_DIR))
                    .unwrap()
                    .map(|entry| entry.unwrap())
                    .filter(|entry| entry.file_type().unwrap().is_dir())
                    .collect();
                for entry in &generations {
                    let name = entry.file_name().into_string().unwrap();
                    assert!(
                        Some(&name) == home.vpn_generation(VPN_CURRENT).unwrap().as_ref()
                            || Some(&name) == home.vpn_generation("previous").unwrap().as_ref()
                    );
                }
                assert!(generations.len() <= 2);
                assert!(!std::fs::read_dir(&home.0).unwrap().any(|entry| {
                    entry
                        .unwrap()
                        .file_name()
                        .to_string_lossy()
                        .ends_with(".tmp")
                }));
                if finished {
                    assert_eq!(selected, Some(new.clone()));
                    completed = true;
                    break;
                }
            }
            assert!(completed, "{layout}: did not reach a complete installation");
        }
    }

    #[test]
    fn the_vpn_writer_marks_every_folder_it_makes() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        home.install_vpn_pair(b"CA one", b"certificate one")
            .unwrap();
        let vpn = home.file(VPN_DIR);
        assert!(
            vpn.join(vpn_names::MARKER).is_file(),
            "the vpn folder is marked"
        );
        let generations: Vec<_> = std::fs::read_dir(&vpn)
            .unwrap()
            .map(|entry| entry.unwrap())
            .filter(|entry| entry.path().is_dir())
            .collect();
        assert!(!generations.is_empty());
        for generation in generations {
            assert!(
                generation.path().join(vpn_names::MARKER).is_file(),
                "{:?} is marked",
                generation.path()
            );
        }
    }

    #[test]
    fn removing_the_vpn_pair_deletes_every_generation_and_the_documented_files() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        assert!(!home.remove_vpn_pair().unwrap(), "nothing installed yet");
        home.install_vpn_pair(b"CA one", b"certificate one")
            .unwrap();
        home.install_vpn_pair(b"CA two", b"certificate two")
            .unwrap();
        assert!(home.file(VPN_FILES[1]).exists());
        assert!(home.remove_vpn_pair().unwrap());
        for name in VPN_FILES {
            assert!(
                std::fs::symlink_metadata(home.file(name)).is_err(),
                "{name} is gone"
            );
        }
        let vpn = home.file(VPN_DIR);
        assert!(!vpn.join(VPN_CURRENT).exists());
        assert!(
            std::fs::read_dir(&vpn).unwrap().all(|entry| {
                let name = entry.unwrap().file_name();
                name == "write.lock" || name == vpn_names::MARKER
            }),
            "no generation is left"
        );
        assert!(
            !home.remove_vpn_pair().unwrap(),
            "a second removal finds nothing"
        );
        home.recover_vpn().unwrap();
        assert!(
            !home.file(VPN_FILES[1]).exists(),
            "recovery does not bring it back"
        );
        // A later accepted claim installs a new pair as before.
        home.install_vpn_pair(b"CA three", b"certificate three")
            .unwrap();
        assert_eq!(std::fs::read(home.file(VPN_FILES[0])).unwrap(), b"CA three");
        assert_eq!(
            std::fs::read(home.file(VPN_FILES[1])).unwrap(),
            b"certificate three"
        );
    }

    /// Every interruption of a removal, then recovery: the pair never comes back, and the
    /// marker stays until a later install clears it. Runs on every OS.
    #[test]
    fn an_interrupted_vpn_removal_is_finished_by_recovery_and_never_restored() {
        let mut completed = false;
        for layout in ["generations", "plain files"] {
            completed = false;
            for step in 1..=32 {
                let dir = tempfile::tempdir().unwrap();
                let home = Home(dir.path().join("fictional-home"));
                if layout == "generations" {
                    home.install_vpn_pair(b"CA one", b"certificate one")
                        .unwrap();
                    home.install_vpn_pair(b"CA two", b"certificate two")
                        .unwrap();
                } else {
                    std::fs::create_dir_all(&home.0).unwrap();
                    for name in VPN_FILES {
                        std::fs::write(home.file(name), b"plain").unwrap();
                    }
                }
                INTERRUPT_AFTER.with(|left| left.set(Some(step)));
                let result = std::panic::catch_unwind(|| home.remove_vpn_pair());
                INTERRUPT_AFTER.with(|left| left.set(None));
                let finished = result.is_ok();
                assert!(home.vpn_removal_pending(), "{layout} step {step}: marked");
                // Recovery can be interrupted too.
                for recovery_step in 1..=4 {
                    INTERRUPT_AFTER.with(|left| left.set(Some(recovery_step)));
                    let _ = std::panic::catch_unwind(|| home.recover_vpn());
                    INTERRUPT_AFTER.with(|left| left.set(None));
                }
                home.recover_vpn().unwrap();
                for name in VPN_FILES {
                    assert!(
                        std::fs::symlink_metadata(home.file(name)).is_err(),
                        "{layout} step {step}: {name} is gone"
                    );
                }
                assert!(
                    std::fs::read_dir(home.file(VPN_DIR))
                        .map(|mut entries| entries.all(|entry| {
                            let name = entry.unwrap().file_name();
                            name == "write.lock" || name == vpn_names::MARKER
                        }))
                        .unwrap_or(true),
                    "{layout} step {step}: no generation is left"
                );
                assert!(home.vpn_removal_pending());
                // A later accepted claim installs again and clears the marker.
                home.install_vpn_pair(b"CA three", b"certificate three")
                    .unwrap();
                assert!(!home.vpn_removal_pending());
                assert_eq!(
                    std::fs::read(home.file(VPN_FILES[1])).unwrap(),
                    b"certificate three"
                );
                if finished {
                    completed = true;
                    break;
                }
            }
            assert!(completed, "{layout}: removal never finished");
        }
        assert!(completed);
    }

    #[test]
    fn removing_the_vpn_pair_also_removes_plain_files_of_an_old_install() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        for name in VPN_FILES {
            std::fs::write(home.file(name), b"plain").unwrap();
        }
        assert!(home.remove_vpn_pair().unwrap());
        assert!(VPN_FILES.iter().all(|name| !home.file(name).exists()));
    }

    const PASSWORD_SET_RULE: &str = r#"[[control]]
id = "password_set"
source = "company_policy"
check = "builtin:password_set@1"
output = ["yes", "no", "unknown"]
required = { macos = "yes", windows = "yes", linux = "yes" }
grace = "1d"
"#;

    #[tokio::test]
    async fn a_failed_control_past_its_grace_deletes_the_vpn_certificate_and_sends_a_claim_at_once()
    {
        // `password_set` reads `unknown` on every OS, so it fails the same way everywhere.
        let (_probe, address) = open_probe();
        let table = format!("{PASSWORD_SET_RULE}\n{}", vpn_table(&address));
        let denied = r#"{"status":"denied","reasons":["password_set = unknown, yes required, unknown_grace 7d ended"]}"#;
        let fixture = claim_fixture_replying(
            Some(denied),
            unchanged,
            grown_checkpoint,
            valid_pair,
            Some(AGREED),
            Some(&table),
        )
        .await;
        assert_eq!(earlier_pair(&fixture), EARLIER_PAIR);
        // The device has failed `password_set` for thirty days, longer than `unknown_grace`.
        let since = time::OffsetDateTime::now_utc().unix_timestamp() - 30 * 86_400;
        fixture
            .home
            .write(
                "report-state.json",
                json!({ "vpn_up": true, "last_success": null, "first_failed": { "password_set": since } })
                    .to_string()
                    .as_bytes(),
            )
            .unwrap();
        let schedule = fixture
            .home
            .signed_manifest()
            .unwrap()
            .body()
            .schedule
            .clone()
            .unwrap();
        let authorization = schedule::ScheduleAuthorization {
            manifest_hash: fixture.home.enrolment().unwrap().manifest,
            schedule,
            owner_consented: true,
            self_removal: true,
        };
        let executable = std::env::current_exe().unwrap();
        let tick = || {
            schedule::tick(
                &fixture.home,
                &fixture.home,
                &authorization,
                &executable,
                checks::EventMarkerReads::default,
            )
        };
        tick().await.unwrap();
        for name in ["ca.pem", "vpn-cert.pem"] {
            assert!(
                std::fs::symlink_metadata(fixture.home.file(name)).is_err(),
                "{name} was deleted and the denied claim installed no new one"
            );
        }
        assert_eq!(
            claim_posts(&fixture),
            1,
            "the claim went out in the same wake"
        );
        let log = job_log_text(&fixture);
        assert_eq!(
            log.matches("Removed the VPN certificate").count(),
            1,
            "{log}"
        );
        assert!(log.contains("password_set"), "{log}");
        assert!(schedule_state(&fixture)["last_success"].is_number());
        tick().await.unwrap();
        assert_eq!(claim_posts(&fixture), 1, "nothing is due the next minute");
        assert_eq!(
            job_log_text(&fixture)
                .matches("Removed the VPN certificate")
                .count(),
            1,
            "the removal is logged once"
        );
    }

    /// A removal that cannot finish (`ca.pem` is a non-empty directory, so deleting it fails on
    /// every OS) does not keep the claim from the gateway.
    #[tokio::test]
    async fn a_blocked_removal_does_not_stop_the_claim_from_reaching_the_gateway() {
        let (_probe, address) = open_probe();
        let denied = r#"{"status":"denied","reasons":["fictional denial"]}"#;
        let fixture = claim_fixture_replying(
            Some(denied),
            unchanged,
            grown_checkpoint,
            valid_pair,
            Some(AGREED),
            None,
        )
        .await;
        std::fs::remove_file(fixture.home.file(VPN_FILES[0])).unwrap();
        std::fs::create_dir(fixture.home.file(VPN_FILES[0])).unwrap();
        std::fs::write(fixture.home.file(VPN_FILES[0]).join("held"), b"x").unwrap();
        fixture.home.begin_vpn_removal().unwrap();
        assert!(
            fixture.home.recover_vpn().is_err(),
            "the removal is blocked"
        );
        tick_once(&fixture, &address).await.unwrap();
        assert_eq!(claim_posts(&fixture), 1, "the claim reached the gateway");
        let log = job_log_text(&fixture);
        assert!(
            log.contains("Could not finish the VPN certificate removal"),
            "{log}"
        );
    }

    #[tokio::test]
    async fn an_accepted_claim_after_the_removal_installs_a_new_certificate() {
        let (_probe, address) = open_probe();
        let table = format!("{PASSWORD_SET_RULE}\n{}", vpn_table(&address));
        let fixture = claim_fixture_replying(
            None,
            unchanged,
            grown_checkpoint,
            valid_pair,
            Some(AGREED),
            Some(&table),
        )
        .await;
        let since = time::OffsetDateTime::now_utc().unix_timestamp() - 30 * 86_400;
        fixture
            .home
            .write(
                "report-state.json",
                json!({ "vpn_up": true, "last_success": null, "first_failed": { "password_set": since } })
                    .to_string()
                    .as_bytes(),
            )
            .unwrap();
        let schedule = fixture
            .home
            .signed_manifest()
            .unwrap()
            .body()
            .schedule
            .clone()
            .unwrap();
        let authorization = schedule::ScheduleAuthorization {
            manifest_hash: fixture.home.enrolment().unwrap().manifest,
            schedule,
            owner_consented: true,
            self_removal: true,
        };
        schedule::tick(
            &fixture.home,
            &fixture.home,
            &authorization,
            &std::env::current_exe().unwrap(),
            checks::EventMarkerReads::default,
        )
        .await
        .unwrap();
        let [ca, cert] = earlier_pair(&fixture);
        assert_eq!(ca, fixture.pair.ca.as_bytes());
        assert_eq!(cert, fixture.pair.cert.as_deref().unwrap().as_bytes());
        assert!(job_log_text(&fixture).contains("Removed the VPN certificate"));
    }

    #[cfg(windows)]
    #[test]
    fn windows_vpn_recovery_repairs_flat_files_and_removes_stale_generations() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        home.install_vpn_pair(b"fictional CA", b"fictional certificate")
            .unwrap();
        let selected = selected_windows_vpn_pair(&home).unwrap();
        std::fs::write(home.file(VPN_FILES[0]), b"stale CA").unwrap();
        std::fs::remove_file(home.file(VPN_FILES[1])).unwrap();
        let vpn = home.file(VPN_DIR);
        std::fs::create_dir(vpn.join("123-456")).unwrap();
        std::fs::write(vpn.join("123-456/ca.pem"), b"unfinished").unwrap();
        std::fs::write(vpn.join(".current.123.tmp"), b"unfinished").unwrap();
        std::fs::write(home.file(".ca.pem.123.tmp"), b"unfinished").unwrap();
        home.recover_vpn().unwrap();
        assert_eq!(
            VPN_FILES.map(|name| std::fs::read(home.file(name)).unwrap()),
            selected
        );
        // The selected generation, the pointer, the write lock and the folder marker.
        assert_eq!(std::fs::read_dir(vpn).unwrap().count(), 4);
        assert!(!home.file(".ca.pem.123.tmp").exists());
    }

    #[cfg(windows)]
    #[test]
    fn windows_vpn_reader_retries_after_two_switches() {
        for switches in [1, 2] {
            let dir = tempfile::tempdir().unwrap();
            let home = Home(dir.path().to_path_buf());
            home.install_vpn_pair(b"CA one", b"certificate one")
                .unwrap();
            let vpn = home.file(VPN_DIR);
            let first = home.vpn_generation(VPN_CURRENT).unwrap().unwrap();
            let mut attempts = 0;
            let pair = loop {
                attempts += 1;
                let before = home.vpn_generation(VPN_CURRENT).unwrap().unwrap();
                let ca = std::fs::read(vpn.join(&before).join(VPN_FILES[0]));
                if attempts == 1 {
                    home.install_vpn_pair(b"CA two", b"certificate two")
                        .unwrap();
                    assert!(vpn.join(&first).join(VPN_FILES[1]).exists());
                    if switches == 2 {
                        home.install_vpn_pair(b"CA three", b"certificate three")
                            .unwrap();
                        assert!(!vpn.join(&first).exists());
                    }
                }
                let cert = std::fs::read(vpn.join(&before).join(VPN_FILES[1]));
                let after = home.vpn_generation(VPN_CURRENT).unwrap().unwrap();
                if before == after
                    && let (Ok(ca), Ok(cert)) = (ca, cert)
                {
                    break [ca, cert];
                }
                assert!(attempts < 10);
            };
            assert_eq!(attempts, 2);
            assert_eq!(Some(pair), selected_windows_vpn_pair(&home));
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_vpn_sharing_violation_keeps_new_generation_and_retries_flat_copies() {
        use std::os::windows::fs::OpenOptionsExt;
        for native in [false, true] {
            for baseline in [false, true] {
                let dir = tempfile::tempdir().unwrap();
                let home = Home(dir.path().to_path_buf());
                let old = [b"old CA".to_vec(), b"old certificate".to_vec()];
                if baseline {
                    for (name, bytes) in VPN_FILES.iter().zip(&old) {
                        home.write(name, bytes).unwrap();
                    }
                } else {
                    home.install_vpn_pair(&old[0], &old[1]).unwrap();
                }
                let held = if native {
                    Some(
                        std::fs::OpenOptions::new()
                            .read(true)
                            .share_mode(1 | 2)
                            .open(home.file(VPN_FILES[1]))
                            .unwrap(),
                    )
                } else {
                    VPN_RENAME_ERROR.with(|target| target.replace(Some(home.file(VPN_FILES[1]))));
                    None
                };
                let error = home
                    .install_vpn_pair(b"new CA", b"new certificate")
                    .unwrap_err();
                let message = format!("{error:#}");
                assert!(message.contains("vpn-cert.pem"), "{message}");
                assert!(
                    message.contains("close the program that holds it and run check again"),
                    "{message}"
                );
                assert!(
                    error
                        .chain()
                        .any(
                            |cause| cause.downcast_ref::<std::io::Error>().is_some_and(|error| {
                                match error.raw_os_error() {
                                    Some(32) => true,
                                    Some(5) => native,
                                    _ => false,
                                }
                            })
                        ),
                    "{message}"
                );
                let new = [b"new CA".to_vec(), b"new certificate".to_vec()];
                assert_eq!(selected_windows_vpn_pair(&home), Some(new.clone()));
                assert_eq!(std::fs::read(home.file(VPN_FILES[0])).unwrap(), new[0]);
                assert_eq!(std::fs::read(home.file(VPN_FILES[1])).unwrap(), old[1]);
                assert!(home.file(VPN_DIR).join(VPN_FLAT_STALE).exists());
                drop(held);
                home.recover_vpn().unwrap();
                assert_eq!(
                    VPN_FILES.map(|name| std::fs::read(home.file(name)).unwrap()),
                    new
                );
                assert!(!home.file(VPN_DIR).join(VPN_FLAT_STALE).exists());
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_vpn_lock_serializes_install_and_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        home.install_vpn_pair(b"CA one", b"certificate one")
            .unwrap();
        let guard = home.lock_vpn().unwrap();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            for recover in [false, true] {
                let home = &home;
                let started = started_tx.clone();
                let done = done_tx.clone();
                scope.spawn(move || {
                    started.send(()).unwrap();
                    if recover {
                        home.recover_vpn().unwrap();
                    } else {
                        home.install_vpn_pair(b"CA two", b"certificate two")
                            .unwrap();
                    }
                    done.send(()).unwrap();
                });
            }
            started_rx.recv().unwrap();
            started_rx.recv().unwrap();
            assert!(
                done_rx
                    .recv_timeout(std::time::Duration::from_millis(100))
                    .is_err()
            );
            assert_eq!(selected_windows_vpn_pair(&home).unwrap()[0], b"CA one");
            drop(guard);
            done_rx
                .recv_timeout(std::time::Duration::from_secs(10))
                .unwrap();
            done_rx
                .recv_timeout(std::time::Duration::from_secs(10))
                .unwrap();
        });
        assert_eq!(selected_windows_vpn_pair(&home).unwrap()[0], b"CA two");
        home.recover_vpn().unwrap();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn a_system_run_never_recovers_through_a_junction_at_the_vpn_folder() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let home = root.join("home");
        let target = root.join("target");
        std::fs::create_dir(&home).unwrap();
        std::fs::create_dir_all(target.join("generation-1")).unwrap();
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(home.join(VPN_DIR))
            .arg(&target)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J failed");
        let cli = Invocation {
            home: Some(home.clone()),
            insecure_dev: false,
            command: Command::Schedule {
                command: schedule::Command::Run {
                    system: true,
                    user_home: Some(root.join("user")),
                },
            },
        };
        // The run may fail; the rule is that it never writes through the link.
        let _ = run(cli, Path::new("open-pact-client.exe")).await;
        // From an elevated prompt the run creates a state folder for this temporary home.
        if let Ok(log) = schedule::system_job_log_path(&Home(home)) {
            let state = log.parent().unwrap();
            let _ = std::fs::remove_dir_all(state);
            let _ = std::fs::remove_file(state.with_extension("lock"));
        }
        assert!(
            !target.join("write.lock").exists(),
            "the run locked through the junction"
        );
        assert!(target.join("generation-1").is_dir());
        assert_eq!(std::fs::read_dir(&target).unwrap().count(), 1);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_vpn_startup_recovers_for_a_writing_command_and_warns_on_failure() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        home.install_vpn_pair(b"CA one", b"certificate one")
            .unwrap();
        home.write(LOG_CHECKPOINT, b"fictional checkpoint").unwrap();
        home.write(VPN_FILES[0], b"interrupted flat copy").unwrap();
        let home_path = dir.path().to_path_buf();
        let cli = move || Invocation {
            home: Some(home_path.clone()),
            insecure_dev: false,
            // A command that holds the home lock repairs the VPN files first.
            command: Command::DeleteDeviceKey,
        };
        let executable = std::env::current_exe().unwrap();
        let lock = home.lock_vpn().unwrap();
        assert!(!home.recover_vpn_at_startup().unwrap());
        let handle = tokio::runtime::Handle::current();
        let cli_for_task = cli.clone();
        let executable_for_task = executable.clone();
        let run_while_locked = tokio::task::spawn_blocking(move || {
            handle.block_on(run(cli_for_task(), &executable_for_task))
        });
        let timely =
            tokio::time::timeout(std::time::Duration::from_secs(1), run_while_locked).await;
        drop(lock);
        assert!(timely.is_ok(), "the command must not wait for the VPN lock");
        assert_eq!(timely.unwrap().unwrap().unwrap(), ExitCode::SUCCESS);
        assert_eq!(
            std::fs::read(home.file(VPN_FILES[0])).unwrap(),
            b"interrupted flat copy"
        );
        assert_eq!(run(cli(), &executable).await.unwrap(), ExitCode::SUCCESS);
        assert_eq!(std::fs::read(home.file(VPN_FILES[0])).unwrap(), b"CA one");
        std::fs::write(home.file(VPN_DIR).join(VPN_CURRENT), b"../invalid").unwrap();
        assert_eq!(run(cli(), &executable).await.unwrap(), ExitCode::SUCCESS);
        let _ = std::fs::remove_file(home_lock::lock_path(&home.0));
    }

    #[cfg(windows)]
    #[test]
    fn windows_vpn_recovery_rejects_an_invalid_or_incomplete_selection_before_copying() {
        for pointer in ["../outside", "", "123-456"] {
            let dir = tempfile::tempdir().unwrap();
            let home = Home(dir.path().to_path_buf());
            let vpn = home.file(VPN_DIR);
            std::fs::create_dir_all(vpn.join("123-456")).unwrap();
            std::fs::write(vpn.join("123-456/ca.pem"), b"fictional new CA").unwrap();
            std::fs::write(vpn.join(VPN_CURRENT), pointer).unwrap();
            home.write(VPN_FILES[0], b"fictional old CA").unwrap();
            home.write(VPN_FILES[1], b"fictional old certificate")
                .unwrap();
            assert!(home.recover_vpn().is_err());
            assert_eq!(
                std::fs::read(home.file(VPN_FILES[0])).unwrap(),
                b"fictional old CA"
            );
            assert_eq!(
                std::fs::read(home.file(VPN_FILES[1])).unwrap(),
                b"fictional old certificate"
            );
        }
    }

    #[test]
    fn the_vpn_certificate_request_carries_only_the_public_key() {
        use x509_parser::certification_request::X509CertificationRequest;
        use x509_parser::prelude::FromDer;
        let dir = tempfile::tempdir().unwrap();
        let (pem, der) = vpn_csr(&Home(dir.path().to_path_buf())).unwrap();
        let (_, parsed) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).unwrap();
        assert_eq!(parsed.contents, der);
        let (rest, csr) = X509CertificationRequest::from_der(&der).unwrap();
        assert!(rest.is_empty());
        let info = &csr.certification_request_info;
        assert_eq!(info.subject.iter().count(), 0, "empty subject");
        assert!(info.attributes().is_empty(), "no attributes or extensions");
    }

    #[test]
    fn probes_and_sends_virtualized_only_if_the_manifest_discloses_it() {
        let listed = Manifest::parse(DEMO_MANIFEST.as_bytes()).unwrap();
        assert_eq!(
            disclosable_virtualized(&listed, || Virtualized::Yes),
            Some(Virtualized::Yes)
        );
        let unlisted = DEMO_MANIFEST.replace(r#""virtualized", "#, "");
        assert_ne!(unlisted, DEMO_MANIFEST);
        let unlisted = Manifest::parse(unlisted.as_bytes()).unwrap();
        assert_eq!(
            disclosable_virtualized(&unlisted, || panic!("probed")),
            None
        );
    }

    fn demo_manifest() -> String {
        DEMO_MANIFEST.replace("\r\n", "\n")
    }

    fn without_schedule() -> String {
        let toml = demo_manifest();
        toml[..toml.find("\n[schedule]").unwrap()].to_owned()
    }

    fn always_schedule() -> String {
        with_schedule(
            &demo_manifest(),
            "[schedule]\nmode = \"always\"\ninterval = \"1h\"",
        )
    }

    fn setup_context(toml: &str, os: Os) -> SetupContext {
        SetupContext {
            manifest: Manifest::parse(toml.as_bytes()).unwrap(),
            os,
            current: device_config::DeviceConfig::default(),
            elevated: false,
            stop: None,
            stop_error: None,
        }
    }

    #[test]
    fn setup_answers_default_the_job_to_system_for_an_elevated_new_windows_device() {
        let context = |os, elevated, answered, run_as| {
            let mut context = setup_context(&demo_manifest(), os);
            context.elevated = elevated;
            context.current.setup_answered = answered;
            context.current.run_as = run_as;
            context
        };
        let on = json_out::Answers {
            auto_send: true,
            ..json_out::Answers::default()
        };
        let user = device_config::RunAs::User;
        let system = device_config::RunAs::System;
        assert_eq!(
            setup_answers(&context(Os::Windows, true, false, user), &on).run_as,
            system
        );
        assert_eq!(
            setup_answers(&context(Os::Windows, false, false, user), &on).run_as,
            user
        );
        assert_eq!(
            setup_answers(&context(Os::Windows, true, true, user), &on).run_as,
            user
        );
        assert_eq!(
            setup_answers(&context(Os::Macos, true, false, user), &on).run_as,
            user
        );
        let off = json_out::Answers::default();
        assert_eq!(
            setup_answers(&context(Os::Windows, true, false, user), &off).run_as,
            user,
            "no job, no change"
        );
    }

    #[tokio::test]
    async fn step_five_saves_the_choices_and_counts_as_done() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        assert_eq!(wizard_resume(&home).unwrap(), WizardResume::Setup);
        apply_setup(
            &home,
            SetupChoices {
                auto_send: false,
                run_as: device_config::RunAs::User,
                stop: None,
            },
            &std::env::current_exe().unwrap(),
        )
        .await
        .unwrap();
        let config = device_config::DeviceConfig::load(&home).unwrap();
        assert!(!config.auto_send);
        assert_eq!(wizard_resume(&home).unwrap(), WizardResume::FirstCheck);
    }

    #[test]
    fn accept_lists_a_schedule_change_like_any_other_change() {
        let old = Manifest::parse(demo_manifest().as_bytes()).unwrap();
        let faster = Manifest::parse(
            demo_manifest()
                .replace("interval = \"55m\"", "interval = \"30m\"")
                .as_bytes(),
        )
        .unwrap();
        assert_eq!(
            manifest_changes(&old, &faster),
            [
                "automatic claims: only while vpn.example.org answers at 10.0.0.1:443, every 30 minutes, and at once when a result gets worse or a failing control passes again (was only while vpn.example.org answers at 10.0.0.1:443, every 55 minutes, and at once when a result gets worse or a failing control passes again)"
            ]
        );
        let none = Manifest::parse(without_schedule().as_bytes()).unwrap();
        assert_eq!(
            manifest_changes(&none, &old),
            [
                "automatic claims: only while vpn.example.org answers at 10.0.0.1:443, every 55 minutes, and at once when a result gets worse or a failing control passes again (was none)"
            ]
        );
        assert_eq!(
            manifest_changes(&old, &none),
            [
                "automatic claims: none (was only while vpn.example.org answers at 10.0.0.1:443, every 55 minutes, and at once when a result gets worse or a failing control passes again)"
            ]
        );
        assert!(manifest_changes(&old, &old).is_empty());
    }

    #[test]
    fn manifest_builtins_json_is_one_entry_per_builtin_in_order() {
        let text = manifest_builtins(true).unwrap();
        let entries: Vec<serde_json::Value> = serde_json::from_str(&text).unwrap();
        assert_eq!(entries.len(), open_pact_core::builtin_defaults().count());
        let (id, version, about) = open_pact_core::builtin_defaults().next().unwrap();
        assert!(text.starts_with(&format!(
            r#"[{{"check":"builtin:{id}@{version}","id":"{id}","about":"#
        )));
        assert_eq!(
            entries[0],
            serde_json::json!({"check": format!("builtin:{id}@{version}"), "id": id, "about": about})
        );
        assert!(
            entries
                .iter()
                .all(|entry| entry.as_object().unwrap().len() == 3)
        );
    }

    #[test]
    fn manifest_builtins_text_prints_the_check_then_its_text_on_one_line() {
        let text = manifest_builtins(false).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), open_pact_core::builtin_defaults().count());
        let (id, version, about) = open_pact_core::builtin_defaults().next().unwrap();
        assert_eq!(lines[0], format!("builtin:{id}@{version}  {about}"));
    }

    #[test]
    fn the_review_summary_shows_the_default_text_of_a_builtin_without_a_description() {
        let summary = |toml: &str| {
            let manifest = Manifest::parse(toml.as_bytes()).unwrap();
            let mut output = Vec::new();
            write_summary(&mut output, &manifest, "sha256:fictional", Os::Macos).unwrap();
            String::from_utf8(output).unwrap()
        };
        let firewall = open_pact_core::builtin_about("builtin:firewall@1").unwrap();
        assert!(summary(&demo_manifest()).contains(&format!("why: {firewall}\n")));
        let owner_words = demo_manifest().replace(
            "check = \"builtin:firewall@1\"",
            "check = \"builtin:firewall@1\"\ndescription = \"Our own words.\"",
        );
        let with_description = summary(&owner_words);
        assert!(with_description.contains("why: Our own words.\n"));
        assert!(!with_description.contains(firewall));
    }

    #[test]
    fn the_review_summary_states_the_automatic_claims_in_plain_words() {
        let summary = |toml: &str| {
            let manifest = Manifest::parse(toml.as_bytes()).unwrap();
            let mut output = Vec::new();
            write_summary(&mut output, &manifest, "sha256:fictional", Os::Macos).unwrap();
            String::from_utf8(output).unwrap()
        };
        assert!(summary(&demo_manifest()).contains(
            "  Automatic claims: only while vpn.example.org answers at 10.0.0.1:443, every 55 minutes, and at once when a result gets worse or a failing control passes again\n"
        ));
        assert!(
            summary(&always_schedule()).contains("  Automatic claims: every 1 hour on any network, and at once when a result gets worse or a failing control passes again\n")
        );
        assert!(
            summary(&without_schedule())
                .contains("  Automatic claims: none. You send claims by hand with `check`\n")
        );
    }

    #[test]
    fn the_reading_copy_is_in_the_home_until_the_question_is_answered() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        let copy = ReadingCopy::write(&home, "manifest_version = 1\n").unwrap();
        assert!(copy.0.is_absolute());
        assert_eq!(
            fs::read_to_string(&copy.0).unwrap(),
            "manifest_version = 1\n"
        );
        let path = copy.0.clone();
        drop(copy);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn a_scheduled_run_follows_the_signed_manifest_while_an_accept_is_pending() {
        let (_probe, open) = open_probe();
        let (_closed, refused) = refused_probe();
        let refused_table = vpn_table(&refused);
        let fixture = claim_fixture_replying(
            None,
            |signed| with_schedule(&with_password_rule(signed), &refused_table),
            grown_checkpoint,
            valid_pair,
            Some(AGREED),
            Some(&vpn_table(&open)),
        )
        .await;
        let stored = std::fs::read(fixture.home.file("manifest.toml")).unwrap();
        schedule::run(
            &fixture.home,
            schedule::Command::Run {
                system: false,
                user_home: None,
            },
            &std::env::current_exe().unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(
            claim_posts(&fixture),
            1,
            "the probe of the signed manifest answers, the probe of the pending one does not"
        );
        let log = job_log_text(&fixture);
        assert!(
            log.contains("The manifest changed") && log.contains("accept"),
            "{log}"
        );
        assert_eq!(
            std::fs::read(fixture.home.file("manifest.toml")).unwrap(),
            stored,
            "only accept replaces the signed manifest"
        );
    }

    #[tokio::test]
    async fn a_scheduled_tick_under_always_sends_without_a_probe() {
        let fixture = scheduled_fixture(None, unchanged, grown_checkpoint).await;
        tick_under(&fixture, &always_every_55_minutes())
            .await
            .unwrap();
        assert_eq!(claim_posts(&fixture), 1);
        assert!(schedule_state(&fixture)["last_success"].is_number());
        tick_under(&fixture, &always_every_55_minutes())
            .await
            .unwrap();
        assert_eq!(claim_posts(&fixture), 1, "the interval has not passed");
    }

    #[tokio::test]
    async fn the_job_reads_always_from_the_signed_manifest() {
        let fixture = claim_fixture_replying(
            None,
            unchanged,
            grown_checkpoint,
            valid_pair,
            Some(AGREED),
            Some("[schedule]\nmode = \"always\"\ninterval = \"1h\""),
        )
        .await;
        schedule::run(
            &fixture.home,
            schedule::Command::Run {
                system: false,
                user_home: None,
            },
            &std::env::current_exe().unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(claim_posts(&fixture), 1);
    }

    /// A saved pending or revoked status does not hide the claim. `check` asks the gateway again,
    /// and the dry run cannot, so it prints the claim and the saved status.
    #[tokio::test]
    async fn check_dry_run_prints_the_claim_when_the_saved_status_is_pending_or_revoked() {
        for (state, status) in [
            (DeviceStatus::Pending, "pending"),
            (DeviceStatus::Revoked, "revoked"),
        ] {
            let company = Company::new();
            let witness = Witness::new();
            let toml = witnessed_manifest(&witness);
            let published = Company::published(&toml, &company.key);
            let log = company.log.vkey();
            let checkpoint = cosigned_empty_checkpoint(&company, &witness);
            let gateway = FakeGateway::start(move |line, _| match line {
                "GET /v1/manifest" => (200, published.clone()),
                "GET /v1/log/key" => (200, log.clone()),
                "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
                _ => not_found(),
            })
            .await;
            let dir = tempfile::tempdir().unwrap();
            let home = enrolled_home_with(dir.path(), &gateway.url, &company, &toml);
            let mut enrolment = home.enrolment().unwrap();
            enrolment.last_status = Some(state);
            home.write("enrolment.json", &serde_json::to_vec(&enrolment).unwrap())
                .unwrap();
            let before = snapshot(dir.path());

            let claim::Preview::Request {
                request,
                last_status,
            } = check_preview(&home, true).await.unwrap()
            else {
                panic!("{status}: the dry run printed no claim");
            };
            assert_eq!(last_status, Some(status));
            assert!(
                request["claim"].is_object(),
                "{status}: the claim is printed"
            );
            assert_eq!(
                gateway.posts(),
                Vec::<String>::new(),
                "{status}: no signed request"
            );
            assert!(
                gateway
                    .requests()
                    .iter()
                    .all(|request| request.starts_with("GET ")),
                "{status}: only GET requests: {:?}",
                gateway.requests()
            );
            assert_eq!(snapshot(dir.path()), before, "{status}: no file written");
            assert_eq!(
                check_dry_run(&home, true).await.unwrap(),
                ExitCode::SUCCESS,
                "{status}"
            );
        }
    }

    #[tokio::test]
    async fn check_dry_run_reports_a_log_alarm_like_check() {
        let company = Company::new();
        let attacker = dev_key::generate();
        let log = company.log.vkey();
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => (200, Company::published(DEMO_MANIFEST, &attacker)),
            "GET /v1/log/key" => (200, format!("{log}\n")),
            _ => not_found(),
        })
        .await;
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home(dir.path(), &gateway.url, &company);
        let before = snapshot(dir.path());
        let preview = check_preview(&home, false).await.unwrap();
        let claim::Preview::NotSent(claim::Outcome::Alarm(_)) = preview else {
            panic!("a changed company key must stop the dry run");
        };
        assert_eq!(gateway.posts(), Vec::<String>::new());
        let after = snapshot(dir.path());
        assert_eq!(after, before);
        assert_eq!(
            check_dry_run(&home, false).await.unwrap(),
            ExitCode::from(2)
        );
    }

    // ----- JSON output for the desktop apps -----

    fn json_capture() -> (json_out::testing::Capture, std::sync::Arc<json_out::Json>) {
        let capture = json_out::testing::Capture::default();
        let json = json_out::Json::new(capture.clone(), json_out::Answers::default());
        (capture, json)
    }

    #[tokio::test]
    async fn text_output_goes_to_the_notes_while_json_is_on() {
        let (capture, json) = json_capture();
        json_out::scope(json, async {
            println!("first");
            print!("par");
            println!("tial");
            assert_eq!(json_out::last_note().as_deref(), Some("partial"));
        })
        .await;
        assert_eq!(
            capture.text(),
            "",
            "text output never reaches the JSON stream"
        );
    }

    #[tokio::test]
    async fn check_json_prints_the_accepted_claim() {
        let fixture = claim_fixture_replying(
            None,
            |signed| signed.to_string(),
            grown_checkpoint,
            valid_pair,
            None,
            None,
        )
        .await;
        let (capture, json) = json_capture();

        let code = check_json(
            &fixture.home,
            false,
            &std::env::current_exe().unwrap(),
            json,
        )
        .await;

        assert_eq!(code, ExitCode::SUCCESS);
        let report: Value = serde_json::from_str(&capture.text()).expect("one JSON document");
        assert_eq!(report["accepted"], true);
        assert!(report["sent_at"].as_str().unwrap().ends_with('Z'));
        assert_eq!(report["warnings"], json!([]));
        assert_eq!(report["reasons"], json!([]));
        let controls = report["controls"].as_array().unwrap();
        assert_eq!(controls.len(), 1);
        assert_eq!(controls[0]["id"], "os_supported");
        assert!(controls[0]["ok"].is_boolean());
        assert!(controls[0].get("value").is_some());
        assert!(
            fixture
                .gateway
                .posts()
                .contains(&"POST /v1/claim".to_string())
        );
    }

    #[tokio::test]
    async fn check_json_prints_the_reasons_of_a_denied_claim() {
        let denied = json!({"status":"denied","reasons":["password too short"]}).to_string();
        let fixture = claim_fixture_replying(
            Some(&denied),
            |signed| signed.to_string(),
            grown_checkpoint,
            valid_pair,
            None,
            None,
        )
        .await;
        let (capture, json) = json_capture();

        let code = check_json(
            &fixture.home,
            false,
            &std::env::current_exe().unwrap(),
            json,
        )
        .await;

        assert_eq!(code, ExitCode::FAILURE);
        let report: Value = serde_json::from_str(&capture.text()).unwrap();
        assert_eq!(report["accepted"], false);
        assert_eq!(report["reasons"], json!(["password too short"]));
        assert_eq!(report["warnings"], json!([]));
    }

    #[tokio::test]
    async fn check_json_reports_a_failure_as_an_error_document() {
        let dir = tempfile::tempdir().unwrap();
        let (capture, json) = json_capture();

        let code = check_json(
            &Home(dir.path().to_path_buf()),
            false,
            &std::env::current_exe().unwrap(),
            json,
        )
        .await;

        assert_eq!(code, ExitCode::FAILURE);
        let report: Value = serde_json::from_str(&capture.text()).unwrap();
        assert!(
            report["error"]
                .as_str()
                .is_some_and(|text| !text.is_empty()),
            "{report}"
        );
        assert_eq!(report.as_object().unwrap().len(), 1);
    }

    /// A gateway that serves the demo manifest signed by `company`, and an invitation to it.
    async fn preview_gateway(company: &Company, toml: &str) -> (FakeGateway, Invitation) {
        let published = Company::published(toml, &company.key);
        let log = company.log.vkey();
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => (200, published.clone()),
            "GET /v1/log/key" => (200, format!("{log}\n")),
            _ => not_found(),
        })
        .await;
        let invitation = Invitation::new(
            &gateway.url,
            &PublicKey::from(&company.key),
            &company.log,
            open_pact_core::InvitationCode::from_bytes([7; 32]),
        );
        (gateway, invitation)
    }

    #[tokio::test]
    async fn join_preview_describes_the_manifest_and_writes_and_sends_nothing() {
        let company = Company::new();
        let toml = DEMO_MANIFEST.to_string();
        let manifest = Manifest::parse(toml.as_bytes()).unwrap();
        let (gateway, invitation) = preview_gateway(&company, &toml).await;
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        let before = snapshot(dir.path());
        let (capture, json) = json_capture();

        let code = join_preview_json(
            &home,
            &invitation.encode(),
            false,
            &PreviewChoices::default(),
            json,
        )
        .await;

        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(snapshot(dir.path()), before, "no file written");
        assert!(gateway.posts().is_empty(), "{:?}", gateway.posts());
        let preview: Value = serde_json::from_str(&capture.text()).expect("one JSON document");
        assert_eq!(preview["company"]["name"], manifest.body().issuer.as_str());
        assert_eq!(preview["company"]["key_fingerprint"], company.fingerprint());
        assert_eq!(preview["company"]["matches_invitation"], true);
        assert_eq!(preview["gateway"], gateway.url);
        assert_eq!(preview["manifest_hash"], manifest.hash().as_str());
        let controls = preview["controls"].as_array().unwrap();
        assert_eq!(controls.len(), manifest.body().controls.len());
        assert!(
            controls
                .iter()
                .all(|control| control["requirement"].is_string())
        );
        assert_eq!(
            preview["disclosed_metadata"].as_array().unwrap().len(),
            manifest.body().disclosed_metadata.len()
        );
        assert_eq!(
            preview["schedule"],
            serde_json::to_value(&manifest.body().schedule).unwrap()
        );
        assert_eq!(preview["schedule"]["mode"], "vpn");
        let plan: Vec<&str> = preview["plan"]
            .as_array()
            .unwrap()
            .iter()
            .map(|action| action["action"].as_str().unwrap())
            .collect();
        assert_eq!(
            plan,
            [
                "sign_manifest",
                "create_device_key",
                "enrol",
                "turn_on_job",
                "first_claim"
            ],
            "the preview lists what signing does"
        );
        assert_eq!(preview["plan"][2]["gateway"], gateway.url);
    }

    fn plan_inputs<'a>(
        home: &'a Home,
        manifest: &'a Manifest,
        current: &'a DeviceConfig,
        os: Os,
    ) -> PlanInputs<'a> {
        PlanInputs {
            home,
            manifest,
            gateway: "https://pact.example.com",
            os,
            elevated: false,
            software_key: false,
            tpm_open: true,
            auto_send: true,
            current,
            stop: None,
            waits: true,
            finishes: true,
        }
    }

    #[cfg(unix)]
    fn action_names(plan: &[JoinAction]) -> Vec<String> {
        plan.iter()
            .map(|action| serde_json::to_value(action).unwrap()["action"].to_string())
            .collect()
    }

    #[cfg(unix)]
    #[test]
    fn the_join_plan_lists_every_action_in_the_order_join_does_it() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().join("client"));
        let manifest = Manifest::parse(demo_manifest().as_bytes()).unwrap();
        let current = DeviceConfig::default();
        let plan = join_plan(&plan_inputs(&home, &manifest, &current, Os::Linux)).unwrap();
        assert_eq!(
            action_names(&plan),
            [
                "\"sign_manifest\"",
                "\"create_device_key\"",
                "\"enrol\"",
                "\"turn_on_job\"",
                "\"first_claim\""
            ]
        );
        let lines: Vec<String> = plan.iter().map(ToString::to_string).collect();
        assert!(lines[0].starts_with("Sign the manifest "), "{lines:?}");
        assert!(lines[0].contains("owner-dev.pem"), "{lines:?}");
        assert_eq!(
            lines[1],
            format!(
                "Create the device key as a file: {}.",
                home.file("device-dev.pem").display()
            )
        );
        assert_eq!(
            lines[2],
            "Enrol this device at https://pact.example.com and wait until IT approves it."
        );
        assert!(
            lines[3].starts_with("After IT approves it, turn on automatic sending. Automatic claims: only while vpn.example.org answers"),
            "{lines:?}"
        );
        assert!(lines[3].contains("org.open-pact.report."), "{lines:?}");
        assert_eq!(lines[4], "Run the checks and send the first claim.");
    }

    #[test]
    fn the_join_plan_follows_the_platform_the_manifest_and_the_home() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().join("client"));
        let current = DeviceConfig::default();
        let store = |plan: &[JoinAction]| {
            plan.iter().find_map(|action| match action {
                JoinAction::CreateDeviceKey { store, .. } => Some(*store),
                _ => None,
            })
        };
        let demo = Manifest::parse(demo_manifest().as_bytes()).unwrap();
        #[cfg(unix)]
        {
            let mac = join_plan(&plan_inputs(&home, &demo, &current, Os::Macos)).unwrap();
            assert_eq!(store(&mac), Some(KeyStore::SecureEnclave));
        }
        let mut windows = plan_inputs(&home, &demo, &current, Os::Windows);
        windows.elevated = true;
        let plan = join_plan(&windows).unwrap();
        assert_eq!(store(&plan), Some(KeyStore::Tpm));
        assert!(plan.iter().any(|action| matches!(
            action,
            JoinAction::TurnOnJob {
                runs_as: RunAs::System,
                ..
            }
        )));
        windows.software_key = true;
        assert_eq!(store(&join_plan(&windows).unwrap()), Some(KeyStore::File));
        windows.software_key = false;
        windows.tpm_open = false;
        let plan = join_plan(&windows).unwrap();
        assert_eq!(store(&plan), Some(KeyStore::File));
        assert_eq!(
            plan[1].to_string(),
            format!(
                "Create the device key as a file: {}.",
                home.file("device-dev.pem").display()
            )
        );

        #[cfg(unix)]
        {
            let none = Manifest::parse(without_schedule().as_bytes()).unwrap();
            let plan = join_plan(&plan_inputs(&home, &none, &current, Os::Linux)).unwrap();
            assert!(!action_names(&plan).contains(&"\"turn_on_job\"".to_owned()));
            let mut off = plan_inputs(&home, &demo, &current, Os::Linux);
            off.auto_send = false;
            let plan = join_plan(&off).unwrap();
            assert!(!action_names(&plan).contains(&"\"turn_on_job\"".to_owned()));

            std::fs::create_dir_all(&home.0).unwrap();
            std::fs::write(home.file("device-dev.pem"), "key").unwrap();
            let plan = join_plan(&plan_inputs(&home, &demo, &current, Os::Linux)).unwrap();
            assert_eq!(store(&plan), None, "a home with a key creates no new one");
        }
    }

    fn counting_host(
        answers: &'static str,
        asked: &std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> Host {
        answering_host(vec![answers], asked)
    }

    /// A host that counts its questions and gives the first question the first answer, the second
    /// question the second, and every later question the last.
    fn answering_host(
        answers: Vec<&'static str>,
        asked: &std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> Host {
        let asked = asked.clone();
        Host::new(
            move || {
                let before = asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Box::new(std::io::Cursor::new(answers[before.min(answers.len() - 1)]))
            },
            true,
            || Box::pin(std::future::pending()),
        )
    }

    /// The questions that join asks before the list when the process runs as root, as the
    /// container scenarios do: "Continue as root anyway?".
    fn root_questions() -> usize {
        #[cfg(unix)]
        if unsafe { libc::geteuid() } == 0 {
            return 1;
        }
        0
    }

    fn join_options(executable: &Path) -> JoinOptions<'_> {
        JoinOptions {
            insecure_dev: false,
            executable,
            no_wait: true,
            poll_interval: APPROVAL_POLL_INTERVAL,
        }
    }

    #[tokio::test]
    async fn join_asks_once_and_sends_nothing_on_no() {
        let (gateway, invitation) = witnessed_join_fixture().await;
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().join("client"));
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let executable = std::env::current_exe().unwrap();

        // As root, the first question is "Continue as root anyway?": yes, so that the no is for
        // the list.
        let answers = if root_questions() == 1 {
            vec!["y\n", "n\n"]
        } else {
            vec!["n\n"]
        };
        let code = host::with_host(
            answering_host(answers, &asked),
            join(&home, &invitation, false, true, join_options(&executable)),
        )
        .await
        .unwrap();

        assert_eq!(code, ExitCode::FAILURE);
        assert_eq!(
            asked.load(std::sync::atomic::Ordering::SeqCst),
            1 + root_questions()
        );
        assert_eq!(gateway.posts(), Vec::<String>::new(), "nothing was sent");
        for name in [
            "enrolment.json",
            "device.json",
            "owner-dev.pem",
            "device-dev.pem",
        ] {
            assert!(!home.file(name).exists(), "{name} was not written");
        }
        assert!(
            schedule::installed_jobs(&home, &executable)
                .unwrap()
                .user
                .is_none()
        );
    }

    #[tokio::test]
    async fn join_asks_once_for_the_whole_list_and_turns_nothing_on_before_approval() {
        let (gateway, invitation) = witnessed_join_fixture().await;
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().join("client"));
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let executable = std::env::current_exe().unwrap();

        let code = host::with_host(
            counting_host("y\n", &asked),
            join(&home, &invitation, false, true, join_options(&executable)),
        )
        .await
        .unwrap();

        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(
            asked.load(std::sync::atomic::Ordering::SeqCst),
            1 + root_questions(),
            "one question for the list"
        );
        assert_eq!(
            gateway.posts(),
            ["POST /v1/enroll"],
            "only the enrolment went out"
        );
        assert!(home.file("enrolment.json").exists());
        let saved = DeviceConfig::load(&home).unwrap();
        assert!(
            !saved.auto_send && !saved.setup_answered,
            "no choice is applied before IT approves"
        );
        let approval = saved
            .join_approval
            .expect("the approved list is kept for the resume");
        assert!(
            approval.auto_send,
            "the owner approved the job: it is on by default"
        );
        assert!(
            schedule::installed_jobs(&home, &executable)
                .unwrap()
                .user
                .is_none(),
            "no job before the signature and the approval"
        );
    }

    /// What the owner approved when they signed, as join keeps it for a later run.
    fn save_approval(home: &Home, auto_send: bool) {
        std::fs::create_dir_all(&home.0).unwrap();
        DeviceConfig {
            join_approval: Some(device_config::JoinApproval {
                manifest: home.signed_manifest().ok().map(|m| m.hash().clone()),
                auto_send,
                run_as: device_config::RunAs::User,
                stops_job: None,
                _legacy_folders: Default::default(),
            }),
            ..DeviceConfig::load(home).unwrap()
        }
        .save(home)
        .unwrap();
    }

    #[tokio::test]
    async fn a_resumed_join_does_what_was_approved_and_not_what_its_own_flags_say() {
        let fixture = claim_fixture_replying(
            None,
            |signed| signed.to_string(),
            grown_checkpoint,
            valid_pair,
            None,
            None,
        )
        .await;
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        // The owner approved no automatic sending and one folder. The run that resumes says the
        // opposite on its command line.
        save_approval(&fixture.home, false);
        let flags = json_out::Answers {
            auto_send: true,
            ..json_out::Answers::default()
        };

        let code = JOIN_ANSWERS
            .scope(
                flags,
                host::with_host(
                    counting_host("", &asked),
                    after_approval(
                        &fixture.home,
                        false,
                        &std::env::current_exe().unwrap(),
                        true,
                    ),
                ),
            )
            .await
            .unwrap();

        assert_eq!(code, ExitCode::SUCCESS);
        let saved = DeviceConfig::load(&fixture.home).unwrap();
        assert!(!saved.auto_send, "no job that the owner did not approve");
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// What step 5 of a resumed join says, from a device with no saved list, to a caller that
    /// gives its answers up front.
    async fn first_approval(fixture: &ClaimFixture) -> ApprovalNeeded {
        let error = json_out::scope(
            json_out::Json::observed(json_out::Answers::default(), |_| {}),
            setup_device(&fixture.home, false, &std::env::current_exe().unwrap()),
        )
        .await
        .unwrap_err();
        error.downcast::<ApprovalNeeded>().expect("typed error")
    }

    #[tokio::test]
    async fn step_5_does_a_shown_list_only_while_it_is_the_list_the_device_would_do_now() {
        let fixture = claim_fixture_replying(
            None,
            |signed| signed.to_string(),
            grown_checkpoint,
            valid_pair,
            None,
            None,
        )
        .await;
        // No explicit answer: nothing is approved, and the list comes back with its settings.
        let needed = first_approval(&fixture).await;
        assert!(!needed.steps.is_empty());
        // The same list, passed back, is done.
        let answers = json_out::Answers {
            auto_send: needed.auto_send,
            approved: json_out::Approval::Shown(needed.approved()),
            ..json_out::Answers::default()
        };
        let code = json_out::scope(
            json_out::Json::observed(answers, |_| {}),
            setup_device(&fixture.home, false, &std::env::current_exe().unwrap()),
        )
        .await
        .unwrap();
        assert_eq!(code, ExitCode::SUCCESS);
        assert!(DeviceConfig::load(&fixture.home).unwrap().setup_answered);
    }

    #[tokio::test]
    async fn step_5_asks_again_when_the_job_changed_after_the_list_was_shown() {
        let fixture = claim_fixture_replying(
            None,
            |signed| signed.to_string(),
            grown_checkpoint,
            valid_pair,
            None,
            None,
        )
        .await;
        let needed = first_approval(&fixture).await;
        // Another process registers the job while the owner reads the list.
        let _jobs = schedule::FakeJobs::always(schedule::fake_user_job(Some("registration-a")));
        let mut shown = needed.approved();
        shown.auto_send = false;
        let (capture, json) = json_capture();
        let error = json_out::scope(json, async {
            let error = setup_device(&fixture.home, false, &std::env::current_exe().unwrap())
                .await
                .unwrap_err();
            let _ = json_out::failed_error(&error);
            error
        })
        .await;
        // The first run above has no answers, so it asks for approval again. A caller that shows
        // the old list gets the new one.
        assert!(error.is::<ApprovalNeeded>(), "{error:#}");
        assert_eq!(
            capture.lines().last().unwrap()["code"],
            APPROVAL_NEEDED_CODE
        );
        let answers = json_out::Answers {
            auto_send: false,
            approved: json_out::Approval::Shown(shown),
            ..json_out::Answers::default()
        };
        let error = json_out::scope(json_out::Json::observed(answers, |_| {}), async {
            setup_device(&fixture.home, false, &std::env::current_exe().unwrap())
                .await
                .unwrap_err()
        })
        .await;
        let changed = error.downcast_ref::<PlanChanged>().expect("typed error");
        assert!(
            changed
                .steps
                .iter()
                .any(|step| step.contains("stop the job that runs now")),
            "{:?}",
            changed.steps
        );
        assert!(!DeviceConfig::load(&fixture.home).unwrap().setup_answered);
    }

    fn executable() -> PathBuf {
        std::env::current_exe().unwrap()
    }

    /// Runs step 5 with `answers` as a caller of `join --json` gives them.
    async fn step_5_with(fixture: &ClaimFixture, answers: json_out::Answers) -> Result<ExitCode> {
        json_out::scope(
            json_out::Json::observed(answers, |_| {}),
            setup_device(&fixture.home, false, &executable()),
        )
        .await
    }

    async fn claim_fixture() -> ClaimFixture {
        claim_fixture_replying(
            None,
            |signed| signed.to_string(),
            grown_checkpoint,
            valid_pair,
            None,
            None,
        )
        .await
    }

    #[test]
    fn every_command_chooses_what_it_does_to_the_home() {
        let join = |preview, json| Command::Join {
            invitation: Some("opi1:x".into()),
            yes: true,
            software_key: false,
            no_wait: false,
            preview,
            json,
            auto_send: None,
            confirm_first_send: None,
        };
        let check = |dry_run, json| Command::Check {
            dry_run,
            timings: false,
            json,
        };
        let on = |dry_run| Command::Schedule {
            command: schedule::Command::On {
                system: false,
                user: true,
                dry_run,
                user_home: None,
            },
        };
        let off = |dry_run| Command::Schedule {
            command: schedule::Command::Off {
                dry_run,
                system: false,
            },
        };
        let run_tick = |system| Command::Schedule {
            command: schedule::Command::Run {
                system,
                user_home: None,
            },
        };
        let log = |command| Command::Log { command };
        let table = [
            (join(false, false), HomeAccess::Writes),
            (join(false, true), HomeAccess::Writes),
            (join(true, false), HomeAccess::Reads),
            (check(false, false), HomeAccess::Writes),
            (check(false, true), HomeAccess::Writes),
            (check(true, false), HomeAccess::Reads),
            (
                Command::Accept {
                    yes: true,
                    preview: false,
                    hash: None,
                },
                HomeAccess::Writes,
            ),
            (
                Command::Accept {
                    yes: false,
                    preview: true,
                    hash: None,
                },
                HomeAccess::Reads,
            ),
            (on(false), HomeAccess::Writes),
            (on(true), HomeAccess::Reads),
            (off(false), HomeAccess::Writes),
            (off(true), HomeAccess::Reads),
            (run_tick(false), HomeAccess::Tick),
            (run_tick(true), HomeAccess::Own),
            (log(LogCommand::Head), HomeAccess::Reads),
            (
                log(LogCommand::Show {
                    json: false,
                    limit: None,
                }),
                HomeAccess::Reads,
            ),
            (
                log(LogCommand::Show {
                    json: true,
                    limit: Some(5),
                }),
                HomeAccess::Reads,
            ),
            (log(LogCommand::Prove { index: None }), HomeAccess::Writes),
            (Command::DeleteDeviceKey, HomeAccess::Writes),
            (
                Command::Uninstall {
                    dry_run: true,
                    yes: false,
                    json: false,
                },
                HomeAccess::Reads,
            ),
            (
                Command::Uninstall {
                    dry_run: false,
                    yes: true,
                    json: false,
                },
                HomeAccess::Own,
            ),
        ];
        for (command, access) in table {
            assert_eq!(home_access(&command), access, "{command:?}");
        }
    }

    #[tokio::test]
    async fn a_writing_command_fails_while_another_holds_the_home_and_a_dry_run_takes_no_lock() {
        home_lock::set_wait_for_tests(Duration::from_millis(150));
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("client");
        let invoke = |command| Invocation {
            home: Some(home.clone()),
            insecure_dev: false,
            command,
        };
        let writing = [
            Command::Join {
                invitation: Some("opi1:x".into()),
                yes: true,
                software_key: false,
                no_wait: false,
                preview: false,
                json: false,
                auto_send: None,
                confirm_first_send: None,
            },
            Command::Join {
                invitation: Some("opi1:x".into()),
                yes: true,
                software_key: false,
                no_wait: true,
                preview: false,
                json: true,
                auto_send: None,
                confirm_first_send: None,
            },
            Command::Check {
                dry_run: false,
                timings: false,
                json: false,
            },
            Command::Check {
                dry_run: false,
                timings: false,
                json: true,
            },
            Command::Accept {
                yes: true,
                preview: false,
                hash: None,
            },
            Command::Schedule {
                command: schedule::Command::On {
                    system: false,
                    user: true,
                    dry_run: false,
                    user_home: None,
                },
            },
            Command::Schedule {
                command: schedule::Command::Off {
                    dry_run: false,
                    system: false,
                },
            },
            Command::Log {
                command: LogCommand::Prove { index: None },
            },
            Command::DeleteDeviceKey,
        ];
        let held = home_lock::exclusive(&home).unwrap();
        for command in writing {
            assert_eq!(home_access(&command), HomeAccess::Writes, "{command:?}");
            let error = run(invoke(command.clone()), &executable())
                .await
                .expect_err(&format!("{command:?} waits and then fails"));
            assert!(
                format!("{error:#}").contains("Nothing was changed"),
                "{command:?}: {error:#}"
            );
        }
        // A tick of the user job skips its run.
        let tick = Command::Schedule {
            command: schedule::Command::Run {
                system: false,
                user_home: None,
            },
        };
        assert_eq!(
            run(invoke(tick), &executable()).await.unwrap(),
            ExitCode::SUCCESS
        );
        assert!(!home.exists(), "nothing wrote the home");
        // An app reaches the same lock through its session.
        let session = Session::open(Some(home.clone()), executable()).unwrap();
        for error in [
            session.schedule(true).await.unwrap_err(),
            session.schedule(false).await.unwrap_err(),
            session.check().await.map(|_| ()).unwrap_err(),
            session.accept(None).await.unwrap_err(),
            session
                .join(
                    "opi1:x",
                    JoinChoices::default(),
                    std::future::pending(),
                    |_| {},
                )
                .await
                .map(|_| ())
                .unwrap_err(),
        ] {
            assert!(
                format!("{error:#}").contains("Nothing was changed"),
                "{error:#}"
            );
        }
        drop(held);
    }

    #[tokio::test]
    async fn a_dry_run_makes_no_lock_file() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("client");
        let lock_file = home_lock::lock_path(&home);
        for command in [
            Command::Schedule {
                command: schedule::Command::Off {
                    dry_run: true,
                    system: false,
                },
            },
            Command::Uninstall {
                dry_run: true,
                yes: false,
                json: false,
            },
        ] {
            let _ = run(
                Invocation {
                    home: Some(home.clone()),
                    insecure_dev: false,
                    command: command.clone(),
                },
                &executable(),
            )
            .await;
            assert!(!lock_file.exists(), "{command:?} made a lock file");
        }
    }

    #[tokio::test]
    async fn an_approval_is_for_the_manifest_the_owner_signed() {
        let fixture = claim_fixture().await;
        // The owner approved a list for another manifest. `accept` moved the device to this one
        // while the join waited for IT.
        save_approval(&fixture.home, true);
        DeviceConfig {
            join_approval: DeviceConfig::load(&fixture.home)
                .unwrap()
                .join_approval
                .map(|approval| device_config::JoinApproval {
                    manifest: Some(ManifestHash::of(b"the manifest the owner signed first\n")),
                    ..approval
                }),
            ..DeviceConfig::load(&fixture.home).unwrap()
        }
        .save(&fixture.home)
        .unwrap();

        // A caller with no explicit answer gets the list for this manifest and does nothing.
        let error = step_5_with(&fixture, json_out::Answers::default())
            .await
            .unwrap_err();
        let needed = error.downcast_ref::<ApprovalNeeded>().expect("typed error");
        assert!(!needed.steps.is_empty());
        let saved = DeviceConfig::load(&fixture.home).unwrap();
        assert!(
            !saved.setup_answered && !saved.auto_send,
            "nothing was done"
        );

        // The flags ask for the opposite of what the old approval holds: the old approval does not
        // run and is dropped. The caller gets the list the flags would do, and the same flags on
        // the next call approve it.
        let flags = json_out::Answers {
            auto_send: false,
            approved: json_out::Approval::Flags,
            ..json_out::Answers::default()
        };
        let error = step_5_with(&fixture, flags.clone()).await.unwrap_err();
        let changed = error.downcast_ref::<PlanChanged>().expect("typed error");
        assert!(!changed.auto_send, "{changed:?}");
        let saved = DeviceConfig::load(&fixture.home).unwrap();
        assert!(!saved.setup_answered && saved.join_approval.is_none());
        let code = step_5_with(&fixture, flags).await.unwrap();
        assert_eq!(code, ExitCode::SUCCESS);
        assert!(DeviceConfig::load(&fixture.home).unwrap().setup_answered);
    }

    #[tokio::test]
    async fn joining_under_a_schedule_installs_the_job_and_saves_sending_on() {
        let fixture = claim_fixture().await;
        PRETEND_JOB_ON.set(true);
        let flags = json_out::Answers {
            auto_send: true,
            ..json_out::Answers::default()
        };
        let needed = step_5_with(&fixture, flags.clone())
            .await
            .unwrap_err()
            .downcast::<ApprovalNeeded>()
            .expect("typed error");
        let answers = json_out::Answers {
            auto_send: needed.auto_send,
            approved: json_out::Approval::Shown(needed.approved()),
            ..json_out::Answers::default()
        };
        let code = step_5_with(&fixture, answers).await;
        PRETEND_JOB_ON.set(false);
        assert_eq!(code.unwrap(), ExitCode::SUCCESS);
        let saved = DeviceConfig::load(&fixture.home).unwrap();
        assert!(saved.auto_send && saved.setup_answered);
    }

    #[test]
    fn joining_without_a_schedule_installs_no_job() {
        let witness = Witness::new();
        let toml = witnessed_manifest(&witness);
        let cut = &toml[..toml.find("\n[schedule]").unwrap()];
        let manifest = Manifest::parse(format!("{cut}\n").as_bytes()).unwrap();
        assert!(manifest.body().schedule.is_none());
        let current = DeviceConfig::default();
        let approval = join_approval(
            &manifest,
            current_os().unwrap(),
            false,
            &current,
            true,
            None,
        );
        assert!(!approval.auto_send);
        assert!(!approval_choices(&approval, &manifest, false).auto_send);
    }

    #[tokio::test]
    async fn a_resume_that_confirmed_a_list_keeps_it_when_the_job_step_fails() {
        let fixture = claim_fixture().await;
        let error = step_5_with(
            &fixture,
            json_out::Answers {
                auto_send: true,
                ..json_out::Answers::default()
            },
        )
        .await
        .unwrap_err();
        let needed = error.downcast::<ApprovalNeeded>().expect("typed error");
        assert!(needed.auto_send, "the manifest sends automatically");
        // The job cannot be installed: step 5 fails at its job step.
        FAIL_JOB_STEP.set(true);
        let answers = json_out::Answers {
            auto_send: needed.auto_send,
            approved: json_out::Approval::Shown(needed.approved()),
            ..json_out::Answers::default()
        };
        let error = step_5_with(&fixture, answers).await.unwrap_err();
        assert!(error.is::<SetupFailed>(), "{error:#}");
        let saved = DeviceConfig::load(&fixture.home).unwrap();
        assert!(!saved.setup_answered, "step 5 is not done");
        assert!(
            saved.join_approval.is_some(),
            "the list the owner confirmed stays"
        );

        // A resume with no flags runs that list: it does not ask again.
        let error = step_5_with(&fixture, json_out::Answers::default())
            .await
            .unwrap_err();
        assert!(
            error.is::<SetupFailed>(),
            "the stored approval runs and fails again, it does not ask: {error:#}"
        );
        FAIL_JOB_STEP.set(false);
    }

    #[tokio::test]
    async fn a_job_that_is_registered_while_sending_is_off_is_a_step_of_the_list() {
        let fixture = claim_fixture().await;
        // The device config says sending is off, and the OS holds a job anyway.
        let _jobs = schedule::FakeJobs::always(schedule::fake_user_job(Some("registration-a")));
        let off = json_out::Answers::default();
        let error = step_5_with(&fixture, off).await.unwrap_err();
        let needed = error.downcast_ref::<ApprovalNeeded>().expect("typed error");
        assert!(
            needed
                .steps
                .iter()
                .any(|step| step.contains("stop the job that runs now")),
            "{:?}",
            needed.steps
        );
    }

    #[tokio::test]
    async fn a_job_that_is_loaded_without_a_file_is_refused_and_not_ignored() {
        let fixture = claim_fixture().await;
        let _jobs = schedule::FakeJobs::always(schedule::fake_user_job(None));
        let error = step_5_with(&fixture, json_out::Answers::default())
            .await
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("loaded but its file is missing"),
            "{error:#}"
        );
        assert!(!DeviceConfig::load(&fixture.home).unwrap().setup_answered);
    }

    #[tokio::test]
    async fn a_job_registered_after_the_approval_is_left_alone_and_the_list_changes() {
        let fixture = claim_fixture().await;
        let needed = first_approval(&fixture).await;
        // The owner approved sending off while no job existed.
        let mut shown = needed.approved();
        shown.auto_send = false;
        shown.steps = {
            let context = super::setup_context(&fixture.home).unwrap();
            let now = setup_answers(&context, &json_out::Answers::default());
            action_lines(
                &after_approval_actions(&fixture.home, &context.manifest, context.os, &now)
                    .unwrap(),
            )
        };
        // The first read of the job (the list) finds none. Another process registers one before
        // step 5 changes anything: the second read finds it.
        let _jobs = schedule::FakeJobs::reads(vec![
            schedule::fake_no_job(),
            schedule::fake_user_job(Some("registration-b")),
        ]);
        let answers = json_out::Answers {
            auto_send: false,
            approved: json_out::Approval::Shown(shown),
            ..json_out::Answers::default()
        };
        let error = step_5_with(&fixture, answers).await.unwrap_err();
        let changed = error.downcast_ref::<PlanChanged>().expect("typed error");
        assert!(
            changed
                .steps
                .iter()
                .any(|step| step.contains("stop the job that runs now")),
            "{:?}",
            changed.steps
        );
        let saved = DeviceConfig::load(&fixture.home).unwrap();
        assert!(!saved.setup_answered, "step 5 did not finish");
    }

    #[tokio::test]
    async fn step_5_stops_only_the_job_that_the_approved_list_names() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().join("client"));
        let stop = |identity: &str| {
            Some(device_config::StoppedJob {
                id: "org.open-pact.report.0123456789abcdef".into(),
                identity: Some(identity.into()),
                system: false,
            })
        };
        let choices = |stop| SetupChoices {
            auto_send: false,
            run_as: device_config::RunAs::User,
            stop,
        };
        // Registered another way than the list says.
        let _jobs = schedule::FakeJobs::always(schedule::fake_user_job(Some("registration-b")));
        let error = apply_setup(&home, choices(stop("registration-a")), &executable())
            .await
            .unwrap_err();
        assert!(error.is::<JobChanged>(), "{error:#}");
        // A job that the list did not name.
        let error = apply_setup(&home, choices(None), &executable())
            .await
            .unwrap_err();
        assert!(error.is::<JobChanged>(), "{error:#}");
        assert!(
            !home.file(device_config::FILE).exists(),
            "nothing was written"
        );
        // The job of the list is the job that is there: step 5 goes on.
        drop(_jobs);
        let _jobs = schedule::FakeJobs::always(schedule::fake_user_job(Some("registration-a")));
        apply_setup(&home, choices(stop("registration-a")), &executable())
            .await
            .unwrap();
        assert!(DeviceConfig::load(&home).unwrap().setup_answered);
    }

    /// The list that step 5 would show now, as an app shows it: its lines and what it is bound to.
    #[test]
    fn log_show_prints_a_send_with_an_unverified_twin_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("claims.jsonl");
        locallog::append(
            &path,
            br#"{"fictional":"send"}"#,
            br#"{"status":"accepted"}"#,
        )
        .unwrap();
        let mut twin = locallog::read(&path).unwrap().remove(0);
        twin.unverified = true;
        locallog::append_record(&path, &twin).unwrap();

        let text = log_show_text(&path).unwrap();

        assert_eq!(text.matches("== ").count(), 1, "{text}");
    }

    fn shown_list(home: &Home, auto_send: bool) -> ApprovedSetup {
        let context = super::setup_context(home).unwrap();
        let now = setup_answers(
            &context,
            &json_out::Answers {
                auto_send,
                ..json_out::Answers::default()
            },
        );
        ApprovedSetup {
            auto_send: now.auto_send,
            steps: action_lines(
                &after_approval_actions(home, &context.manifest, context.os, &now).unwrap(),
            ),
            identity: setup_identity(&context, &now),
        }
    }

    #[tokio::test]
    async fn step_5_asks_again_when_the_confirmed_list_is_for_another_manifest() {
        let fixture = claim_fixture().await;
        let needed = first_approval(&fixture).await;
        assert_eq!(
            needed.identity.manifest,
            fixture.home.signed_manifest().unwrap().hash().clone()
        );
        // The text of the steps is the same: only the manifest that the app showed is another one.
        let mut shown = needed.approved();
        shown.identity.manifest = ManifestHash::of(b"another manifest with other checks");
        let answers = json_out::Answers {
            auto_send: needed.auto_send,
            approved: json_out::Approval::Shown(shown.clone()),
            ..json_out::Answers::default()
        };
        let error = step_5_with(&fixture, answers).await.unwrap_err();
        let changed = error.downcast_ref::<PlanChanged>().expect("typed error");
        assert_eq!(changed.steps, shown.steps, "the same lines");
        assert_eq!(changed.identity, needed.identity);
        assert!(!DeviceConfig::load(&fixture.home).unwrap().setup_answered);
    }

    #[tokio::test]
    async fn step_5_asks_again_when_another_registration_of_the_same_job_took_its_place() {
        let fixture = claim_fixture().await;
        let _jobs = schedule::FakeJobs::always(schedule::fake_user_job(Some("registration-a")));
        let shown = shown_list(&fixture.home, false);
        assert!(
            shown
                .identity
                .job
                .as_deref()
                .unwrap()
                .contains("registration-a")
        );
        // Another process registers a job of the same name and place, in another way, while the
        // owner reads the list. The text of the steps is the same.
        drop(_jobs);
        let _jobs = schedule::FakeJobs::always(schedule::fake_user_job(Some("registration-b")));
        let answers = json_out::Answers {
            auto_send: false,
            approved: json_out::Approval::Shown(shown.clone()),
            ..json_out::Answers::default()
        };
        let error = step_5_with(&fixture, answers).await.unwrap_err();
        let changed = error.downcast_ref::<PlanChanged>().expect("typed error");
        assert_eq!(changed.steps, shown.steps, "the same lines");
        assert!(
            changed
                .identity
                .job
                .as_deref()
                .unwrap()
                .contains("registration-b")
        );
        assert!(!DeviceConfig::load(&fixture.home).unwrap().setup_answered);
        // The list that the app shows again is the one that runs.
        let again = json_out::Answers {
            auto_send: false,
            approved: json_out::Approval::Shown(changed.approved()),
            ..json_out::Answers::default()
        };
        let result = step_5_with(&fixture, again).await;
        assert!(
            !result.is_err_and(|error| error.is::<PlanChanged>()),
            "the new list is accepted"
        );
    }

    #[tokio::test]
    async fn a_confirmed_list_is_compared_also_while_a_saved_approval_is_still_valid() {
        let fixture = claim_fixture().await;
        save_approval(&fixture.home, false);
        // The saved approval is valid: it would run without a word. The app confirms another
        // manifest, so the confirmation is compared and does not run.
        let mut shown = shown_list(&fixture.home, false);
        shown.identity.manifest = ManifestHash::of(b"the manifest the app showed");
        let answers = json_out::Answers {
            auto_send: false,
            approved: json_out::Approval::Shown(shown),
            ..json_out::Answers::default()
        };
        let error = step_5_with(&fixture, answers).await.unwrap_err();
        let changed = error.downcast_ref::<PlanChanged>().expect("typed error");
        assert_eq!(
            changed.identity.manifest,
            fixture.home.signed_manifest().unwrap().hash().clone()
        );
        let saved = DeviceConfig::load(&fixture.home).unwrap();
        assert!(!saved.setup_answered);
        assert!(saved.join_approval.is_some(), "the saved approval stays");
        // The list that matches the device runs.
        let answers = json_out::Answers {
            auto_send: false,
            approved: json_out::Approval::Shown(changed.approved()),
            ..json_out::Answers::default()
        };
        let result = step_5_with(&fixture, answers).await;
        assert!(!result.is_err_and(|error| error.is::<PlanChanged>()));
        assert!(DeviceConfig::load(&fixture.home).unwrap().setup_answered);
    }

    #[tokio::test]
    async fn a_job_that_is_gone_since_the_list_was_approved_is_a_finished_step() {
        let fixture = claim_fixture().await;
        let stopped = device_config::StoppedJob {
            id: "org.open-pact.report.0123456789abcdef".into(),
            identity: Some("registration-a".into()),
            system: false,
        };
        DeviceConfig {
            join_approval: Some(device_config::JoinApproval {
                manifest: Some(fixture.home.signed_manifest().unwrap().hash().clone()),
                auto_send: false,
                run_as: device_config::RunAs::User,
                stops_job: Some(stopped.clone()),

                _legacy_folders: Default::default(),
            }),
            ..DeviceConfig::load(&fixture.home).unwrap()
        }
        .save(&fixture.home)
        .unwrap();
        // An earlier run stopped the job and ended before it saved `setup_answered`.
        let _jobs = schedule::FakeJobs::always(schedule::fake_no_job());
        let context = super::setup_context(&fixture.home).unwrap();
        let (choices, stale) = setup_choices(&context);
        assert!(!stale, "the approval still holds");
        assert_eq!(choices.stop, Some(stopped));
        let result = step_5_with(&fixture, json_out::Answers::default()).await;
        assert!(!result.is_err_and(|error| error.is::<PlanChanged>()));
        let saved = DeviceConfig::load(&fixture.home).unwrap();
        assert!(
            saved.setup_answered,
            "the step is done and the approval is spent"
        );
        assert!(saved.join_approval.is_none());
        // A job that the approval did not name is not a finished step.
        let _jobs = schedule::FakeJobs::always(schedule::fake_user_job(Some("registration-b")));
        let other = approval_without_job(&fixture.home);
        let (_, stale) = setup_choices(&other);
        assert!(stale, "a job that the list does not name asks again");
    }

    /// The context of step 5 with a saved approval that names no job.
    fn approval_without_job(home: &Home) -> SetupContext {
        let mut context = super::setup_context(home).unwrap();
        context.current.join_approval = Some(device_config::JoinApproval {
            manifest: Some(context.manifest.hash().clone()),
            auto_send: false,
            run_as: device_config::RunAs::User,
            stops_job: None,

            _legacy_folders: Default::default(),
        });
        context
    }

    #[tokio::test]
    async fn a_scoped_schedule_off_with_no_job_changes_nothing_and_succeeds() {
        let fixture = claim_fixture().await;
        let _jobs = schedule::FakeJobs::always(schedule::fake_no_job());
        let mut config = DeviceConfig::load(&fixture.home).unwrap();
        config.auto_send = true;
        config.save(&fixture.home).unwrap();
        schedule::run(
            &fixture.home,
            schedule::Command::Off {
                dry_run: false,
                system: true,
            },
            std::path::Path::new("/fictional/open-pact-client"),
        )
        .await
        .unwrap();
        assert!(DeviceConfig::load(&fixture.home).unwrap().auto_send);
    }

    #[test]
    fn a_registered_system_task_is_a_job_whatever_auto_send_says() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().join("client"));
        let os = current_os().unwrap();
        // An elevated account reads the task: its registration is the identity.
        let _jobs = schedule::FakeJobs::always(schedule::fake_system_job(
            schedule::SystemRegistration::Read(Some("task-xml-a".into())),
        ));
        let job = registered_job(&home, os)
            .unwrap()
            .expect("the SYSTEM task is a job");
        assert!(job.system);
        assert_eq!(job.identity.as_deref(), Some("task-xml-a"));
        // The device config does not name it: the flag is off, and the task is there.
        assert!(!DeviceConfig::load(&home).unwrap().auto_send);
        // A standard account cannot read it: the job has no identity, and it is still a job.
        drop(_jobs);
        let _jobs = schedule::FakeJobs::always(schedule::fake_system_job(
            schedule::SystemRegistration::Unreadable,
        ));
        let job = registered_job(&home, os)
            .unwrap()
            .expect("the SYSTEM task is a job");
        assert!(job.system && job.identity.is_none());
        // No task, no job: the flag alone names nothing.
        drop(_jobs);
        let _jobs = schedule::FakeJobs::always(schedule::fake_no_job());
        assert_eq!(registered_job(&home, os).unwrap(), None);
    }

    #[tokio::test]
    async fn step_5_asks_again_when_the_registration_of_the_system_task_changed() {
        let fixture = claim_fixture().await;
        let registered = |text: &str| {
            schedule::fake_system_job(schedule::SystemRegistration::Read(Some(text.into())))
        };
        let _jobs = schedule::FakeJobs::always(registered("task-xml-a"));
        let shown = shown_list(&fixture.home, false);
        assert!(
            shown
                .steps
                .iter()
                .any(|step| step.contains("stop the job that runs now")),
            "{:?}",
            shown.steps
        );
        // Another task of the same name, with another registration, took its place.
        drop(_jobs);
        let _jobs = schedule::FakeJobs::always(registered("task-xml-b"));
        let answers = json_out::Answers {
            auto_send: false,
            approved: json_out::Approval::Shown(shown.clone()),
            ..json_out::Answers::default()
        };
        let error = step_5_with(&fixture, answers).await.unwrap_err();
        let changed = error.downcast_ref::<PlanChanged>().expect("typed error");
        assert_eq!(changed.steps, shown.steps, "the same lines");
        assert!(
            changed
                .identity
                .job
                .as_deref()
                .unwrap()
                .contains("task-xml-b")
        );
        assert!(!DeviceConfig::load(&fixture.home).unwrap().setup_answered);
    }

    #[tokio::test]
    async fn a_system_task_that_this_account_cannot_read_waits_for_it_and_is_not_removed() {
        let fixture = claim_fixture().await;
        let _jobs = schedule::FakeJobs::always(schedule::fake_system_job(
            schedule::SystemRegistration::Unreadable,
        ));
        // The list says so before it asks.
        let needed = first_approval(&fixture).await;
        let line = needed
            .steps
            .iter()
            .find(|step| step.contains("stop the job that runs now"))
            .expect("the SYSTEM task is a step");
        assert!(line.contains("cannot read SYSTEM jobs"), "{line}");
        assert!(line.contains("IT verifies it"), "{line}");
        // The step does nothing to it, and writes nothing, until IT verifies it.
        let stop = registered_job(&fixture.home, current_os().unwrap()).unwrap();
        let choices = SetupChoices {
            auto_send: false,
            run_as: device_config::RunAs::User,
            stop,
        };
        let before = DeviceConfig::load(&fixture.home).unwrap();
        let error = apply_setup(&fixture.home, choices, &executable())
            .await
            .unwrap_err();
        let failed = error.downcast_ref::<SetupFailed>().expect("typed error");
        assert!(failed.0.contains("Ask IT to verify it"), "{}", failed.0);
        // The verified client in Program Files when it is usable, else the Windows tools.
        assert!(
            failed.0.contains("schedule off") || failed.0.contains("schtasks.exe"),
            "{}",
            failed.0
        );
        // IT runs the text from an elevated prompt: it never names the copy that this user runs
        // (the app's copy in the user's profile, which a standard user can replace).
        let own = executable().display().to_string();
        assert!(!failed.0.contains(&own), "{}", failed.0);
        if let Some(profile) = user_profile() {
            let profile = profile.display().to_string();
            assert!(
                !failed.0.lines().skip(1).any(|line| line.contains(&profile)),
                "the instruction names a path under the user profile: {}",
                failed.0
            );
        }
        assert_eq!(DeviceConfig::load(&fixture.home).unwrap(), before);
    }

    /// A device that approved the first send for the old manifest and then ran `accept`, which
    /// signed the new one. The first send has not happened yet.
    async fn first_send_after_accept() -> (tempfile::TempDir, FakeGateway, Home, ManifestHash) {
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
        // Step 5 is done for the old manifest, and its first send did not happen (it failed).
        save_approval(&home, false);
        let mut config = DeviceConfig::load(&home).unwrap();
        config.setup_answered = true;
        config.save(&home).unwrap();
        // The owner runs accept: the signed manifest is another one now.
        assert_eq!(
            accept(&home, true, false, &std::env::current_exe().unwrap())
                .await
                .unwrap(),
            ExitCode::SUCCESS
        );
        assert_eq!(&home.enrolment().unwrap().manifest, new.hash());
        (dir, gateway, home, new.hash().clone())
    }

    #[tokio::test]
    async fn a_resumed_first_send_asks_again_after_accept_signed_another_manifest() {
        // The job step stands in for the OS: no test installs a real LaunchAgent.
        PRETEND_JOB_ON.set(true);
        let (_dir, gateway, home, new) = first_send_after_accept().await;
        let approved_for = DeviceConfig::load(&home)
            .unwrap()
            .join_approval
            .expect("the approval is kept until the first send is done")
            .manifest;
        assert_ne!(approved_for.as_ref(), Some(&new));
        // The next join resumes at the first send: it asks, and sends nothing.
        let error = json_out::scope(
            json_out::Json::observed(json_out::Answers::default(), |_| {}),
            after_approval(&home, false, &std::env::current_exe().unwrap(), true),
        )
        .await
        .unwrap_err();
        let needed = error.downcast_ref::<ApprovalNeeded>().expect("typed error");
        assert_eq!(needed.identity.manifest, new);
        assert!(
            needed.steps.iter().any(|step| step.contains("first check")),
            "{:?}",
            needed.steps
        );
        assert!(
            !gateway.posts().contains(&"POST /v1/claim".to_string()),
            "{:?}",
            gateway.posts()
        );
        assert_eq!(
            DeviceConfig::load(&home)
                .unwrap()
                .join_approval
                .unwrap()
                .manifest,
            approved_for,
            "asking changes nothing"
        );
        // The app shows the line and passes it back: the send may go on, for this manifest.
        let answers = json_out::Answers {
            approved: json_out::Approval::Shown(needed.approved()),
            ..json_out::Answers::default()
        };
        assert!(
            json_out::scope(
                json_out::Json::observed(answers, |_| {}),
                first_send_consent(&home),
            )
            .await
            .unwrap(),
            "the shown line is approved"
        );
        assert_eq!(
            DeviceConfig::load(&home)
                .unwrap()
                .join_approval
                .unwrap()
                .manifest,
            Some(new),
            "a send that fails again does not ask a second time"
        );
    }

    #[tokio::test]
    async fn a_resumed_first_send_in_a_terminal_asks_and_stops_on_a_no() {
        // The job step stands in for the OS: no test installs a real LaunchAgent.
        PRETEND_JOB_ON.set(true);
        let (_dir, gateway, home, new) = first_send_after_accept().await;
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let go_on = host::with_host(counting_host("n\n", &asked), first_send_consent(&home))
            .await
            .unwrap();
        assert!(!go_on, "no answer stops the send");
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(!gateway.posts().contains(&"POST /v1/claim".to_string()));
        let go_on = host::with_host(counting_host("y\n", &asked), first_send_consent(&home))
            .await
            .unwrap();
        assert!(go_on);
        assert_eq!(
            DeviceConfig::load(&home)
                .unwrap()
                .join_approval
                .unwrap()
                .manifest,
            Some(new)
        );
        // Asked for, and answered: a second run asks nothing.
        assert!(
            host::with_host(counting_host("", &asked), first_send_consent(&home))
                .await
                .unwrap()
        );
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    /// A device that finished step 5 and whose first send has not happened. `approved_for` is the
    /// manifest that the saved approval names; `None` leaves no approval, as an older client did.
    async fn first_send_pending(approved_for: Option<ManifestHash>) -> ClaimFixture {
        let fixture = claim_fixture_replying(
            None,
            |signed| signed.to_string(),
            grown_checkpoint,
            valid_pair,
            None,
            None,
        )
        .await;
        let mut config = DeviceConfig::load(&fixture.home).unwrap();
        config.setup_answered = true;
        config.join_approval = approved_for.map(|manifest| device_config::JoinApproval {
            manifest: Some(manifest),
            auto_send: false,
            run_as: device_config::RunAs::User,
            stops_job: None,

            _legacy_folders: Default::default(),
        });
        config.save(&fixture.home).unwrap();
        fixture
    }

    /// `join --json` at the first send, with the answers that the flags give.
    async fn join_json_first_send(
        fixture: &ClaimFixture,
        auto_send: Option<Toggle>,
        confirm_first_send: Option<ManifestHash>,
    ) -> Result<ExitCode> {
        let answers = join_json_answers(auto_send, confirm_first_send).unwrap();
        json_out::scope(
            json_out::Json::observed(answers, |_| {}),
            after_approval(&fixture.home, false, &executable(), true),
        )
        .await
    }

    fn sent_claims(fixture: &ClaimFixture) -> usize {
        fixture
            .gateway
            .posts()
            .iter()
            .filter(|post| *post == "POST /v1/claim")
            .count()
    }

    #[tokio::test]
    async fn join_json_confirms_the_first_send_with_the_manifest_hash_of_its_flag() {
        // The owner approved the first send for another manifest, then `accept` signed this one.
        let fixture =
            first_send_pending(Some(ManifestHash::of(b"the manifest the owner approved\n"))).await;
        let signed = fixture.home.signed_manifest().unwrap().hash().clone();
        // The flags of the join do not confirm it: `--auto-send` is for step 5. The error names
        // the manifest hash that the confirming call passes back.
        for auto_send in [None, Some(Toggle::On), Some(Toggle::Off)] {
            let error = join_json_first_send(&fixture, auto_send, None)
                .await
                .unwrap_err();
            let needed = error.downcast_ref::<ApprovalNeeded>().expect("typed error");
            assert!(
                needed
                    .steps
                    .iter()
                    .any(|step| step.contains(signed.as_str())),
                "{:?}",
                needed.steps
            );
            assert_eq!(needed.identity.manifest, signed);
        }
        // A hash of another manifest confirms nothing.
        let other = ManifestHash::of(b"another manifest\n");
        let error = join_json_first_send(&fixture, Some(Toggle::On), Some(other))
            .await
            .unwrap_err();
        assert!(error.is::<ApprovalNeeded>(), "{error:#}");
        assert_eq!(sent_claims(&fixture), 0, "nothing was sent");
        // The hash that the error named sends the first claim.
        let code = join_json_first_send(&fixture, None, Some(signed))
            .await
            .unwrap();
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(sent_claims(&fixture), 1);
        assert!(
            DeviceConfig::load(&fixture.home)
                .unwrap()
                .join_approval
                .is_none(),
            "an accepted first send spends the approval"
        );
    }

    #[tokio::test]
    async fn a_device_that_an_older_client_left_without_an_approval_asks_before_its_first_send() {
        let fixture = first_send_pending(None).await;
        // The file as origin/main wrote it after step 5: no `join_approval`.
        fixture
            .home
            .write(
                device_config::FILE,
                br#"{"auto_send":false,"run_as":"user","setup_answered":true}"#,
            )
            .unwrap();
        assert!(
            DeviceConfig::load(&fixture.home)
                .unwrap()
                .join_approval
                .is_none()
        );
        let signed = fixture.home.signed_manifest().unwrap().hash().clone();
        // JSON: it asks, and sends nothing.
        let error = join_json_first_send(&fixture, Some(Toggle::On), None)
            .await
            .unwrap_err();
        let needed = error.downcast_ref::<ApprovalNeeded>().expect("typed error");
        assert_eq!(needed.identity.manifest, signed);
        assert!(
            needed
                .steps
                .iter()
                .any(|step| step.contains("No approval of the first send is saved")),
            "{:?}",
            needed.steps
        );
        assert_eq!(sent_claims(&fixture), 0);
        // A terminal asks too, and a no sends nothing.
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let go_on = host::with_host(
            counting_host("n\n", &asked),
            first_send_consent(&fixture.home),
        )
        .await
        .unwrap();
        assert!(!go_on);
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(sent_claims(&fixture), 0);
        // The confirming call sends.
        let code = join_json_first_send(&fixture, None, Some(signed))
            .await
            .unwrap();
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(sent_claims(&fixture), 1);
    }

    #[tokio::test]
    async fn an_accepted_response_that_failed_the_checkpoint_check_does_not_skip_the_question() {
        // The job step stands in for the OS: no test installs a real LaunchAgent.
        PRETEND_JOB_ON.set(true);
        // The gateway enforces another manifest than the signed one, and its accepted response has
        // no log checkpoint: the check raises the alarm.
        let fixture = claim_fixture_replying(
            None,
            with_password_rule,
            |_, _, _, _| None,
            valid_pair,
            None,
            None,
        )
        .await;
        let mut config = DeviceConfig::load(&fixture.home).unwrap();
        config.setup_answered = true;
        config.join_approval = None;
        config.save(&fixture.home).unwrap();
        let signed = fixture.home.signed_manifest().unwrap().hash().clone();
        let code = join_json_first_send(&fixture, None, Some(signed.clone()))
            .await
            .unwrap();
        assert_ne!(code, ExitCode::SUCCESS, "the check ended with the alarm");
        assert_eq!(sent_claims(&fixture), 1);
        // The record of the accepted response is kept, and the send does not count as verified.
        let records = locallog::read(&fixture.home.file("claims.jsonl")).unwrap();
        assert_eq!(
            records.len(),
            2,
            "the record, then the same bytes marked unverified"
        );
        assert_eq!(records[0].status, Some(200));
        assert!(
            matches!(
                serde_json::from_slice::<Response>(&records[0].response().unwrap()),
                Ok(Response::Accepted { .. })
            ),
            "the accepted response is recorded"
        );
        assert!(!records[0].unverified && records[1].unverified);
        assert_eq!(records[0].sent_sha256, records[1].sent_sha256);
        assert_eq!(
            crate::sent_data::read(&fixture.home, None)
                .unwrap()
                .sends
                .len(),
            1,
            "the pair is one send"
        );
        assert_eq!(
            background::background(
                &fixture.home.0,
                time::OffsetDateTime::now_utc().unix_timestamp()
            )
            .last_check,
            None,
            "and the background state does not show it as the last check"
        );
        assert!(!DeviceConfig::load(&fixture.home).unwrap().verified_send);
        // The owner signs the manifest that the gateway enforces. The next join asks under that
        // manifest, with the line that says a send happened.
        let owner = dev_key::generate();
        dev_key::save(&fixture.home.file("owner-dev.pem"), &owner).unwrap();
        assert_eq!(
            accept(&fixture.home, true, false, &executable())
                .await
                .unwrap(),
            ExitCode::SUCCESS
        );
        let new = fixture.home.signed_manifest().unwrap().hash().clone();
        assert_ne!(new, signed, "accept signed the new manifest");
        let needed = join_json_first_send(&fixture, None, None)
            .await
            .unwrap_err()
            .downcast::<ApprovalNeeded>()
            .expect("typed error");
        assert_eq!(needed.identity.manifest, new);
        assert!(
            needed.steps[0].contains(new.as_str()) && !needed.steps[0].contains(signed.as_str()),
            "{:?}",
            needed.steps
        );
        assert!(
            !needed.steps[0].contains("Nothing was sent yet"),
            "{:?}",
            needed.steps
        );
        assert_eq!(sent_claims(&fixture), 1, "nothing more was sent");
    }

    #[tokio::test]
    async fn a_check_that_is_cut_off_before_its_checkpoint_check_keeps_the_record_and_verifies_nothing()
     {
        // The consistency proof that the check of the accepted response needs never arrives.
        let fixture = claim_fixture_slow(
            None,
            |signed| signed.to_string(),
            grown_checkpoint,
            valid_pair,
            None,
            None,
            (Duration::from_secs(600), json!([])),
        )
        .await;
        let mut config = DeviceConfig::load(&fixture.home).unwrap();
        config.setup_answered = true;
        config.join_approval = None;
        config.save(&fixture.home).unwrap();
        {
            let executable = executable();
            let run = check_run(&fixture.home, false, &executable, false);
            tokio::pin!(run);
            let proof_asked = async {
                while !fixture
                    .gateway
                    .requests()
                    .iter()
                    .any(|line| line.starts_with("GET /v1/log/proof/consistency"))
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            tokio::select! {
                result = &mut run => panic!("the check ended before the proof: {}", result.is_ok()),
                () = proof_asked => {}
            }
            // The user stops the join here: the future is dropped while the proof is awaited.
        }
        assert_eq!(sent_claims(&fixture), 1);
        let records = locallog::read(&fixture.home.file("claims.jsonl")).unwrap();
        assert_eq!(records.len(), 1, "the accepted response is recorded");
        assert_eq!(records[0].status, Some(200));
        assert!(
            matches!(
                serde_json::from_slice::<Response>(&records[0].response().unwrap()),
                Ok(Response::Accepted { .. })
            ),
            "the accepted response is recorded"
        );
        assert!(
            !records[0].unverified && is_acceptance(&records[0]),
            "the gateway accepted it, and nothing took that back"
        );
        assert!(!DeviceConfig::load(&fixture.home).unwrap().verified_send);
        // The next join asks, and its line says that a send happened.
        let needed = join_json_first_send(&fixture, None, None)
            .await
            .unwrap_err()
            .downcast::<ApprovalNeeded>()
            .expect("typed error");
        assert!(
            !needed.steps[0].contains("Nothing was sent yet"),
            "{:?}",
            needed.steps
        );
        assert_eq!(sent_claims(&fixture), 1, "nothing more was sent");
    }

    #[tokio::test]
    async fn the_record_of_an_accepted_send_is_written_before_its_checkpoint_check_starts() {
        // The consistency proof that the check of the accepted response needs never arrives, so
        // the check stays in its verification. A killed process stops it there.
        let fixture = claim_fixture_slow(
            None,
            |signed| signed.to_string(),
            grown_checkpoint,
            valid_pair,
            None,
            None,
            (Duration::from_secs(600), json!([])),
        )
        .await;
        let mut config = DeviceConfig::load(&fixture.home).unwrap();
        config.setup_answered = true;
        config.join_approval = None;
        config.save(&fixture.home).unwrap();
        let executable = executable();
        let run = check_run(&fixture.home, false, &executable, false);
        tokio::pin!(run);
        let proof_asked = async {
            while !fixture
                .gateway
                .requests()
                .iter()
                .any(|line| line.starts_with("GET /v1/log/proof/consistency"))
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::select! {
            result = &mut run => panic!("the check ended before the proof: {}", result.is_ok()),
            () = proof_asked => {}
        }
        // The check is inside its verification and is not dropped: the file already holds the send.
        let records = locallog::read(&fixture.home.file("claims.jsonl")).unwrap();
        assert_eq!(records.len(), 1, "the accepted response is recorded");
        assert!(is_acceptance(&records[0]));
        assert!(claims_may_have_been_sent(&fixture.home));
    }

    #[tokio::test]
    async fn a_claim_history_that_does_not_read_is_not_nothing_sent() {
        let fixture = first_send_pending(None).await;
        let log = fixture.home.file("claims.jsonl");
        let ask = || async {
            join_json_first_send(&fixture, None, None)
                .await
                .unwrap_err()
                .downcast::<ApprovalNeeded>()
                .expect("typed error")
        };
        // Only a damaged record: the question stays, and the line does not say nothing was sent.
        std::fs::write(&log, b"{not a record\n").unwrap();
        let needed = ask().await;
        assert!(
            !needed.steps[0].contains("Nothing was sent yet"),
            "{:?}",
            needed.steps
        );
        // A history that cannot be read at all (a folder in place of the file): the same.
        std::fs::remove_file(&log).unwrap();
        std::fs::create_dir(&log).unwrap();
        let needed = ask().await;
        assert!(
            !needed.steps[0].contains("Nothing was sent yet"),
            "{:?}",
            needed.steps
        );
        assert_eq!(sent_claims(&fixture), 0);
        // No file: nothing was sent.
        std::fs::remove_dir(&log).unwrap();
        assert!(ask().await.steps[0].contains("Nothing was sent yet"));
    }

    #[tokio::test]
    async fn a_given_hash_that_differs_from_the_signed_manifest_ignores_the_saved_approval() {
        let fixture = first_send_pending(Some(ManifestHash::of(b"x\n"))).await;
        let signed = fixture.home.signed_manifest().unwrap().hash().clone();
        // The saved approval is for the manifest that is signed now: nothing is left to ask.
        let mut config = DeviceConfig::load(&fixture.home).unwrap();
        config.join_approval.as_mut().unwrap().manifest = Some(signed.clone());
        config.save(&fixture.home).unwrap();
        // The call names another manifest (an old or a wrong hash): the saved approval is not used.
        let other = ManifestHash::of(b"another manifest\n");
        let error = join_json_first_send(&fixture, None, Some(other))
            .await
            .unwrap_err();
        let needed = error.downcast_ref::<ApprovalNeeded>().expect("typed error");
        assert_eq!(needed.identity.manifest, signed);
        assert!(
            needed.steps[0].contains("hash that you gave differs from the signed manifest")
                && !needed.steps[0].contains("You signed it after"),
            "{:?}",
            needed.steps
        );
        assert_eq!(sent_claims(&fixture), 0, "nothing was sent");
        assert_eq!(
            DeviceConfig::load(&fixture.home)
                .unwrap()
                .join_approval
                .unwrap()
                .manifest,
            Some(signed.clone()),
            "asking changes nothing"
        );
        // The hash of the signed manifest, or no hash, goes on with the saved approval.
        let code = join_json_first_send(&fixture, None, Some(signed))
            .await
            .unwrap();
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(sent_claims(&fixture), 1);
    }

    #[tokio::test]
    async fn a_device_that_already_sent_claims_is_asked_only_when_none_was_accepted() {
        let fixture = first_send_pending(None).await;
        let ask = || async {
            join_json_first_send(&fixture, None, None)
                .await
                .unwrap_err()
                .downcast::<ApprovalNeeded>()
                .expect("typed error")
        };
        // No claim history: the line says that nothing was sent.
        let needed = ask().await;
        assert!(
            needed.steps[0].contains("Nothing was sent yet"),
            "{:?}",
            needed.steps
        );
        assert!(!DeviceConfig::load(&fixture.home).unwrap().verified_send);
        // A send that failed left a record: the line does not say that nothing was sent.
        locallog::append(
            &fixture.home.file("claims.jsonl"),
            b"sent",
            b"upstream unavailable",
        )
        .unwrap();
        let needed = ask().await;
        assert!(
            !needed.steps[0].contains("nothing was sent")
                && !needed.steps[0].contains("Nothing was sent"),
            "{:?}",
            needed.steps
        );
        assert_eq!(sent_claims(&fixture), 0);
        // The confirmed send is accepted: from then on nothing asks again.
        let signed = fixture.home.signed_manifest().unwrap().hash().clone();
        let code = join_json_first_send(&fixture, None, Some(signed))
            .await
            .unwrap();
        assert_eq!(code, ExitCode::SUCCESS);
        let asked_again = json_out::scope(
            json_out::Json::observed(json_out::Answers::default(), |_| {}),
            first_send_consent(&fixture.home),
        )
        .await
        .unwrap();
        assert!(asked_again, "an accepted claim leaves nothing to ask");
        assert!(
            DeviceConfig::load(&fixture.home).unwrap().verified_send,
            "the accepted response passed the checkpoint check"
        );
        // A hash of another manifest still asks.
        let other = ManifestHash::of(b"another manifest\n");
        let answers = join_json_answers(None, Some(other)).unwrap();
        let error = json_out::scope(
            json_out::Json::observed(answers, |_| {}),
            first_send_consent(&fixture.home),
        )
        .await
        .unwrap_err();
        assert!(error.is::<ApprovalNeeded>(), "{error:#}");
    }

    #[tokio::test]
    async fn an_accepted_check_spends_the_approval_of_the_first_send() {
        // Step 5 is done: the first send is what is left, and a plain `check` sends it.
        let sent = first_send_pending(Some(ManifestHash::of(b"x\n"))).await;
        assert!(
            DeviceConfig::load(&sent.home)
                .unwrap()
                .join_approval
                .is_some()
        );
        let outcome = check_run(&sent.home, false, &executable(), false)
            .await
            .unwrap();
        assert!(matches!(outcome, claim::Outcome::Accepted { .. }));
        assert!(
            DeviceConfig::load(&sent.home)
                .unwrap()
                .join_approval
                .is_none(),
            "the approval is spent when the first claim is accepted"
        );
        assert!(
            DeviceConfig::load(&sent.home).unwrap().verified_send,
            "the verified send is marked in the same write"
        );
        // Step 5 has not run: its approval is still what the owner approved, and a check keeps it.
        let waiting = first_send_pending(Some(ManifestHash::of(b"x\n"))).await;
        let mut config = DeviceConfig::load(&waiting.home).unwrap();
        config.setup_answered = false;
        config.save(&waiting.home).unwrap();
        let outcome = check_run(&waiting.home, false, &executable(), false)
            .await
            .unwrap();
        assert!(matches!(outcome, claim::Outcome::Accepted { .. }));
        assert!(
            DeviceConfig::load(&waiting.home)
                .unwrap()
                .join_approval
                .is_some(),
            "a check before step 5 keeps the approval for step 5"
        );
        assert!(DeviceConfig::load(&waiting.home).unwrap().verified_send);
    }

    #[test]
    fn a_stored_manifest_that_disagrees_with_the_enrolment_stops_a_waiting_join() {
        let company = Company::new();
        let witness = Witness::new();
        let toml = witnessed_manifest(&witness);
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), "", &company, &toml);
        let waited = home.enrolment().unwrap();
        require_same_registration(&home, &waited).unwrap();
        // An `accept` stopped after it wrote manifest.toml and before it wrote enrolment.json.
        home.write("manifest.toml", with_password_rule(&toml).as_bytes())
            .unwrap();
        let error = require_same_registration(&home, &waited).unwrap_err();
        assert!(format!("{error:#}").contains("disagree"), "{error:#}");
    }

    /// The state that a `check` saved while a poll was on the network: a newer checkpoint, and
    /// the status Approved.
    fn save_newer_state(home: &Home, checkpoint: &str) {
        let lock = home_lock::exclusive(&home.0).expect("the poll holds no home lock");
        home.write(LOG_CHECKPOINT, checkpoint.as_bytes()).unwrap();
        let mut enrolment = home.enrolment().unwrap();
        enrolment.last_status = Some(DeviceStatus::Approved);
        home.write(
            "enrolment.json",
            &serde_json::to_vec_pretty(&enrolment).unwrap(),
        )
        .unwrap();
        drop(lock);
    }

    /// Polls once while `save_newer_state` runs on the network wait of the first status answer.
    /// The first poll learns `first`; every later poll learns that the device is approved, with
    /// the checkpoint `approved`. Gives the result, the gateway and the home.
    async fn poll_that_meets_newer_state(
        first_status: &'static str,
        first_checkpoint: impl FnOnce(&Company, &Witness, &[Entry]) -> Option<String>,
    ) -> (
        std::result::Result<ApprovalProgress, WaitError>,
        FakeGateway,
        Home,
        (String, String),
        tempfile::TempDir,
    ) {
        let company = Company::new();
        let witness = Witness::new();
        let toml = witnessed_manifest(&witness);
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), "", &company, &toml);
        let (manifest, mut enrolment, entries, _, approved) =
            approval_fixture(&home, &company, &witness);
        let first =
            first_checkpoint(&company, &witness, &entries).unwrap_or_else(|| approved.clone());
        let log_key = company.log.vkey();
        let (later, first_mine) = (
            my_entries_response(&approved, &entries, 3),
            my_entries_response(&first, &entries, 3),
        );
        let gateway = FakeGateway::start_with({
            let approved = approved.clone();
            move |line, nth| match line {
                "GET /v1/log/key" => Reply::new(200, format!("{log_key}\n")),
                "GET /v1/log/checkpoint" => Reply::new(200, approved.clone()),
                "POST /v1/nonce" => {
                    Reply::new(200, json!({"nonce":format!("poll-{nth}")}).to_string())
                }
                // The first answer comes late: the poll is on the network meanwhile.
                "POST /v1/device/status" if nth == 0 => {
                    Reply::new(200, json!({"state": first_status}).to_string())
                        .delayed(Duration::from_millis(700))
                }
                "POST /v1/device/status" => {
                    Reply::new(200, json!({"state":"approved"}).to_string())
                }
                "POST /v1/log/mine" if nth == 0 => Reply::new(200, first_mine.clone()),
                "POST /v1/log/mine" => Reply::new(200, later.clone()),
                _ => {
                    let (status, body) = serve_log(&entries, line).unwrap_or_else(not_found);
                    Reply::new(status, body)
                }
            }
        })
        .await;
        put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);
        home_lock::set_wait_for_tests(Duration::from_secs(10));
        let http = http_client().unwrap();
        let lease = home_lock::Lease::new(&home.0, home_lock::writer(&home.0).await.unwrap());
        let polled = Home(home.0.clone());
        let poll = home_lock::scoped(lease, poll_approval(&http, &polled, &enrolment, &manifest));
        tokio::pin!(poll);
        let check = async {
            while !gateway
                .requests()
                .iter()
                .any(|line| line == "POST /v1/device/status")
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            // The poll is on the network. A check saves newer state, as it would between two polls.
            save_newer_state(&home, &approved);
        };
        let ended = tokio::select! {
            ended = &mut poll => panic!("the poll ended before the check saved: {ended:?}"),
            () = check => poll.await,
        };
        (ended, gateway, home, (approved, first), dir)
    }

    fn status_polls(gateway: &FakeGateway) -> usize {
        gateway
            .requests()
            .iter()
            .filter(|line| *line == "POST /v1/device/status")
            .count()
    }

    #[tokio::test]
    async fn a_poll_that_met_a_newer_status_drops_its_pending_and_polls_again() {
        let (ended, gateway, home, _, _dir) =
            poll_that_meets_newer_state("pending", |_, _, _| None).await;
        // The first poll learned Pending. A check had saved Approved meanwhile: Pending is not
        // written over it, and the poll runs again and ends with the newer state.
        assert!(matches!(ended, Ok(ApprovalProgress::Approved)), "{ended:?}");
        assert_eq!(status_polls(&gateway), 2);
        assert_eq!(
            home.enrolment().unwrap().last_status,
            Some(DeviceStatus::Approved)
        );
    }

    #[tokio::test]
    async fn a_poll_that_met_a_newer_checkpoint_drops_its_older_one_and_polls_again() {
        // The first poll is approved with a checkpoint that is older than the one a check saved
        // meanwhile (the same log, an earlier witness time).
        let (ended, gateway, home, (approved, older), _dir) =
            poll_that_meets_newer_state("approved", |company, witness, entries| {
                let mut older = company.sign(&checkpoint_of(company.log.origin(), entries, 3));
                let now = u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap();
                witness.cosign(&mut older, now - 60);
                Some(older.to_string())
            })
            .await;
        assert_ne!(older, approved, "the first poll holds another checkpoint");
        assert!(matches!(ended, Ok(ApprovalProgress::Approved)), "{ended:?}");
        assert_eq!(status_polls(&gateway), 2, "the first result was dropped");
        assert_eq!(
            home.read_text(LOG_CHECKPOINT).unwrap().as_deref(),
            Some(approved.as_str()),
            "the newer checkpoint is not replaced by an older one"
        );
    }

    #[tokio::test]
    async fn a_poll_that_meets_newer_state_every_time_stops_after_five_polls_again() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let company = Company::new();
        let witness = Witness::new();
        let toml = witnessed_manifest(&witness);
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), "", &company, &toml);
        let (manifest, mut enrolment, _, _, _) = approval_fixture(&home, &company, &witness);
        let other_command = std::sync::Arc::new(AtomicBool::new(true));
        let answers = std::sync::Arc::new(AtomicUsize::new(0));
        let gateway = FakeGateway::start_with({
            let home = Home(home.0.clone());
            let (other_command, answers) = (other_command.clone(), answers.clone());
            move |line, nth| match line {
                "POST /v1/nonce" => crate::fake_gateway::Reply::new(
                    200,
                    json!({"nonce":format!("n-{nth}")}).to_string(),
                ),
                "POST /v1/device/status" => {
                    // Another command saves a different status during every poll.
                    if other_command.load(Ordering::SeqCst) {
                        let status = if answers.fetch_add(1, Ordering::SeqCst) % 2 == 0 {
                            DeviceStatus::Approved
                        } else {
                            DeviceStatus::Revoked
                        };
                        let mut enrolment = home.enrolment().unwrap();
                        enrolment.last_status = Some(status);
                        home.write(
                            "enrolment.json",
                            &serde_json::to_vec_pretty(&enrolment).unwrap(),
                        )
                        .unwrap();
                    }
                    crate::fake_gateway::Reply::new(200, json!({"state":"pending"}).to_string())
                }
                _ => crate::fake_gateway::Reply::new(404, "{}"),
            }
        })
        .await;
        put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);
        home_lock::set_wait_for_tests(Duration::from_secs(10));
        let http = http_client().unwrap();
        let lease = home_lock::Lease::new(&home.0, home_lock::writer(&home.0).await.unwrap());
        let polled = Home(home.0.clone());
        let ended =
            home_lock::scoped(lease, poll_approval(&http, &polled, &enrolment, &manifest)).await;
        let Err(WaitError::Fatal(error)) = ended else {
            panic!("the poll must stop with an error: {ended:?}");
        };
        assert!(format!("{error:#}").contains("Run join again"), "{error:#}");
        assert_eq!(status_polls(&gateway), 1 + MAX_IMMEDIATE_REPOLLS);
        // The home is as the other command left it, and a new join polls from it.
        other_command.store(false, Ordering::SeqCst);
        let lease = home_lock::Lease::new(&home.0, home_lock::writer(&home.0).await.unwrap());
        let resumed =
            home_lock::scoped(lease, poll_approval(&http, &polled, &enrolment, &manifest)).await;
        assert!(
            matches!(resumed, Ok(ApprovalProgress::Pending)),
            "{resumed:?}"
        );
        assert_eq!(
            home.enrolment().unwrap().last_status,
            Some(DeviceStatus::Pending)
        );
    }

    /// A first poll that ends for good (a reply that is no answer, or an alarm of the log)
    /// ends the join at once, after a new enrolment as after a resume: no waiting status reaches an app before the error.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_first_poll_that_ends_for_good_shows_no_waiting_status() {
        for alarm in [false, true] {
            let company = Company::new();
            let witness = Witness::new();
            let toml = witnessed_manifest(&witness);
            let dir = tempfile::tempdir().unwrap();
            let home = enrolled_home_with(dir.path(), "", &company, &toml);
            let (manifest, mut enrolment, entries, _, approved_checkpoint) =
                approval_fixture(&home, &company, &witness);
            let entries_for_log = entries.clone();
            let log_key = company.log.vkey();
            // The private entries do not match the checkpoint: the check raises the alarm.
            let mut tampered = entries.clone();
            tampered[1].data = json!({ "commitment": "tampered" });
            let tampered = my_entries_response(&approved_checkpoint, &tampered, 3);
            let gateway = FakeGateway::start(move |line, nth| match line {
                "GET /v1/log/key" => (200, format!("{log_key}\n")),
                "GET /v1/log/checkpoint" => (200, approved_checkpoint.clone()),
                "POST /v1/nonce" if !alarm => (200, "not json".into()),
                "POST /v1/nonce" => (200, json!({"nonce":format!("ended-{nth}")}).to_string()),
                "POST /v1/device/status" => (200, json!({"state":"approved"}).to_string()),
                "POST /v1/log/mine" => (200, tampered.clone()),
                _ => serve_log(&entries_for_log, line).unwrap_or_else(not_found),
            })
            .await;
            put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);
            let steps = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let seen = steps.clone();
            let http = http_client().unwrap();
            let result = json_out::scope(
                json_out::Json::observed(json_out::Answers::default(), move |step| {
                    seen.lock().unwrap().push(step)
                }),
                wait_after_join(
                    &http,
                    &home,
                    &enrolment,
                    &manifest,
                    JoinOptions {
                        insecure_dev: true,
                        executable: &std::env::current_exe().unwrap(),
                        no_wait: false,
                        poll_interval: Duration::from_millis(1),
                    },
                    true,
                ),
            )
            .await;
            let seen = steps.lock().unwrap();
            assert!(
                seen.iter().any(|step| step.step == 4),
                "step 4 opened: {seen:?}"
            );
            assert!(
                !seen
                    .iter()
                    .any(|step| step.state == json_out::StepState::Waiting),
                "alarm={alarm}: no waiting status before the end: {seen:?}"
            );
            assert!(
                result.is_err() || result.as_ref().is_ok_and(|code| *code != ExitCode::SUCCESS),
                "alarm={alarm}: {result:?}"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_job_that_changed_under_the_schedule_lock_gives_plan_changed_not_setup_failed() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().join("client"));
        std::fs::create_dir_all(&home.0).unwrap();
        let stop = device_config::StoppedJob {
            id: "org.open-pact.report.0123456789abcdef".into(),
            identity: Some("registration-a".into()),
            system: false,
        };
        let choices = SetupChoices {
            auto_send: false,
            run_as: device_config::RunAs::User,
            stop: Some(stop),
        };
        // The read under the claim lock finds the approved job. Another process registers it
        // again before the removal reads it under the schedule lock.
        let _jobs = schedule::FakeJobs::always(schedule::fake_user_job(Some("registration-a")));
        let _identity = schedule::FakeIdentity::now(Some("registration-b"));
        let error = apply_setup(&home, choices, &std::env::current_exe().unwrap())
            .await
            .unwrap_err();
        // `setup_device` turns this typed error into the list that is true now.
        assert!(error.is::<JobChanged>(), "{error:#}");
        assert!(!error.is::<SetupFailed>(), "{error:#}");
        assert!(!DeviceConfig::load(&home).unwrap().setup_answered);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_join_that_waits_for_it_gives_the_home_lock_to_every_other_writer() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let company = Company::new();
        let witness = Witness::new();
        let toml = witnessed_manifest(&witness);
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), "", &company, &toml);
        let (manifest, mut enrolment, entries, _, approved_checkpoint) =
            approval_fixture(&home, &company, &witness);
        let entries_for_log = entries.clone();
        let log_key = company.log.vkey();
        let polls = std::sync::Arc::new(AtomicUsize::new(0));
        let counted = polls.clone();
        let mine = my_entries_response(&approved_checkpoint, &entries, 3);
        let gateway = FakeGateway::start(move |line, nth| match line {
            "GET /v1/log/key" => (200, format!("{log_key}\n")),
            "GET /v1/log/checkpoint" => (200, approved_checkpoint.clone()),
            "POST /v1/nonce" => (200, json!({"nonce":format!("wait-{nth}")}).to_string()),
            // The first poll finds the device pending, every later one finds it approved.
            "POST /v1/device/status" => {
                let state = if counted.fetch_add(1, Ordering::SeqCst) == 0 {
                    "pending"
                } else {
                    "approved"
                };
                (200, json!({"state": state}).to_string())
            }
            "POST /v1/log/mine" => (200, mine.clone()),
            _ => serve_log(&entries_for_log, line).unwrap_or_else(not_found),
        })
        .await;
        put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);
        home_lock::set_wait_for_tests(Duration::from_secs(10));
        let http = http_client().unwrap();
        let program = std::env::current_exe().unwrap();
        let lease = home_lock::Lease::new(&home.0, home_lock::writer(&home.0).await.unwrap());
        let join = home_lock::scoped(
            lease,
            wait_after_join(
                &http,
                &home,
                &enrolment,
                &manifest,
                JoinOptions {
                    insecure_dev: true,
                    executable: &program,
                    no_wait: false,
                    poll_interval: Duration::from_millis(150),
                },
                false,
            ),
        );
        tokio::pin!(join);
        // The first poll found the device pending and stored that, before the other command comes.
        tokio::select! {
            _ = &mut join => panic!("the join waits for IT"),
            () = async {
                while home.enrolment().unwrap().last_status != Some(DeviceStatus::Pending) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            } => {}
        }
        // Another command of the same user: it gets the lock while the join waits for IT.
        let other = async {
            let started = std::time::Instant::now();
            loop {
                if let Some(lock) = home_lock::tick(&home.0).unwrap() {
                    return (lock, started.elapsed());
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let (lock, took) = tokio::select! {
            _ = &mut join => panic!("the join waits for IT"),
            got = other => got,
        };
        assert!(took < Duration::from_secs(2), "{took:?}");
        // The other command holds the lock: the join does not fail. A poll that is on the
        // network needs no lock, and its write waits for the lock. The second poll finds the
        // device approved: that is not written while the other command holds the lock, and the
        // join does not go on.
        tokio::select! {
            _ = &mut join => panic!("the join must wait for the lock of the other command"),
            () = async {
                while polls.load(Ordering::SeqCst) < 2 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            } => {}
            () = tokio::time::sleep(Duration::from_secs(5)) => {
                panic!("a second poll must run while the other command holds the lock")
            }
        }
        // The second poll found the device approved. Its write waits for the lock.
        assert_eq!(
            home.enrolment().unwrap().last_status,
            Some(DeviceStatus::Pending),
            "the write of the poll waits for the lock"
        );
        tokio::select! {
            _ = &mut join => panic!("the join must wait for the lock of the other command"),
            () = tokio::time::sleep(Duration::from_millis(300)) => {}
        }
        let held = polls.load(Ordering::SeqCst);
        tokio::select! {
            _ = &mut join => panic!("the join must wait for the lock of the other command"),
            () = tokio::time::sleep(Duration::from_millis(600)) => {}
        }
        assert_eq!(
            polls.load(Ordering::SeqCst),
            held,
            "no new poll while another command holds the lock"
        );
        drop(lock);
        // The lock is free again: the write of the poll goes through and the join ends.
        let code = tokio::time::timeout(Duration::from_secs(10), &mut join)
            .await
            .expect("the join ends when the lock is free")
            .unwrap();
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(
            home.enrolment().unwrap().last_status,
            Some(DeviceStatus::Approved),
            "the deferred write was done"
        );
    }

    #[test]
    fn a_join_that_waited_goes_on_only_for_the_device_that_waited() {
        let company = Company::new();
        let witness = Witness::new();
        let toml = witnessed_manifest(&witness);
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), "", &company, &toml);
        let waited = home.enrolment().unwrap();
        require_same_registration(&home, &waited).unwrap();
        // The device enrolled again with another key while the join waited.
        let mut other = waited.clone();
        other.device = Pseudonym::of(&PublicKey::from(&dev_key::generate()));
        home.write("enrolment.json", &serde_json::to_vec(&other).unwrap())
            .unwrap();
        let error = require_same_registration(&home, &waited).unwrap_err();
        assert!(format!("{error:#}").contains("enrolled again"), "{error:#}");
        // An uninstall removed it.
        std::fs::remove_file(home.file("enrolment.json")).unwrap();
        let error = require_same_registration(&home, &waited).unwrap_err();
        assert!(
            format!("{error:#}").contains("not enrolled anymore"),
            "{error:#}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_manifest_that_accept_signed_during_the_wait_ends_the_join_and_writes_nothing() {
        // The job step stands in for the OS: no test installs a real LaunchAgent.
        PRETEND_JOB_ON.set(true);
        let company = Company::new();
        let witness = Witness::new();
        let toml = witnessed_manifest(&witness);
        let new_toml = with_password_rule(&toml);
        let new = Manifest::parse(new_toml.as_bytes()).unwrap();
        let published = Company::published(&new_toml, &company.key);
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), "", &company, &toml);
        dev_key::save(&dir.path().join("owner-dev.pem"), &dev_key::generate()).unwrap();
        let (manifest, mut enrolment, entries, _, approved_checkpoint) =
            approval_fixture(&home, &company, &witness);
        let reply =
            json!({"status":"accepted","state":"approved","manifest": new.hash()}).to_string();
        let entries_for_log = entries.clone();
        let log_key = company.log.vkey();
        let gateway = FakeGateway::start(move |line, nth| match line {
            "GET /v1/manifest" => (200, published.clone()),
            "GET /v1/log/key" => (200, format!("{log_key}\n")),
            "GET /v1/log/checkpoint" => (200, approved_checkpoint.clone()),
            "POST /v1/nonce" => (200, json!({"nonce":format!("changed-{nth}")}).to_string()),
            "POST /v1/device/accept" => (200, reply.clone()),
            "POST /v1/device/status" => (200, json!({"state":"pending"}).to_string()),
            _ => serve_log(&entries_for_log, line).unwrap_or_else(not_found),
        })
        .await;
        put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);
        // The owner approved the list for the manifest they signed.
        save_approval(&home, false);
        home_lock::set_wait_for_tests(Duration::from_secs(10));
        let http = http_client().unwrap();
        let program = std::env::current_exe().unwrap();
        let lease = home_lock::Lease::new(&home.0, home_lock::writer(&home.0).await.unwrap());
        let join = json_out::scope(
            json_out::Json::observed(json_out::Answers::default(), |_| {}),
            home_lock::scoped(
                lease,
                wait_after_join(
                    &http,
                    &home,
                    &enrolment,
                    &manifest,
                    JoinOptions {
                        insecure_dev: true,
                        executable: &program,
                        no_wait: false,
                        poll_interval: Duration::from_millis(100),
                    },
                    true,
                ),
            ),
        );
        tokio::pin!(join);
        // While the join waits, the real `accept` signs the other manifest: manifest.toml and
        // the enrolment name it now. The saved approval is for the old one.
        let signed = std::sync::Mutex::new(None);
        let accept = async {
            let lock = home_lock::writer(&home.0).await.unwrap();
            let code = accept(&home, true, false, &program).await.unwrap();
            assert_eq!(code, ExitCode::SUCCESS);
            drop(lock);
            *signed.lock().unwrap() = Some(listing(dir.path()));
            std::future::pending::<()>().await
        };
        let outcome = tokio::select! {
            outcome = &mut join => outcome,
            () = accept => unreachable!(),
            () = tokio::time::sleep(Duration::from_secs(20)) => panic!("the join did not end"),
        };
        // The next poll finds another signed manifest: it writes nothing, and the join ends.
        let error = outcome.expect_err("the join stops at its next write");
        assert!(
            format!("{error:#}").contains("manifest this device signed changed"),
            "{error:#}"
        );
        assert_eq!(&home.enrolment().unwrap().manifest, new.hash());
        assert_eq!(
            Some(listing(dir.path())),
            signed.lock().unwrap().take(),
            "the join wrote nothing after accept"
        );
        // The next join reads the manifest that was signed, and step 5 asks the owner again:
        // the saved approval is for the other manifest.
        let error = json_out::scope(
            json_out::Json::observed(json_out::Answers::default(), |_| {}),
            setup_device(&home, false, &program),
        )
        .await
        .unwrap_err();
        assert!(
            error.is::<ApprovalNeeded>() || error.is::<PlanChanged>(),
            "{error:#}"
        );
        assert!(!DeviceConfig::load(&home).unwrap().setup_answered);
    }

    #[tokio::test]
    async fn an_uninstall_during_the_network_poll_gets_the_lock_and_the_poll_ends_clearly() {
        let company = Company::new();
        let witness = Witness::new();
        let toml = witnessed_manifest(&witness);
        let dir = tempfile::tempdir().unwrap();
        let home = enrolled_home_with(dir.path(), "", &company, &toml);
        let (manifest, mut enrolment, _, _, _) = approval_fixture(&home, &company, &witness);
        let gateway = FakeGateway::start_with(|line, nth| match line {
            "POST /v1/nonce" => crate::fake_gateway::Reply::new(
                200,
                json!({"nonce":format!("n-{nth}")}).to_string(),
            ),
            // The answer comes late: the poll is on the network meanwhile.
            "POST /v1/device/status" => {
                crate::fake_gateway::Reply::new(200, json!({"state":"pending"}).to_string())
                    .delayed(Duration::from_millis(800))
            }
            _ => crate::fake_gateway::Reply::new(404, "{}"),
        })
        .await;
        put_gateway_in_enrolment(&home, &mut enrolment, &gateway.url);
        home_lock::set_wait_for_tests(Duration::from_secs(10));
        let http = http_client().unwrap();
        let lease = home_lock::Lease::new(&home.0, home_lock::writer(&home.0).await.unwrap());
        let poll = home_lock::scoped(lease, poll_approval(&http, &home, &enrolment, &manifest));
        tokio::pin!(poll);
        let uninstall = async {
            while !gateway
                .requests()
                .iter()
                .any(|line| line == "POST /v1/device/status")
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            // The poll is on the network. The uninstall takes the lock at once, as it would
            // while the join sleeps between two polls.
            let lock = home_lock::exclusive(&home.0).expect("the poll holds no home lock");
            std::fs::remove_file(home.file("enrolment.json")).unwrap();
            drop(lock);
        };
        let ended = tokio::select! {
            ended = &mut poll => panic!("the poll ended before the uninstall ran: {ended:?}"),
            () = uninstall => poll.await,
        };
        // The answer arrived after the uninstall: nothing is written, and the message is clear.
        let Err(WaitError::Fatal(error)) = ended else {
            panic!("the poll must end with the clear error: {ended:?}");
        };
        assert!(
            format!("{error:#}").contains("not enrolled anymore"),
            "{error:#}"
        );
        assert!(!home.file("enrolment.json").exists(), "written again");
    }

    /// Every file below `root` with its content: a read of the folder that the test compares.
    fn listing(root: &Path) -> Vec<(String, Vec<u8>)> {
        fn walk(root: &Path, path: &Path, found: &mut Vec<(String, Vec<u8>)>) {
            let mut entries: Vec<_> = std::fs::read_dir(path)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect();
            entries.sort();
            for path in entries {
                let name = path.strip_prefix(root).unwrap().display().to_string();
                if path.is_dir() {
                    found.push((format!("{name}/"), Vec::new()));
                    walk(root, &path, found);
                } else {
                    found.push((name, std::fs::read(&path).unwrap_or_default()));
                }
            }
        }
        let mut found = Vec::new();
        walk(root, root, &mut found);
        found
    }

    #[tokio::test]
    async fn a_command_that_reads_writes_nothing_where_the_vpn_files_are() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().join("client"));
        // A home that an interrupted VPN install left: a removal that is marked and not finished, a
        // flat copy and a generation. A command that holds the home lock repairs it; no other one
        // does, whatever its flags say.
        std::fs::create_dir_all(home.file("vpn/111-22")).unwrap();
        std::fs::write(home.file("vpn/111-22/ca.pem"), "ca").unwrap();
        std::fs::write(home.file("vpn/111-22/vpn-cert.pem"), "certificate").unwrap();
        std::fs::write(home.file("vpn/current"), "111-22").unwrap();
        std::fs::write(home.file(VPN_REMOVAL_MARKER), "removing\n").unwrap();
        std::fs::write(home.file(VPN_FILES[0]), "interrupted flat copy").unwrap();
        let before = listing(dir.path());
        let commands = [
            Command::Check {
                dry_run: true,
                timings: false,
                json: false,
            },
            Command::Schedule {
                command: schedule::Command::Status,
            },
            Command::Schedule {
                command: schedule::Command::On {
                    system: false,
                    user: true,
                    dry_run: true,
                    user_home: None,
                },
            },
            Command::Schedule {
                command: schedule::Command::Off {
                    dry_run: true,
                    system: false,
                },
            },
            Command::Log {
                command: LogCommand::Head,
            },
            Command::Log {
                command: LogCommand::Show {
                    json: true,
                    limit: None,
                },
            },
            Command::Log {
                command: LogCommand::Show {
                    json: false,
                    limit: None,
                },
            },
            Command::Uninstall {
                dry_run: true,
                yes: false,
                json: true,
            },
        ];
        for command in commands {
            assert!(
                !recovers_vpn_first(&command),
                "{command:?} must not repair the VPN files"
            );
            let _ = run(
                Invocation {
                    home: Some(home.0.clone()),
                    insecure_dev: false,
                    command: command.clone(),
                },
                &executable(),
            )
            .await;
            assert_eq!(
                listing(dir.path()),
                before,
                "{command:?} wrote a file, a marker or a lock file"
            );
        }
    }

    #[test]
    fn an_older_approval_without_a_manifest_applies_to_no_manifest() {
        let old: device_config::JoinApproval =
            serde_json::from_str(r#"{"auto_send":true,"run_as":"user","stops_job":true}"#).unwrap();
        assert_eq!(old.manifest, None);
        assert_eq!(old.stops_job, None);
    }

    #[tokio::test]
    async fn a_failed_job_install_ends_step_5_with_its_code_and_keeps_the_approved_choices() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        save_approval(&home, true);
        // No enrolment, so the job cannot be installed.
        let error = apply_setup(
            &home,
            SetupChoices {
                auto_send: true,
                run_as: device_config::RunAs::User,
                stop: None,
            },
            &std::env::current_exe().unwrap(),
        )
        .await
        .unwrap_err();
        assert!(error.is::<SetupFailed>(), "{error:#}");
        let (capture, json) = json_capture();
        json_out::scope(json, async {
            let _ = json_out::failed_error(&error);
        })
        .await;
        assert_eq!(capture.lines().last().unwrap()["code"], SETUP_FAILED_CODE);
        let saved = DeviceConfig::load(&home).unwrap();
        assert!(!saved.setup_answered, "step 5 is not done");
        assert!(saved.join_approval.is_some(), "the approved choices stay");
    }

    #[tokio::test]
    async fn an_old_record_in_json_mode_stops_with_the_remaining_steps_and_changes_nothing() {
        let fixture = claim_fixture_replying(
            None,
            |signed| signed.to_string(),
            grown_checkpoint,
            valid_pair,
            None,
            None,
        )
        .await;
        let (capture, json) = json_capture();
        let error = json_out::scope(json, async {
            let error = setup_device(&fixture.home, false, &std::env::current_exe().unwrap())
                .await
                .unwrap_err();
            let _ = json_out::failed_error(&error);
            error
        })
        .await;

        let needed = error.downcast_ref::<ApprovalNeeded>().expect("typed error");
        assert!(!needed.steps.is_empty(), "the steps are listed");
        let lines = capture.lines();
        assert_eq!(
            lines.last().unwrap()["code"],
            APPROVAL_NEEDED_CODE,
            "{lines:?}"
        );
        let saved = DeviceConfig::load(&fixture.home).unwrap();
        assert!(
            !saved.setup_answered && !saved.auto_send,
            "nothing was done"
        );
        assert!(
            !fixture
                .gateway
                .posts()
                .contains(&"POST /v1/claim".to_string()),
            "no claim"
        );
    }

    #[tokio::test]
    async fn an_old_record_in_json_mode_goes_on_when_the_caller_approved_the_list() {
        let fixture = claim_fixture_replying(
            None,
            |signed| signed.to_string(),
            grown_checkpoint,
            valid_pair,
            None,
            None,
        )
        .await;
        let answers = json_out::Answers {
            auto_send: false,
            approved: json_out::Approval::Flags,
            ..json_out::Answers::default()
        };

        let code = json_out::scope(
            json_out::Json::observed(answers, |_| {}),
            setup_device(&fixture.home, false, &std::env::current_exe().unwrap()),
        )
        .await
        .unwrap();

        assert_eq!(code, ExitCode::SUCCESS);
        assert!(DeviceConfig::load(&fixture.home).unwrap().setup_answered);
    }

    #[tokio::test]
    async fn the_approved_list_is_saved_before_the_enrolment_so_a_crash_cannot_lose_it() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().join("client"));
        std::fs::create_dir_all(&home.0).unwrap();
        let enrolment = Enrolment {
            gateway: "https://gateway.example".into(),
            manifest: open_pact_core::ManifestHash::of(b"manifest"),
            device: Pseudonym::of(
                &DeviceKey::load_or_create(&home.0, true)
                    .unwrap()
                    .public_key(),
            ),
            salt: "salt".into(),
            log_entries: None,
            last_status: None,
        };
        // The enrolment file cannot be written: a folder holds its name. The process ends there.
        std::fs::create_dir(home.file("enrolment.json")).unwrap();
        let approval = device_config::JoinApproval {
            manifest: None,
            auto_send: false,
            run_as: device_config::RunAs::User,
            stops_job: None,

            _legacy_folders: Default::default(),
        };

        let outcome = keep_enrolment(&home, approval, false, &enrolment).await;

        assert!(outcome.is_err(), "the write of the enrolment failed");
    }

    #[tokio::test]
    async fn an_old_record_without_an_approved_list_asks_once_before_it_does_step_5() {
        let fixture = claim_fixture_replying(
            None,
            |signed| signed.to_string(),
            grown_checkpoint,
            valid_pair,
            None,
            None,
        )
        .await;
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let flags = json_out::Answers {
            auto_send: false,
            ..json_out::Answers::default()
        };

        let code = JOIN_ANSWERS
            .scope(
                flags,
                host::with_host(
                    counting_host("n\n", &asked),
                    after_approval(
                        &fixture.home,
                        false,
                        &std::env::current_exe().unwrap(),
                        true,
                    ),
                ),
            )
            .await
            .unwrap();

        assert_eq!(code, ExitCode::FAILURE);
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(
            !DeviceConfig::load(&fixture.home).unwrap().setup_answered,
            "nothing was done on a no"
        );
        assert!(
            !fixture
                .gateway
                .posts()
                .contains(&"POST /v1/claim".to_string()),
            "no claim on a no"
        );
    }

    #[tokio::test]
    async fn the_join_refuses_to_sign_a_manifest_that_changed_after_the_owner_read_it() {
        let (gateway, invitation) = witnessed_join_fixture().await;
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().join("client"));
        let executable = std::env::current_exe().unwrap();
        let answers = json_out::Answers {
            auto_send: true,
            manifest: Some(ManifestHash::of(b"the manifest that the owner read\n")),
            ..json_out::Answers::default()
        };

        let error = json_out::scope(
            json_out::Json::observed(answers, |_| {}),
            host::with_host(
                Host::closed(),
                join(&home, &invitation, true, true, join_options(&executable)),
            ),
        )
        .await
        .unwrap_err();

        assert!(
            format!("{error:#}").contains("changed the manifest after you read it"),
            "{error:#}"
        );
        assert!(
            error.is::<ManifestChanged>(),
            "an app maps the refusal to a new review"
        );
        assert!(gateway.posts().is_empty(), "nothing was sent");
        assert!(!home.file("enrolment.json").exists());
        assert!(!home.file("owner-dev.pem").exists(), "nothing was signed");
    }

    #[cfg(unix)]
    #[test]
    fn a_join_that_stops_before_the_approval_lists_the_rest_as_a_later_run() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().join("client"));
        let manifest = Manifest::parse(demo_manifest().as_bytes()).unwrap();
        let current = DeviceConfig::default();
        let mut inputs = plan_inputs(&home, &manifest, &current, Os::Linux);
        inputs.waits = false;
        inputs.finishes = false;
        let plan = join_plan(&inputs).unwrap();
        assert_eq!(
            action_names(&plan),
            [
                "\"sign_manifest\"",
                "\"create_device_key\"",
                "\"enrol\"",
                "\"deferred\""
            ]
        );
        let lines: Vec<String> = plan.iter().map(ToString::to_string).collect();
        assert!(
            lines[2].contains("does not wait for IT to approve it"),
            "{}",
            lines[2]
        );
        assert!(
            lines[3].contains("After IT approves the device, run"),
            "{}",
            lines[3]
        );
        assert!(lines[3].contains("send the first claim"), "{}", lines[3]);
        // A run that waits for IT but has no terminal to ask on also leaves the rest for later.
        inputs.waits = true;
        let plan = join_plan(&inputs).unwrap();
        assert!(plan[2].to_string().contains("wait until IT approves it"));
        assert!(matches!(plan[3], JoinAction::Deferred { .. }));
    }

    #[tokio::test]
    async fn the_preview_lists_what_the_flags_it_gets_would_do() {
        let company = Company::new();
        let toml = DEMO_MANIFEST.to_string();
        let (_gateway, invitation) = preview_gateway(&company, &toml).await;
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        let (capture, json) = json_capture();

        let code = join_preview_json(
            &home,
            &invitation.encode(),
            false,
            &PreviewChoices {
                software_key: true,
                auto_send: false,
                no_wait: true,
                unattended: false,
            },
            json,
        )
        .await;

        assert_eq!(code, ExitCode::SUCCESS);
        let preview: Value = serde_json::from_str(&capture.text()).unwrap();
        let names: Vec<&str> = preview["plan"]
            .as_array()
            .unwrap()
            .iter()
            .map(|action| action["action"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            ["sign_manifest", "create_device_key", "enrol", "deferred"]
        );
        assert_eq!(preview["plan"][1]["store"], "file");
        assert_eq!(preview["plan"][2]["waits"], false);
        let later = preview["plan"][3]["actions"].as_array().unwrap();
        assert!(!later.iter().any(|action| action["action"] == "turn_on_job"));
    }

    #[tokio::test]
    async fn the_steps_after_approval_ask_nothing() {
        let fixture = claim_fixture_replying(
            None,
            |signed| signed.to_string(),
            grown_checkpoint,
            valid_pair,
            None,
            None,
        )
        .await;
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let answers = json_out::Answers {
            auto_send: false,
            ..json_out::Answers::default()
        };
        save_approval(&fixture.home, false);

        let code = JOIN_ANSWERS
            .scope(
                answers,
                host::with_host(
                    counting_host("", &asked),
                    after_approval(
                        &fixture.home,
                        false,
                        &std::env::current_exe().unwrap(),
                        true,
                    ),
                ),
            )
            .await
            .unwrap();

        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(
            asked.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "setup and the first claim read no answer"
        );
        let saved = DeviceConfig::load(&fixture.home).unwrap();
        assert!(saved.setup_answered);
        assert!(saved.join_approval.is_none(), "the approval is used up");
        assert!(
            fixture
                .gateway
                .posts()
                .contains(&"POST /v1/claim".to_string())
        );
    }

    #[tokio::test]
    async fn join_preview_names_a_gateway_that_is_not_the_one_in_the_invitation() {
        let company = Company::new();
        let (gateway, invitation) = preview_gateway(&company, DEMO_MANIFEST).await;
        let other = Company::new();
        let wrong = Invitation::new(
            &gateway.url,
            &PublicKey::from(&other.key),
            &company.log,
            open_pact_core::InvitationCode::from_bytes([7; 32]),
        );
        assert_ne!(wrong.company, invitation.company);
        let dir = tempfile::tempdir().unwrap();
        let (capture, json) = json_capture();

        let code = join_preview_json(
            &Home(dir.path().to_path_buf()),
            &wrong.encode(),
            false,
            &PreviewChoices::default(),
            json,
        )
        .await;

        assert_eq!(code, ExitCode::FAILURE);
        let preview: Value = serde_json::from_str(&capture.text()).unwrap();
        assert_eq!(preview["company"]["matches_invitation"], false);
        assert!(gateway.posts().is_empty());
        assert!(snapshot(dir.path()).is_empty());
    }

    #[tokio::test]
    async fn join_preview_reports_a_bad_invitation_as_an_error_document() {
        let dir = tempfile::tempdir().unwrap();
        let (capture, json) = json_capture();

        let code = join_preview_json(
            &Home(dir.path().to_path_buf()),
            "not an invitation",
            false,
            &PreviewChoices::default(),
            json,
        )
        .await;

        assert_eq!(code, ExitCode::FAILURE);
        let report: Value = serde_json::from_str(&capture.text()).unwrap();
        assert!(
            report["error"].as_str().unwrap().contains("opi1:"),
            "{report}"
        );
    }

    /// A gateway that serves a witnessed manifest and enrols a device as pending, and an invitation to it.
    async fn witnessed_join_fixture() -> (FakeGateway, String) {
        join_fixture(false).await
    }

    /// `waiting`: the gateway answers the status calls of a device that IT has not approved yet.
    async fn join_fixture(waiting: bool) -> (FakeGateway, String) {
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
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => (200, published.clone()),
            "GET /v1/log/key" => (200, format!("{log}\n")),
            "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
            "POST /v1/enroll" => (
                200,
                json!({"salt":"11".repeat(32),"state":"pending"}).to_string(),
            ),
            "POST /v1/nonce" if waiting => (200, json!({"nonce":"waiting"}).to_string()),
            "POST /v1/device/status" if waiting => (200, json!({"state":"pending"}).to_string()),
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
        (gateway, invitation)
    }

    #[tokio::test]
    async fn join_json_prints_the_wizard_events_until_it_waits_for_it() {
        let (gateway, invitation) = witnessed_join_fixture().await;
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        let (capture, json) = json_capture();

        let code = join_json(
            &home,
            Some(&invitation),
            true,
            JoinOptions {
                insecure_dev: false,
                executable: &std::env::current_exe().unwrap(),
                no_wait: true,
                poll_interval: Duration::from_millis(1),
            },
            json,
        )
        .await;

        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(gateway.posts(), vec!["POST /v1/enroll"]);
        let lines = capture.lines();
        let steps: Vec<(u64, &str)> = lines
            .iter()
            .filter_map(|line| Some((line["step"].as_u64()?, line["state"].as_str()?)))
            .collect();
        assert_eq!(
            steps,
            [
                (1, "started"),
                (1, "done"),
                (2, "started"),
                (2, "done"),
                (3, "started"),
                (3, "done"),
                (4, "started"),
                (4, "waiting"),
            ],
            "{lines:?}"
        );
        assert_eq!(lines[0]["title"], "Check the invitation");
        assert_eq!(lines[1]["detail"]["gateway"], gateway.url);
        let waiting = &lines[lines.len() - 2];
        let code = waiting["detail"]["device_code"].as_str().unwrap();
        assert_eq!(code.len(), 12);
        assert!(code.bytes().all(|byte| byte.is_ascii_hexdigit()));
        let enrolment = home.enrolment().unwrap();
        assert_eq!(code, device_code(&enrolment.device));
        let last = lines.last().unwrap();
        assert_eq!(last["result"], "enrolled");
        assert_eq!(last["device"], enrolment.device.as_str());
        assert_eq!(last["manifest_hash"], enrolment.manifest.as_str());
    }

    #[test]
    fn a_refused_invitation_reads_as_one_plain_sentence_whatever_the_cause() {
        use reqwest::StatusCode;
        let refused = json!({"status":"denied","reasons":["invalid or used invitation"]});
        assert!(invitation_refused(StatusCode::FORBIDDEN, &refused));
        assert!(!invitation_refused(StatusCode::BAD_REQUEST, &refused));
        assert!(!invitation_refused(
            StatusCode::FORBIDDEN,
            &json!({"status":"denied","reasons":["manifest not accepted"]})
        ));
        assert!(!invitation_refused(
            StatusCode::FORBIDDEN,
            &json!({"status":"denied"})
        ));
        assert!(!INVITATION_REFUSED.contains('{'));
        assert!(INVITATION_REFUSED.contains("join page"));
    }

    #[tokio::test]
    async fn join_json_reports_a_refused_enrolment_as_an_error_line() {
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
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => (200, published.clone()),
            "GET /v1/log/key" => (200, format!("{log}\n")),
            "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
            "POST /v1/enroll" => (403, json!({"status":"denied"}).to_string()),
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
        let (capture, json) = json_capture();

        let code = join_json(
            &Home(dir.path().to_path_buf()),
            Some(&invitation),
            true,
            JoinOptions {
                insecure_dev: false,
                executable: &std::env::current_exe().unwrap(),
                no_wait: false,
                poll_interval: Duration::from_millis(1),
            },
            json,
        )
        .await;

        assert_eq!(code, ExitCode::FAILURE);
        let lines = capture.lines();
        let last = lines.last().unwrap();
        assert!(
            last["error"]
                .as_str()
                .unwrap()
                .contains("Enrolment refused"),
            "{lines:?}"
        );
        assert!(lines.iter().all(|line| line.get("result").is_none()));
    }

    /// A join with a software key that the gateway refuses with `body`. Gives the home folder.
    async fn refused_join(body: Value) -> tempfile::TempDir {
        refused_join_with(403, body.to_string()).await.0
    }

    /// As `refused_join`, with the raw body of the refusal, and the JSON lines the join wrote.
    async fn refused_join_with(
        status: u16,
        body: String,
    ) -> (tempfile::TempDir, json_out::testing::Capture) {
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
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => (200, published.clone()),
            "GET /v1/log/key" => (200, format!("{log}\n")),
            "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
            "POST /v1/enroll" => (status, body.clone()),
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
        let (capture, json) = json_capture();
        let code = join_json(
            &Home(dir.path().to_path_buf()),
            Some(&invitation),
            true,
            JoinOptions {
                insecure_dev: false,
                executable: &std::env::current_exe().unwrap(),
                no_wait: false,
                poll_interval: Duration::from_millis(1),
            },
            json,
        )
        .await;
        assert_eq!(code, ExitCode::FAILURE);
        (dir, capture)
    }

    #[tokio::test]
    async fn a_refusal_without_json_still_says_that_the_keys_stay() {
        let (dir, capture) = refused_join_with(403, "Forbidden".into()).await;

        assert!(dir.path().join("owner-dev.pem").exists());
        assert!(dir.path().join("device-dev.pem").exists());
        let lines = capture.lines();
        let error = lines.last().unwrap()["error"].as_str().unwrap().to_string();
        assert!(
            error.contains("Enrolment refused")
                && error.contains("Forbidden")
                && error.contains("Nothing was registered")
                && error.contains("the next join uses them"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn a_refusal_whose_body_breaks_off_still_says_that_the_keys_stay() {
        // 599: the gateway sends 403 and a length of 100, then closes after 9 bytes.
        let (dir, capture) = refused_join_with(599, "Forbidden".into()).await;

        assert!(dir.path().join("owner-dev.pem").exists());
        assert!(dir.path().join("device-dev.pem").exists());
        let lines = capture.lines();
        let error = lines.last().unwrap()["error"].as_str().unwrap().to_string();
        assert!(
            error.contains("Enrolment refused")
                && error.contains("403")
                && error.contains("the next join uses them"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn a_refused_join_keeps_the_keys_for_the_next_join() {
        let dir = refused_join(json!({"status":"denied","reasons":["invalid invitation"]})).await;

        assert!(dir.path().join("owner-dev.pem").exists());
        assert!(dir.path().join("device-dev.pem").exists());
        let line = keys_stay_line(dir.path());
        assert!(
            line.contains("Nothing was registered") && line.contains("the next join uses them"),
            "{line}"
        );
    }

    #[tokio::test]
    async fn a_join_for_a_revoked_device_deletes_the_device_key_and_keeps_the_owner_key() {
        let dir = refused_join(json!({"status":"denied","reasons":["device revoked"]})).await;

        assert!(
            !dir.path().join("device-dev.pem").exists(),
            "the revoked key is useless"
        );
        assert!(dir.path().join("owner-dev.pem").exists());
    }

    #[test]
    fn only_the_reason_device_revoked_counts_as_a_revoked_refusal() {
        assert!(refused_as_revoked(&json!({"reasons":["device revoked"]})));
        assert!(!refused_as_revoked(
            &json!({"reasons":["invalid invitation"]})
        ));
        assert!(!refused_as_revoked(&json!({"status":"denied"})));
    }

    /// Runs `join --json` on a refused invitation and gives every line it printed.
    async fn refused_join_lines() -> Vec<serde_json::Value> {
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
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => (200, published.clone()),
            "GET /v1/log/key" => (200, format!("{log}\n")),
            "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
            "POST /v1/enroll" => (
                403,
                json!({"status":"denied","reasons":["invalid or used invitation"]}).to_string(),
            ),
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
        let (capture, json) = json_capture();

        let code = join_json(
            &Home(dir.path().to_path_buf()),
            Some(&invitation),
            true,
            JoinOptions {
                insecure_dev: false,
                executable: &std::env::current_exe().unwrap(),
                no_wait: false,
                poll_interval: Duration::from_millis(1),
            },
            json,
        )
        .await;

        assert_eq!(code, ExitCode::FAILURE);
        capture.lines()
    }

    #[tokio::test]
    async fn join_json_shows_the_advice_for_a_refused_invitation_and_keeps_the_raw_answer_for_it() {
        let lines = refused_join_lines().await;
        let last = lines.last().unwrap();
        // The app shows the last line of the run: the advice, not the raw gateway answer.
        assert!(
            last["error"]
                .as_str()
                .unwrap()
                .starts_with(INVITATION_REFUSED),
            "{lines:?}"
        );
        assert!(lines.iter().all(|line| line.get("result").is_none()));
    }

    #[tokio::test]
    async fn a_refused_invitation_in_json_keeps_the_retained_keys_note() {
        let lines = refused_join_lines().await;
        let error = lines.last().unwrap()["error"].as_str().unwrap().to_owned();
        // The note tells the owner that the keys stay on disk and how to remove them.
        assert!(error.contains("Nothing was registered"), "{lines:?}");
        assert!(error.contains("uninstall"), "{lines:?}");
    }

    #[tokio::test]
    async fn session_join_gives_the_raw_refusal_to_it_and_the_advice_as_the_cause() {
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
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => (200, published.clone()),
            "GET /v1/log/key" => (200, format!("{log}\n")),
            "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
            "POST /v1/enroll" => (
                403,
                json!({"status":"denied","reasons":["invalid or used invitation"]}).to_string(),
            ),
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
        let session = crate::Session::open(
            Some(dir.path().to_path_buf()),
            std::env::current_exe().unwrap(),
        )
        .unwrap();
        let choices = crate::JoinChoices {
            software_key: true,
            no_wait: false,
            auto_send: false,
            manifest_hash: None,
            approved: None,
            key_store: None,
            key_reuse: false,
        };

        let error = session
            .join(&invitation, choices, std::future::pending(), |_| {})
            .await
            .unwrap_err();

        let failure = failure_of(&error);
        assert_eq!(failure.cause, INVITATION_REFUSED);
        // IT gets the raw answer of the gateway, and the owner never sees it in the cause.
        assert!(
            failure.scripts.iter().any(|script| {
                script.contains("Gateway answer (403 Forbidden)")
                    && script.contains("invalid or used invitation")
            }),
            "{failure:?}"
        );
    }

    #[tokio::test]
    async fn a_refusal_for_lack_of_elevation_is_an_error_line_with_a_fixed_code() {
        let (capture, json) = json_capture();
        let code = json_out::scope(json, async {
            json_out::failed_error(&anyhow::Error::new(NeedsElevation))
        })
        .await;

        assert_eq!(code, ExitCode::FAILURE);
        let lines = capture.lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0]["code"], NEEDS_ELEVATION_CODE);
        assert_eq!(lines[0]["code"], "needs_elevation");
        assert!(
            lines[0]["error"]
                .as_str()
                .unwrap()
                .contains("Run as administrator"),
            "{lines:?}"
        );

        let (capture, json) = json_capture();
        let other = json_out::scope(json, async {
            json_out::failed_error(&anyhow::anyhow!("fictional failure"))
        })
        .await;
        assert_eq!(other, ExitCode::FAILURE);
        assert_eq!(
            capture.lines(),
            vec![serde_json::json!({"error": "fictional failure"})]
        );
    }

    #[tokio::test]
    async fn join_json_runs_setup_and_the_first_claim_from_its_flags() {
        let fixture = claim_fixture_replying(
            None,
            |signed| signed.to_string(),
            grown_checkpoint,
            valid_pair,
            None,
            None,
        )
        .await;
        let capture = json_out::testing::Capture::default();
        let json = json_out::Json::new(
            capture.clone(),
            json_out::Answers {
                auto_send: false,
                // The flags of `join --json` are the answers: they approve the list.
                approved: json_out::Approval::Flags,
                ..json_out::Answers::default()
            },
        );

        let code = json_out::scope(json, async {
            after_approval(
                &fixture.home,
                false,
                &std::env::current_exe().unwrap(),
                true,
            )
            .await
            .unwrap()
        })
        .await;

        assert_eq!(code, ExitCode::SUCCESS);
        let lines = capture.lines();
        let steps: Vec<(u64, &str)> = lines
            .iter()
            .filter_map(|line| Some((line["step"].as_u64()?, line["state"].as_str()?)))
            .collect();
        assert_eq!(
            steps,
            [(5, "started"), (5, "done"), (6, "started"), (6, "done")]
        );
        assert_eq!(lines[1]["detail"]["auto_send"], false);
        assert_eq!(lines[3]["detail"]["accepted"], true);
        assert_eq!(lines[3]["detail"]["controls"][0]["id"], "os_supported");
        assert!(DeviceConfig::load(&fixture.home).unwrap().setup_answered);
        assert!(
            fixture
                .gateway
                .posts()
                .contains(&"POST /v1/claim".to_string())
        );
    }

    #[tokio::test]
    async fn accept_preview_lists_the_changes_and_writes_and_sends_nothing() {
        let company = Company::new();
        let witness = Witness::new();
        let old = witnessed_manifest(&witness);
        let new_toml =
            with_password_rule(&old).replacen("interval = \"55m\"", "interval = \"30m\"", 1);
        let published = Company::published(&new_toml, &company.key);
        let new = Manifest::parse(new_toml.as_bytes()).unwrap();
        let log = company.log.vkey();
        let checkpoint = cosigned_empty_checkpoint(&company, &witness);
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => (200, published.clone()),
            "GET /v1/log/key" => (200, format!("{log}\n")),
            "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
            _ => not_found(),
        })
        .await;
        let (dir, _) = accept_home(&gateway.url, &company, &old);
        let home = Home(dir.path().to_path_buf());
        let before = snapshot(dir.path());
        let (capture, json) = json_capture();

        let code = accept_preview_json(&home, false, json).await;

        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(snapshot(dir.path()), before, "no file written");
        assert!(gateway.posts().is_empty(), "{:?}", gateway.posts());
        let preview: Value = serde_json::from_str(&capture.text()).expect("one JSON document");
        assert_eq!(
            preview["signed_hash"],
            ManifestHash::of(old.as_bytes()).as_str()
        );
        assert_eq!(preview["published_hash"], new.hash().as_str());
        let changes = preview["changes"].as_array().unwrap();
        let password = changes
            .iter()
            .find(|change| change["id"] == "password_min_length")
            .expect("the added control");
        assert!(password["before"].is_null());
        assert!(password["after"].as_str().unwrap().contains("must be"));
        let schedule = changes
            .iter()
            .find(|change| change["id"] == "schedule")
            .unwrap();
        assert!(schedule["before"].as_str().unwrap().contains("55 minutes"));
        assert!(schedule["after"].as_str().unwrap().contains("30 minutes"));
        assert!(changes.iter().all(|change| change.get("line").is_none()));
        assert_eq!(preview["schedule_widened"], true);
    }

    #[tokio::test]
    async fn accept_preview_keeps_its_keys_and_shows_the_widened_schedule_whatever_the_setting() {
        let company = Company::new();
        let witness = Witness::new();
        let old = witnessed_manifest(&witness);
        let new_toml = old.replacen("interval = \"55m\"", "interval = \"30m\"", 1);
        let published = Company::published(&new_toml, &company.key);
        let log = company.log.vkey();
        let checkpoint = cosigned_empty_checkpoint(&company, &witness);
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => (200, published.clone()),
            "GET /v1/log/key" => (200, format!("{log}\n")),
            "GET /v1/log/checkpoint" => (200, checkpoint.clone()),
            _ => not_found(),
        })
        .await;
        let (dir, _) = accept_home(&gateway.url, &company, &old);
        let home = Home(dir.path().to_path_buf());
        for auto_send in [true, false, true] {
            let mut config = device_config::DeviceConfig::load(&home).unwrap();
            config.auto_send = auto_send;
            config.save(&home).unwrap();
            let preview = accept_preview(&home, false).await.unwrap();
            assert!(preview.schedule_widened, "the change stays visible");
        }
        // An unreadable profile does not stop the preview.
        std::fs::write(home.file("device.json"), "{").unwrap();
        let preview = accept_preview(&home, false).await.unwrap();
        assert!(preview.schedule_widened);
        let keys: std::collections::BTreeSet<_> = serde_json::to_value(&preview)
            .unwrap()
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        let expected = [
            "signed_hash",
            "published_hash",
            "changes",
            "schedule_widened",
        ];
        assert_eq!(keys, expected.iter().map(|k| k.to_string()).collect());
    }

    #[tokio::test]
    async fn accept_preview_of_an_unchanged_manifest_has_no_changes() {
        let company = Company::new();
        let witness = Witness::new();
        let toml = witnessed_manifest(&witness);
        let published = Company::published(&toml, &company.key);
        let log = company.log.vkey();
        let gateway = FakeGateway::start(move |line, _| match line {
            "GET /v1/manifest" => (200, published.clone()),
            "GET /v1/log/key" => (200, format!("{log}\n")),
            _ => not_found(),
        })
        .await;
        let (dir, _) = accept_home(&gateway.url, &company, &toml);
        let (capture, json) = json_capture();

        let code = accept_preview_json(&Home(dir.path().to_path_buf()), false, json).await;

        assert_eq!(code, ExitCode::SUCCESS);
        let preview: Value = serde_json::from_str(&capture.text()).unwrap();
        assert_eq!(preview["signed_hash"], preview["published_hash"]);
        assert_eq!(preview["changes"], json!([]));
        assert_eq!(preview["schedule_widened"], false);
    }

    #[test]
    fn manifest_changes_keep_their_lines_and_get_ids() {
        let plain = witnessed_manifest(&Witness::new());
        let old = Manifest::parse(plain.as_bytes()).unwrap();
        let new = Manifest::parse(with_password_rule(&plain).as_bytes()).unwrap();
        let list = manifest_change_list(&old, &new);
        assert_eq!(
            manifest_changes(&old, &new),
            list.iter()
                .map(|change| change.line.clone())
                .collect::<Vec<_>>()
        );
        let added = list
            .iter()
            .find(|change| change.id == "password_min_length");
        assert!(added.is_some_and(|change| change.before.is_none() && change.after.is_some()));
        let removed = manifest_change_list(&new, &old);
        let gone = removed
            .iter()
            .find(|change| change.id == "password_min_length");
        assert!(gone.is_some_and(|change| change.before.is_some() && change.after.is_none()));
    }
    // ----- JSON output stays clean on the real stdout and stderr -----

    const CHILD: &str = "OPEN_PACT_JSON_TEST_CHILD";
    const BEGIN: &str = "BEGIN-JSON-OUTPUT";
    const END: &str = "END-JSON-OUTPUT";

    /// True in the child process that `run_child` starts for the test `name`.
    fn in_child(name: &str) -> bool {
        std::env::var(CHILD).as_deref() == Ok(name)
    }

    /// Runs the test `name` again in a child of this test binary, so the test sees the real stdout
    /// and stderr of a process. The parent test judges the child's output.
    fn run_child(name: &str, stderr: std::process::Stdio) -> std::process::Output {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("tests::{name}"), "--nocapture"])
            .args(["--test-threads=1"])
            .env(CHILD, name)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(stderr)
            .output()
            .unwrap()
    }

    /// The lines the child wrote to its stdout between its markers.
    fn marked_lines(stdout: &str) -> Vec<&str> {
        stdout
            .lines()
            .skip_while(|line| *line != BEGIN)
            .skip(1)
            .take_while(|line| *line != END)
            .collect()
    }

    #[tokio::test]
    async fn child_join_json_on_the_real_stdout() {
        if !in_child("child_join_json_on_the_real_stdout") {
            return;
        }
        let (_gateway, invitation) = witnessed_join_fixture().await;
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        println!("\n{BEGIN}");
        let code = join_json(
            &home,
            Some(&invitation),
            true,
            JoinOptions {
                insecure_dev: false,
                executable: &std::env::current_exe().unwrap(),
                no_wait: true,
                poll_interval: Duration::from_millis(1),
            },
            json_out::Json::new(std::io::stdout(), json_out::Answers::default()),
        )
        .await;
        println!("{END}");
        assert_eq!(code, ExitCode::SUCCESS);
    }

    #[test]
    fn a_new_join_with_json_writes_only_json_to_the_real_stdout() {
        let output = run_child(
            "child_join_json_on_the_real_stdout",
            std::process::Stdio::null(),
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{stdout}");
        let lines = marked_lines(&stdout);
        assert!(lines.len() > 8, "{stdout}");
        for line in &lines {
            let value: Value = serde_json::from_str(line)
                .unwrap_or_else(|error| panic!("stdout holds {line:?}: {error}"));
            assert!(value.is_object(), "{line}");
        }
        assert!(
            lines.last().unwrap().contains("\"result\":\"enrolled\""),
            "{lines:?}"
        );
    }

    #[tokio::test]
    async fn child_warning_on_a_broken_stderr() {
        if !in_child("child_warning_on_a_broken_stderr") {
            return;
        }
        let (capture, json) = json_capture();
        let code = json_out::scope(json, async {
            eprintln!("warning: fictional split view");
            json_out::failed("fictional failure")
        })
        .await;
        println!("\n{BEGIN}\nSURVIVED\n{END}");
        assert_eq!(code, ExitCode::FAILURE);
        assert_eq!(capture.lines(), [json!({"error": "fictional failure"})]);
    }

    #[test]
    fn a_warning_on_a_broken_stderr_does_not_panic() {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let output = run_child(
            "child_warning_on_a_broken_stderr",
            std::process::Stdio::from(writer),
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{stdout}");
        assert_eq!(marked_lines(&stdout), ["SURVIVED"]);
    }

    #[tokio::test]
    async fn a_panic_in_a_command_comes_back_as_an_error() {
        let result = catch_panic(async { panic!("fictional panic") }).await;
        let text = format!("{:#}", result.expect_err("a panic is an error"));
        assert!(text.contains("fictional panic"), "{text}");
        let result = catch_panic(async { Ok(ExitCode::SUCCESS) }).await;
        assert!(matches!(result, Ok(code) if code == ExitCode::SUCCESS));
    }

    struct Broken;

    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("fictional full disk"))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_document_that_cannot_be_written_fails_the_command() {
        let company = Company::new();
        let toml = DEMO_MANIFEST.to_string();
        let (_gateway, invitation) = preview_gateway(&company, &toml).await;
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().to_path_buf());
        let json = json_out::Json::new(Broken, json_out::Answers::default());

        let code = join_preview_json(
            &home,
            &invitation.encode(),
            false,
            &PreviewChoices::default(),
            json,
        )
        .await;

        assert_eq!(code, ExitCode::FAILURE);
    }

    #[tokio::test]
    async fn a_failed_write_is_remembered_until_the_command_ends() {
        let json = json_out::Json::new(Broken, json_out::Answers::default());
        let (before, after) = json_out::scope(json, async {
            let before = json_out::write_failure();
            json_out::document(&json!({"fictional": true}));
            (before, json_out::write_failure())
        })
        .await;
        assert_eq!(before, None);
        assert!(after.is_some_and(|error| error.contains("fictional full disk")));
    }

    // ----- The typed API for apps -----

    fn session_of(home: &Home) -> Session {
        Session::open(Some(home.0.clone()), std::env::current_exe().unwrap()).unwrap()
    }

    fn key_step(steps: &std::sync::Mutex<Vec<JoinStep>>) -> JoinStep {
        steps
            .lock()
            .unwrap()
            .iter()
            .find(|step| step.step == 3 && step.detail.is_some())
            .cloned()
            .expect("a step 3 event with a detail")
    }

    #[tokio::test]
    async fn the_join_keeps_the_key_store_that_the_preview_showed() {
        let (gateway, invitation) = witnessed_join_fixture().await;
        let dir = tempfile::tempdir().unwrap();
        let session = session_of(&Home(dir.path().to_path_buf()));
        // The preview says TPM. A later probe would say file.
        device_key::seam::set_store(dir.path(), KeyStore::Tpm);
        let preview = session.join_preview(&invitation).await.unwrap();
        assert_eq!(preview.key_store(), Some(KeyStore::Tpm));
        device_key::seam::set_store(dir.path(), KeyStore::File);

        let error = session
            .join(
                &invitation,
                JoinChoices {
                    no_wait: true,
                    key_store: preview.key_store(),
                    ..JoinChoices::default()
                },
                std::future::pending(),
                |_| {},
            )
            .await
            .unwrap_err();

        let text = format!("{error:#}");
        assert!(text.contains("start join again"), "{text}");
        assert_eq!(
            DeviceKey::key_file(dir.path()),
            None,
            "no key file was made"
        );
        assert!(gateway.posts().is_empty(), "nothing was registered");
    }

    #[tokio::test]
    async fn a_key_file_that_appears_after_a_tpm_review_stops_the_join_before_it_sends_anything() {
        let (gateway, invitation) = witnessed_join_fixture().await;
        let dir = tempfile::tempdir().unwrap();
        let session = session_of(&Home(dir.path().to_path_buf()));
        device_key::seam::set_store(dir.path(), KeyStore::Tpm);
        let preview = session.join_preview(&invitation).await.unwrap();
        assert_eq!(preview.key_store(), Some(KeyStore::Tpm));
        // Another join leaves a key file before the owner confirms.
        let file = DeviceKey::key_file_path(dir.path());
        dev_key::load_or_create(&file).unwrap();
        let before = std::fs::read(&file).unwrap();

        let error = session
            .join(
                &invitation,
                JoinChoices {
                    no_wait: true,
                    key_store: preview.key_store(),
                    ..JoinChoices::default()
                },
                std::future::pending(),
                |_| {},
            )
            .await
            .unwrap_err();

        let text = format!("{error:#}");
        assert!(text.contains("review the join again"), "{text}");
        assert!(gateway.posts().is_empty(), "no enrol request");
        assert_eq!(
            std::fs::read(&file).unwrap(),
            before,
            "the key file is untouched"
        );
        assert!(!dir.path().join("enrolment.json").exists());
    }

    #[tokio::test]
    async fn a_key_that_is_gone_after_a_reuse_review_stops_the_join_before_it_makes_another() {
        let (gateway, invitation) = witnessed_join_fixture().await;
        let dir = tempfile::tempdir().unwrap();
        let session = session_of(&Home(dir.path().to_path_buf()));
        let file = DeviceKey::key_file_path(dir.path());
        dev_key::load_or_create(&file).unwrap();
        let preview = session.join_preview(&invitation).await.unwrap();
        assert!(preview.key_reuse());
        std::fs::remove_file(&file).unwrap();

        let error = session
            .join(
                &invitation,
                JoinChoices {
                    no_wait: true,
                    key_reuse: preview.key_reuse(),
                    ..JoinChoices::default()
                },
                std::future::pending(),
                |_| {},
            )
            .await
            .unwrap_err();

        let text = format!("{error:#}");
        assert!(text.contains("review the join again"), "{text}");
        assert!(gateway.posts().is_empty(), "no enrol request");
        assert_eq!(DeviceKey::key_file(dir.path()), None, "no key was made");
    }

    #[tokio::test]
    async fn an_enrolment_that_appears_after_a_review_stops_the_join_before_the_saved_branch() {
        let (gateway, invitation) = witnessed_join_fixture().await;
        let dir = tempfile::tempdir().unwrap();
        let session = session_of(&Home(dir.path().to_path_buf()));
        device_key::seam::set_store(dir.path(), KeyStore::File);
        let preview = session.join_preview(&invitation).await.unwrap();
        assert_eq!(preview.key_store(), Some(KeyStore::File));
        // Another join enrols the device with a key file before the owner confirms.
        session
            .join(
                &invitation,
                JoinChoices {
                    software_key: true,
                    no_wait: true,
                    ..JoinChoices::default()
                },
                std::future::pending(),
                |_| {},
            )
            .await
            .unwrap();
        let posts = gateway.posts();
        let (steps, on_step) = step_log();

        let error = session
            .join(
                &invitation,
                JoinChoices {
                    no_wait: true,
                    key_store: preview.key_store(),
                    ..JoinChoices::default()
                },
                std::future::pending(),
                on_step,
            )
            .await
            .unwrap_err();

        let text = format!("{error:#}");
        assert!(text.contains("review the join again"), "{text}");
        assert_eq!(gateway.posts(), posts, "nothing more was sent");
        assert!(
            steps.lock().unwrap().is_empty(),
            "the saved branch did not run"
        );
    }

    #[tokio::test]
    async fn a_resume_with_no_wait_fails_when_the_key_of_the_enrolment_is_gone() {
        let (_gateway, invitation) = witnessed_join_fixture().await;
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
        std::fs::remove_file(DeviceKey::key_file_path(dir.path())).unwrap();

        let error = session
            .resume_join(choices(), std::future::pending(), |_| {})
            .await
            .unwrap_err();

        assert!(format!("{error:#}").contains("no device key"), "{error:#}");
    }

    #[tokio::test]
    async fn contradicting_join_choices_end_with_an_error_before_any_work() {
        let (gateway, invitation) = witnessed_join_fixture().await;
        let dir = tempfile::tempdir().unwrap();
        let session = session_of(&Home(dir.path().to_path_buf()));
        for choices in [
            JoinChoices {
                software_key: true,
                key_store: Some(KeyStore::Tpm),
                ..JoinChoices::default()
            },
            JoinChoices {
                key_reuse: true,
                key_store: Some(KeyStore::File),
                ..JoinChoices::default()
            },
        ] {
            let error = session
                .join(&invitation, choices, std::future::pending(), |_| {})
                .await
                .unwrap_err();
            let text = format!("{error:#}");
            assert!(text.contains("review the join again"), "{text}");
        }
        assert!(gateway.posts().is_empty(), "nothing was sent");
        assert_eq!(DeviceKey::key_file(dir.path()), None, "no key was made");
    }

    #[cfg(unix)]
    #[test]
    fn a_preview_path_that_is_not_utf8_serialises_with_replacement_characters() {
        use std::os::unix::ffi::OsStrExt;
        let path = PathBuf::from(std::ffi::OsStr::from_bytes(b"/home/\xff/device-dev.pem"));
        let plan = vec![
            JoinAction::SignManifest {
                owner_key: path.clone(),
                manifest_hash: ManifestHash::of(b"fictional"),
            },
            JoinAction::CreateDeviceKey {
                store: KeyStore::File,
                path,
            },
        ];
        let json = serde_json::to_value(&plan).expect("the plan serialises");
        assert_eq!(json[0]["owner_key"], "/home/\u{fffd}/device-dev.pem");
        assert_eq!(json[1]["path"], "/home/\u{fffd}/device-dev.pem");
    }

    #[tokio::test]
    async fn a_file_store_that_the_preview_showed_makes_a_key_file_whatever_a_later_probe_says() {
        let (gateway, invitation) = witnessed_join_fixture().await;
        let dir = tempfile::tempdir().unwrap();
        let session = session_of(&Home(dir.path().to_path_buf()));
        device_key::seam::set_store(dir.path(), KeyStore::File);
        let preview = session.join_preview(&invitation).await.unwrap();
        assert_eq!(preview.key_store(), Some(KeyStore::File));
        device_key::seam::set_store(dir.path(), KeyStore::Tpm);
        let (steps, on_step) = step_log();

        session
            .join(
                &invitation,
                JoinChoices {
                    no_wait: true,
                    key_store: preview.key_store(),
                    ..JoinChoices::default()
                },
                std::future::pending(),
                on_step,
            )
            .await
            .unwrap();

        let file = DeviceKey::key_file_path(dir.path());
        assert!(file.exists());
        assert_eq!(gateway.posts(), vec!["POST /v1/enroll"]);
        let detail = key_step(&steps).detail.unwrap();
        assert_eq!(detail["key_store"], "file");
        assert_eq!(detail["key_file"], file.to_string_lossy().into_owned());
        assert_eq!(detail["key_file_reason"], "no_usable_tpm");
    }

    #[tokio::test]
    async fn a_resume_without_an_invitation_names_its_key_file_and_refuses_another_one() {
        let (_gateway, invitation) = witnessed_join_fixture().await;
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
        let file = DeviceKey::key_file_path(dir.path());

        let (steps, on_step) = step_log();
        session
            .resume_join(choices(), std::future::pending(), on_step)
            .await
            .unwrap();
        let step = key_step(&steps);
        assert_eq!(step.state, StepState::Skipped);
        let detail = step.detail.unwrap();
        assert_eq!(detail["key_file"], file.to_string_lossy().into_owned());
        assert_eq!(detail["key_file_reason"], "existing_file");

        // Another key file with the same name is not the key of this enrolment.
        let other = tempfile::tempdir().unwrap();
        DeviceKey::load_or_create(other.path(), true).unwrap();
        std::fs::copy(DeviceKey::key_file_path(other.path()), &file).unwrap();
        let (steps, on_step) = step_log();
        let error = session
            .resume_join(choices(), std::future::pending(), on_step)
            .await
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("different device key"),
            "{error:#}"
        );
        assert!(
            !steps.lock().unwrap().iter().any(|step| step.step == 3),
            "the resume names no key file that it refuses"
        );
    }

    fn step_log() -> (
        std::sync::Arc<std::sync::Mutex<Vec<JoinStep>>>,
        impl FnMut(JoinStep) + Send + 'static,
    ) {
        let steps = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = steps.clone();
        (steps, move |step| seen.lock().unwrap().push(step))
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
