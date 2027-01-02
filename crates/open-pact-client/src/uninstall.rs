//! `uninstall`: one list of what removes this device from open-pact, shown before anything goes,
//! and one run that does exactly that list. The plan reads only what exists now, so a run that
//! finished leaves an empty plan and a second run does nothing.
//!
//! The client removes only what this user's client owns in this user's home: the per-user job,
//! the device key this home created, and the files the client wrote. It never elevates. A SYSTEM
//! job, the program and the app are not its to remove: the plan names them and says who does.
//!
//! The run removes only what its plan names. It takes the home lock first (`home_lock`), which
//! every command that writes the home also takes, so none of them runs during the removal. Then,
//! before it changes anything, it reads the job and the key once more: each must be the same one
//! that the plan recorded (the job by how the OS registers it, each key marker by the file it is
//! and the hash of its content), and so must the home and each folder it deletes (by volume and
//! number: a folder that is another one now stays). Each step checks them again under its own
//! lock. When one differs, it refuses and asks for a new list. On Unix a process of the same user
//! can still swap a name between the `fstatat` that checks it and the `unlinkat` that deletes
//! it; Windows deletes through the handle it checked. It lists, reads and removes through
//! `home_fs`, so a link at the home refuses the whole run, and it never follows a link out of the
//! folder. The empty home goes last, through the handle that was opened when the run began, and
//! only while the path still names that folder.
#![cfg_attr(
    dylint_lib = "gmac_lints",
    allow(large_file, reason = "split pending; tracked by the 800-line cap")
)]

use std::fmt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Serialize, Serializer};

use crate::command::client_command;
use crate::device_config;
use crate::device_key::{DeviceKey, KeyStore, MarkerIdentity};
use crate::home::{Enrolment, Home};
use crate::ui::confirm;
use crate::{foreground_value, home_fs, home_lock, schedule, tray, vpn_names};
use crate::{host, json_out, uninstall};
use serde_json::Value;
use std::process::ExitCode;

/// The files of the client home that open-pact wrote, besides the device key. Nothing else in the
/// home is removed: the owner may keep their own files there.
const KNOWN_FILES: &[&str] = &[
    "owner-dev.pem",
    "vpn-key.pem",
    "manifest.toml",
    "manifest-to-sign.toml",
    "enrolment.json",
    "vpn-cert.pem",
    "ca.pem",
    "company-key.txt",
    "log-key.txt",
    "log-checkpoint.txt",
    "log-head.json",
    "claims.jsonl",
    "claim.lock",
    "device-key.lock",
    "legacy-notice.json",
    // An older client wrote repo-scan.json and its temp file, so uninstall still removes them.
    "repo-scan.json",
    device_config::FILE,
    foreground_value::FILE,
    crate::update_answer::FILE,
    schedule::APPLIED,
    "report-schedule.lock",
    "vpn-removal-pending",
];

/// The lock files that the steps of a run create. They go with the list, whether or not they
/// exist when the list is made.
const RUN_LOCKS: [&str; 3] = ["claim.lock", "device-key.lock", "report-schedule.lock"];

/// The key markers, in the order of their stores. `DeviceKey::delete_approved` removes them, so
/// `RemoveFiles` never lists them.
const KEY_MARKERS: [KeyStore; 3] = [KeyStore::Tpm, KeyStore::SecureEnclave, KeyStore::File];

fn is_known_file(name: &str) -> bool {
    KNOWN_FILES.contains(&name)
        || schedule::HOME_REMOVE_FILES.contains(&name)
        || schedule::HOME_LEFTOVER_FILES.contains(&name)
        || is_known_temporary(name)
}

/// A half-written file of a client write: `<known name>.<id>.tmp` where the id is a UUID or a
/// process number, with or without a leading dot. The half-written copies of the VPN files come
/// from the rule that the VPN writer shares (`vpn_names`). Nothing else that ends in `.tmp` is
/// the client's.
fn is_known_temporary(name: &str) -> bool {
    if vpn_names::is_flat_temporary(name) {
        return true;
    }
    let stem = name.strip_prefix('.').unwrap_or(name);
    let Some((known, id)) = stem.strip_suffix(".tmp").and_then(|s| s.rsplit_once('.')) else {
        return false;
    };
    let known_name = KNOWN_FILES.contains(&known) || schedule::HOME_REMOVE_FILES.contains(&known);
    let uuid = id.len() == 36 && uuid::Uuid::parse_str(id).is_ok();
    let number = !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit());
    known_name && (uuid || number)
}

/// What a name in the client home is.
#[derive(Debug, PartialEq, Eq)]
enum Owner {
    /// A file or link that open-pact wrote.
    File,
    /// A folder that open-pact wrote. It goes when it is empty.
    Folder,
    /// A device key marker: `DeviceKey::delete_approved` removes it.
    Key,
    /// Not open-pact's. It stays.
    Foreign,
}

/// Who owns the item at `names`, the path below the home. A folder holds only what the client
/// wrote, so one foreign file keeps the folder.
fn classify(names: &[&str], directory: bool) -> Owner {
    match (names, directory) {
        ([vpn_names::DIR], true) => Owner::Folder,
        ([name], false) if KEY_MARKERS.iter().any(|store| store.marker() == *name) => Owner::Key,
        ([name], false) if is_known_file(name) => Owner::File,
        ([vpn_names::DIR, name], true) if vpn_names::is_generation(name) => Owner::Folder,
        ([vpn_names::DIR, name], false) if vpn_names::is_folder_file(name) => Owner::File,
        ([vpn_names::DIR, generation, name], false)
            if vpn_names::is_generation(generation)
                && (vpn_names::FILES.contains(name) || *name == vpn_names::MARKER) =>
        {
            Owner::File
        }
        _ => Owner::Foreign,
    }
}

/// One thing that `uninstall` does, in the order it does it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Step {
    /// Removes the LaunchAgent of the menu bar item (macOS). It comes before `StopJob`. `identity`
    /// is the hash of the agent file, or `loaded` or `unreadable` when there is no
    /// readable file (see `tray::Launchd::observe`): the run removes only an agent written the
    /// same way, and a state it cannot remove ends as a failed step, not as a stopped list.
    StopTray {
        location: String,
        #[serde(skip)]
        identity: String,
    },
    /// Removes the job that runs as this user. A SYSTEM job is never a step. `identity` is how
    /// the OS registers it now (the plist or unit hash and the command, or the task XML hash and
    /// the account): the run removes only a job that is registered the same way.
    StopJob {
        job: String,
        location: String,
        #[serde(skip)]
        identity: Option<String>,
    },
    /// Every key marker of the home: the store the key lives in, and each file that names one.
    /// `tpm_key` is the name of the TPM key that its marker holds: the run deletes that key and no
    /// other.
    DeleteDeviceKey {
        store: KeyStore,
        #[serde(serialize_with = "paths_as_text")]
        paths: Vec<PathBuf>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tpm_key: Option<String>,
        /// Each marker as it was when the list was made: the run deletes only these files.
        #[serde(skip)]
        identities: Vec<MarkerIdentity>,
    },
    /// Files and links below `home`, by their path from it with `/`, and then the folders among
    /// them that are empty by then. A folder with a file of the owner stays.
    RemoveFiles {
        home: PathBuf,
        files: Vec<String>,
        folders: Vec<String>,
    },
    /// Only when the home holds nothing else.
    RemoveHome { home: PathBuf },
}

/// A path as the owner reads it. A name that is not UTF-8 shows its bytes escaped, so two such
/// names never look alike.
pub(crate) fn shown(path: &Path) -> String {
    match path.to_str() {
        Some(text) => text.to_owned(),
        None => format!("{path:?}"),
    }
}

fn paths_as_text<S: Serializer>(paths: &[PathBuf], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(paths.iter().map(|path| shown(path)))
}

fn optional_path_as_text<S: Serializer>(
    path: &Option<PathBuf>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match path {
        Some(path) => serializer.serialize_str(&shown(path)),
        None => serializer.serialize_none(),
    }
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StopTray { location, .. } => {
                write!(f, "Remove the {location}.")
            }
            Self::StopJob { location, .. } => {
                write!(f, "Turn off automatic sending: remove the {location}.")
            }
            Self::DeleteDeviceKey { store, paths, .. } => write!(
                f,
                "Delete the device key ({store}, {}). This device can no longer sign claims.",
                paths
                    .iter()
                    .map(|path| shown(path))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Self::RemoveFiles {
                home,
                files,
                folders,
            } => {
                write!(
                    f,
                    "Delete the client files in {}: {}.",
                    shown(home),
                    files.join(", ")
                )?;
                if !folders.is_empty() {
                    write!(
                        f,
                        " Then delete the folders {} when they are empty.",
                        folders.join(", ")
                    )?;
                }
                Ok(())
            }
            Self::RemoveHome { home } => {
                write!(f, "Delete the empty folder {}.", shown(home))
            }
        }
    }
}

/// What the gateway still holds about this device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Enrolled {
    pub gateway: String,
    pub device: String,
}

/// Who the home and each folder that the list deletes were when the list was made: their volume and
/// their number on it. The run reads them again before its first change, and leaves a folder that
/// is another one now (swapped for a link or for another folder) where it is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PlanIdentity {
    pub(crate) home: Option<home_fs::FileId>,
    /// The folders by their path from the home, with `/`, as `Step::RemoveFiles` names them.
    pub(crate) folders: Vec<(String, home_fs::FileId)>,
}

/// The whole of an uninstall: the steps, and what stays.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Plan {
    pub steps: Vec<Step>,
    /// Items in the home that are not open-pact's. They stay.
    #[serde(serialize_with = "paths_as_text")]
    pub kept: Vec<PathBuf>,
    /// The enrolment at the gateway. Uninstall does not revoke it: only IT revokes a device.
    pub gateway: Option<Enrolled>,
    /// A SYSTEM job of this device, in words. It stays: an administrator owns it, and only the
    /// package uninstall or IT removes it.
    pub system_job: Option<String>,
    /// A TPM key that this account cannot delete, in words. It stays: an administrator removes it.
    pub key_note: Option<String>,
    /// The command that removes the program itself. It is printed and never run.
    pub package: Option<String>,
    /// The lock file of the home (see `home_lock`). It sits next to the home and stays: a file that
    /// another command may hold open is never deleted, or two commands could hold two locks.
    #[serde(
        serialize_with = "optional_path_as_text",
        skip_serializing_if = "Option::is_none"
    )]
    pub lock_file: Option<PathBuf>,
    /// Who the home and the listed folders were. The run checks it before it changes anything.
    #[serde(skip)]
    pub identity: PlanIdentity,
}

impl Plan {
    /// Whether the list has work left: a step, or a SYSTEM job that only the administrator prompt
    /// removes. Every caller that asks whether to offer the run uses this one.
    pub fn has_work(&self) -> bool {
        !self.steps.is_empty() || self.system_job.is_some()
    }

    /// Which device IT removes at the gateway. The list before the run has it: the run deletes
    /// the enrolment, and a list made after it no longer knows the device.
    pub fn gateway_note(&self) -> Option<String> {
        self.gateway.as_ref().map(|enrolled| {
            format!(
                "{} still lists this device ({}). It is not revoked. Ask IT to revoke it.",
                enrolled.gateway, enrolled.device
            )
        })
    }

    /// The lines after the numbered steps: what stays, the lock file, the SYSTEM job, the gateway,
    /// the package.
    pub fn notes(&self) -> Vec<String> {
        self.notes_for(self.gateway_note())
    }

    /// `notes` with the gateway note of another list. The list that is made after a run does not
    /// know the device that IT removes at the gateway: the list before the run does, so the result
    /// of a run names that device and never one that another process enrolled meanwhile.
    pub fn notes_for(&self, gateway: Option<String>) -> Vec<String> {
        let mut notes: Vec<String> = self
            .kept
            .iter()
            .map(|path| format!("Keep {}: it is not a file of open-pact.", shown(path)))
            .collect();
        notes.extend(self.lock_file.iter().map(|path| {
            format!(
                "The lock file {} stays. It is empty. Every command of open-pact for this home uses it, so it is never deleted. Delete it by hand when you do not use open-pact on this computer anymore.",
                shown(path)
            )
        }));
        notes.extend(self.system_job.iter().cloned());
        notes.extend(self.key_note.iter().cloned());
        notes.extend(gateway);
        if let Some(package) = &self.package {
            notes.push(format!("Then remove the program itself: {package}."));
        }
        notes
    }

    /// The numbered list that the owner reads: steps, then notes.
    pub fn text(&self) -> String {
        let mut text = String::new();
        for (at, step) in self.steps.iter().enumerate() {
            text.push_str(&format!("  {}. {step}\n", at + 1));
        }
        for note in self.notes() {
            text.push_str(&format!("  - {note}\n"));
        }
        text
    }
}

/// One name in the client home or below it, by its path from the home.
pub(crate) struct Found {
    pub(crate) path: PathBuf,
    pub(crate) directory: bool,
    /// A name that the client uses, on something it did not write: a `job-wake` that holds data or
    /// is a link. It stays with the owner.
    pub(crate) not_ours: bool,
}

/// What `plan` read from the disk and the OS. `plan_from` turns it into a plan without touching
/// either, so each platform is a test.
pub(crate) struct Facts {
    pub(crate) home: PathBuf,
    /// `None` when the home does not exist. Else every item in it, and in the `vpn` folder.
    pub(crate) entries: Option<Vec<Found>>,
    /// The job that runs as the user: its id and where it is.
    pub(crate) job: Option<(String, String)>,
    /// How the OS registers that job.
    pub(crate) job_identity: Option<String>,
    /// The agent of the menu bar item: where it is and how it is written.
    pub(crate) tray: Option<(String, String)>,
    /// The note about a SYSTEM job, when one is seen.
    pub(crate) system_job: Option<String>,
    /// The name of the TPM key that the marker holds.
    pub(crate) tpm_key: Option<String>,
    /// Whether this process can delete that TPM key. A key that another account made, or that the
    /// key store refuses, stays: an administrator removes it.
    pub(crate) tpm_deletable: bool,
    /// Each key marker of the home as it is now.
    pub(crate) identities: Vec<MarkerIdentity>,
    pub(crate) enrolled: Option<Enrolled>,
    pub(crate) package: Option<String>,
    /// The lock file of the home, when it is there or the run will make it.
    pub(crate) lock_file: Option<PathBuf>,
    /// The home as it is now, and each folder below it by its path with `/`.
    pub(crate) home_id: Option<home_fs::FileId>,
    pub(crate) folder_ids: Vec<(String, home_fs::FileId)>,
    /// The account that may delete the TPM key, in words.
    pub(crate) tpm_owner: Option<String>,
}

/// Whether the item at `path` below the home is proven to be the client's by what is in the
/// folder next to it: a file that only the client writes. A folder without such a file is not
/// shown to be the client's, even when its name looks like one of the client's.
fn proven(entries: &[Found], folder: &Path) -> bool {
    entries.iter().any(|entry| {
        entry.path.parent() == Some(folder)
            && entry
                .path
                .iter()
                .map(|name| name.to_str())
                .collect::<Option<Vec<_>>>()
                .is_some_and(|names| classify(&names, entry.directory) == Owner::File)
    })
}

pub(crate) fn plan_from(facts: Facts) -> Plan {
    let Facts {
        home,
        entries,
        job,
        job_identity,
        tray,
        system_job,
        tpm_key,
        tpm_deletable,
        identities,
        enrolled,
        package,
        lock_file,
        home_id,
        folder_ids,
        tpm_owner,
    } = facts;
    let mut steps = Vec::new();
    let mut markers: Vec<PathBuf> = Vec::new();
    let mut files: Vec<String> = Vec::new();
    let mut folders: Vec<String> = Vec::new();
    let mut kept = Vec::new();
    let mut kept_relative: Vec<&Path> = Vec::new();
    let mut key_note = None;
    let mut identity_folders = Vec::new();
    if let Some(entries) = &entries {
        // A `vpn` folder or a generation folder is the client's only when the folder holds a file
        // that the client writes: its marker, a pointer, the write lock or a file of a pair. An
        // empty folder with such a name is the owner's.
        let vpn_proven = proven(entries, Path::new(vpn_names::DIR))
            || entries.iter().any(|entry| {
                entry.directory
                    && entry.path.parent() == Some(Path::new(vpn_names::DIR))
                    && proven(entries, &entry.path)
            });
        for entry in entries {
            let names: Option<Vec<&str>> = entry.path.iter().map(|name| name.to_str()).collect();
            let mut owner = names
                .as_deref()
                .filter(|_| !entry.not_ours)
                .map_or(Owner::Foreign, |names| classify(names, entry.directory));
            if owner == Owner::Folder {
                let shown = if entry.path == Path::new(vpn_names::DIR) {
                    vpn_proven
                } else {
                    proven(entries, &entry.path)
                };
                if !shown {
                    owner = Owner::Foreign;
                }
            }
            let text = || shown(&entry.path).replace('\\', "/");
            match owner {
                Owner::File => files.push(text()),
                Owner::Folder => folders.push(text()),
                Owner::Key if !tpm_deletable && entry.path == Path::new(KeyStore::Tpm.marker()) => {
                    kept.push(home.join(&entry.path));
                    kept_relative.push(&entry.path);
                    key_note = Some(format!(
                        "The TPM key stays: this account cannot delete it. Only {} may remove it, with `{} delete-device-key`.",
                        tpm_owner
                            .as_deref()
                            .unwrap_or("the account that made the key, or SYSTEM"),
                        crate::command::client_command(&home)
                    ));
                }
                Owner::Key => markers.push(home.join(&entry.path)),
                // A `vpn` folder that lost its proof but holds items of the owner: the items are
                // listed, so the folder is not listed again.
                Owner::Foreign
                    if entry.directory
                        && entry.path.starts_with(vpn_names::DIR)
                        && entries.iter().any(|other| {
                            !other.directory
                                && other.path != entry.path
                                && other.path.starts_with(&entry.path)
                        }) => {}
                Owner::Foreign => {
                    kept.push(home.join(&entry.path));
                    kept_relative.push(&entry.path);
                }
            }
        }
        // A folder that holds an item of the owner stays, so it is not on the list.
        folders.retain(|folder| {
            !kept_relative
                .iter()
                .any(|relative| relative.starts_with(Path::new(folder)))
        });
    }
    let store = KEY_MARKERS.into_iter().find(|store| {
        markers
            .iter()
            .any(|path| path.file_name().is_some_and(|name| store.marker() == name))
    });
    let identity = job_identity;
    if let Some((location, identity)) = tray {
        steps.push(Step::StopTray { location, identity });
    }
    if let Some((job, location)) = job.clone() {
        steps.push(Step::StopJob {
            job,
            location,
            identity,
        });
    }
    if entries.is_some() && (job.is_some() || store.is_some()) {
        for lock in RUN_LOCKS {
            if !files.iter().any(|listed| listed == lock) {
                files.push(lock.to_owned());
            }
        }
    }
    if let Some(store) = store {
        markers.sort_by_key(|path| {
            KEY_MARKERS
                .iter()
                .position(|store| path.file_name().is_some_and(|name| store.marker() == name))
        });
        let names: Vec<&str> = markers
            .iter()
            .filter_map(|path| path.file_name().and_then(|name| name.to_str()))
            .collect();
        steps.push(Step::DeleteDeviceKey {
            store,
            paths: markers.clone(),
            tpm_key: if store == KeyStore::Tpm {
                tpm_key
            } else {
                None
            },
            identities: identities
                .into_iter()
                .filter(|identity| names.contains(&identity.marker()))
                .collect(),
        });
    }
    if entries.is_some() {
        files.sort();
        kept.sort();
        // A folder inside another goes first.
        folders.sort_by(|a, b| {
            b.matches('/')
                .count()
                .cmp(&a.matches('/').count())
                .then_with(|| a.cmp(b))
        });
        // Every folder that holds a file of the list keeps its identity, also a folder with a file
        // of the owner in it that stays: the run deletes the client files below it, so it must be
        // the folder that the owner approved. A folder that is swapped is skipped with everything
        // in it.
        identity_folders = folder_ids
            .into_iter()
            .filter(|(name, _)| {
                folders.contains(name)
                    || files
                        .iter()
                        .any(|file| file.starts_with(&format!("{name}/")))
            })
            .collect();
        let removes_home = kept.is_empty();
        if !files.is_empty() || !folders.is_empty() {
            steps.push(Step::RemoveFiles {
                home: home.clone(),
                files,
                folders,
            });
        }
        if removes_home {
            steps.push(Step::RemoveHome { home });
        }
    }
    Plan {
        steps,
        kept,
        gateway: enrolled,
        system_job,
        key_note,
        package,
        lock_file,
        identity: PlanIdentity {
            home: home_id,
            folders: identity_folders,
        },
    }
}

/// The command that removes the program at `executable`, from the place it sits in.
pub(crate) fn package_command(executable: &Path) -> Option<String> {
    let words: Vec<String> = executable
        .to_string_lossy()
        .split(['/', '\\'])
        .filter(|part| !part.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    let has = |run: &[&str]| words.windows(run.len()).any(|window| window == run);
    if has(&["cellar", "open-pact"]) || has(&["homebrew", "bin"]) || has(&["linuxbrew", "bin"]) {
        Some("brew uninstall open-pact".into())
    } else if has(&["scoop", "apps", "open-pact"]) || has(&["scoop", "shims"]) {
        Some("scoop uninstall open-pact".into())
    } else if has(&["program files", "open-pact-client"]) {
        Some("Settings, Apps, open-pact client, Uninstall".into())
    } else if has(&["usr", "bin", "open-pact-client"]) {
        Some(
            "sudo apt remove open-pact-client (Debian, Ubuntu) or sudo dnf remove open-pact-client (Fedora)"
                .into(),
        )
    } else {
        None
    }
}

/// Every item of the client home, and of its `vpn` folder and the generations in it, by path
/// from the home. A link is an item and no folder, so nothing is read through it. In a protected
/// home the names come through the checked folder handle.
fn list_home(home: &Path) -> Result<Option<Vec<Found>>> {
    let top = match home_fs::list(home) {
        Ok(top) => top,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("read {}", home.display())),
    };
    let mut found = Vec::new();
    for entry in top {
        let path = PathBuf::from(&entry.name);
        if entry.directory && entry.name == vpn_names::DIR {
            walk_vpn(home, &path, &mut found)?;
        }
        let not_ours = entry.name == schedule::JOB_WAKE
            && !entry.directory
            && !schedule::wake_file_is_ours(&home.join(&path));
        found.push(Found {
            path,
            directory: entry.directory,
            not_ours,
        });
    }
    Ok(Some(found))
}

/// Adds the items below `relative` (`vpn`), and below each generation folder in it.
fn walk_vpn(home: &Path, relative: &Path, found: &mut Vec<Found>) -> Result<()> {
    let folder = home.join(relative);
    let entries = match home_fs::list(&folder) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("read {}", folder.display())),
    };
    for entry in entries {
        let path = relative.join(&entry.name);
        let generation = entry.directory
            && relative == Path::new(vpn_names::DIR)
            && entry.name.to_str().is_some_and(vpn_names::is_generation);
        if generation {
            walk_vpn(home, &path, found)?;
        }
        found.push(Found {
            path,
            directory: entry.directory,
            not_ours: false,
        });
    }
    Ok(())
}

/// What is on this computer now, as a plan. The home is protected while it is read: a link at the
/// home stops the plan before anything is listed.
pub(crate) fn plan(home: &Home, executable: &Path) -> Result<Plan> {
    let _protection = protect(home, false)?;
    let entries = list_home(&home.0)?;
    let has = |name: &str| {
        entries
            .iter()
            .flatten()
            .any(|entry| entry.path == Path::new(name) && !entry.directory)
    };
    let (tpm_key, tpm_deletable) = if has(KeyStore::Tpm.marker()) {
        (
            Some(tpm_key_name(&home.0)?),
            DeviceKey::tpm_key_deletable(&home.0),
        )
    } else {
        (None, true)
    };
    let identities = if KEY_MARKERS.iter().any(|store| has(store.marker())) {
        DeviceKey::marker_identities(&home.0)?
    } else {
        Vec::new()
    };
    let enrolled = home
        .read_json::<Enrolment>("enrolment.json")
        .ok()
        .flatten()
        .map(|enrolment| Enrolled {
            gateway: enrolment.gateway,
            device: enrolment.device.to_string(),
        });
    let jobs = schedule::installed_jobs(home, executable)?;
    let tray = match tray::Launchd::real()? {
        Some(launchd) => launchd.observe(&home.0)?,
        None => None,
    };
    // Who the home and its folders are, read through the protected home.
    let home_id = if entries.is_some() {
        Some(
            home_fs::dir_identity(&home.0)
                .with_context(|| format!("read who {} is", home.0.display()))?,
        )
    } else {
        None
    };
    let mut folder_ids = Vec::new();
    for entry in entries.iter().flatten().filter(|entry| entry.directory) {
        match home_fs::dir_identity(&home.0.join(&entry.path)) {
            Ok(id) => folder_ids.push((shown(&entry.path).replace('\\', "/"), id)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    let tpm_owner = if tpm_deletable {
        None
    } else {
        DeviceKey::tpm_key_owner(&home.0)
    };
    // Any run takes the lock, so the file is there after it. The plan names it before and after.
    let lock_file = {
        let path = home_lock::lock_path(&home.0);
        (entries.is_some() || path.exists()).then_some(path)
    };
    Ok(plan_from(Facts {
        home: home.0.clone(),
        home_id,
        folder_ids,
        tpm_owner,
        entries,
        job: jobs.user,
        job_identity: jobs.user_identity,
        tray,
        system_job: jobs.system,
        tpm_key,
        tpm_deletable,
        identities,
        enrolled,
        package: package_command(executable),
        lock_file,
    }))
}

/// The name of the TPM key that the marker of the home holds, read through the checked home.
fn tpm_key_name(home: &Path) -> Result<String> {
    let marker = home.join(KeyStore::Tpm.marker());
    let bytes = home_fs::read(&marker).with_context(|| format!("read {}", marker.display()))?;
    String::from_utf8(bytes).with_context(|| format!("{} is not a key name", marker.display()))
}

/// Protects the home while it exists. A home that is a link is refused, and so is a home that
/// cannot be read: only a home that is not there gives no protection. `removal` opens it for the
/// run that removes it (on Windows with the right to delete it, so the removal goes through this
/// one handle).
fn protect(home: &Home, removal: bool) -> Result<Option<home_fs::Protection>> {
    match std::fs::symlink_metadata(&home.0) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("read {}", home.0.display())),
    }
    if removal {
        home_fs::protect_for_removal(&home.0, &home.0)
    } else {
        home_fs::protect(&home.0, &home.0)
    }
    .map(Some)
}

/// The path of `relative` (names joined by `/`) below the home. A name that climbs or restarts
/// the path is refused: a plan only names items inside the home.
fn below(home: &Home, relative: &str) -> Result<PathBuf> {
    let mut path = home.0.clone();
    for name in relative.split('/') {
        if name.is_empty() || name == "." || name == ".." || name.contains(['\\', ':']) {
            bail!("the list names {relative}, which is not inside the client home");
        }
        path.push(name);
    }
    Ok(path)
}

const CHANGED: &str = "Nothing was removed. Run uninstall again for a new list.";

/// The stores that a list of key markers names.
fn stores_of(paths: &[PathBuf]) -> Vec<KeyStore> {
    KEY_MARKERS
        .into_iter()
        .filter(|store| {
            paths
                .iter()
                .any(|path| path.file_name().is_some_and(|name| store.marker() == name))
        })
        .collect()
}

/// Before the elevated step of the list runs: the job and the key are still what the list says. It
/// changes nothing; `run` checks the same again under its own lock.
pub(crate) fn check(home: &Home, plan: &Plan, executable: &Path) -> Result<()> {
    let _lock = home_lock::exclusive(&home.0)?;
    unchanged(home, plan, executable)
}

/// Before anything changes: the job and the key are still what the list says. A job or a key that
/// the list does not name, and that is here now, is not the list the owner approved. A job that is
/// registered differently, or a key marker that is another file or holds other content than when
/// the list was made, is not either. A target that is gone already is fine: the step does nothing.
fn unchanged(home: &Home, plan: &Plan, executable: &Path) -> Result<()> {
    if let Some(launchd) = tray::Launchd::real()? {
        let approved_tray = plan.steps.iter().find_map(|step| match step {
            Step::StopTray { identity, .. } => Some(identity.as_str()),
            _ => None,
        });
        launchd.verify(&home.0, approved_tray)?;
    }
    let approved_job = plan.steps.iter().find_map(|step| match step {
        Step::StopJob { job, identity, .. } => Some((job, identity)),
        _ => None,
    });
    match approved_job {
        None => {
            let jobs = schedule::installed_jobs(home, executable)?;
            if let Some((job, _)) = jobs.user {
                bail!("The job {job} is not in the list you approved. {CHANGED}");
            }
        }
        Some((_, identity)) => {
            // A job that is gone already is fine: its step does nothing.
            if identity.is_none() && schedule::installed_jobs(home, executable)?.user.is_some() {
                schedule::require_registration(None)?;
            }
            schedule::verify_job_identity(
                home,
                crate::claim::current_os()?,
                executable,
                identity.as_deref(),
            )?
        }
    }
    let approved_key = plan.steps.iter().find_map(|step| match step {
        Step::DeleteDeviceKey { identities, .. } => Some(identities),
        _ => None,
    });
    let kept_tpm = plan.key_note.is_some();
    let unlisted = DeviceKey::markers_now(&home.0).into_iter().any(|store| {
        let named = approved_key.is_some_and(|_| {
            plan.steps.iter().any(|step| match step {
                Step::DeleteDeviceKey { paths, .. } => stores_of(paths).contains(&store),
                _ => false,
            })
        });
        !named && !(kept_tpm && store == KeyStore::Tpm)
    });
    if unlisted {
        bail!("A device key is here that the list you approved does not name. {CHANGED}");
    }
    let approved_stores: Vec<KeyStore> = plan
        .steps
        .iter()
        .flat_map(|step| match step {
            Step::DeleteDeviceKey { paths, .. } => stores_of(paths),
            _ => Vec::new(),
        })
        .collect();
    if let Some(identities) = approved_key
        && !DeviceKey::unchanged_since(&home.0, identities, &approved_stores)?
    {
        bail!("The device key is not the one in the list you approved. {CHANGED}");
    }
    Ok(())
}

/// What a run did: the steps that changed something, each with what it really removed, and the
/// folders it left where they are because they are not the folders of the list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Run {
    pub done: Vec<Step>,
    /// The steps that failed, each with what is left of it and why. The run goes on past a failed
    /// step, so the later steps ran. An empty list means that every step finished.
    pub failed: Vec<Failure>,
    /// Folders that another folder or a link replaced since the list was made. They stay with
    /// everything in them. They are part of what is left, not of what the owner keeps.
    pub kept: Vec<PathBuf>,
}

/// A step that stopped on an error: what is left of it, and why it stopped.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Failure {
    pub left: Step,
    pub error: String,
    /// The step is the delete of a TPM key whose name is not this home's: the key belongs to
    /// another registration and must stay.
    #[serde(skip)]
    pub key_of_another_home: bool,
}

impl Failure {
    /// What the owner does next to finish what this step left.
    pub fn next_step(&self, client: &str) -> Option<String> {
        if self.key_of_another_home
            && matches!(
                self.left,
                Step::DeleteDeviceKey {
                    store: KeyStore::Tpm,
                    ..
                }
            )
        {
            return Some(
                "The TPM key named in the marker belongs to another registration and must stay. Do not delete it. Remove the marker file only after you check which key is this home's.".into(),
            );
        }
        match &self.left {
            Step::DeleteDeviceKey {
                store: KeyStore::Tpm,
                tpm_key,
                ..
            } => Some(match tpm_key {
                Some(name) => format!(
                    "Run `{client} delete-device-key` as the account that joined, or as administrator: `certutil -csp \"Microsoft Platform Crypto Provider\" -delkey {name}`. The marker file stays until the key is gone, because it holds the key name."
                ),
                None => format!(
                    "Run `{client} delete-device-key` as the account that joined, or as administrator."
                ),
            }),
            Step::DeleteDeviceKey { .. } => Some(format!("Run `{client} delete-device-key`.")),
            _ => Some(format!(
                "Fix the error above, then run `{client} uninstall` again."
            )),
        }
    }
}

/// The folders of the list that are other folders now. The home itself must be the one of the
/// list: when it is another one, nothing runs. A folder that is gone is no change.
///
/// This checks who the names are before the first change. It does not make the deletes atomic:
/// on Unix a process of the same user can still swap a name between the `fstatat` that checks it
/// and the `unlinkat` that deletes it, because `unlinkat` takes a name and not an open folder.
/// Windows deletes through the handle it checked.
fn swapped_folders(home: &Home, plan: &Plan) -> Result<Vec<String>> {
    if let Some(expected) = plan.identity.home {
        match home_fs::dir_identity(&home.0) {
            Ok(now) if now.dev == expected.dev && now.ino == expected.ino => {}
            Ok(_) => bail!("The home folder is not the one in the list you approved. {CHANGED}"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("read who the home folder is"),
        }
    }
    let mut swapped = Vec::new();
    for (name, expected) in &plan.identity.folders {
        match home_fs::dir_identity(&below(home, name)?) {
            Ok(now) if now.dev == expected.dev && now.ino == expected.ino => {}
            Ok(_) => swapped.push(name.clone()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            // A link or a file in the place of the folder is not the folder either.
            Err(_) => swapped.push(name.clone()),
        }
    }
    Ok(swapped)
}

/// Whether the item at `relative` is a folder of the list that was swapped, or is inside one.
fn inside(relative: &str, swapped: &[String]) -> bool {
    swapped
        .iter()
        .any(|folder| relative == folder || relative.starts_with(&format!("{folder}/")))
}

/// Does the steps of `plan`, in order, and gives the ones that changed something, each with what
/// it really removed. A step whose target is gone already does nothing. A failed step does not
/// stop the run: the later steps run, and `Run::failed` names what each failed step left. The
/// key marker of a key that was not deleted stays, because it is the only record of the key
/// name. The run holds the uninstall lock, so no command that writes the job
/// or the claim files runs during it. The home is protected for the whole run, so a link at it
/// stops the run before anything is removed; the empty home goes last, through the handle that
/// was opened when the run began. Before the first change the run reads who the home and the
/// listed folders are (see `swapped_folders`).
pub(crate) async fn run(home: &Home, plan: &Plan, executable: &Path) -> Result<Run> {
    let _lock = home_lock::exclusive(&home.0)?;
    let protection = protect(home, true)?;
    unchanged(home, plan, executable)?;
    let swapped = swapped_folders(home, plan)?;
    let mut done = Vec::new();
    let mut failed = Vec::new();
    for step in &plan.steps {
        let (changed, stopped) = execute(home, step, executable, &swapped).await;
        done.extend(changed);
        if let Some((error, left)) = stopped {
            let key_of_another_home = matches!(
                &left,
                Step::DeleteDeviceKey { store: KeyStore::Tpm, tpm_key: Some(name), .. }
                    if !DeviceKey::tpm_key_is_of_home(&home.0, name)
            );
            failed.push(Failure {
                left,
                error: format!("{error:#}"),
                key_of_another_home,
            });
        }
    }
    drop(protection);
    Ok(Run {
        done,
        failed,
        kept: swapped.iter().map(|name| home.0.join(name)).collect(),
    })
}

/// What a step did: the part that changed something, and when it stopped on an error, that error
/// and what is left of the step.
type Executed = (Option<Step>, Option<(anyhow::Error, Step)>);

/// What the step changed, or `None` when it changed nothing. A step that removed files gives only
/// the ones that it removed, also when it stopped half way.
async fn execute(home: &Home, step: &Step, executable: &Path, swapped: &[String]) -> Executed {
    let whole = |result: Result<Option<Step>>| match result {
        Ok(changed) => (changed, None),
        Err(error) => (None, Some((error, step.clone()))),
    };
    let changed = |did: bool| did.then(|| step.clone());
    match step {
        Step::StopTray { identity, .. } => whole(
            tray::Launchd::real()
                .and_then(|launchd| {
                    launchd.map_or(Ok(false), |l| l.remove_approved(&home.0, identity))
                })
                .map(changed),
        ),
        Step::StopJob { job, identity, .. } => whole(
            schedule::remove_user_job(home, job, identity.as_deref(), executable).map(changed),
        ),
        Step::DeleteDeviceKey {
            paths,
            tpm_key,
            identities,
            ..
        } => whole(
            DeviceKey::delete_approved(&home.0, &stores_of(paths), tpm_key.as_deref(), identities)
                .map(changed),
        ),
        Step::RemoveFiles {
            home: folder,
            files,
            folders,
        } => {
            let (mut removed_files, mut removed_folders) = (Vec::new(), Vec::new());
            let mut stopped = None;
            for (at, relative) in files.iter().enumerate() {
                if inside(relative, swapped) {
                    continue;
                }
                let outcome = below(home, relative)
                    .and_then(|path| removed_or_gone(&path, home_fs::remove_file(&path)));
                match outcome {
                    Ok(true) => removed_files.push(relative.clone()),
                    Ok(false) => {}
                    Err(error) => {
                        stopped = Some((error, at));
                        break;
                    }
                }
            }
            if stopped.is_none() {
                for relative in folders {
                    if inside(relative, swapped) {
                        continue;
                    }
                    let outcome = below(home, relative).and_then(|path| {
                        // A folder with a file of the owner in it stays, and so do its parents.
                        // It is not counted as removed.
                        match home_fs::remove_dir(&path) {
                            Err(error) if error.kind() == std::io::ErrorKind::DirectoryNotEmpty => {
                                Ok(false)
                            }
                            result => removed_or_gone(&path, result),
                        }
                    });
                    match outcome {
                        Ok(true) => removed_folders.push(relative.clone()),
                        Ok(false) => {}
                        Err(error) => {
                            stopped = Some((error, files.len()));
                            break;
                        }
                    }
                }
            }
            let did = (!removed_files.is_empty() || !removed_folders.is_empty()).then(|| {
                Step::RemoveFiles {
                    home: folder.clone(),
                    files: removed_files.clone(),
                    folders: removed_folders.clone(),
                }
            });
            let left = stopped.map(|(error, at)| {
                // What is left of the step: the files from the one that failed on, and the
                // folders that did not go.
                let left_files: Vec<String> = files
                    .iter()
                    .skip(at)
                    .filter(|file| !removed_files.contains(file))
                    .cloned()
                    .collect();
                let left_folders: Vec<String> = folders
                    .iter()
                    .filter(|folder| !removed_folders.contains(folder))
                    .cloned()
                    .collect();
                (
                    error,
                    Step::RemoveFiles {
                        home: folder.clone(),
                        files: left_files,
                        folders: left_folders,
                    },
                )
            });
            (did, left)
        }
        Step::RemoveHome { home: folder } => whole((|| {
            if folder != &home.0 {
                bail!(
                    "the list names {}, which is not this client home",
                    folder.display()
                );
            }
            // A swapped folder stays with what is in it, so the home is not empty.
            match home_fs::remove_home(folder) {
                Ok(home_fs::HomeRemoval::Removed) => Ok(changed(true)),
                // Another folder stands at the path now: it is not the one that was checked, so
                // it stays, and so does this one.
                Ok(home_fs::HomeRemoval::Replaced) => Ok(None),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                // The owner put a file there since the plan: it stays, and so does the folder.
                Err(error) if error.kind() == std::io::ErrorKind::DirectoryNotEmpty => Ok(None),
                Err(error) => {
                    Err(anyhow::Error::new(error).context(format!("remove {}", folder.display())))
                }
            }
        })()),
    }
}

/// Whether a removal removed something. A target that is gone already is no change and no error.
fn removed_or_gone(path: &Path, result: std::io::Result<()>) -> Result<bool> {
    match result {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(anyhow::Error::new(error).context(format!("remove {}", path.display()))),
    }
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
pub(crate) async fn uninstall_command(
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

#[cfg(test)]
mod tests {
    use super::*;
    use open_pact_core::{ManifestHash, Pseudonym, PublicKey, dev_key};
    use std::collections::BTreeSet;

    fn executable() -> PathBuf {
        std::env::current_exe().unwrap()
    }

    /// A client home of a joined device with one file that is not the client's.
    fn joined_home(with_notes: bool) -> (tempfile::TempDir, Home) {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().join("client"));
        // One generation, selected as the client selects it: a link on Unix, a pointer file on Windows.
        std::fs::create_dir_all(home.file("vpn/111-22")).unwrap();
        std::fs::write(home.file("vpn/111-22/ca.pem"), "ca").unwrap();
        std::fs::write(home.file("vpn/111-22/vpn-cert.pem"), "cert").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("111-22", home.file("vpn/current")).unwrap();
        #[cfg(not(unix))]
        std::fs::write(home.file("vpn/current"), "111-22").unwrap();
        let enrolment = Enrolment {
            gateway: "https://pact.example.com".into(),
            manifest: ManifestHash::of(b"manifest_version = 1\n"),
            device: Pseudonym::of(&PublicKey::from(&dev_key::generate())),
            salt: "salt".into(),
            log_entries: None,
            last_status: None,
        };
        home.write("enrolment.json", &serde_json::to_vec(&enrolment).unwrap())
            .unwrap();
        for name in [
            "device-dev.pem",
            "owner-dev.pem",
            "claims.jsonl",
            "device.json",
            "claim.lock",
            "report-schedule.lock",
        ] {
            std::fs::write(home.file(name), "x").unwrap();
        }
        if with_notes {
            std::fs::write(home.file("notes.txt"), "mine").unwrap();
        }
        (dir, home)
    }

    fn tree(path: &Path) -> BTreeSet<String> {
        fn walk(root: &Path, path: &Path, found: &mut BTreeSet<String>) {
            for entry in std::fs::read_dir(path).unwrap() {
                let path = entry.unwrap().path();
                found.insert(
                    path.strip_prefix(root)
                        .unwrap()
                        .display()
                        .to_string()
                        .replace('\\', "/"),
                );
                if path.is_dir() {
                    walk(root, &path, found);
                }
            }
        }
        let mut found = BTreeSet::new();
        walk(path, path, &mut found);
        found
    }

    #[tokio::test]
    async fn the_dry_run_lists_exactly_what_the_run_removes() {
        let (_dir, home) = joined_home(true);
        let before = tree(&home.0);
        let plan = plan(&home, &executable()).unwrap();
        assert_eq!(tree(&home.0), before, "planning changes nothing");
        assert!(matches!(
            plan.steps.as_slice(),
            [
                Step::DeleteDeviceKey {
                    store: KeyStore::File,
                    ..
                },
                Step::RemoveFiles { .. }
            ]
        ));
        assert_eq!(plan.kept, [home.file("notes.txt")]);
        assert_eq!(
            plan.gateway
                .as_ref()
                .map(|gateway| gateway.gateway.as_str()),
            Some("https://pact.example.com")
        );
        let Step::RemoveFiles { files, folders, .. } = &plan.steps[1] else {
            panic!("the second step removes the files");
        };
        assert_eq!(
            files,
            &[
                "claim.lock",
                "claims.jsonl",
                "device-key.lock",
                "device.json",
                "enrolment.json",
                "owner-dev.pem",
                "report-schedule.lock",
                "vpn/111-22/ca.pem",
                "vpn/111-22/vpn-cert.pem",
                "vpn/current",
            ]
            .map(String::from)
        );
        assert_eq!(folders, &["vpn/111-22", "vpn"].map(String::from));

        let done = run(&home, &plan, &executable()).await.unwrap().done;

        assert_eq!(done, plan.steps, "the run did the list, nothing more");
        assert_eq!(tree(&home.0), BTreeSet::from(["notes.txt".to_owned()]));
        assert!(
            super::plan(&home, &executable()).unwrap().steps.is_empty(),
            "nothing of open-pact is left"
        );
    }

    #[tokio::test]
    async fn a_rerun_does_nothing() {
        let (_dir, home) = joined_home(true);
        let first = plan(&home, &executable()).unwrap();
        run(&home, &first, &executable()).await.unwrap();
        let again = plan(&home, &executable()).unwrap();
        assert!(again.steps.is_empty());
        assert!(
            run(&home, &again, &executable())
                .await
                .unwrap()
                .done
                .is_empty()
        );
        // A stale plan is a no-op too: its targets are gone.
        assert!(
            run(&home, &first, &executable())
                .await
                .unwrap()
                .done
                .is_empty()
        );
        assert_eq!(tree(&home.0), BTreeSet::from(["notes.txt".to_owned()]));
    }

    #[tokio::test]
    async fn the_empty_home_goes_with_the_files() {
        let (_dir, home) = joined_home(false);
        let plan = plan(&home, &executable()).unwrap();
        assert!(matches!(plan.steps.last(), Some(Step::RemoveHome { .. })));
        assert!(plan.kept.is_empty());
        run(&home, &plan, &executable()).await.unwrap();
        assert!(!home.0.exists(), "the folder is gone");
        assert!(super::plan(&home, &executable()).unwrap().steps.is_empty());
    }

    #[tokio::test]
    async fn a_file_the_owner_put_in_the_home_stays_with_its_folder() {
        let (_dir, home) = joined_home(false);
        let plan = plan(&home, &executable()).unwrap();
        std::fs::write(home.file("later.txt"), "mine").unwrap();
        let done = run(&home, &plan, &executable()).await.unwrap().done;
        assert!(
            !done
                .iter()
                .any(|step| matches!(step, Step::RemoveHome { .. }))
        );
        assert_eq!(tree(&home.0), BTreeSet::from(["later.txt".to_owned()]));
    }

    #[tokio::test]
    async fn uninstall_asks_for_yes_when_nobody_sits_at_the_terminal() {
        let (_dir, home) = joined_home(true);
        let before = tree(&home.0);
        let error = crate::host::with_host(
            crate::Host::closed(),
            crate::uninstall::uninstall_command(&home, false, false, false, &executable()),
        )
        .await
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("Read the list with --dry-run"),
            "{error:#}"
        );
        assert_eq!(tree(&home.0), before);
        let _ = crate::uninstall::uninstall_command(&home, true, false, false, &executable())
            .await
            .unwrap();
        assert_eq!(tree(&home.0), before, "--dry-run changes nothing");
    }

    #[tokio::test]
    async fn uninstall_does_nothing_on_a_no() {
        let (_dir, home) = joined_home(true);
        let before = tree(&home.0);
        let input: crate::InputSource =
            std::sync::Arc::new(|| Box::new(std::io::Cursor::new("n\n")));
        let host = crate::Host::new(move || input(), true, || Box::pin(std::future::pending()));
        let code = crate::host::with_host(
            host,
            crate::uninstall::uninstall_command(&home, false, false, false, &executable()),
        )
        .await
        .unwrap();
        assert_eq!(code, std::process::ExitCode::FAILURE);
        assert_eq!(tree(&home.0), before);
    }

    fn found(path: &str, directory: bool) -> Found {
        Found {
            path: PathBuf::from(path),
            directory,
            not_ours: false,
        }
    }

    fn facts() -> Facts {
        Facts {
            home: PathBuf::from("/home/example/.config/open-pact"),
            entries: Some(vec![
                found("enrolment.json", false),
                found("device-dev.pem", false),
            ]),
            job: Some(("org.open-pact.report.0123456789abcdef".into(), "job".into())),
            tray: None,
            system_job: None,
            tpm_key: None,
            enrolled: None,
            package: None,
            job_identity: None,
            tpm_deletable: true,
            identities: Vec::new(),
            lock_file: None,
            home_id: None,
            folder_ids: Vec::new(),
            tpm_owner: None,
        }
    }

    /// A SYSTEM job alone is work left: the run asks for administrator rights to remove it.
    #[test]
    fn a_system_job_alone_is_work_left() {
        let mut plan = Plan::default();
        assert!(!plan.has_work());
        plan.system_job = Some(
            "A SYSTEM job (org.open-pact.report.0123456789abcdef) runs for this device. It stays."
                .into(),
        );
        assert!(plan.steps.is_empty());
        assert!(plan.has_work());
    }

    #[test]
    fn a_system_job_is_a_note_and_never_a_step() {
        let mut facts = facts();
        facts.job = None;
        facts.system_job = Some(
            "A SYSTEM job (org.open-pact.report.0123456789abcdef) runs for this device. It stays."
                .into(),
        );
        let plan = plan_from(facts);
        assert!(
            !plan
                .steps
                .iter()
                .any(|step| matches!(step, Step::StopJob { .. })),
            "{:?}",
            plan.steps
        );
        assert!(
            plan.notes()
                .iter()
                .any(|note| note.starts_with("A SYSTEM job") && note.ends_with("It stays.")),
            "{:?}",
            plan.notes()
        );
        let json = serde_json::to_string(&plan).unwrap();
        assert!(
            !json.contains("needs_elevation") && !json.contains("digest"),
            "{json}"
        );
    }

    #[test]
    fn the_steps_come_in_the_order_job_key_files_folder() {
        let plan = plan_from(facts());
        assert!(matches!(
            plan.steps.as_slice(),
            [
                Step::StopJob { .. },
                Step::DeleteDeviceKey { .. },
                Step::RemoveFiles { .. },
                Step::RemoveHome { .. }
            ]
        ));
        let text = plan.text();
        assert!(
            text.contains("1. Turn off automatic sending: remove the job."),
            "{text}"
        );
        assert!(text.contains("device-dev.pem"), "{text}");
        assert!(
            text.contains("This device can no longer sign claims."),
            "{text}"
        );
    }

    #[test]
    fn the_menu_bar_item_goes_before_the_job() {
        let mut facts = facts();
        facts.tray = Some(("menu bar item (agent.plist)".into(), "hash".into()));
        let plan = plan_from(facts);
        assert!(matches!(
            plan.steps.as_slice(),
            [Step::StopTray { .. }, Step::StopJob { .. }, ..]
        ));
        let text = plan.text();
        assert!(
            text.contains("1. Remove the menu bar item (agent.plist)."),
            "{text}"
        );
        let json = serde_json::to_string(&plan).unwrap();
        assert!(
            json.contains("stop_tray") && !json.contains("hash"),
            "{json}"
        );
        let none = plan_from(self::facts());
        assert!(
            !none
                .steps
                .iter()
                .any(|step| matches!(step, Step::StopTray { .. })),
            "{:?}",
            none.steps
        );
    }

    #[test]
    fn the_notes_name_what_stays_the_gateway_and_the_package() {
        let mut facts = facts();
        facts.entries = Some(vec![found("notes.txt", false)]);
        facts.enrolled = Some(Enrolled {
            gateway: "https://pact.example.com".into(),
            device: "pseudonym:abc".into(),
        });
        facts.package = Some("brew uninstall open-pact".into());
        let plan = plan_from(facts);
        assert!(
            !plan
                .steps
                .iter()
                .any(|step| matches!(step, Step::RemoveHome { .. })),
            "a home with a foreign file stays"
        );
        let kept = Path::new("/home/example/.config/open-pact").join("notes.txt");
        assert_eq!(
            plan.notes(),
            [
                &format!("Keep {}: it is not a file of open-pact.", kept.display()),
                "https://pact.example.com still lists this device (pseudonym:abc). It is not revoked. Ask IT to revoke it.",
                "Then remove the program itself: brew uninstall open-pact.",
            ]
        );
    }

    #[test]
    fn the_package_command_follows_where_the_program_sits() {
        let command = |path: &str| package_command(Path::new(path));
        assert_eq!(
            command("/opt/homebrew/Cellar/open-pact/0.9.0/bin/open-pact-client").as_deref(),
            Some("brew uninstall open-pact")
        );
        assert_eq!(
            command(r"C:\Users\example\scoop\apps\open-pact\current\open-pact-client.exe")
                .as_deref(),
            Some("scoop uninstall open-pact")
        );
        assert!(
            command(r"C:\Program Files\open-pact-client\open-pact-client.exe")
                .is_some_and(|text| text.contains("Settings"))
        );
        assert!(
            command("/usr/bin/open-pact-client").is_some_and(|text| text.contains("apt remove"))
        );
        assert_eq!(command("/home/example/.local/bin/open-pact-client"), None);
    }

    #[test]
    fn half_written_client_files_count_as_the_clients_only_in_the_form_the_client_writes() {
        let id = "0a1b2c3d-0000-4000-8000-0123456789ab";
        assert!(is_known_file(crate::update_answer::FILE));
        // <name>.<uuid>.tmp, .<name>.<uuid>.tmp and the link form .<name>.<pid>.tmp.
        assert!(is_known_file(&format!(".repo-scan.json.{id}.tmp")));
        assert!(is_known_file(&format!("enrolment.json.{id}.tmp")));
        assert!(is_known_file(".ca.pem.4242.tmp"));
        // The Windows write of a VPN file names the process and the time.
        assert!(is_known_file(".ca.pem.4242-1700000000123456789.tmp"));
        assert!(is_known_file(".vpn-cert.pem.4242-1700000000123456789.tmp"));
        assert!(is_known_file("report-state.json.tmp"));
        // A name of the owner that only starts like one of ours is the owner's.
        assert!(!is_known_file("notes.tmp"));
        assert!(!is_known_file("open-pact.toml"));
        assert!(!is_known_file("manifest.toml-notes.tmp"));
        assert!(!is_known_file("claims.jsonl.personal.tmp"));
        assert!(!is_known_file("manifest.toml.mine.tmp"));
        assert!(!is_known_file("claims.jsonl-backup.tmp"));
        assert!(!is_known_file(&format!("notes.txt.{id}.tmp")));
        assert!(!is_known_file(".ca.pem.notes.tmp"));
        assert!(!is_known_file(".ca.pem.4242-.tmp"));
    }

    #[test]
    fn the_vpn_names_come_from_the_rules_the_writer_uses() {
        let kind = |names: &[&str], directory: bool| classify(names, directory);
        let process = std::process::id().to_string();
        let windows_id = format!("{process}-1700000000123456789");
        for pointer in [
            vpn_names::temporary(vpn_names::CURRENT, &process),
            vpn_names::temporary(vpn_names::PREVIOUS, &windows_id),
        ] {
            assert_eq!(kind(&["vpn", &pointer], false), Owner::File, "{pointer}");
        }
        assert_eq!(
            kind(
                &[
                    "vpn",
                    &vpn_names::generation(1_700_000_000_123_456_789, 4242)
                ],
                true
            ),
            Owner::Folder
        );
        // What the owner keeps there is the owner's, even when it starts like ours.
        for name in [
            ".current.notes.tmp",
            ".previous.mine.tmp",
            "notes.txt",
            ".current.tmp",
        ] {
            assert_eq!(kind(&["vpn", name], false), Owner::Foreign, "{name}");
        }
        assert_eq!(kind(&["vpn", "backup"], true), Owner::Foreign);
        assert_eq!(kind(&["vpn", "111-22", "notes.txt"], false), Owner::Foreign);
    }

    #[test]
    fn a_vpn_folder_with_nothing_of_the_client_in_it_is_not_the_clients() {
        let mut empty = facts();
        empty.job = None;
        empty.entries = Some(vec![found("vpn", true)]);
        let plan = plan_from(empty);
        assert_eq!(
            plan.kept,
            [Path::new("/home/example/.config/open-pact").join("vpn")]
        );
        assert!(plan.steps.is_empty(), "{:?}", plan.steps);

        // With a write lock in it, it is the client's.
        let mut written = facts();
        written.job = None;
        written.entries = Some(vec![found("vpn", true), found("vpn/write.lock", false)]);
        let plan = plan_from(written);
        let Some(Step::RemoveFiles { files, folders, .. }) = plan.steps.first() else {
            panic!("{:?}", plan.steps);
        };
        assert!(files.contains(&"vpn/write.lock".to_owned()), "{files:?}");
        assert_eq!(folders, &["vpn".to_owned()]);
    }

    #[tokio::test]
    async fn files_the_owner_keeps_in_the_home_and_in_vpn_stay_listed_and_untouched() {
        let (_dir, home) = joined_home(true);
        std::fs::write(home.file("vpn/notes.txt"), "mine").unwrap();
        std::fs::write(home.file("vpn/.current.notes.tmp"), "mine").unwrap();
        std::fs::write(home.file("vpn/111-22/mine.txt"), "mine").unwrap();
        std::fs::write(home.file("manifest.toml-notes.tmp"), "mine").unwrap();
        std::fs::write(home.file("claims.jsonl.personal.tmp"), "mine").unwrap();
        let plan = plan(&home, &executable()).unwrap();
        assert_eq!(
            plan.kept,
            [
                "claims.jsonl.personal.tmp",
                "manifest.toml-notes.tmp",
                "notes.txt",
                "vpn/.current.notes.tmp",
                "vpn/111-22/mine.txt",
                "vpn/notes.txt",
            ]
            .map(|name| home.file(name))
        );
        let Some(Step::RemoveFiles { files, folders, .. }) = plan.steps.get(1) else {
            panic!("{:?}", plan.steps);
        };
        assert!(files.contains(&"vpn/111-22/ca.pem".to_owned()), "{files:?}");
        assert!(
            !files.iter().any(|name| name.contains("notes")),
            "{files:?}"
        );
        assert!(
            folders.is_empty(),
            "a folder with a file of the owner is not listed: {folders:?}"
        );
        assert!(
            !plan
                .steps
                .iter()
                .any(|step| matches!(step, Step::RemoveHome { .. }))
        );

        let done = run(&home, &plan, &executable()).await.unwrap().done;

        assert_eq!(done, plan.steps);
        assert_eq!(
            tree(&home.0),
            BTreeSet::from(
                [
                    "claims.jsonl.personal.tmp",
                    "manifest.toml-notes.tmp",
                    "notes.txt",
                    "vpn",
                    "vpn/.current.notes.tmp",
                    "vpn/111-22",
                    "vpn/111-22/mine.txt",
                    "vpn/notes.txt",
                ]
                .map(String::from)
            )
        );
        let again = super::plan(&home, &executable()).unwrap();
        assert!(again.steps.is_empty(), "{:?}", again.steps);
        assert_eq!(again.kept, plan.kept, "the kept items stay listed");
    }

    #[tokio::test]
    async fn a_folder_that_stays_because_of_a_new_file_is_not_counted_as_removed() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().join("client"));
        std::fs::create_dir_all(home.file("vpn/222-33")).unwrap();
        // A list that names a folder and no file: the folder gets a file of the owner meanwhile.
        let plan = Plan {
            steps: vec![Step::RemoveFiles {
                home: home.0.clone(),
                files: Vec::new(),
                folders: vec!["vpn/222-33".into()],
            }],
            kept: Vec::new(),
            key_note: None,
            gateway: None,
            system_job: None,
            package: None,
            lock_file: None,
            identity: PlanIdentity::default(),
        };
        std::fs::write(home.file("vpn/222-33/mine.txt"), "mine").unwrap();
        let before = tree(&home.0);

        let done = run(&home, &plan, &executable()).await.unwrap().done;

        assert!(done.is_empty(), "nothing was removed: {done:?}");
        assert_eq!(tree(&home.0), before);
    }

    #[tokio::test]
    async fn a_lone_device_key_goes_with_the_lock_that_deleting_it_makes() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().join("client"));
        std::fs::create_dir_all(&home.0).unwrap();
        std::fs::write(home.file("device-dev.pem"), "x").unwrap();
        std::fs::write(home.file("notes.txt"), "mine").unwrap();
        let plan = plan(&home, &executable()).unwrap();
        let Some(Step::RemoveFiles { files, .. }) = plan.steps.get(1) else {
            panic!(
                "the lock of the key delete is on the list: {:?}",
                plan.steps
            );
        };
        assert!(files.contains(&"device-key.lock".to_owned()), "{files:?}");

        run(&home, &plan, &executable()).await.unwrap();

        assert_eq!(tree(&home.0), BTreeSet::from(["notes.txt".to_owned()]));
        assert!(super::plan(&home, &executable()).unwrap().steps.is_empty());
    }

    #[test]
    fn every_key_marker_of_the_home_is_on_the_list() {
        let mut facts = facts();
        facts.job = None;
        facts.entries = Some(vec![
            found("device-dev.pem", false),
            found("device-se.key", false),
        ]);
        let plan = plan_from(facts);
        let Some(Step::DeleteDeviceKey { store, paths, .. }) = plan.steps.first() else {
            panic!("{:?}", plan.steps);
        };
        assert_eq!(*store, KeyStore::SecureEnclave);
        let home = Path::new("/home/example/.config/open-pact");
        assert_eq!(
            paths,
            &[home.join("device-se.key"), home.join("device-dev.pem")]
        );
        assert!(plan.text().contains("device-se.key"));
        assert!(plan.text().contains("device-dev.pem"));
    }

    #[test]
    fn a_tpm_key_goes_on_the_list_by_the_name_its_marker_holds() {
        let mut facts = facts();
        facts.job = None;
        facts.entries = Some(vec![found("device-tpm.key", false)]);
        facts.tpm_key = Some("open-pact-abc".into());
        let plan = plan_from(facts);
        let Some(Step::DeleteDeviceKey { store, tpm_key, .. }) = plan.steps.first() else {
            panic!("{:?}", plan.steps);
        };
        assert_eq!(*store, KeyStore::Tpm);
        assert_eq!(tpm_key.as_deref(), Some("open-pact-abc"));
    }

    #[cfg(unix)]
    #[test]
    fn two_names_that_are_not_utf8_never_look_alike_in_the_list() {
        use std::os::unix::ffi::OsStrExt;
        let first = Path::new("/home/example").join(std::ffi::OsStr::from_bytes(b"a\xff"));
        let second = Path::new("/home/example").join(std::ffi::OsStr::from_bytes(b"a\xfe"));
        assert_ne!(shown(&first), shown(&second));
        let mut facts = facts();
        facts.job = None;
        facts.entries = Some(vec![Found {
            path: PathBuf::from(std::ffi::OsStr::from_bytes(b"a\xff")),
            directory: false,
            not_ours: false,
        }]);
        let plan = plan_from(facts);
        assert_eq!(plan.kept.len(), 1);
        assert!(
            serde_json::to_string(&plan).is_ok(),
            "the JSON of a list with such a name is still written"
        );
    }

    #[tokio::test]
    async fn the_run_deletes_only_what_the_approved_list_names() {
        let (_dir, home) = joined_home(true);
        let approved = plan(&home, &executable()).unwrap();
        // A known file shows up after the approval: it is not on the list, so it stays, and so
        // does the home.
        std::fs::write(home.file("log-key.txt"), "x").unwrap();

        let done = run(&home, &approved, &executable()).await.unwrap().done;

        assert_eq!(done, approved.steps[..2], "the home is not removed");
        assert_eq!(
            tree(&home.0),
            BTreeSet::from(["log-key.txt".to_owned(), "notes.txt".to_owned()])
        );
    }

    #[tokio::test]
    async fn a_key_that_the_list_does_not_name_refuses_the_run_and_removes_nothing() {
        let (_dir, home) = joined_home(true);
        let approved = plan(&home, &executable()).unwrap();
        // A second key marker shows up after the approval.
        std::fs::write(home.file("device-se.key"), "x").unwrap();
        let before = tree(&home.0);

        let error = run(&home, &approved, &executable()).await.unwrap_err();

        assert!(
            format!("{error:#}").contains("Run uninstall again for a new list"),
            "{error:#}"
        );
        assert_eq!(tree(&home.0), before, "nothing was removed");

        // A key that the list does not name at all refuses the run before its first step.
        let (_dir, home) = joined_home(true);
        let mut without_key = plan(&home, &executable()).unwrap();
        without_key
            .steps
            .retain(|step| !matches!(step, Step::DeleteDeviceKey { .. }));
        let before = tree(&home.0);
        let error = run(&home, &without_key, &executable()).await.unwrap_err();
        assert!(format!("{error:#}").contains("does not name"), "{error:#}");
        assert_eq!(tree(&home.0), before);
    }

    #[test]
    fn a_name_that_climbs_out_of_the_home_is_refused() {
        let home = Home(PathBuf::from("/home/example/.config/open-pact"));
        assert!(below(&home, "vpn/111-22/ca.pem").is_ok());
        for bad in [
            "../x",
            "vpn/../../x",
            "",
            "vpn//x",
            "/etc/passwd",
            "a\\b",
            "c:x",
        ] {
            assert!(below(&home, bad).is_err(), "{bad}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_home_that_is_a_symbolic_link_is_refused_and_nothing_behind_it_is_touched() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("enrolment.json"), b"{}").unwrap();
        let link = dir.path().join("home");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let home = Home(link);

        let error = plan(&home, &executable()).unwrap_err();
        assert!(
            format!("{error:#}").contains("refuse the client home"),
            "{error:#}"
        );
        // A list that was made before the link: the run refuses the home as well.
        let list = plan_from(Facts {
            home: home.0.clone(),
            entries: Some(vec![found("enrolment.json", false)]),
            job: None,
            system_job: None,
            tpm_key: None,
            enrolled: None,
            package: None,
            job_identity: None,
            tray: None,
            tpm_deletable: true,
            identities: Vec::new(),
            lock_file: None,
            home_id: None,
            folder_ids: Vec::new(),
            tpm_owner: None,
        });
        let error = run(&home, &list, &executable()).await.unwrap_err();
        assert!(
            format!("{error:#}").contains("refuse the client home"),
            "{error:#}"
        );
        assert!(outside.join("enrolment.json").exists());
        assert!(outside.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_link_that_replaces_the_home_during_the_run_is_not_followed() {
        let (dir, home) = joined_home(false);
        // The protected run holds the home it checked. The home is replaced by a link to another
        // folder after the checks: the removal acts on the held folder, never on the link target.
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("enrolment.json"), b"{}").unwrap();
        let guard = protect(&home, false).unwrap();
        let moved = dir.path().join("moved");
        std::fs::rename(&home.0, &moved).unwrap();
        std::os::unix::fs::symlink(&outside, &home.0).unwrap();

        let result = home_fs::remove_home(&home.0);

        assert!(result.is_err(), "the replaced home is not removed");
        assert!(outside.join("enrolment.json").exists());
        assert!(std::fs::symlink_metadata(&home.0).unwrap().is_symlink());
        drop(guard);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn the_run_does_not_delete_through_a_junction_at_the_home() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let root = PathBuf::from(root.to_str().unwrap().trim_start_matches(r"\\?\"));
        let outside = root.join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("enrolment.json"), b"{}").unwrap();
        let home = root.join("home");
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&home)
            .arg(&outside)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J failed");
        let home = Home(home);

        let error = plan(&home, &executable()).unwrap_err();
        assert!(
            format!("{error:#}").contains("refuse the client home"),
            "{error:#}"
        );
        let plan = plan_from(Facts {
            home: home.0.clone(),
            entries: Some(vec![found("enrolment.json", false)]),
            job: None,
            system_job: None,
            tpm_key: None,
            enrolled: None,
            package: None,
            job_identity: None,
            tray: None,
            tpm_deletable: true,
            identities: Vec::new(),
            lock_file: None,
            home_id: None,
            folder_ids: Vec::new(),
            tpm_owner: None,
        });
        let error = run(&home, &plan, &executable()).await.unwrap_err();
        assert!(
            format!("{error:#}").contains("refuse the client home"),
            "{error:#}"
        );
        assert!(
            outside.join("enrolment.json").exists(),
            "a file outside the home was deleted"
        );
    }

    #[test]
    fn a_tpm_key_that_this_account_cannot_delete_stays_with_its_marker_and_a_note() {
        let marker = KeyStore::Tpm.marker();
        let mut undeletable = facts();
        undeletable.entries = Some(vec![found("enrolment.json", false), found(marker, false)]);
        undeletable.tpm_key = Some("open-pact-key".into());
        undeletable.tpm_deletable = false;
        let home = undeletable.home.clone();
        let plan = plan_from(undeletable);
        assert!(
            !plan
                .steps
                .iter()
                .any(|step| matches!(step, Step::DeleteDeviceKey { .. })),
            "{:?}",
            plan.steps
        );
        assert_eq!(plan.kept, vec![home.join(marker)], "the marker stays");
        let note = plan.key_note.as_deref().expect("a note names the way out");
        assert!(note.contains("delete-device-key"), "{note}");
        assert!(plan.notes().iter().any(|line| line == note));

        let mut deletable = facts();
        deletable.entries = Some(vec![found("enrolment.json", false), found(marker, false)]);
        deletable.tpm_key = Some("open-pact-key".into());
        let plan = plan_from(deletable);
        assert!(
            plan.steps.iter().any(|step| matches!(
                step,
                Step::DeleteDeviceKey {
                    tpm_key: Some(_),
                    ..
                }
            )),
            "{:?}",
            plan.steps
        );
        assert!(plan.key_note.is_none());
    }

    #[test]
    fn a_vpn_folder_is_the_clients_only_with_its_marker_or_a_file_the_client_writes() {
        let mut foreign = facts();
        foreign.entries = Some(vec![
            found("enrolment.json", false),
            found("vpn", true),
            found("vpn/2026-11", true),
        ]);
        let home = foreign.home.clone();
        let plan = plan_from(foreign);
        let removed: Vec<&String> = plan
            .steps
            .iter()
            .flat_map(|step| match step {
                Step::RemoveFiles { folders, .. } => folders.iter().collect(),
                _ => Vec::new(),
            })
            .collect();
        assert!(
            removed.is_empty(),
            "an empty folder that only looks like ours stays: {removed:?}"
        );
        assert!(plan.kept.contains(&home.join("vpn")), "{:?}", plan.kept);
        assert!(
            plan.kept.contains(&home.join("vpn/2026-11")),
            "{:?}",
            plan.kept
        );

        let mut marked = facts();
        marked.entries = Some(vec![
            found("enrolment.json", false),
            found("vpn", true),
            found("vpn/.open-pact-vpn", false),
            found("vpn/2026-11", true),
            found("vpn/2026-11/.open-pact-vpn", false),
        ]);
        let plan = plan_from(marked);
        let Some(Step::RemoveFiles { files, folders, .. }) = plan
            .steps
            .iter()
            .find(|step| matches!(step, Step::RemoveFiles { .. }))
        else {
            panic!("{:?}", plan.steps);
        };
        assert!(
            files.contains(&"vpn/.open-pact-vpn".to_owned()),
            "{files:?}"
        );
        assert!(
            files.contains(&"vpn/2026-11/.open-pact-vpn".to_owned()),
            "{files:?}"
        );
        assert!(folders.contains(&"vpn/2026-11".to_owned()), "{folders:?}");
        assert!(folders.contains(&"vpn".to_owned()), "{folders:?}");
        assert!(plan.kept.is_empty(), "{:?}", plan.kept);
    }

    #[tokio::test]
    async fn a_running_writer_refuses_the_uninstall_before_the_first_delete() {
        let (_dir, home) = joined_home(true);
        let approved = plan(&home, &executable()).unwrap();
        let before = tree(&home.0);
        let _writer = home_lock::writer(&home.0).await.expect("the writer lock");

        let error = run(&home, &approved, &executable()).await.unwrap_err();

        assert!(
            format!("{error:#}").contains("Nothing was removed"),
            "{error:#}"
        );
        assert_eq!(tree(&home.0), before);
    }

    #[tokio::test]
    async fn a_key_file_that_another_process_replaced_after_the_list_stops_the_run_at_once() {
        let (_dir, home) = joined_home(true);
        let approved = plan(&home, &executable()).unwrap();
        // The same size and name, other bytes: the list approved another file.
        std::fs::write(home.file("device-dev.pem"), "y").unwrap();
        let before = tree(&home.0);

        let error = run(&home, &approved, &executable()).await.unwrap_err();

        assert!(!format!("{error:#}").is_empty());
        assert_eq!(tree(&home.0), before, "nothing was deleted");
    }

    #[tokio::test]
    async fn the_result_lists_only_the_files_the_run_really_removed() {
        let (_dir, home) = joined_home(true);
        let approved = plan(&home, &executable()).unwrap();
        std::fs::remove_file(home.file("device.json")).unwrap();

        let done = run(&home, &approved, &executable()).await.unwrap().done;

        let listed: Vec<&String> = done
            .iter()
            .flat_map(|step| match step {
                Step::RemoveFiles { files, .. } => files.iter().collect(),
                _ => Vec::new(),
            })
            .collect();
        assert!(!listed.contains(&&"device.json".to_owned()), "{listed:?}");
        assert!(listed.contains(&&"enrolment.json".to_owned()), "{listed:?}");
    }

    #[test]
    fn the_plan_records_who_the_home_and_the_vpn_folders_are() {
        let (_dir, home) = joined_home(false);
        let plan = plan(&home, &executable()).unwrap();
        assert!(plan.identity.home.is_some(), "the home");
        let names: Vec<&str> = plan
            .identity
            .folders
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        assert!(
            names.contains(&"vpn/111-22") && names.contains(&"vpn"),
            "{names:?}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_vpn_folder_that_was_swapped_after_the_list_stays_and_is_reported_kept() {
        let (_dir, home) = joined_home(false);
        let approved = plan(&home, &executable()).unwrap();
        // Another process moves the folder away and puts another one in its name.
        std::fs::rename(home.file("vpn/111-22"), home.file("vpn/moved")).unwrap();
        std::fs::create_dir(home.file("vpn/111-22")).unwrap();
        std::fs::write(
            home.file("vpn/111-22/ca.pem"),
            "not the one that was listed",
        )
        .unwrap();

        let run = run(&home, &approved, &executable()).await.unwrap();

        assert_eq!(run.kept, vec![home.file("vpn/111-22")]);
        assert!(
            home.file("vpn/111-22/ca.pem").exists(),
            "the swapped folder keeps what is in it"
        );
        assert!(home.file("vpn/moved/ca.pem").exists());
        assert!(home.0.exists(), "the home is not empty, so it stays");
        assert!(
            !home.file("enrolment.json").exists(),
            "the rest of the list ran"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_home_that_was_swapped_after_the_list_refuses_the_whole_run() {
        let (dir, home) = joined_home(false);
        let approved = plan(&home, &executable()).unwrap();
        // Another folder takes the place of the home, with files that carry the client's names.
        std::fs::rename(&home.0, dir.path().join("moved")).unwrap();
        std::fs::create_dir(&home.0).unwrap();
        std::fs::write(home.file("enrolment.json"), "another folder").unwrap();
        let before = tree(&home.0);

        let error = run(&home, &approved, &executable()).await.unwrap_err();

        assert!(
            format!("{error:#}").contains("not the one in the list"),
            "{error:#}"
        );
        assert_eq!(tree(&home.0), before, "nothing was deleted");
        assert!(dir.path().join("moved/enrolment.json").exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_step_that_fails_half_way_reports_the_files_it_removed() {
        let (_dir, home) = joined_home(false);
        let approved = plan(&home, &executable()).unwrap();
        // A folder with a file in it stands in the place of a listed file.
        std::fs::remove_file(home.file("claims.jsonl")).unwrap();
        std::fs::create_dir(home.file("claims.jsonl")).unwrap();
        std::fs::write(home.file("claims.jsonl/inner"), "x").unwrap();

        let finished = run(&home, &approved, &executable()).await.unwrap();

        assert!(
            finished
                .done
                .iter()
                .any(|step| step.to_string().contains("claim.lock")),
            "{finished:?}"
        );
        assert!(!home.file("claim.lock").exists());
        let [failure] = finished.failed.as_slice() else {
            panic!("one failed step: {finished:?}");
        };
        let left = failure.left.to_string();
        assert!(
            left.contains("claims.jsonl") && !left.contains("claim.lock"),
            "what is left excludes what went: {left}"
        );
    }

    fn listed(home: &Home) -> Plan {
        plan_from(Facts {
            home: home.0.clone(),
            entries: list_home(&home.0).unwrap(),
            job: None,
            system_job: None,
            tpm_key: None,
            enrolled: None,
            package: None,
            job_identity: None,
            tray: None,
            tpm_deletable: true,
            identities: Vec::new(),
            lock_file: None,
            home_id: None,
            folder_ids: Vec::new(),
            tpm_owner: None,
        })
    }

    fn removed_files(plan: &Plan) -> Vec<String> {
        plan.steps
            .iter()
            .filter_map(|step| match step {
                Step::RemoveFiles { files, .. } => Some(files.clone()),
                _ => None,
            })
            .flatten()
            .collect()
    }

    #[test]
    fn the_empty_wake_file_of_the_client_is_removed_and_a_file_of_the_owner_with_that_name_stays() {
        let (_dir, home) = joined_home(false);
        std::fs::write(home.file(schedule::JOB_WAKE), b"").unwrap();
        let ours = listed(&home);
        assert!(removed_files(&ours).contains(&schedule::JOB_WAKE.to_owned()));
        assert!(!ours.kept.contains(&home.file(schedule::JOB_WAKE)));
        // The owner's own file in a home of their choice: it holds data.
        std::fs::write(home.file(schedule::JOB_WAKE), b"my notes\n").unwrap();
        let theirs = listed(&home);
        assert!(!removed_files(&theirs).contains(&schedule::JOB_WAKE.to_owned()));
        assert!(theirs.kept.contains(&home.file(schedule::JOB_WAKE)));
        // A link is not the client's either, and nothing is read through it.
        #[cfg(unix)]
        {
            std::fs::remove_file(home.file(schedule::JOB_WAKE)).unwrap();
            let target = home.0.join("target-of-the-link");
            std::fs::write(&target, b"").unwrap();
            std::os::unix::fs::symlink(&target, home.file(schedule::JOB_WAKE)).unwrap();
            let linked = listed(&home);
            assert!(!removed_files(&linked).contains(&schedule::JOB_WAKE.to_owned()));
            assert!(linked.kept.contains(&home.file(schedule::JOB_WAKE)));
        }
    }

    /// Runs an uninstall of a home whose TPM marker names `name_of(home)`. This computer is no
    /// Windows, so the key step fails. Gives the failure, and checks that the files still went.
    #[cfg(unix)]
    async fn failed_key_step(name_of: impl FnOnce(&Home) -> String) -> (Failure, String) {
        let (_dir, home) = joined_home(false);
        let name = name_of(&home);
        let name = name.as_str();
        std::fs::write(home.file(KeyStore::Tpm.marker()), name).unwrap();
        let identities = DeviceKey::marker_identities(&home.0).unwrap();
        let mut list = plan_from(Facts {
            home: home.0.clone(),
            entries: list_home(&home.0).unwrap(),
            job: None,
            system_job: None,
            tpm_key: Some(name.into()),
            enrolled: None,
            package: None,
            job_identity: None,
            tray: None,
            tpm_deletable: true,
            identities,
            lock_file: None,
            home_id: None,
            folder_ids: Vec::new(),
            tpm_owner: None,
        });
        list.identity = PlanIdentity::default();
        assert!(
            list.steps.iter().any(|step| matches!(
                step,
                Step::DeleteDeviceKey {
                    store: KeyStore::Tpm,
                    ..
                }
            )),
            "{:?}",
            list.steps
        );

        let finished = run(&home, &list, &executable()).await.unwrap();

        // The key step failed, and the files after it still went.
        let [failure] = finished.failed.as_slice() else {
            panic!("one failed step: {finished:?}");
        };
        assert!(matches!(failure.left, Step::DeleteDeviceKey { .. }));
        assert!(
            !home.file("enrolment.json").exists(),
            "the rest of the list ran"
        );
        assert!(!home.file("claims.jsonl").exists());
        // The marker is the only record of the key name, so it stays, and so does the home.
        assert_eq!(
            std::fs::read_to_string(home.file(KeyStore::Tpm.marker())).unwrap(),
            name
        );
        (failure.clone(), name.to_string())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_key_that_cannot_be_deleted_does_not_stop_the_files_and_keeps_its_marker() {
        let (failure, name) = failed_key_step(|home| {
            crate::device_key::tpm_key_name(
                std::fs::canonicalize(&home.0).unwrap().as_os_str(),
                &uuid::Uuid::from_u128(7),
            )
        })
        .await;
        assert!(!failure.key_of_another_home);
        let next = failure.next_step("open-pact-client").unwrap();
        assert!(
            next.contains("delete-device-key") && next.contains(&format!("-delkey {name}")),
            "{next}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_next_step_of_a_key_of_another_home_names_no_key_and_no_delete_command() {
        let other = crate::device_key::tpm_key_name(
            std::ffi::OsStr::new("/fictional/other-home"),
            &uuid::Uuid::from_u128(9),
        );
        let (failure, name) = failed_key_step(|_| other).await;
        assert!(failure.key_of_another_home);
        let next = failure.next_step("open-pact-client").unwrap();
        assert!(
            next.contains("another registration")
                && next.contains("must stay")
                && !next.contains(&name)
                && !next.contains("certutil")
                && !next.contains("delete-device-key"),
            "{next}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_kept_tpm_marker_does_not_stop_the_run_that_deletes_another_key_marker() {
        let (_dir, home) = joined_home(false);
        let tpm = KeyStore::Tpm.marker();
        std::fs::write(home.file(tpm), "open-pact-fictional").unwrap();
        let identities = DeviceKey::marker_identities(&home.0).unwrap();
        assert_eq!(identities.len(), 2, "the file marker and the TPM marker");
        let mut list = plan_from(Facts {
            home: home.0.clone(),
            entries: list_home(&home.0).unwrap(),
            job: None,
            system_job: None,
            tpm_key: Some("open-pact-fictional".into()),
            enrolled: None,
            package: None,
            job_identity: None,
            tray: None,
            tpm_deletable: false,
            identities,
            lock_file: None,
            home_id: None,
            folder_ids: Vec::new(),
            tpm_owner: Some("the account with the SID S-1-5-21-1".into()),
        });
        assert!(list.key_note.is_some());
        // The list deletes the file marker only: the kept TPM marker is no target.
        let target = list.steps.iter().find_map(|step| match step {
            Step::DeleteDeviceKey {
                store, identities, ..
            } => Some((*store, identities.len())),
            _ => None,
        });
        assert_eq!(target, Some((KeyStore::File, 1)), "{:?}", list.steps);
        list.identity = PlanIdentity::default();

        let done = run(&home, &list, &executable()).await.unwrap().done;

        assert!(
            done.iter()
                .any(|step| matches!(step, Step::DeleteDeviceKey { .. })),
            "{done:?}"
        );
        assert!(!home.file("device-dev.pem").exists());
        assert!(home.file(tpm).exists(), "the TPM marker stays");
        assert!(home.0.exists());
    }

    #[test]
    fn the_tpm_note_names_the_account_that_may_delete_the_key() {
        let mut facts = facts();
        facts.entries = Some(vec![found(KeyStore::Tpm.marker(), false)]);
        facts.job = None;
        facts.tpm_key = Some("open-pact-fictional".into());
        facts.tpm_deletable = false;
        facts.tpm_owner = Some("the account with the SID S-1-5-21-1".into());
        let note = plan_from(facts).key_note.expect("a note");
        assert!(
            note.contains("Only the account with the SID S-1-5-21-1 may remove it"),
            "{note}"
        );
        assert!(!note.contains("An administrator"), "{note}");
    }

    #[test]
    fn the_gateway_note_comes_from_the_list_before_the_run() {
        let mut facts = facts();
        facts.enrolled = Some(Enrolled {
            gateway: "https://pact.example.com".into(),
            device: "pseudonym:7bfd0e4453f4".into(),
        });
        let before = plan_from(facts);
        let note = before.gateway_note().expect("the device IT removes");
        assert!(note.contains("pseudonym:7bfd0e4453f4"), "{note}");
        // The run deletes the enrolment: a list made after it no longer knows the device.
        assert!(plan_from(self::facts()).gateway_note().is_none());
    }

    #[test]
    fn the_result_names_the_gateway_device_of_the_list_before_the_run_and_never_a_newer_one() {
        let mut before = facts();
        before.enrolled = Some(Enrolled {
            gateway: "https://pact.example.com".into(),
            device: "pseudonym:7bfd0e4453f4".into(),
        });
        let before = plan_from(before);
        // Another process enrolled the home again while the run went: the list after it names
        // that device, which the owner did not remove.
        let mut after = facts();
        after.enrolled = Some(Enrolled {
            gateway: "https://pact.example.com".into(),
            device: "pseudonym:aaaaaaaaaaaa".into(),
        });
        let after = plan_from(after);
        let notes = after.notes_for(before.gateway_note());
        assert!(
            notes.iter().any(|note| note.contains("7bfd0e4453f4")),
            "{notes:?}"
        );
        assert!(
            !notes.iter().any(|note| note.contains("aaaaaaaaaaaa")),
            "{notes:?}"
        );
        assert!(
            after
                .notes_for(None)
                .iter()
                .all(|note| !note.contains("still lists"))
        );
    }

    #[test]
    fn the_notes_name_the_lock_file_and_say_that_it_stays() {
        let mut facts = facts();
        facts.lock_file = Some(PathBuf::from(
            "/home/example/.config/.open-pact-home-0123456789abcdef.lock",
        ));
        let plan = plan_from(facts);
        let notes = plan.notes();
        let note = notes
            .iter()
            .find(|note| note.contains(".open-pact-home-0123456789abcdef.lock"))
            .expect("a note names the lock file");
        assert!(note.contains("stays"), "{note}");
        assert!(
            plan.text()
                .contains(".open-pact-home-0123456789abcdef.lock")
        );
        assert!(
            serde_json::to_string(&plan)
                .unwrap()
                .contains(".open-pact-home-0123456789abcdef.lock")
        );
        // A home with no lock file names none.
        assert!(
            plan_from(self::facts())
                .notes()
                .iter()
                .all(|note| !note.contains("lock file"))
        );
    }

    #[test]
    fn a_folder_with_a_file_of_the_owner_keeps_its_identity_while_the_list_deletes_below_it() {
        let id = |number: u64| home_fs::FileId {
            dev: 1,
            ino: number,
            size: 0,
        };
        let mut facts = facts();
        facts.job = None;
        facts.entries = Some(vec![
            found("enrolment.json", false),
            found("vpn", true),
            found("vpn/111-22", true),
            found("vpn/111-22/ca.pem", false),
            found("vpn/111-22/mine.txt", false),
            found("vpn/current", false),
        ]);
        facts.home_id = Some(id(1));
        facts.folder_ids = vec![("vpn".into(), id(2)), ("vpn/111-22".into(), id(3))];
        let plan = plan_from(facts);
        let Some(Step::RemoveFiles { files, folders, .. }) = plan
            .steps
            .iter()
            .find(|step| matches!(step, Step::RemoveFiles { .. }))
        else {
            panic!("{:?}", plan.steps);
        };
        assert!(files.contains(&"vpn/111-22/ca.pem".to_owned()), "{files:?}");
        assert!(
            folders.is_empty(),
            "the folders hold a file of the owner: {folders:?}"
        );
        let named: Vec<&str> = plan
            .identity
            .folders
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        assert_eq!(
            named,
            ["vpn", "vpn/111-22"],
            "the client files below them are listed"
        );
    }

    #[tokio::test]
    async fn a_folder_that_holds_a_file_of_the_owner_and_is_swapped_stays_with_what_is_in_it() {
        let (_dir, home) = joined_home(false);
        std::fs::write(home.file("vpn/111-22/mine.txt"), "mine").unwrap();
        let plan = plan(&home, &executable()).unwrap();
        assert!(
            plan.identity
                .folders
                .iter()
                .any(|(name, _)| name == "vpn/111-22"),
            "{:?}",
            plan.identity.folders
        );
        // Another folder takes the place of the generation, with a file that has the name of a client
        // file. It is not the folder that the owner approved: it is not touched.
        std::fs::rename(home.file("vpn/111-22"), home.file("vpn/old")).unwrap();
        std::fs::create_dir(home.file("vpn/111-22")).unwrap();
        std::fs::write(home.file("vpn/111-22/ca.pem"), "not the approved folder").unwrap();

        let run = run(&home, &plan, &executable()).await.unwrap();

        assert_eq!(
            std::fs::read(home.file("vpn/111-22/ca.pem")).unwrap(),
            b"not the approved folder"
        );
        assert!(
            run.kept.contains(&home.file("vpn/111-22")),
            "{:?}",
            run.kept
        );
        assert!(home.file("vpn/old/mine.txt").exists());
    }

    #[test]
    fn a_job_whose_registration_the_list_did_not_record_is_not_removed() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().join("client"));
        let step = Step::StopJob {
            job: "org.open-pact.report.0123456789abcdef".into(),
            location: "job".into(),
            identity: None,
        };
        let plan = Plan {
            steps: vec![step],
            ..Plan::default()
        };
        // The job is loaded and has no file: it cannot be told apart from another one.
        let _jobs = schedule::FakeJobs::always(schedule::fake_user_job(None));
        let error = unchanged(&home, &plan, &executable()).unwrap_err();
        assert!(
            format!("{error:#}").contains("cannot tell how it is registered"),
            "{error:#}"
        );
        assert!(schedule::require_registration(None).is_err());
        assert!(schedule::require_registration(Some("registration-a")).is_ok());
        // A job that is gone already is fine: its step does nothing.
        drop(_jobs);
        let _jobs = schedule::FakeJobs::always(schedule::fake_no_job());
        unchanged(&home, &plan, &executable()).unwrap();
    }

    #[test]
    fn a_user_job_the_list_did_not_name_is_refused_before_the_prompt() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home(dir.path().join("client"));
        std::fs::create_dir_all(&home.0).unwrap();
        let plan = Plan::default();
        let _jobs = schedule::FakeJobs::always(schedule::fake_user_job(Some("registration-a")));
        let error = check(&home, &plan, &executable()).unwrap_err();
        assert!(
            format!("{error:#}").contains("is not in the list you approved"),
            "{error:#}"
        );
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
}
