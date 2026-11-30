use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

const FILE: &str = "repo-scan.json";
const MAX_DEPTH: usize = 8;
const MAX_AGE_SECS: i64 = 48 * 60 * 60;
const CACHE_TEMP_MIN_AGE: Duration = Duration::from_secs(10 * 60);
// Generated output holds build products instead of user repositories.
const GENERATED_PRUNED: &[&str] = &["node_modules", "target", "bin", "obj"];
// Package and toolchain caches hold downloaded dependencies and tool data.
const PACKAGE_TOOLCHAIN_PRUNED: &[&str] = &[
    ".bun",
    ".cache",
    ".cargo",
    ".rustup",
    ".npm",
    ".pnpm-store",
    ".gradle",
    ".m2",
    ".nuget",
    ".platformio",
    ".oh-my-zsh",
    ".vscode/extensions",
    ".cursor/extensions",
    ".android",
    ".gem",
    ".pyenv",
    ".nvm",
    ".sdkman",
    "go/pkg",
];
// Container and VM storage holds images and virtual machine data.
const CONTAINER_VM_PRUNED: &[&str] = &[
    "OrbStack",
    ".orbstack",
    ".docker",
    ".local/share/containers",
];
// OS media and Library folders can be large and can trigger macOS access prompts.
const OS_MEDIA_PRUNED: &[&str] = &["Library", "Pictures", "Movies", "Music"];
// Trash folders hold deleted data rather than active repositories.
const TRASH_PRUNED: &[&str] = &[".Trash", ".local/share/Trash"];

pub(crate) fn managed_repo_groups(paths: &[PathBuf], home: &Path) -> Vec<(String, usize)> {
    let mut groups = BTreeMap::<String, usize>::new();
    let home = crate::home_fs::canonicalize_dir(home).unwrap_or_else(|_| home.to_path_buf());
    for path in paths {
        let Some(relative) = relative_to_home(path, &home) else {
            continue;
        };
        let group = relative
            .parent()
            .and_then(|parent| parent.components().next())
            .map(|first| format!("~/{}", first.as_os_str().to_string_lossy()))
            .unwrap_or_else(|| "~".to_string());
        *groups.entry(group).or_default() += 1;
    }
    let mut result = groups.into_iter().collect::<Vec<_>>();
    result.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
    result
}

fn relative_to_home(path: &Path, home: &Path) -> Option<PathBuf> {
    #[cfg(not(windows))]
    if is_windows_drive_path(home) && is_windows_drive_path(path) {
        let path = path.to_string_lossy().replace('\\', "/");
        let home = home.to_string_lossy().replace('\\', "/");
        return Path::new(&path)
            .strip_prefix(Path::new(&home))
            .ok()
            .map(Path::to_path_buf);
    }

    path.strip_prefix(home).ok().map(Path::to_path_buf)
}

#[cfg(not(windows))]
fn is_windows_drive_path(path: &Path) -> bool {
    let path = path.as_os_str().to_string_lossy();
    path.as_bytes().get(1) == Some(&b':')
        && path
            .as_bytes()
            .get(2)
            .is_some_and(|byte| *byte == b'\\' || *byte == b'/')
}

pub(crate) fn lower_process_priority() {
    #[cfg(unix)]
    unsafe {
        libc::setpriority(libc::PRIO_PROCESS, 0, 10);
    }
    #[cfg(windows)]
    unsafe {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetCurrentProcess() -> *mut std::ffi::c_void;
            fn SetPriorityClass(process: *mut std::ffi::c_void, priority: u32) -> i32;
        }
        let _ = SetPriorityClass(GetCurrentProcess(), 0x0000_4000);
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct RepoScan {
    pub(crate) scanned_at: i64,
    pub(crate) managed_repos_outside: i32,
    pub(crate) managed_repos_total: i32,
    pub(crate) outside_paths: Vec<PathBuf>,
    #[serde(default)]
    pub(crate) managed_paths: Option<Vec<PathBuf>>,
    #[serde(default)]
    pub(crate) partial: bool,
    #[serde(default)]
    pub(crate) access_denied: bool,
    #[serde(default)]
    pub(crate) causes: Vec<ScanCause>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct ScanCause {
    pub(crate) path: PathBuf,
    pub(crate) kind: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Remote {
    host: String,
    path: String,
}

pub(crate) fn fresh(scan: &RepoScan, now: i64) -> bool {
    !scan.partial && now >= scan.scanned_at && now.saturating_sub(scan.scanned_at) <= MAX_AGE_SECS
}

pub(crate) fn load(home: &Path, now: i64) -> Result<Option<RepoScan>> {
    Ok(load_attempt(home)?.filter(|scan| fresh(scan, now)))
}

pub(crate) fn load_attempt(home: &Path) -> Result<Option<RepoScan>> {
    let path = home.join(FILE);
    let bytes = match crate::home_fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| path.display().to_string()),
    };
    let Ok(scan) = serde_json::from_slice::<RepoScan>(&bytes) else {
        return Ok(None);
    };
    Ok(Some(scan))
}

#[cfg(test)]
pub(crate) fn scan_and_store(
    home: &Path,
    root: &Path,
    folders: &[PathBuf],
    patterns: &[String],
) -> Result<RepoScan> {
    let scan = scan(root, folders, patterns)?;
    store(home, &scan)?;
    Ok(scan)
}

pub(crate) fn scan(root: &Path, folders: &[PathBuf], patterns: &[String]) -> Result<RepoScan> {
    let ssh_hosts = crate::home_fs::read_to_string(&root.join(".ssh/config"))
        .map(|text| parse_ssh_hosts(&text))
        .unwrap_or_default();
    let folders = folders
        .iter()
        .map(|folder| crate::home_fs::canonicalize_dir(folder).unwrap_or_else(|_| absolute(folder)))
        .collect::<Vec<_>>();
    let mut counts = (0_i32, 0_i32);
    let mut outside_paths = Vec::new();
    let mut managed_paths = Vec::new();
    let mut walk_state = WalkState::default();
    let repo_partial = Cell::new(false);
    let repo_access_denied = Cell::new(false);
    let repo_causes = RefCell::new(Vec::new());
    let progress = RefCell::new(ScanProgress::new(root));
    progress.borrow_mut().update(root, 0, 0, true);
    walk(root, root, 0, &mut walk_state, &progress, &mut |repo| {
        let urls = match read_remote_urls(repo) {
            Ok(urls) => urls,
            Err(error) => {
                if error.kind() != io::ErrorKind::NotFound {
                    repo_partial.set(true);
                    repo_access_denied.set(
                        repo_access_denied.get() || error.kind() == io::ErrorKind::PermissionDenied,
                    );
                    record_cause(
                        &mut repo_causes.borrow_mut(),
                        repo.join(".git/config"),
                        &error,
                    );
                }
                return;
            }
        };
        if !urls
            .iter()
            .any(|url| remote_matches(url, &ssh_hosts, patterns))
        {
            return;
        }
        progress.borrow_mut().found_repository(repo);
        counts.1 += 1;
        let repo_path =
            crate::home_fs::canonicalize_dir(repo).unwrap_or_else(|_| repo.to_path_buf());
        managed_paths.push(repo_path.clone());
        if !folders.iter().any(|folder| repo_path.starts_with(folder)) {
            counts.0 += 1;
            outside_paths.push(repo_path);
        }
    })?;
    walk_state.partial |= repo_partial.get();
    walk_state.access_denied |= repo_access_denied.get();
    walk_state.causes.extend(
        repo_causes
            .into_inner()
            .into_iter()
            .take(5 - walk_state.causes.len()),
    );
    outside_paths.sort();
    managed_paths.sort();
    let scan = RepoScan {
        scanned_at: time::OffsetDateTime::now_utc().unix_timestamp(),
        managed_repos_outside: counts.0,
        managed_repos_total: counts.1,
        outside_paths,
        managed_paths: Some(managed_paths),
        partial: walk_state.partial,
        access_denied: walk_state.access_denied,
        causes: walk_state.causes,
    };
    progress.borrow_mut().clear();
    Ok(scan)
}

/// Removes the stored scan, so a manifest without repository controls shows no stale result.
pub(crate) fn forget(home: &Path) -> Result<()> {
    match crate::home_fs::remove_file(&home.join(FILE)) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
        _ => Ok(()),
    }
}

pub(crate) fn store(home: &Path, scan: &RepoScan) -> Result<()> {
    crate::home_fs::create_dir_all(home)?;
    remove_stale_cache_temps(home)?;
    let path = home.join(FILE);
    let temporary = home.join(format!(".{FILE}.{}.tmp", uuid::Uuid::new_v4()));
    let write_result = (|| -> Result<()> {
        let mut file = crate::home_fs::open(&temporary, crate::home_fs::Open::CreateNew)
            .with_context(|| temporary.display().to_string())?;
        file.write_all(&serde_json::to_vec(scan)?)?;
        file.sync_all()?;
        drop(file);
        crate::home_fs::rename(&temporary, &path).with_context(|| path.display().to_string())?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = crate::home_fs::remove_file(&temporary);
    }
    write_result?;
    Ok(())
}

fn remove_stale_cache_temps(home: &Path) -> Result<()> {
    let entries = match crate::home_fs::list(home) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| home.display().to_string()),
    };
    let prefix = format!(".{FILE}.");
    for entry in entries {
        let name = entry.name;
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some(uuid) = name
            .strip_prefix(&prefix)
            .and_then(|name| name.strip_suffix(".tmp"))
        else {
            continue;
        };
        let Ok(uuid) = uuid::Uuid::parse_str(uuid) else {
            continue;
        };
        if uuid.hyphenated().to_string() != name[prefix.len()..name.len() - 4] {
            continue;
        }
        let path = home.join(name);
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !metadata.file_type().is_file() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.uid() != unsafe { libc::geteuid() } {
                continue;
            }
        }
        let Ok(modified) = metadata.modified() else {
            continue;
        };
        if !modified
            .elapsed()
            .is_ok_and(|age| age >= CACHE_TEMP_MIN_AGE)
        {
            continue;
        }
        match crate::home_fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).with_context(|| path.display().to_string()),
        }
    }
    Ok(())
}

struct ScanProgress {
    root: PathBuf,
    terminal: bool,
    last_update: Option<Instant>,
    folders: usize,
    repositories: usize,
}

impl ScanProgress {
    fn new(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
            terminal: io::stderr().is_terminal(),
            last_update: None,
            folders: 0,
            repositories: 0,
        }
    }

    fn visited(&mut self, path: &Path) {
        self.folders += 1;
        self.update(path, self.folders, self.repositories, false);
    }

    fn found_repository(&mut self, path: &Path) {
        self.repositories += 1;
        self.update(path, self.folders, self.repositories, false);
    }

    fn update(&mut self, path: &Path, folders: usize, repositories: usize, force: bool) {
        if !self.terminal
            || (!force
                && self
                    .last_update
                    .is_some_and(|last| last.elapsed() < Duration::from_millis(200)))
        {
            return;
        }
        self.folders = folders;
        self.repositories = repositories;
        let top = path
            .strip_prefix(&self.root)
            .ok()
            .and_then(|relative| relative.components().next())
            .map(|component| format!("~/{}", component.as_os_str().to_string_lossy()))
            .unwrap_or_else(|| "~/".to_string());
        let line = format!(
            "Searched {} folders, found {} repositories ({top})",
            self.folders, self.repositories
        );
        let mut stderr = io::stderr().lock();
        let _ = write!(stderr, "\r{line}\x1b[K");
        let _ = stderr.flush();
        self.last_update = Some(Instant::now());
    }

    fn clear(&mut self) {
        if self.terminal && self.last_update.is_some() {
            let mut stderr = io::stderr().lock();
            let _ = write!(stderr, "\r\x1b[2K");
            let _ = stderr.flush();
            self.last_update = None;
        }
    }
}

impl Drop for ScanProgress {
    fn drop(&mut self) {
        self.clear();
    }
}

fn record_cause(causes: &mut Vec<ScanCause>, path: PathBuf, error: &io::Error) {
    if causes.len() < 5 && error.kind() != io::ErrorKind::NotFound {
        causes.push(ScanCause {
            path,
            kind: format!("{:?}", error.kind()),
        });
    }
}

fn absolute(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(path)
    }
}

#[derive(Default)]
struct WalkState {
    seen: HashSet<PathBuf>,
    partial: bool,
    access_denied: bool,
    causes: Vec<ScanCause>,
}

/// One name in a scanned folder.
enum Child {
    /// A name of the std listing, whose type is read only when the scan needs it.
    Entry(Box<fs::DirEntry>),
    /// A name of a listing in a protected home, where a link is no folder.
    Listed { name: OsString, directory: bool },
}

impl Child {
    fn name(&self) -> OsString {
        match self {
            Self::Entry(entry) => entry.file_name(),
            Self::Listed { name, .. } => name.clone(),
        }
    }

    /// Whether the name is a folder. A link is no folder.
    fn is_dir(&self) -> io::Result<bool> {
        match self {
            // DirEntry::file_type does not follow symlinks. It reads the type from the directory
            // listing and falls back to an lstat only where the file system leaves it unknown.
            Self::Entry(entry) => entry.file_type().map(|kind| kind.is_dir()),
            Self::Listed { directory, .. } => Ok(*directory),
        }
    }
}

/// The names in `dir`. In a protected home they come through the checked folder handle, so a
/// link at the folder or above it stops the listing; else they are the ones of `std::fs`.
fn read_children(dir: &Path) -> io::Result<Vec<io::Result<Child>>> {
    if crate::home_fs::is_protected(dir) {
        return Ok(crate::home_fs::list(dir)?
            .into_iter()
            .map(|entry| {
                Ok(Child::Listed {
                    name: entry.name,
                    directory: entry.directory,
                })
            })
            .collect());
    }
    Ok(fs::read_dir(dir)?
        .map(|entry| entry.map(|entry| Child::Entry(Box::new(entry))))
        .collect())
}

fn walk(
    root: &Path,
    dir: &Path,
    depth: usize,
    state: &mut WalkState,
    progress: &RefCell<ScanProgress>,
    visit: &mut impl FnMut(&Path),
) -> Result<()> {
    if depth > MAX_DEPTH {
        return Ok(());
    }
    // A protected listing opens every name on the way and refuses a link there, so it needs no
    // look at the folder first.
    if !crate::home_fs::is_protected(dir) {
        match fs::symlink_metadata(dir) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                return Ok(());
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                mark_partial(state, dir.to_path_buf(), &error);
                return Ok(());
            }
        }
    }
    let entries = match read_children(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            mark_partial(state, dir.to_path_buf(), &error);
            return Ok(());
        }
    };
    progress.borrow_mut().visited(dir);
    let mut has_git = false;
    let mut children = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                mark_partial(state, dir.to_path_buf(), &error);
                continue;
            }
        };
        let name = entry.name();
        if name == ".git" {
            has_git = true;
            continue;
        }
        let path = dir.join(&name);
        if GENERATED_PRUNED
            .iter()
            .chain(TRASH_PRUNED.iter().filter(|pruned| !pruned.contains('/')))
            .any(|pruned| name == *pruned)
            || (depth == 0 && OS_MEDIA_PRUNED.iter().any(|pruned| name == *pruned))
            || path.strip_prefix(root).is_ok_and(|relative| {
                PACKAGE_TOOLCHAIN_PRUNED
                    .iter()
                    .chain(CONTAINER_VM_PRUNED.iter())
                    .chain(TRASH_PRUNED.iter().filter(|pruned| pruned.contains('/')))
                    .any(|pruned| relative == Path::new(pruned))
            })
            || name.to_string_lossy().ends_with(".photoslibrary")
        {
            continue;
        }
        match entry.is_dir() {
            Ok(true) => children.push(path),
            Ok(false) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => mark_partial(state, path, &error),
        }
    }
    if has_git {
        let canonical = crate::home_fs::canonicalize_dir(dir).unwrap_or_else(|_| dir.to_path_buf());
        if state.seen.insert(canonical) {
            visit(dir);
        }
    }
    if depth < MAX_DEPTH {
        for child in children {
            walk(root, &child, depth + 1, state, progress, visit)?;
        }
    }
    Ok(())
}

fn mark_partial(state: &mut WalkState, path: PathBuf, error: &io::Error) {
    if !is_walk_partial_error(error) {
        return;
    }
    state.partial = true;
    state.access_denied |= error.kind() == io::ErrorKind::PermissionDenied;
    record_cause(&mut state.causes, path, error);
}

fn is_walk_partial_error(error: &io::Error) -> bool {
    !matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    )
}

fn read_remote_urls(repo: &Path) -> std::io::Result<Vec<String>> {
    let git = repo.join(".git");
    let (git_dir, is_git_file) = match git_entry(repo, &git) {
        Ok(GitEntry::Folder) => (git, false),
        Ok(GitEntry::Link) => return Ok(Vec::new()),
        Ok(GitEntry::File) => {
            let text = crate::home_fs::read_to_string(&git)?;
            let Some(path) = text.trim().strip_prefix("gitdir:") else {
                return Ok(Vec::new());
            };
            (git_path(repo, repo.join(path.trim()))?, true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    if is_git_file && missing_or_not_directory(&git_dir)? {
        return Ok(Vec::new());
    }
    // An unreadable git directory fails this read with an error other than NotFound,
    // so the scan becomes partial instead of reporting a repository without remotes.
    let commondir = match crate::home_fs::read_to_string(&git_dir.join("commondir")) {
        Ok(text) => Some(text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    let common = if let Some(text) = commondir {
        let common = git_path(repo, git_dir.join(text.trim()))?;
        if is_git_file && missing_or_not_directory(&common)? {
            return Ok(Vec::new());
        }
        common
    } else {
        git_dir
    };
    parse_config(&common.join("config"))
}

/// What `.git` is in a repository.
enum GitEntry {
    Folder,
    File,
    Link,
}

/// What `git` (the `.git` of `repo`) is, without following a link. In a protected home a link
/// is a file here, and reading it fails.
fn git_entry(repo: &Path, git: &Path) -> io::Result<GitEntry> {
    if crate::home_fs::is_protected(repo) {
        let entries = crate::home_fs::list(repo)?;
        return match entries.iter().find(|entry| entry.name == ".git") {
            Some(entry) if entry.directory => Ok(GitEntry::Folder),
            Some(_) => Ok(GitEntry::File),
            None => Err(io::ErrorKind::NotFound.into()),
        };
    }
    let metadata = fs::symlink_metadata(git)?;
    Ok(if metadata.is_dir() {
        GitEntry::Folder
    } else if metadata.file_type().is_symlink() {
        GitEntry::Link
    } else {
        GitEntry::File
    })
}

/// The git directory that `path` names inside `repo`. In a protected home the names alone say
/// where it is, because every read below refuses a link; a path that leaves the home fails.
fn git_path(repo: &Path, path: PathBuf) -> io::Result<PathBuf> {
    if !crate::home_fs::is_protected(repo) {
        return Ok(fs::canonicalize(&path).unwrap_or(path));
    }
    let path = crate::home_fs::lexical(&path);
    if crate::home_fs::is_protected(&path) {
        Ok(path)
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "git directory is outside the home",
        ))
    }
}

fn missing_or_not_directory(path: &Path) -> std::io::Result<bool> {
    if crate::home_fs::is_protected(path) {
        // A link is no folder, and a link above the folder fails the listing.
        let Some((parent, name)) = path.parent().zip(path.file_name()) else {
            return Ok(true);
        };
        return match crate::home_fs::list(parent) {
            Ok(entries) => Ok(!entries
                .iter()
                .any(|entry| entry.name == name && entry.directory)),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                Ok(true)
            }
            Err(error) => Err(error),
        };
    }
    match fs::metadata(path) {
        Ok(metadata) => Ok(!metadata.is_dir()),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(true)
        }
        Err(error) => Err(error),
    }
}

fn parse_config(path: &Path) -> std::io::Result<Vec<String>> {
    let text = match crate::home_fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut section = String::new();
    let mut urls = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.starts_with(';') || line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].to_ascii_lowercase();
            continue;
        }
        if section.starts_with("remote ")
            && let Some((key, value)) = line.split_once('=')
            && key.trim().eq_ignore_ascii_case("url")
        {
            let value = value.trim().trim_matches('"').trim_matches('\'');
            urls.push(value.to_string());
        }
    }
    Ok(urls)
}

#[derive(Clone, Debug, Default)]
pub(crate) struct SshConfig {
    blocks: Vec<HostBlock>,
}

#[derive(Clone, Debug)]
struct HostBlock {
    patterns: Vec<String>,
    host_name: Option<String>,
}

impl SshConfig {
    fn resolve(&self, host: &str) -> String {
        self.blocks
            .iter()
            .find_map(|block| {
                host_matches_block(host, &block.patterns)
                    .then_some(block.host_name.as_deref())
                    .flatten()
            })
            .unwrap_or(host)
            .to_ascii_lowercase()
    }
}

fn parse_ssh_hosts(text: &str) -> SshConfig {
    let mut config = SshConfig::default();
    let mut current = Some(HostBlock {
        patterns: vec!["*".to_string()],
        host_name: None,
    });
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        let mut fields = line.split_whitespace();
        let Some(key) = fields.next() else { continue };
        let values = fields.collect::<Vec<_>>();
        if key.eq_ignore_ascii_case("host") {
            if let Some(block) = current.take() {
                config.blocks.push(block);
            }
            current = Some(HostBlock {
                patterns: values
                    .iter()
                    .map(|value| value.to_ascii_lowercase())
                    .collect(),
                host_name: None,
            });
        } else if key.eq_ignore_ascii_case("hostname")
            && let Some(hostname) = values.first()
            && let Some(block) = current.as_mut()
            && block.host_name.is_none()
        {
            block.host_name = Some(hostname.to_ascii_lowercase());
        }
    }
    if let Some(block) = current {
        config.blocks.push(block);
    }
    config
}

fn host_matches_block(host: &str, patterns: &[String]) -> bool {
    let host = host.to_ascii_lowercase();
    let denied = patterns
        .iter()
        .filter_map(|pattern| pattern.strip_prefix('!'))
        .any(|pattern| wildcard_matches(&host, pattern));
    !denied
        && patterns
            .iter()
            .filter(|pattern| !pattern.starts_with('!'))
            .any(|pattern| wildcard_matches(&host, pattern))
}

fn wildcard_matches(value: &str, pattern: &str) -> bool {
    let mut value_index = 0;
    let mut pattern_index = 0;
    let mut star = None;
    let mut retry = 0;
    let value = value.as_bytes();
    let pattern = pattern.to_ascii_lowercase();
    let pattern = pattern.as_bytes();
    while value_index < value.len() {
        if pattern_index < pattern.len()
            && (pattern[pattern_index] == b'?' || pattern[pattern_index] == value[value_index])
        {
            value_index += 1;
            pattern_index += 1;
        } else if pattern_index < pattern.len() && pattern[pattern_index] == b'*' {
            star = Some(pattern_index);
            pattern_index += 1;
            retry = value_index;
        } else if let Some(star_index) = star {
            retry += 1;
            value_index = retry;
            pattern_index = star_index + 1;
        } else {
            return false;
        }
    }
    while pattern_index < pattern.len() && pattern[pattern_index] == b'*' {
        pattern_index += 1;
    }
    pattern_index == pattern.len()
}

fn normalize_remote(raw: &str, ssh_hosts: &SshConfig) -> Option<Remote> {
    let (authority, path, resolve_ssh) = if let Some(rest) = raw.strip_prefix("ssh://") {
        let (authority, path) = rest.split_once('/')?;
        (authority, path, true)
    } else if let Some(rest) = raw.strip_prefix("https://") {
        let (authority, path) = rest.split_once('/')?;
        (authority, path, false)
    } else if let Some((_, rest)) = raw.split_once('@') {
        let (authority, path) = rest.split_once(':')?;
        (authority, path, true)
    } else {
        return None;
    };
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let host = host.split(':').next()?.to_ascii_lowercase();
    let host = if resolve_ssh {
        ssh_hosts.resolve(&host)
    } else {
        host
    };
    let mut path = path
        .trim_start_matches('/')
        .trim_end_matches('/')
        .to_string();
    if let Some(stripped) = path.strip_suffix(".git") {
        path = stripped.to_string();
    }
    Some(Remote { host, path })
}

pub(crate) fn remote_matches(url: &str, ssh_hosts: &SshConfig, patterns: &[String]) -> bool {
    let Some(remote) = normalize_remote(url, ssh_hosts) else {
        return false;
    };
    matches_pattern(&remote, patterns)
}

fn matches_pattern(remote: &Remote, patterns: &[String]) -> bool {
    patterns.iter().any(|pattern| {
        let Some((host, prefix)) = pattern.split_once('/') else {
            return false;
        };
        remote.host == host
            && remote.path.starts_with(prefix.trim_end_matches('/'))
            && (remote.path.len() == prefix.trim_end_matches('/').len()
                || remote
                    .path
                    .as_bytes()
                    .get(prefix.trim_end_matches('/').len())
                    == Some(&b'/'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pattern(value: &str) -> String {
        value.into()
    }

    #[test]
    fn managed_repo_groups_count_first_home_folders_and_sort_by_count_then_name() {
        let home = Path::new("/users/example");
        let paths = [
            home.join("work/a/x"),
            home.join("work/b/y"),
            home.join("work/b/z"),
            home.join(".tool/w"),
            home.join("top"),
        ];

        assert_eq!(
            managed_repo_groups(&paths, home),
            vec![("~/work".into(), 3), ("~".into(), 1), ("~/.tool".into(), 1),]
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn managed_repo_groups_accept_windows_home_paths_on_any_host() {
        assert_eq!(
            managed_repo_groups(
                &[PathBuf::from(r"C:\Users\x\source\repos\app")],
                Path::new(r"C:\Users\x"),
            ),
            vec![("~/source".into(), 1)]
        );
    }

    #[test]
    fn matches_scp_ssh_and_https_urls_by_host_and_path_prefix() {
        let patterns = [pattern("github.com/example-org/")];
        let hosts = SshConfig::default();
        for url in [
            "git@github.com:example-org/app.git",
            "ssh://git@github.com/example-org/app.git",
            "https://github.com/example-org/app.git",
            "https://user@github.com/example-org/app.git",
        ] {
            assert!(remote_matches(url, &hosts, &patterns), "{url}");
        }
        assert!(!remote_matches(
            "git@github.com:example-org-other/app.git",
            &hosts,
            &patterns
        ));
        assert!(!remote_matches(
            "https://github.com/other/app.git",
            &hosts,
            &patterns
        ));
    }

    #[test]
    fn resolves_ssh_aliases_using_first_matching_host_name() {
        let hosts = parse_ssh_hosts(
            "Host *\n HostName other.invalid\nHost alias\n HostName matching.invalid\n",
        );
        let patterns = [pattern("other.invalid/example-org/")];
        assert!(!remote_matches(
            "git@alias:example-org/app",
            &hosts,
            &[pattern("matching.invalid/example-org/")]
        ));
        assert!(remote_matches(
            "git@alias:example-org/app",
            &hosts,
            &patterns
        ));

        let hosts =
            parse_ssh_hosts("Host alias\n HostName matching.invalid\n HostName other.invalid\n");
        let patterns = [pattern("matching.invalid/example-org/")];
        assert!(remote_matches(
            "git@alias:example-org/app",
            &hosts,
            &patterns
        ));
        assert!(!remote_matches(
            "git@alias:example-org/app",
            &hosts,
            &[pattern("other.invalid/example-org/")]
        ));
    }

    #[test]
    fn matches_wildcard_and_negated_ssh_host_patterns_in_order() {
        let hosts = parse_ssh_hosts(
            "Host *.example !blocked.example\n HostName wildcard.invalid\nHost ?lias.test\n HostName alias.invalid\n",
        );
        assert_eq!(hosts.resolve("good.example"), "wildcard.invalid");
        assert_eq!(hosts.resolve("blocked.example"), "blocked.example");
        assert_eq!(hosts.resolve("alias.test"), "alias.invalid");
        assert!(remote_matches(
            "git@good.example:example-org/app",
            &hosts,
            &[pattern("wildcard.invalid/example-org/")]
        ));
        assert!(!remote_matches(
            "git@blocked.example:example-org/app",
            &hosts,
            &[pattern("wildcard.invalid/example-org/")]
        ));
        assert!(remote_matches(
            "https://good.example/example-org/app",
            &hosts,
            &[pattern("good.example/example-org/")]
        ));
    }

    #[test]
    fn stale_and_future_scans_are_unknown() {
        let scan = RepoScan {
            scanned_at: 100,
            managed_repos_outside: 1,
            managed_repos_total: 1,
            outside_paths: vec![PathBuf::from("/device/private/repo")],
            managed_paths: None,
            partial: false,
            access_denied: false,
            causes: Vec::new(),
        };
        assert!(fresh(&scan, 100 + MAX_AGE_SECS));
        assert!(!fresh(&scan, 101 + MAX_AGE_SECS));
        assert!(!fresh(&scan, 99));
    }

    #[test]
    fn corrupt_stored_scan_is_unavailable() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join(FILE), b"{not json").unwrap();
        assert!(load(temp.path(), 100).unwrap().is_none());
    }

    #[test]
    fn partial_attempt_keeps_its_timestamp_for_scheduled_cadence() {
        let temp = tempfile::tempdir().unwrap();
        let scan = RepoScan {
            scanned_at: 1_000,
            managed_repos_outside: 0,
            managed_repos_total: 0,
            outside_paths: Vec::new(),
            managed_paths: None,
            partial: true,
            access_denied: false,
            causes: Vec::new(),
        };
        fs::write(temp.path().join(FILE), serde_json::to_vec(&scan).unwrap()).unwrap();
        assert_eq!(
            load_attempt(temp.path()).unwrap().unwrap().scanned_at,
            1_000
        );
        assert!(load(temp.path(), 1_000).unwrap().is_none());
    }

    #[test]
    fn readable_git_directory_without_config_is_a_normal_repository() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("user");
        fs::create_dir_all(root.join("app/.git")).unwrap();
        let scan = scan_and_store(
            &temp.path().join("client"),
            &root,
            &[],
            &[pattern("github.com/example-org/")],
        )
        .unwrap();
        assert!(!scan.partial);
        assert_eq!(scan.managed_repos_total, 0);
    }

    #[test]
    fn stale_worktree_pointers_are_skipped_without_making_the_scan_partial() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("user");
        let missing = root.join("missing");
        let not_directory = root.join("not-directory");
        let common_missing = root.join("common-missing");
        let common_not_directory = root.join("common-not-directory");
        let metadata = root.join("metadata");
        for path in [
            &missing,
            &not_directory,
            &common_missing,
            &common_not_directory,
            &metadata,
        ] {
            fs::create_dir_all(path).unwrap();
        }
        fs::write(missing.join(".git"), "gitdir: ../missing-metadata\n").unwrap();
        fs::write(root.join("not-a-directory"), "metadata file").unwrap();
        fs::write(not_directory.join(".git"), "gitdir: ../not-a-directory\n").unwrap();
        fs::write(
            common_missing.join(".git"),
            "gitdir: ../metadata/worktrees/missing-common\n",
        )
        .unwrap();
        let missing_common = metadata.join("worktrees/missing-common");
        fs::create_dir_all(&missing_common).unwrap();
        fs::write(missing_common.join("commondir"), "../../absent-common\n").unwrap();
        fs::write(
            common_not_directory.join(".git"),
            "gitdir: ../metadata/worktrees/not-directory-common\n",
        )
        .unwrap();
        let not_directory_common = metadata.join("worktrees/not-directory-common");
        fs::create_dir_all(&not_directory_common).unwrap();
        fs::write(root.join("common-file"), "not a directory").unwrap();
        fs::write(
            not_directory_common.join("commondir"),
            "../../../common-file\n",
        )
        .unwrap();
        let valid = root.join("valid");
        fs::create_dir_all(valid.join(".git")).unwrap();
        fs::write(
            valid.join(".git/config"),
            "[remote \"origin\"]\n url = git@github.com:example-org/app.git\n",
        )
        .unwrap();

        let scan = scan_and_store(
            &temp.path().join("client"),
            &root,
            &[],
            &[pattern("github.com/example-org/")],
        )
        .unwrap();

        assert!(
            !scan.partial,
            "stale pointers must not mark the scan partial"
        );
        assert_eq!(scan.managed_repos_total, 1);
        assert_eq!(
            scan.managed_paths,
            Some(vec![fs::canonicalize(valid).unwrap()])
        );
    }

    #[test]
    fn counts_matching_repositories_once_and_keeps_paths_local() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("user");
        let managed = root.join("work");
        let outside = root.join("other");
        let state = temp.path().join("client");
        for repo in [&managed, &outside] {
            fs::create_dir_all(repo.join(".git")).unwrap();
            fs::write(
                repo.join(".git/config"),
                "[remote \"origin\"]\n url = git@github.com:example-org/app.git\n",
            )
            .unwrap();
        }
        let scan = scan_and_store(
            &state,
            &root,
            std::slice::from_ref(&managed),
            &[pattern("github.com/example-org/")],
        )
        .unwrap();
        assert_eq!(
            (scan.managed_repos_outside, scan.managed_repos_total),
            (1, 2)
        );
        let saved = fs::read(state.join(FILE)).unwrap();
        let saved: RepoScan = serde_json::from_slice(&saved).unwrap();
        assert_eq!(
            saved.outside_paths,
            vec![fs::canonicalize(&outside).unwrap()]
        );
        let mut expected_managed = vec![
            fs::canonicalize(&managed).unwrap(),
            fs::canonicalize(&outside).unwrap(),
        ];
        expected_managed.sort();
        assert_eq!(saved.managed_paths, Some(expected_managed));
        let saved_json = serde_json::to_string(&saved).unwrap();
        assert!(!saved_json.contains("github.com"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(state.join(FILE)).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn scan_does_not_write_cache_until_the_caller_stores_its_result() {
        let temp = tempfile::tempdir().unwrap();
        let state = temp.path().join("client");
        let root = temp.path().join("user");
        fs::create_dir_all(&root).unwrap();

        let scan = scan(&root, &[], &[]).unwrap();

        assert!(!state.exists());
        store(&state, &scan).unwrap();
        assert!(state.join(FILE).is_file());
    }

    #[test]
    fn follows_worktree_and_submodule_git_files_to_shared_configs() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("user");
        let worktree = root.join("worktree");
        let shared = root.join(".git/worktrees/wt");
        fs::create_dir_all(&worktree).unwrap();
        fs::create_dir_all(&shared).unwrap();
        fs::write(worktree.join(".git"), "gitdir: ../.git/worktrees/wt\n").unwrap();
        fs::write(shared.join("commondir"), "../..\n").unwrap();
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::write(
            root.join(".git/config"),
            "[remote \"origin\"]\n url = git@github.com:example-org/shared.git\n",
        )
        .unwrap();

        let submodule = root.join("project/vendor/lib");
        let module = root.join("project/.git/modules/vendor/lib");
        fs::create_dir_all(&submodule).unwrap();
        fs::create_dir_all(&module).unwrap();
        fs::write(
            submodule.join(".git"),
            "gitdir: ../../.git/modules/vendor/lib\n",
        )
        .unwrap();
        fs::write(
            module.join("config"),
            "[remote \"origin\"]\n url = git@github.com:example-org/submodule.git\n",
        )
        .unwrap();

        let scan = scan_and_store(
            &temp.path().join("client"),
            &root,
            &[],
            &[pattern("github.com/example-org/")],
        )
        .unwrap();
        assert_eq!(scan.managed_repos_total, 3);
        assert_eq!(scan.managed_repos_outside, 3);
    }

    #[test]
    fn skips_pruned_folders_and_does_not_follow_symlink_loops_or_registered_aliases() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("user");
        let managed = root.join("work/repo");
        let pruned = root.join("target/repo");
        for repo in [&managed, &pruned] {
            fs::create_dir_all(repo.join(".git")).unwrap();
            fs::write(
                repo.join(".git/config"),
                "[remote \"origin\"]\n url = git@github.com:example-org/app.git\n",
            )
            .unwrap();
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&managed, root.join("alias")).unwrap();
            std::os::unix::fs::symlink(&root, root.join("loop")).unwrap();
        }
        let scan = scan_and_store(
            &temp.path().join("client"),
            &root,
            &[root.join("work")],
            &[pattern("github.com/example-org/")],
        )
        .unwrap();
        assert_eq!(
            (scan.managed_repos_outside, scan.managed_repos_total),
            (0, 1)
        );
    }

    #[test]
    fn skips_home_cache_repositories_but_finds_code_repositories() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("user");
        let code = root.join("code/x");
        let mut repos = PACKAGE_TOOLCHAIN_PRUNED
            .iter()
            .chain(CONTAINER_VM_PRUNED.iter())
            .chain(TRASH_PRUNED.iter())
            .map(|path| root.join(path).join("x"))
            .collect::<Vec<_>>();
        repos.push(code.clone());
        for repo in &repos {
            fs::create_dir_all(repo.join(".git")).unwrap();
            fs::write(
                repo.join(".git/config"),
                "[remote \"origin\"]\n url = git@github.com:example-org/app.git\n",
            )
            .unwrap();
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(
            root.join("missing-cache-target"),
            root.join(".cache/broken"),
        )
        .unwrap();
        let scan = scan_and_store(
            &temp.path().join("client"),
            &root,
            &[],
            &[pattern("github.com/example-org/")],
        )
        .unwrap();
        assert_eq!(scan.managed_repos_total, 1);
        assert_eq!(scan.outside_paths, vec![fs::canonicalize(code).unwrap()]);
        assert!(!scan.partial);
    }

    #[test]
    fn scan_ignores_raced_non_directories_but_keeps_permission_errors_partial() {
        let mut state = WalkState::default();
        mark_partial(
            &mut state,
            PathBuf::from("/home/cache-entry"),
            &io::Error::from(io::ErrorKind::NotADirectory),
        );
        assert!(!state.partial);
        assert!(state.causes.is_empty());
        mark_partial(
            &mut state,
            PathBuf::from("/home/private"),
            &io::Error::from(io::ErrorKind::PermissionDenied),
        );
        assert!(state.partial && state.access_denied);
        assert_eq!(state.causes.len(), 1);
        assert_eq!(state.causes[0].path, PathBuf::from("/home/private"));
    }

    #[test]
    fn scan_records_at_most_five_causes() {
        let mut causes = Vec::new();
        for n in 0..8 {
            record_cause(
                &mut causes,
                PathBuf::from(format!("/home/unreadable-{n}")),
                &io::Error::from(io::ErrorKind::PermissionDenied),
            );
        }
        assert_eq!(causes.len(), 5);
    }

    #[test]
    fn next_cache_write_removes_only_old_owned_uuid_temporary_files() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("client");
        let root = temp.path().join("user");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&home).unwrap();
        let stale = home.join(".repo-scan.json.11111111-1111-4111-8111-111111111111.tmp");
        let unrelated = home.join(".repo-scan.json.notes.tmp");
        let noncanonical = home.join(".repo-scan.json.11111111111141118111111111111111.tmp");
        fs::write(&stale, b"partial scan").unwrap();
        fs::write(&unrelated, b"keep").unwrap();
        fs::write(&noncanonical, b"keep").unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(&stale)
            .unwrap()
            .set_times(fs::FileTimes::new().set_modified(
                std::time::SystemTime::now() - CACHE_TEMP_MIN_AGE - Duration::from_secs(1),
            ))
            .unwrap();

        #[cfg(unix)]
        let (link, target) = {
            let target = home.join("keep-target");
            let link = home.join(".repo-scan.json.22222222-2222-4222-8222-222222222222.tmp");
            fs::write(&target, b"keep target").unwrap();
            std::os::unix::fs::symlink(&target, &link).unwrap();
            (link, target)
        };

        scan_and_store(&home, &root, &[], &[]).unwrap();

        assert!(!stale.exists());
        assert_eq!(fs::read(unrelated).unwrap(), b"keep");
        assert_eq!(fs::read(noncanonical).unwrap(), b"keep");
        #[cfg(unix)]
        {
            assert!(link.is_symlink());
            assert_eq!(fs::read(target).unwrap(), b"keep target");
        }
        assert!(home.join(FILE).is_file());
    }

    #[test]
    fn next_cache_write_keeps_a_fresh_matching_temporary_file() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("client");
        let root = temp.path().join("user");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&home).unwrap();
        let active = home.join(".repo-scan.json.11111111-1111-4111-8111-111111111111.tmp");
        fs::write(&active, b"active scan").unwrap();

        scan_and_store(&home, &root, &[], &[]).unwrap();

        assert_eq!(fs::read(active).unwrap(), b"active scan");
    }

    #[test]
    fn old_scan_files_load_without_causes() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(
            temp.path().join(FILE),
            br#"{"scanned_at":100,"managed_repos_outside":0,"managed_repos_total":0,"outside_paths":[],"partial":true,"access_denied":false}"#,
        )
        .unwrap();
        let scan = load_attempt(temp.path()).unwrap().unwrap();
        assert!(scan.causes.is_empty());
        assert_eq!(scan.managed_paths, None);
    }

    #[test]
    fn returns_unknown_control_values_without_a_fresh_scan() {
        let manifest =
            open_pact_core::Manifest::parse(include_bytes!("../../../../examples/manifest.toml"))
                .unwrap();
        let controls = manifest
            .body()
            .controls
            .iter()
            .filter(|control| {
                matches!(
                    control.id.as_str(),
                    "managed_repos_outside" | "managed_repos_total"
                )
            })
            .cloned()
            .collect::<Vec<_>>();
        let values = super::super::run(open_pact_core::Os::Linux, &controls, None, None);
        assert_eq!(values["managed_repos_outside"], "unknown");
        assert_eq!(values["managed_repos_total"], "unknown");
    }

    #[test]
    fn reports_the_two_stored_counts_as_integers() {
        let manifest =
            open_pact_core::Manifest::parse(include_bytes!("../../../../examples/manifest.toml"))
                .unwrap();
        let controls = manifest
            .body()
            .controls
            .iter()
            .filter(|control| {
                matches!(
                    control.id.as_str(),
                    "managed_repos_outside" | "managed_repos_total"
                )
            })
            .cloned()
            .collect::<Vec<_>>();
        let scan = RepoScan {
            scanned_at: time::OffsetDateTime::now_utc().unix_timestamp(),
            managed_repos_outside: 1,
            managed_repos_total: 2,
            outside_paths: vec![PathBuf::from("/device/private/repo")],
            managed_paths: Some(vec![PathBuf::from("/device/private/repo")]),
            partial: false,
            access_denied: false,
            causes: Vec::new(),
        };
        let values = super::super::run(open_pact_core::Os::Linux, &controls, None, Some(&scan));
        assert_eq!(
            values["managed_repos_outside"],
            open_pact_core::ControlValue::Integer(1)
        );
        assert_eq!(
            values["managed_repos_total"],
            open_pact_core::ControlValue::Integer(2)
        );
        let report_results = serde_json::to_string(&values).unwrap();
        assert!(!report_results.contains("/device/private/repo"));

        let partial = RepoScan {
            partial: true,
            access_denied: false,
            ..scan
        };
        let values = super::super::run(open_pact_core::Os::Linux, &controls, None, Some(&partial));
        assert_eq!(values["managed_repos_outside"], "unknown");
        assert_eq!(values["managed_repos_total"], "unknown");
    }

    #[test]
    fn skips_every_pruned_folder() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("user");
        let pruned = GENERATED_PRUNED
            .iter()
            .chain(PACKAGE_TOOLCHAIN_PRUNED.iter())
            .chain(CONTAINER_VM_PRUNED.iter())
            .chain(OS_MEDIA_PRUNED.iter())
            .chain(TRASH_PRUNED.iter())
            .copied()
            .collect::<Vec<_>>();
        for name in pruned {
            let repo = root.join(name).join("repo");
            fs::create_dir_all(repo.join(".git")).unwrap();
            fs::write(
                repo.join(".git/config"),
                "[remote \"origin\"]\n url = git@github.com:example-org/app.git\n",
            )
            .unwrap();
        }
        let user_repo = root.join("code/x");
        fs::create_dir_all(user_repo.join(".git")).unwrap();
        fs::write(
            user_repo.join(".git/config"),
            "[remote \"origin\"]\n url = git@github.com:example-org/app.git\n",
        )
        .unwrap();
        let scan = scan_and_store(
            &temp.path().join("client"),
            &root,
            &[],
            &[pattern("github.com/example-org/")],
        )
        .unwrap();
        assert_eq!(scan.managed_repos_total, 1);
        assert_eq!(scan.outside_paths, [fs::canonicalize(user_repo).unwrap()]);
    }

    #[test]
    fn skips_media_folders_in_the_home_and_photos_libraries() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("user");
        for dir in [
            "Pictures/repo",
            "Movies/repo",
            "Music/repo",
            "archive/Photos Library.photoslibrary/repo",
            "projects/Pictures/repo",
        ] {
            let repo = root.join(dir);
            fs::create_dir_all(repo.join(".git")).unwrap();
            fs::write(
                repo.join(".git/config"),
                "[remote \"origin\"]\n url = git@github.com:example-org/app.git\n",
            )
            .unwrap();
        }
        let scan = scan_and_store(
            &temp.path().join("client"),
            &root,
            &[],
            &[pattern("github.com/example-org/")],
        )
        .unwrap();
        assert_eq!(scan.managed_repos_total, 1);
    }

    #[test]
    fn ignores_repositories_without_a_matching_remote() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("user");
        let no_remote = root.join("no-remote");
        let other_remote = root.join("other-remote");
        for repo in [&no_remote, &other_remote] {
            fs::create_dir_all(repo.join(".git")).unwrap();
        }
        fs::write(
            other_remote.join(".git/config"),
            "[remote \"origin\"]\n url = git@github.com:other-org/app.git\n",
        )
        .unwrap();
        let scan = scan_and_store(
            &temp.path().join("client"),
            &root,
            &[],
            &[pattern("github.com/example-org/")],
        )
        .unwrap();
        assert_eq!(scan.managed_repos_total, 0);
    }

    #[test]
    fn stored_scan_becomes_unavailable_after_48_hours() {
        let temp = tempfile::tempdir().unwrap();
        let scan = RepoScan {
            scanned_at: 100,
            managed_repos_outside: 1,
            managed_repos_total: 1,
            outside_paths: vec![PathBuf::from("/device/private/repo")],
            managed_paths: None,
            partial: false,
            access_denied: false,
            causes: Vec::new(),
        };
        fs::create_dir_all(temp.path()).unwrap();
        fs::write(temp.path().join(FILE), serde_json::to_vec(&scan).unwrap()).unwrap();
        assert!(load(temp.path(), 100 + MAX_AGE_SECS).unwrap().is_some());
        assert!(load(temp.path(), 101 + MAX_AGE_SECS).unwrap().is_none());
    }

    #[test]
    #[cfg(unix)]
    fn unreadable_git_directory_marks_scan_partial_when_permissions_are_effective() {
        use std::os::unix::fs::PermissionsExt;

        // Root bypasses mode bits, so this probe cannot prove unreadability there.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipped permission probe because root bypasses mode bits");
            return;
        }

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("user");
        struct RestorePermissions {
            git: PathBuf,
            git_permissions: fs::Permissions,
            config: PathBuf,
            config_permissions: fs::Permissions,
        }

        impl RestorePermissions {
            fn restore(&self) -> std::io::Result<()> {
                fs::set_permissions(&self.git, self.git_permissions.clone())?;
                fs::set_permissions(&self.config, self.config_permissions.clone())
            }
        }

        impl Drop for RestorePermissions {
            fn drop(&mut self) {
                let _ = self.restore();
            }
        }

        for (name, deny_config) in [("git-dir", false), ("git-config", true)] {
            let repo = root.join(name);
            let git = repo.join(".git");
            fs::create_dir_all(&git).unwrap();
            let config = git.join("config");
            fs::write(
                &config,
                "[remote \"origin\"]\n url = git@github.com:example-org/app.git\n",
            )
            .unwrap();
            let restore_permissions = RestorePermissions {
                git_permissions: fs::metadata(&git).unwrap().permissions(),
                config_permissions: fs::metadata(&config).unwrap().permissions(),
                git: git.clone(),
                config: config.clone(),
            };
            let denied = if deny_config { &config } else { &git };
            fs::set_permissions(denied, fs::Permissions::from_mode(0o0)).unwrap();
            let denied_is_readable = if deny_config {
                fs::read_to_string(&config).is_ok()
            } else {
                fs::read_dir(&git).is_ok()
            };
            if denied_is_readable {
                restore_permissions.restore().unwrap();
                eprintln!(
                    "skipped permission probe because this platform does not enforce mode bits"
                );
                return;
            }
            eprintln!("running permission probe for {name}");
            let scan = scan_and_store(
                &temp.path().join(format!("client-{name}")),
                &root,
                &[],
                &[pattern("github.com/example-org/")],
            )
            .unwrap();
            restore_permissions.restore().unwrap();
            assert!(scan.partial);
            assert!(scan.access_denied);
            assert!(!fresh(&scan, scan.scanned_at));
        }
    }

    #[test]
    #[ignore]
    fn fixture_scan_bench() {
        let root = std::env::var_os("OPEN_PACT_SCAN_FIXTURE")
            .expect("set OPEN_PACT_SCAN_FIXTURE to the fixture home");
        let root = PathBuf::from(root);
        let started = std::time::Instant::now();
        let scan = scan_and_store(
            &root.join("client-state"),
            &root,
            &[],
            &[pattern("github.com/example-org/")],
        )
        .unwrap();
        assert_eq!(
            (scan.managed_repos_outside, scan.managed_repos_total),
            (200, 200)
        );
        println!("scan elapsed: {:?}", started.elapsed());
    }

    #[test]
    fn fresh_uses_literal_48_hour_boundaries() {
        let scan = RepoScan {
            scanned_at: 100,
            managed_repos_outside: 0,
            managed_repos_total: 0,
            outside_paths: Vec::new(),
            managed_paths: None,
            partial: false,
            access_denied: false,
            causes: Vec::new(),
        };

        assert!(fresh(&scan, 172_900));
        assert!(!fresh(&scan, 172_901));
        assert!(!fresh(&scan, 99));
    }

    #[test]
    fn cleanup_keeps_temporary_files_younger_than_ten_minutes() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp
            .path()
            .join(".repo-scan.json.11111111-1111-4111-8111-111111111111.tmp");
        fs::write(&path, b"keep").unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_times(
                fs::FileTimes::new()
                    .set_modified(std::time::SystemTime::now() - Duration::from_secs(300)),
            )
            .unwrap();

        remove_stale_cache_temps(temp.path()).unwrap();

        assert_eq!(fs::read(path).unwrap(), b"keep");
    }

    #[cfg(not(windows))]
    #[test]
    fn windows_drive_path_predicates_require_both_drive_separators() {
        assert_eq!(
            relative_to_home(Path::new(r"C:\repo"), Path::new("C:")),
            None
        );
        assert!(!is_windows_drive_path(Path::new("relative")));
        assert!(!is_windows_drive_path(Path::new("x:")));
        assert!(!is_windows_drive_path(Path::new("ab/repo")));
        assert!(!is_windows_drive_path(Path::new("C:x")));
        assert!(is_windows_drive_path(Path::new(r"C:\repo")));
        assert!(is_windows_drive_path(Path::new("C:/repo")));
    }

    #[test]
    fn load_attempt_reports_an_io_error_for_a_directory() {
        let temp = tempfile::tempdir().unwrap();
        fs::create_dir(temp.path().join(FILE)).unwrap();

        assert!(load_attempt(temp.path()).is_err());
    }

    #[test]
    fn cleanup_accepts_missing_directories_and_reports_non_directories() {
        let temp = tempfile::tempdir().unwrap();
        let missing = temp.path().join("missing");
        let not_directory = temp.path().join("not-dir");
        fs::write(&not_directory, b"x").unwrap();

        assert!(remove_stale_cache_temps(&missing).is_ok());
        assert!(remove_stale_cache_temps(&not_directory).is_err());
    }

    #[test]
    fn progress_counts_each_visited_folder_and_repository() {
        let mut progress = ScanProgress {
            root: PathBuf::from("fixture"),
            terminal: false,
            last_update: None,
            folders: 0,
            repositories: 0,
        };
        let path = Path::new("fixture/a");

        progress.visited(path);
        progress.visited(path);
        assert_eq!(progress.folders, 2);
        assert_eq!(progress.repositories, 0);

        progress.found_repository(path);
        assert_eq!(progress.folders, 2);
        assert_eq!(progress.repositories, 1);
    }

    #[test]
    fn terminal_progress_update_forces_counts_and_time_state() {
        let mut progress = ScanProgress {
            root: PathBuf::from("fixture"),
            terminal: true,
            last_update: None,
            folders: 0,
            repositories: 0,
        };

        progress.update(Path::new("fixture/a"), 7, 3, true);

        assert_eq!((progress.folders, progress.repositories), (7, 3));
        assert!(progress.last_update.is_some());
        progress.clear();
    }

    #[test]
    fn non_terminal_progress_update_keeps_counts_and_time_state() {
        let mut progress = ScanProgress {
            root: PathBuf::from("fixture"),
            terminal: false,
            last_update: None,
            folders: 1,
            repositories: 2,
        };

        progress.update(Path::new("fixture/a"), 7, 3, true);

        assert_eq!((progress.folders, progress.repositories), (1, 2));
        assert_eq!(progress.last_update, None);
    }

    #[test]
    fn progress_clear_resets_time_only_when_terminal_output_was_active() {
        let mut terminal_progress = ScanProgress {
            root: PathBuf::from("fixture"),
            terminal: true,
            last_update: Some(Instant::now()),
            folders: 1,
            repositories: 2,
        };
        terminal_progress.clear();
        assert_eq!(terminal_progress.last_update, None);

        let mut non_terminal_progress = ScanProgress {
            root: PathBuf::from("fixture"),
            terminal: false,
            last_update: Some(Instant::now()),
            folders: 1,
            repositories: 2,
        };
        non_terminal_progress.clear();
        assert!(non_terminal_progress.last_update.is_some());
        non_terminal_progress.last_update = None;
    }

    #[test]
    fn absolute_keeps_an_absolute_path() {
        let temp = tempfile::tempdir().unwrap();
        let path = fs::canonicalize(temp.path()).unwrap();

        assert_eq!(absolute(&path), path);
    }

    #[test]
    fn walk_accepts_depth_eight_and_rejects_depth_ten() {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("repo");
        fs::create_dir_all(repo.join(".git")).unwrap();

        let mut state = WalkState::default();
        let progress = RefCell::new(ScanProgress {
            root: temp.path().to_path_buf(),
            terminal: false,
            last_update: None,
            folders: 0,
            repositories: 0,
        });
        let mut visits = Vec::new();
        walk(temp.path(), &repo, 8, &mut state, &progress, &mut |path| {
            visits.push(path.to_path_buf())
        })
        .unwrap();
        assert_eq!(visits, vec![repo.clone()]);
        assert!(!state.partial);

        let mut too_deep_state = WalkState::default();
        let too_deep_progress = RefCell::new(ScanProgress {
            root: temp.path().to_path_buf(),
            terminal: false,
            last_update: None,
            folders: 0,
            repositories: 0,
        });
        let mut too_deep_visits = Vec::new();
        walk(
            temp.path(),
            &repo,
            10,
            &mut too_deep_state,
            &too_deep_progress,
            &mut |path| too_deep_visits.push(path.to_path_buf()),
        )
        .unwrap();
        assert!(too_deep_visits.is_empty());
        assert!(too_deep_state.seen.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn walk_does_not_follow_a_symlink_directory() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let real = temp.path().join("real");
        let alias = temp.path().join("alias");
        fs::create_dir_all(real.join(".git")).unwrap();
        symlink(&real, &alias).unwrap();
        let mut state = WalkState::default();
        let progress = RefCell::new(ScanProgress {
            root: temp.path().to_path_buf(),
            terminal: false,
            last_update: None,
            folders: 0,
            repositories: 0,
        });
        let mut visits = Vec::new();

        walk(temp.path(), &alias, 0, &mut state, &progress, &mut |path| {
            visits.push(path.to_path_buf())
        })
        .unwrap();

        assert!(visits.is_empty());
        assert!(state.seen.is_empty());
        assert!(!state.partial);
    }

    #[cfg(unix)]
    #[test]
    fn git_metadata_symlink_is_ignored_and_metadata_errors_are_reported() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("repo");
        let metadata = temp.path().join("metadata");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&metadata).unwrap();
        fs::write(repo.join("git-pointer"), "gitdir: ../metadata\n").unwrap();
        fs::write(
            metadata.join("config"),
            "[remote \"origin\"]\nurl = ssh://git@code.invalid/team/app.git\n",
        )
        .unwrap();
        symlink(repo.join("git-pointer"), repo.join(".git")).unwrap();
        assert!(read_remote_urls(&repo).unwrap().is_empty());

        let absent_repo = temp.path().join("absent-repo");
        fs::create_dir(&absent_repo).unwrap();
        assert!(read_remote_urls(&absent_repo).unwrap().is_empty());

        let commondir_repo = temp.path().join("commondir-repo");
        let git_dir = commondir_repo.join(".git");
        fs::create_dir_all(&git_dir).unwrap();
        fs::create_dir(git_dir.join("commondir")).unwrap();
        assert!(read_remote_urls(&commondir_repo).is_err());

        let file = temp.path().join("file");
        fs::write(&file, b"x").unwrap();
        assert!(read_remote_urls(&file.join("child")).is_err());
    }

    #[test]
    fn missing_metadata_accepts_absent_and_non_directory_paths() {
        let temp = tempfile::tempdir().unwrap();
        let absent = temp.path().join("absent");
        let file = temp.path().join("file");
        fs::write(&file, b"x").unwrap();

        assert!(missing_or_not_directory(&absent).unwrap());
        assert!(missing_or_not_directory(&file).unwrap());
        assert!(!missing_or_not_directory(temp.path()).unwrap());
    }

    #[test]
    fn config_parser_handles_missing_files_and_malformed_section_lines() {
        let temp = tempfile::tempdir().unwrap();
        let missing = temp.path().join("missing-config");
        assert!(parse_config(&missing).unwrap().is_empty());

        let config = temp.path().join("config");
        fs::write(
            &config,
            "[remote \"origin\"]\nurl = ssh://git@code.invalid/team/one.git\n[core\nurl = ssh://git@code.invalid/team/two.git\n",
        )
        .unwrap();

        assert_eq!(
            parse_config(&config).unwrap(),
            vec![
                "ssh://git@code.invalid/team/one.git",
                "ssh://git@code.invalid/team/two.git"
            ]
        );
    }

    #[test]
    fn wildcard_match_accepts_a_trailing_star_after_a_full_match() {
        assert!(wildcard_matches("ab", "ab*"));
    }

    /// A user home that SYSTEM protects, and a folder outside it that holds what a standard user
    /// must not make the scan read.
    #[cfg(windows)]
    struct Planted {
        _dir: tempfile::TempDir,
        home: PathBuf,
        outside: PathBuf,
        _protection: crate::home_fs::Protection,
    }

    #[cfg(windows)]
    fn planted() -> Planted {
        let dir = tempfile::tempdir().unwrap();
        // The final path Windows reports, so a short 8.3 name in TEMP does not count as a link.
        let root = fs::canonicalize(dir.path()).unwrap();
        let root = PathBuf::from(root.to_str().unwrap().trim_start_matches(r"\\?\"));
        let home = root.join("home");
        let outside = root.join("outside");
        let state = root.join("state");
        for folder in [&home, &outside, &state] {
            fs::create_dir(folder).unwrap();
        }
        let protection = crate::home_fs::protect(&home, &state).unwrap();
        Planted {
            _dir: dir,
            home,
            outside,
            _protection: protection,
        }
    }

    #[cfg(windows)]
    fn junction(link: &Path, target: &Path) {
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J failed");
    }

    #[cfg(windows)]
    const FICTIONAL_PATTERN: &str = "git.example.test/example-org/";

    #[cfg(windows)]
    fn write_git_directory(git: &Path, url: &str) {
        fs::create_dir_all(git).unwrap();
        fs::write(
            git.join("config"),
            format!("[remote \"origin\"]\n\turl = {url}\n"),
        )
        .unwrap();
    }

    #[cfg(windows)]
    fn scan_protected(planted: &Planted) -> RepoScan {
        scan(&planted.home, &[], &[FICTIONAL_PATTERN.to_string()]).unwrap()
    }

    #[cfg(windows)]
    #[test]
    fn a_system_scan_reads_the_ssh_config_but_not_through_a_junction() {
        let url = "git@alias:example-org/app.git";
        let ssh = "Host alias\n HostName git.example.test\n";

        let plain = planted();
        fs::create_dir(plain.home.join(".ssh")).unwrap();
        fs::write(plain.home.join(".ssh").join("config"), ssh).unwrap();
        write_git_directory(&plain.home.join("work").join("app").join(".git"), url);
        assert_eq!(scan_protected(&plain).managed_repos_total, 1);

        let planted = planted();
        fs::create_dir(planted.outside.join("ssh")).unwrap();
        fs::write(planted.outside.join("ssh").join("config"), ssh).unwrap();
        junction(&planted.home.join(".ssh"), &planted.outside.join("ssh"));
        write_git_directory(&planted.home.join("work").join("app").join(".git"), url);
        // The alias stays unresolved, so no remote matches.
        assert_eq!(scan_protected(&planted).managed_repos_total, 0);
    }

    #[cfg(windows)]
    #[test]
    fn a_system_scan_neither_follows_a_gitdir_out_of_the_home_nor_a_git_link() {
        let url = "ssh://git@git.example.test/example-org/stolen.git";
        let planted = planted();
        let stolen = planted.outside.join("stolen").join(".git");
        write_git_directory(&stolen, url);

        let trick = planted.home.join("trick");
        fs::create_dir_all(&trick).unwrap();
        fs::write(
            trick.join(".git"),
            format!("gitdir: {}\n", stolen.display()),
        )
        .unwrap();
        let scan = scan_protected(&planted);
        assert_eq!(scan.managed_repos_total, 0);
        assert!(scan.partial && scan.access_denied, "{scan:?}");

        fs::remove_dir_all(&trick).unwrap();
        let linked = planted.home.join("linked");
        fs::create_dir_all(&linked).unwrap();
        junction(&linked.join(".git"), &stolen);
        let scan = scan_protected(&planted);
        assert_eq!(scan.managed_repos_total, 0);
        assert!(scan.partial, "{scan:?}");

        fs::remove_dir(linked.join(".git")).unwrap();
        junction(&planted.home.join("through"), &planted.outside);
        let scan = scan_protected(&planted);
        assert_eq!(scan.managed_repos_total, 0);
        assert!(!scan.partial, "{scan:?}");
    }

    #[cfg(windows)]
    #[test]
    fn a_system_scan_follows_a_gitdir_that_stays_in_the_home() {
        let planted = planted();
        write_git_directory(
            &planted.home.join("modules").join("app.git"),
            "ssh://git@git.example.test/example-org/app.git",
        );
        let work = planted.home.join("work").join("sub");
        fs::create_dir_all(&work).unwrap();
        fs::write(work.join(".git"), "gitdir: ../../modules/app.git\n").unwrap();
        let scan = scan_protected(&planted);
        assert_eq!(scan.managed_repos_total, 1, "{scan:?}");
        assert!(!scan.partial, "{scan:?}");
    }
}
