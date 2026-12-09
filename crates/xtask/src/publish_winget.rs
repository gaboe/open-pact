//! Opens the pull request that adds one stable release to microsoft/winget-pkgs.
//!
//! It verifies the release first (scripts/verify-client-release.sh), checks that the winget
//! manifests attached to the release name exactly the MSI that SHA256SUMS covers, and then pushes
//! the manifests to your fork of winget-pkgs. Microsoft validates and moderates the pull request.

use crate::{proc, release_metadata::MSI_FILE, repo};
use anyhow::Result;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(clap::Args)]
pub struct Args {
    /// Release tag, such as v0.12.0
    pub tag: String,
    /// Run the checks without a push
    #[arg(long)]
    pub dry_run: bool,
}

/// A failed check: the script printed the message bare and exited with the code.
#[derive(Debug)]
struct Stop(i32, String);

impl std::fmt::Display for Stop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.1)
    }
}

impl std::error::Error for Stop {}

fn stop<T>(code: i32, message: String) -> Result<T> {
    Err(Stop(code, message).into())
}

/// Deletes its folders when the command ends, like the trap of the script.
struct Cleanup(Vec<PathBuf>);

impl Drop for Cleanup {
    fn drop(&mut self) {
        for path in &self.0 {
            let _ = std::fs::remove_dir_all(path);
        }
    }
}

/// vX.Y.Z with no suffix.
fn is_stable_tag(tag: &str) -> bool {
    let Some(rest) = tag.strip_prefix('v') else {
        return false;
    };
    let numbers: Vec<&str> = rest.split('.').collect();
    numbers.len() == 3
        && numbers
            .iter()
            .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// The first value of a YAML key the way the script's sed read it: an optional "- " list marker,
/// the key, and the value with or without double quotes.
pub fn field(name: &str, text: &str) -> Option<String> {
    let key = format!("{name}:");
    text.lines().find_map(|line| {
        let mut options = vec![line];
        let indent = line.len() - line.trim_start_matches(' ').len();
        if let Some(after) = line[indent..].strip_prefix("- ") {
            options.push(after);
        }
        options.into_iter().find_map(|candidate| {
            let rest = candidate.trim_start_matches(' ').strip_prefix(&key)?;
            let rest = rest.trim_start_matches(' ');
            let value = rest.strip_prefix('"').unwrap_or(rest);
            match value.split_once('"') {
                None => Some(value.to_string()),
                Some((value, after)) => after.bytes().all(|b| b == b' ').then(|| value.to_string()),
            }
        })
    })
}

/// The values of every "ManifestType:" line.
fn manifest_types(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| l.strip_prefix("ManifestType:"))
        .map(|v| v.trim_start_matches(' ').to_string())
        .collect()
}

/// The command succeeds; its output is dropped.
fn succeeds(program: &str, args: &[&str]) -> bool {
    Command::new(program)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn step(program: &str, args: &[&str], dir: &Path, env: &[(&str, &str)]) -> Result<()> {
    let status = Command::new(program)
        .args(args)
        .current_dir(dir)
        .envs(env.iter().copied())
        .status()?;
    if !status.success() {
        return stop(status.code().unwrap_or(1), String::new());
    }
    Ok(())
}

fn publish(args: &Args) -> Result<()> {
    let tag = args.tag.as_str();
    if !is_stable_tag(tag) {
        eprintln!("{tag} is not a stable release tag: winget gets stable releases only");
        std::process::exit(2);
    }
    for tool in ["gh", "git"] {
        if !succeeds(tool, &["--version"]) {
            return stop(127, format!("{tool} is required"));
        }
    }
    let repository = std::env::var("GH_REPO")
        .ok()
        .filter(|r| !r.is_empty())
        .unwrap_or_else(|| "gaboe/open-pact".into());
    let version = &tag[1..];
    let scripts = repo::root()?.join("scripts");

    let out = Command::new(scripts.join("verify-client-release.sh"))
        .arg(tag)
        .stderr(Stdio::inherit())
        .output()?;
    if !out.status.success() {
        return stop(out.status.code().unwrap_or(1), String::new());
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let last = stdout
        .trim_end_matches('\n')
        .lines()
        .last()
        .unwrap_or_default();
    let verified = PathBuf::from(last.strip_prefix("verified files: ").unwrap_or(last));
    let work = tempfile_dir()?;
    let _cleanup = Cleanup(vec![work.clone(), verified.clone()]);
    if !verified.join("SHA256SUMS").is_file() {
        return stop(1, "the release check gave no SHA256SUMS".into());
    }

    let manifest_dir = work.join("manifests");
    proc::run(
        "gh",
        &[
            "release",
            "download",
            tag,
            "--repo",
            &repository,
            "--dir",
            &manifest_dir.to_string_lossy(),
            "--pattern",
            "*.yaml",
        ],
    )?;
    let mut manifests: Vec<PathBuf> = std::fs::read_dir(&manifest_dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "yaml") && p.is_file())
        .collect();
    manifests.sort();
    if manifests.len() != 3 {
        return stop(
            1,
            format!("expected 3 winget manifests, found {}", manifests.len()),
        );
    }
    let texts: Vec<String> = manifests
        .iter()
        .map(std::fs::read_to_string)
        .collect::<std::io::Result<_>>()?;
    // One manifest of each type: version, installer, defaultLocale.
    let mut types: Vec<String> = texts.iter().flat_map(|t| manifest_types(t)).collect();
    types.sort();
    let types: String = types.iter().map(|t| format!("{t} ")).collect();
    if types != "defaultLocale installer version " {
        return stop(1, format!("unexpected manifest types: {types}"));
    }

    let Some(at) = texts.iter().position(|t| {
        t.lines().any(|l| {
            l.strip_prefix("ManifestType:")
                .is_some_and(|v| v.trim_matches(' ') == "installer")
        })
    }) else {
        return stop(1, String::new());
    };
    let (installer, installer_text) = (&manifests[at], &texts[at]);
    let shown = installer.display();
    let id = field("PackageIdentifier", installer_text).unwrap_or_default();
    if id.is_empty() {
        return stop(1, format!("no PackageIdentifier in {shown}"));
    }
    if installer.file_name().and_then(|n| n.to_str()) != Some(&format!("{id}.installer.yaml")) {
        return stop(1, format!("{shown} is not named {id}.installer.yaml"));
    }
    // Exactly one installer: a second entry would go unchecked.
    let count = |key: &str| installer_text.lines().filter(|l| l.contains(key)).count();
    if count("InstallerUrl:") != 1 || count("InstallerSha256:") != 1 {
        return stop(1, format!("{shown} must list exactly one installer"));
    }
    for (manifest, text) in manifests.iter().zip(&texts) {
        if field("PackageIdentifier", text).unwrap_or_default() != id {
            return stop(1, format!("{} names another package", manifest.display()));
        }
        if field("PackageVersion", text).unwrap_or_default() != version {
            return stop(1, format!("{} names another version", manifest.display()));
        }
    }

    let expected_url =
        format!("https://github.com/{repository}/releases/download/{tag}/{MSI_FILE}");
    if field("InstallerUrl", installer_text).unwrap_or_default() != expected_url {
        return stop(1, format!("InstallerUrl is not {expected_url}"));
    }
    let sums = std::fs::read_to_string(verified.join("SHA256SUMS"))?;
    let sum = sums
        .lines()
        .filter_map(|l| {
            let mut words = l.split_whitespace();
            let (first, second) = (words.next()?, words.next()?);
            (second == MSI_FILE).then_some(first)
        })
        .collect::<Vec<_>>()
        .join("\n");
    let manifest_sum = field("InstallerSha256", installer_text)
        .unwrap_or_default()
        .to_lowercase();
    if sum.is_empty() || manifest_sum != sum {
        return stop(
            1,
            format!("InstallerSha256 {manifest_sum} does not match SHA256SUMS ({sum})"),
        );
    }

    // winget-pkgs keeps manifests/<first letter>/<identifier parts>/<version>.
    let first = id
        .chars()
        .next()
        .map(|c| c.to_lowercase().to_string())
        .unwrap_or_default();
    let parts = id.replace('.', "/");
    let dir = format!("manifests/{first}/{parts}/{version}");
    let login = proc::gh(&["api", "user", "--jq", ".login"])?
        .trim_end_matches('\n')
        .to_string();
    let number = proc::gh(&["api", "user", "--jq", ".id"])?
        .trim_end_matches('\n')
        .to_string();
    let email = format!("{number}+{login}@users.noreply.github.com");
    let branch = format!("{id}-{version}");
    let known = succeeds(
        "gh",
        &[
            "api",
            &format!("repos/microsoft/winget-pkgs/contents/manifests/{first}/{parts}"),
        ],
    );
    let title = if known {
        format!("New version: {id} version {version}")
    } else {
        format!("New package: {id} version {version}")
    };

    println!("verified: {id} {version}, {MSI_FILE} sha256 {sum}");
    println!("pull request: {title}, branch {login}:{branch}, path {dir}");
    if args.dry_run {
        return Ok(());
    }
    let existing = proc::gh(&[
        "pr",
        "list",
        "--repo",
        "microsoft/winget-pkgs",
        "--author",
        &login,
        "--head",
        &branch,
        "--state",
        "open",
        "--json",
        "url",
        "--jq",
        ".[0].url // empty",
    ])?;
    let existing = existing.trim_end_matches('\n');
    if !existing.is_empty() {
        println!("already open: {existing}");
        return Ok(());
    }

    let fork = format!("{login}/winget-pkgs");
    let _ = succeeds(
        "gh",
        &["repo", "fork", "microsoft/winget-pkgs", "--clone=false"],
    );
    // GitHub creates a fork asynchronously: wait until its master branch exists.
    for _ in 0..30 {
        if succeeds("gh", &["api", &format!("repos/{fork}/branches/master")]) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(5));
    }
    proc::run("gh", &["repo", "sync", &fork, "--branch", "master"])?;
    let clone = work.join("winget-pkgs");
    proc::run(
        "gh",
        &[
            "repo",
            "clone",
            &fork,
            &clone.to_string_lossy(),
            "--",
            "--quiet",
            "--depth",
            "1",
            "--filter=blob:none",
            "--no-checkout",
            "--branch",
            "master",
        ],
    )?;
    step("git", &["sparse-checkout", "set", &dir], &clone, &[])?;
    step("git", &["checkout", "--quiet", "master"], &clone, &[])?;
    step("git", &["checkout", "--quiet", "-b", &branch], &clone, &[])?;
    std::fs::create_dir_all(clone.join(&dir))?;
    for manifest in &manifests {
        std::fs::copy(
            manifest,
            clone
                .join(&dir)
                .join(manifest.file_name().unwrap_or_default()),
        )?;
    }
    step("git", &["add", &dir], &clone, &[])?;
    let identity = [
        ("GIT_AUTHOR_NAME", login.as_str()),
        ("GIT_AUTHOR_EMAIL", email.as_str()),
        ("GIT_COMMITTER_NAME", login.as_str()),
        ("GIT_COMMITTER_EMAIL", email.as_str()),
    ];
    let (name_config, email_config) = (format!("user.name={login}"), format!("user.email={email}"));
    step(
        "git",
        &[
            "-c",
            &name_config,
            "-c",
            &email_config,
            "commit",
            "--quiet",
            "-m",
            &title,
        ],
        &clone,
        &identity,
    )?;
    // The branch belongs to this command in the caller's fork: a rerun after a failed PR step replaces it.
    step(
        "git",
        &["push", "--quiet", "--force", "-u", "origin", &branch],
        &clone,
        &[],
    )?;
    let body = format!(
        "Release: https://github.com/{repository}/releases/tag/{tag}. The manifests are the ones attached to the release. The installer hash matches the Sigstore-verified SHA256SUMS of the release."
    );
    step(
        "gh",
        &[
            "pr",
            "create",
            "--repo",
            "microsoft/winget-pkgs",
            "--head",
            &format!("{login}:{branch}"),
            "--base",
            "master",
            "--title",
            &title,
            "--body",
            &body,
        ],
        &clone,
        &[],
    )
}

/// A new empty folder in the temporary folder of the system.
fn tempfile_dir() -> Result<PathBuf> {
    let base = std::env::temp_dir();
    for n in 0..1000u32 {
        let path = base.join(format!("xtask-winget-{}-{n}", std::process::id()));
        if std::fs::create_dir(&path).is_ok() {
            return Ok(path);
        }
    }
    anyhow::bail!("cannot create a work folder in {}", base.display())
}

pub fn run(args: Args) -> Result<()> {
    match publish(&args) {
        Err(error) => match error.downcast_ref::<Stop>() {
            Some(Stop(code, message)) => {
                if !message.is_empty() {
                    eprintln!("{message}");
                }
                std::process::exit(*code);
            }
            None => Err(error),
        },
        ok => ok,
    }
}
