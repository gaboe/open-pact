//! Opens the pull request that adds one stable release to microsoft/winget-pkgs.
//!
//! It verifies the release first (scripts/verify-client-release.sh), checks that the winget
//! manifests attached to the release name exactly the MSI that SHA256SUMS covers, and then pushes
//! the manifests to your fork of winget-pkgs. Microsoft validates and moderates the pull request.

use crate::{proc, repo};
use anyhow::{Context, Result};
use std::fs;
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

const MSI: &str = "open-pact-client-x86_64-pc-windows-msvc.msi";

/// A refusal of the checks: run prints it as it is, with no prefix, and exits 1.
#[derive(Debug)]
struct Refused(String);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refused {}

fn refuse<T>(message: String) -> Result<T> {
    Err(Refused(message).into())
}

/// Folders that go away when the command ends, whatever the way it ends.
struct Cleanup(Vec<PathBuf>);

impl Drop for Cleanup {
    fn drop(&mut self) {
        for folder in &self.0 {
            let _ = fs::remove_dir_all(folder);
        }
    }
}

fn is_stable(tag: &str) -> bool {
    let Some(rest) = tag.strip_prefix('v') else {
        return false;
    };
    let parts: Vec<&str> = rest.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

fn on_path(tool: &str) -> bool {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path).any(|folder| folder.join(tool).is_file())
}

/// The first value of the YAML line "[ - ]name: [quote]value[quote]", or an empty string.
fn field(text: &str, name: &str) -> String {
    for line in text.lines() {
        let trimmed = line.trim_start_matches(' ');
        let mut starts = vec![line];
        if let Some(after_dash) = trimmed.strip_prefix("- ") {
            starts.insert(0, after_dash);
        }
        for start in starts {
            let Some(rest) = start
                .trim_start_matches(' ')
                .strip_prefix(name)
                .and_then(|r| r.strip_prefix(':'))
            else {
                continue;
            };
            let rest = rest.trim_start_matches(' ');
            let rest = rest.strip_prefix('"').unwrap_or(rest);
            let (value, tail) = rest.split_once('"').unwrap_or((rest, ""));
            if tail.trim_start_matches(' ').is_empty() {
                return value.to_string();
            }
        }
    }
    String::new()
}

fn run_in(folder: &Path, program: &str, args: &[&str], env: &[(&str, &str)]) -> Result<()> {
    let status = Command::new(program)
        .args(args)
        .envs(env.iter().copied())
        .current_dir(folder)
        .status()
        .with_context(|| format!("start {program}"))?;
    if !status.success() {
        anyhow::bail!("{program} {} failed with {status}", args.join(" "));
    }
    Ok(())
}

/// True when the gh call succeeds. Its output is dropped.
fn gh_ok(args: &[&str]) -> bool {
    Command::new("gh")
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

pub fn run(args: Args) -> Result<()> {
    match publish(&args) {
        Err(error) if error.is::<Refused>() => {
            eprintln!("{error}");
            std::process::exit(1);
        }
        other => other,
    }
}

fn publish(args: &Args) -> Result<()> {
    let tag = args.tag.as_str();
    if !is_stable(tag) {
        eprintln!("{tag} is not a stable release tag: winget gets stable releases only");
        std::process::exit(2);
    }
    for tool in ["gh", "git"] {
        if !on_path(tool) {
            eprintln!("{tool} is required");
            std::process::exit(127);
        }
    }
    let repo = std::env::var("GH_REPO")
        .ok()
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "gaboe/open-pact".to_string());
    let version = &tag[1..];

    let verify = repo::root()?.join("scripts/verify-client-release.sh");
    let out = Command::new(&verify)
        .arg(tag)
        .stderr(Stdio::inherit())
        .output()
        .with_context(|| format!("start {}", verify.display()))?;
    if !out.status.success() {
        anyhow::bail!("{} failed with {}", verify.display(), out.status);
    }
    let out = String::from_utf8_lossy(&out.stdout);
    let last = out.lines().last().unwrap_or("");
    let verified = PathBuf::from(last.strip_prefix("verified files: ").unwrap_or(last));
    let sums_path = verified.join("SHA256SUMS");
    if !sums_path.is_file() {
        return refuse("the release check gave no SHA256SUMS".into());
    }
    let work = std::env::temp_dir().join(format!(
        "open-pact-winget-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    ));
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(&work)?;
    let _cleanup = Cleanup(vec![work.clone(), verified.clone()]);

    let manifest_dir = work.join("manifests");
    proc::run(
        "gh",
        &[
            "release",
            "download",
            tag,
            "--repo",
            &repo,
            "--dir",
            &manifest_dir.to_string_lossy(),
            "--pattern",
            "*.yaml",
        ],
    )?;
    let mut manifests: Vec<PathBuf> = fs::read_dir(&manifest_dir)?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".yaml") && !n.starts_with('.'))
        })
        .collect();
    manifests.sort();
    if manifests.len() != 3 {
        return refuse(format!(
            "expected 3 winget manifests, found {}",
            manifests.len()
        ));
    }
    let texts: Vec<String> = manifests
        .iter()
        .map(|m| fs::read_to_string(m).with_context(|| format!("read {}", m.display())))
        .collect::<Result<_>>()?;
    // One manifest of each type: version, installer, defaultLocale.
    // split('\n'), not lines(): a CR stays in the value, as sed leaves it, so a CRLF manifest is refused.
    let mut types: Vec<&str> = texts
        .iter()
        .flat_map(|t| t.split('\n'))
        .filter_map(|l| l.strip_prefix("ManifestType:"))
        .map(|v| v.trim_start_matches(' '))
        .collect();
    types.sort_unstable();
    let types: String = types.iter().map(|t| format!("{t} ")).collect();
    if types != "defaultLocale installer version " {
        return refuse(format!("unexpected manifest types: {types}"));
    }

    let installer_index = texts
        .iter()
        .position(|t| {
            t.lines().any(|l| {
                l.strip_prefix("ManifestType:")
                    .is_some_and(|v| v.trim_matches(' ') == "installer")
            })
        })
        .context("no installer manifest")?;
    let installer = &manifests[installer_index];
    let installer_text = &texts[installer_index];
    let id = field(installer_text, "PackageIdentifier");
    if id.is_empty() {
        return refuse(format!("no PackageIdentifier in {}", installer.display()));
    }
    if installer.file_name().and_then(|n| n.to_str()) != Some(&format!("{id}.installer.yaml")) {
        return refuse(format!(
            "{} is not named {id}.installer.yaml",
            installer.display()
        ));
    }
    // Exactly one installer: a second entry would go unchecked.
    let count = |needle: &str| {
        installer_text
            .lines()
            .filter(|l| l.contains(needle))
            .count()
    };
    if count("InstallerUrl:") != 1 || count("InstallerSha256:") != 1 {
        return refuse(format!(
            "{} must list exactly one installer",
            installer.display()
        ));
    }
    for (manifest, text) in manifests.iter().zip(&texts) {
        if field(text, "PackageIdentifier") != id {
            return refuse(format!("{} names another package", manifest.display()));
        }
        if field(text, "PackageVersion") != version {
            return refuse(format!("{} names another version", manifest.display()));
        }
    }

    let expected_url = format!("https://github.com/{repo}/releases/download/{tag}/{MSI}");
    if field(installer_text, "InstallerUrl") != expected_url {
        return refuse(format!("InstallerUrl is not {expected_url}"));
    }
    let sums = fs::read_to_string(&sums_path)?;
    let sum: Vec<&str> = sums
        .lines()
        .filter_map(|l| {
            let mut words = l.split_whitespace();
            let hash = words.next()?;
            (words.next() == Some(MSI)).then_some(hash)
        })
        .collect();
    let sum = sum.join("\n");
    let manifest_sum = field(installer_text, "InstallerSha256").to_lowercase();
    if sum.is_empty() || manifest_sum != sum {
        return refuse(format!(
            "InstallerSha256 {manifest_sum} does not match SHA256SUMS ({sum})"
        ));
    }

    // winget-pkgs keeps manifests/<first letter>/<identifier parts>/<version>.
    let first = id.chars().next().unwrap_or_default().to_lowercase();
    let package_dir = format!("manifests/{first}/{}", id.replace('.', "/"));
    let dir = format!("{package_dir}/{version}");
    let login = proc::gh(&["api", "user", "--jq", ".login"])?
        .trim_end_matches('\n')
        .to_string();
    let user_id = proc::gh(&["api", "user", "--jq", ".id"])?
        .trim_end_matches('\n')
        .to_string();
    let email = format!("{user_id}+{login}@users.noreply.github.com");
    let branch = format!("{id}-{version}");
    let title = if gh_ok(&[
        "api",
        &format!("repos/microsoft/winget-pkgs/contents/{package_dir}"),
    ]) {
        format!("New version: {id} version {version}")
    } else {
        format!("New package: {id} version {version}")
    };

    println!("verified: {id} {version}, {MSI} sha256 {sum}");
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

    let _ = gh_ok(&["repo", "fork", "microsoft/winget-pkgs", "--clone=false"]);
    // GitHub creates a fork asynchronously: wait until its master branch exists.
    for _ in 0..30 {
        if gh_ok(&["api", &format!("repos/{login}/winget-pkgs/branches/master")]) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(5));
    }
    let fork = format!("{login}/winget-pkgs");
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
    run_in(&clone, "git", &["sparse-checkout", "set", &dir], &[])?;
    run_in(&clone, "git", &["checkout", "--quiet", "master"], &[])?;
    run_in(&clone, "git", &["checkout", "--quiet", "-b", &branch], &[])?;
    fs::create_dir_all(clone.join(&dir))?;
    for manifest in &manifests {
        let name = manifest
            .file_name()
            .context("a manifest has no file name")?;
        fs::copy(manifest, clone.join(&dir).join(name))?;
    }
    run_in(&clone, "git", &["add", &dir], &[])?;
    let user = format!("user.name={login}");
    let mail = format!("user.email={email}");
    run_in(
        &clone,
        "git",
        &["-c", &user, "-c", &mail, "commit", "--quiet", "-m", &title],
        &[
            ("GIT_AUTHOR_NAME", &login),
            ("GIT_AUTHOR_EMAIL", &email),
            ("GIT_COMMITTER_NAME", &login),
            ("GIT_COMMITTER_EMAIL", &email),
        ],
    )?;
    // The branch belongs to this command in the caller's fork: a rerun after a failed PR step
    // replaces it.
    run_in(
        &clone,
        "git",
        &["push", "--quiet", "--force", "-u", "origin", &branch],
        &[],
    )?;
    run_in(
        &clone,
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
            &format!(
                "Release: https://github.com/{repo}/releases/tag/{tag}. The manifests are the ones attached to the release. The installer hash matches the Sigstore-verified SHA256SUMS of the release."
            ),
        ],
        &[],
    )
}
