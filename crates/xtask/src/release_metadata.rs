//! Generate the Homebrew, Scoop and winget metadata of a release from its checksums.

use crate::release_version;
use anyhow::{Result, bail};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[derive(clap::Args)]
pub struct Args {
    /// Release version without the v prefix
    pub version: String,
    /// Release SHA256SUMS file
    pub checksums: PathBuf,
    #[arg(long)]
    pub homebrew_dir: Option<PathBuf>,
    #[arg(long)]
    pub scoop_dir: Option<PathBuf>,
    /// Override the Scoop download URL
    #[arg(long)]
    pub scoop_url: Option<String>,
    /// Write only the Scoop manifest
    #[arg(long)]
    pub scoop_only: bool,
    /// Also write open-pact-desktop.json; the checksums must list the Windows desktop zip
    #[arg(long)]
    pub desktop: bool,
    /// Write clearly marked seed metadata before the release exists
    #[arg(long)]
    pub placeholder_hashes: bool,
    /// Also write the winget manifests here; the checksums must list the machine MSI
    #[arg(long)]
    pub winget_dir: Option<PathBuf>,
    /// Write only the winget manifests
    #[arg(long)]
    pub winget_only: bool,
    /// Write gaboe.open-pact.test manifests for any version, for the VM tests only
    #[arg(long)]
    pub winget_test: bool,
}

const MAC_ARM64: &str = "open-pact-client-aarch64-apple-darwin";
const MAC_X86_64: &str = "open-pact-client-x86_64-apple-darwin";
const WINDOWS_X86_64: &str = "open-pact-client-x86_64-pc-windows-msvc.exe";
// The per-user scheduled task runs it: the same job as the client, with no console window.
const WINDOWS_JOB_X86_64: &str = "open-pact-client-job-x86_64-pc-windows-msvc.exe";
const RELEASE_FILES: [&str; 4] = [MAC_ARM64, MAC_X86_64, WINDOWS_X86_64, WINDOWS_JOB_X86_64];
// Scoop saves the job program under this name beside the client, where the client looks for it.
const SCOOP_JOB_NAME: &str = "open-pact-client-job.exe";
pub const MSI_FILE: &str = "open-pact-client-x86_64-pc-windows-msvc.msi";
const WINGET_ID: &str = "gaboe.open-pact";
const WINGET_TEST_ID: &str = "gaboe.open-pact.test";

/// A bad command line: the script exited 2 through argparse.
#[derive(Debug)]
pub struct Usage(pub String);

impl std::fmt::Display for Usage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Usage {}

fn usage<T>(message: &str) -> Result<T> {
    Err(Usage(message.to_string()).into())
}

pub fn desktop_zip(version: &str) -> String {
    format!("open-pact-desktop-{version}-windows-x64.zip")
}

fn is_checksum_line(line: &str) -> Option<(&str, &str)> {
    let (digest, rest) = (line.get(..64)?, line.get(64..)?);
    let name = rest.strip_prefix("  ")?;
    let hex = digest
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    (hex && !name.is_empty() && !name.chars().any(char::is_whitespace)).then_some((digest, name))
}

/// The digest of each file in a SHA256SUMS file; fails when a required file is missing.
pub fn read_checksums(
    path: &Path,
    required: &BTreeSet<String>,
) -> Result<std::collections::BTreeMap<String, String>> {
    let mut checksums = std::collections::BTreeMap::new();
    for (index, line) in std::fs::read_to_string(path)?.lines().enumerate() {
        let number = index + 1;
        let Some((digest, name)) = is_checksum_line(line) else {
            bail!(
                "{}:{number}: expected '<sha256><two spaces><filename>'",
                path.display()
            );
        };
        if checksums
            .insert(name.to_string(), digest.to_string())
            .is_some()
        {
            bail!("{}:{number}: duplicate checksum for {name}", path.display());
        }
    }
    let missing: Vec<&str> = required
        .iter()
        .filter(|f| !checksums.contains_key(*f))
        .map(String::as_str)
        .collect();
    if !missing.is_empty() {
        bail!(
            "{}: missing checksums for {}",
            path.display(),
            missing.join(", ")
        );
    }
    Ok(checksums)
}

fn formula(
    version: &str,
    mac_arm: &str,
    mac_x86: &str,
    placeholder: bool,
    repo_url: &str,
) -> String {
    let release_url = format!("{repo_url}/releases/download");
    let (note, arm_hash, intel_hash) = if placeholder {
        (
            "# PLACEHOLDER HASHES: replace these values from the published SHA256SUMS.",
            "PLACEHOLDER",
            "PLACEHOLDER",
        )
    } else {
        (
            "# Generated from the published SHA256SUMS.",
            mac_arm,
            mac_x86,
        )
    };
    format!(
        r##"# typed: strict
# frozen_string_literal: true

# Open Pact client formula.
class OpenPact < Formula
  desc "Verifiable security checks for personally owned devices"
  homepage "{repo_url}"
  license "MIT"
  depends_on :macos

  on_macos do
    on_arm do
      url "{release_url}/v{version}/{MAC_ARM64}"
      sha256 "{arm_hash}"
    end

    on_intel do
      url "{release_url}/v{version}/{MAC_X86_64}"
      sha256 "{intel_hash}"
    end
  end

  {note}
  def install
    if Hardware::CPU.arm?
      bin.install "{MAC_ARM64}" => "open-pact-client"
    else
      bin.install "{MAC_X86_64}" => "open-pact-client"
    end
  end

  test do
    assert_match "open-pact-client {version}", shell_output("#{{bin}}/open-pact-client --version")
  end
end
"##
    )
}

fn scoop_manifest(
    version: &str,
    digest: &str,
    job_digest: &str,
    placeholder: bool,
    url: Option<&str>,
    repo_url: &str,
) -> String {
    let release_url = format!("{repo_url}/releases/download");
    let note = if placeholder {
        "PLACEHOLDER HASH: replace with the published SHA256SUMS value."
    } else {
        "Open Pact client."
    };
    let download_url = url
        .map(str::to_string)
        .unwrap_or_else(|| format!("{release_url}/v{version}/{WINDOWS_X86_64}"));
    let job_url = match url {
        Some(url) => format!(
            "{}/{WINDOWS_JOB_X86_64}",
            url.rsplit_once('/').map_or(url, |(head, _)| head)
        ),
        None => format!("{release_url}/v{version}/{WINDOWS_JOB_X86_64}"),
    };
    let client_regex = WINDOWS_X86_64.replace('.', "[.]");
    let job_regex = WINDOWS_JOB_X86_64.replace('.', "[.]");
    format!(
        r#"{{
  "version": "{version}",
  "description": "{note}",
  "homepage": "{repo_url}",
  "license": "MIT",
  "architecture": {{
    "64bit": {{
      "url": [
        "{download_url}",
        "{job_url}#/{SCOOP_JOB_NAME}"
      ],
      "hash": [
        "{digest}",
        "{job_digest}"
      ]
    }}
  }},
  "bin": [["{WINDOWS_X86_64}", "open-pact-client"]],
  "checkver": {{
    "github": "{repo_url}"
  }},
  "autoupdate": {{
    "architecture": {{
      "64bit": {{
        "url": [
          "{release_url}/v$version/{WINDOWS_X86_64}",
          "{release_url}/v$version/{WINDOWS_JOB_X86_64}#/{SCOOP_JOB_NAME}"
        ]
      }}
    }},
    "hash": [
      {{
        "url": "{release_url}/v$version/SHA256SUMS",
        "regex": "(?m)^(?<sha256>[0-9a-f]{{64}})  {client_regex}$"
      }},
      {{
        "url": "{release_url}/v$version/SHA256SUMS",
        "regex": "(?m)^(?<sha256>[0-9a-f]{{64}})  {job_regex}$"
      }}
    ]
  }}
}}
"#
    )
}

fn json(text: &str) -> String {
    serde_json::to_string(text).expect("a string is JSON")
}

/// The Scoop manifest of the desktop apps. It has no "bin" entry: the app installs and owns its
/// copy of the client, so a second open-pact-client shim would collide with the open-pact package.
fn desktop_scoop_manifest(version: &str, digest: &str, repo: &str) -> String {
    let url = json(&format!(
        "{repo}/releases/download/v{version}/{}",
        desktop_zip(version)
    ));
    let update_url = json(&format!(
        "{repo}/releases/download/v$version/{}",
        desktop_zip("$version")
    ));
    let sums_url = json(&format!("{repo}/releases/download/v$version/SHA256SUMS"));
    format!(
        r#"{{
  "version": {},
  "description": "Desktop apps for open-pact: join a company and check this device, and edit deployment manifests",
  "homepage": {},
  "license": "MIT",
  "architecture": {{
    "64bit": {{
      "url": {url},
      "hash": {}
    }}
  }},
  "shortcuts": [
    [
      "open-pact.exe",
      "open-pact"
    ],
    [
      "open-pact-admin.exe",
      "open-pact admin"
    ]
  ],
  "checkver": {{
    "github": {}
  }},
  "autoupdate": {{
    "architecture": {{
      "64bit": {{
        "url": {update_url}
      }}
    }},
    "hash": {{
      "url": {sums_url},
      "regex": {}
    }}
  }}
}}
"#,
        json(version),
        json(repo),
        json(digest),
        json(repo),
        json("$sha256\\s+$basename"),
    )
}

/// The MSI UpgradeCode, read from the .wxs the same way build-msi.ps1 reads it.
pub fn upgrade_code(root: &Path) -> Result<String> {
    let wxs = std::fs::read_to_string(root.join("packaging/windows/open-pact-client.wxs"))?;
    const KEY: &str = "UpgradeCode=\"{";
    for (at, _) in wxs.match_indices(KEY) {
        let rest = &wxs[at + KEY.len() - 1..];
        if let Some(code) = rest.get(..38)
            && code.ends_with('}')
            && rest[1..37]
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'F' | b'-'))
            && rest[38..].starts_with('"')
        {
            return Ok(code.to_string());
        }
    }
    bail!("packaging/windows/open-pact-client.wxs has no UpgradeCode")
}

/// The three winget manifests (schema 1.28.0) of the machine MSI for one version, by file name.
pub fn winget_manifests(
    version: &str,
    msi_hash: &str,
    identifier: &str,
    root: &Path,
    repo_url: &str,
) -> Result<Vec<(String, String)>> {
    let upgrade = upgrade_code(root)?;
    let product_code = release_version::msi_product_code(&upgrade, version)?;
    let display_version = release_version::msi_version(version)?;
    let url = format!("{repo_url}/releases/download/v{version}/{MSI_FILE}");
    let head = format!("PackageIdentifier: {identifier}\nPackageVersion: \"{version}\"\n");
    Ok(vec![
        (
            format!("{identifier}.yaml"),
            format!(
                "# yaml-language-server: $schema=https://aka.ms/winget-manifest.version.1.28.0.schema.json\n{head}DefaultLocale: en-US\nManifestType: version\nManifestVersion: 1.28.0\n"
            ),
        ),
        (
            format!("{identifier}.installer.yaml"),
            format!(
                r#"# yaml-language-server: $schema=https://aka.ms/winget-manifest.installer.1.28.0.schema.json
{head}Installers:
  - Architecture: x64
    InstallerType: wix
    Scope: machine
    InstallerUrl: "{url}"
    InstallerSha256: "{msi_hash}"
    ProductCode: "{product_code}"
    AppsAndFeaturesEntries:
      - ProductCode: "{product_code}"
        UpgradeCode: "{upgrade}"
        DisplayVersion: "{display_version}"
ManifestType: installer
ManifestVersion: 1.28.0
"#
            ),
        ),
        (
            format!("{identifier}.locale.en-US.yaml"),
            format!(
                r#"# yaml-language-server: $schema=https://aka.ms/winget-manifest.defaultLocale.1.28.0.schema.json
{head}PackageLocale: en-US
Publisher: gaboe
PublisherUrl: https://github.com/gaboe
PackageName: open-pact client
PackageUrl: {repo_url}
License: MIT
ShortDescription: "Verifiable security checks for personally owned devices"
ManifestType: defaultLocale
ManifestVersion: 1.28.0
"#
            ),
        ),
    ])
}

fn write_winget(
    directory: &Path,
    version: &str,
    msi_hash: &str,
    test: bool,
    root: &Path,
    repo_url: &str,
) -> Result<Vec<PathBuf>> {
    let identifier = if test { WINGET_TEST_ID } else { WINGET_ID };
    std::fs::create_dir_all(directory)?;
    let mut paths = Vec::new();
    for (name, text) in winget_manifests(version, msi_hash, identifier, root, repo_url)? {
        let path = directory.join(name);
        std::fs::write(&path, text)?;
        paths.push(path);
    }
    Ok(paths)
}

/// X.Y.Z or X.Y.Z-suffix with no v prefix.
fn is_version(version: &str) -> bool {
    let (core, suffix) = match version.split_once('-') {
        Some((core, suffix)) => (core, Some(suffix)),
        None => (version, None),
    };
    let numbers: Vec<&str> = core.split('.').collect();
    numbers.len() == 3
        && numbers
            .iter()
            .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        && suffix.is_none_or(|s| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        })
}

/// Writes the metadata files and returns the paths the script printed, in order. The repository is
/// the GITHUB_REPOSITORY of the run (a fork names itself), and root holds the .wxs.
pub fn generate(args: &Args, repository: &str, root: &Path) -> Result<Vec<PathBuf>> {
    let repo_url = format!("https://github.com/{repository}");
    if !is_version(&args.version) {
        return usage("version must be a semantic version without a v prefix");
    }
    let stable = !args.version.contains('-');
    if args.winget_test && args.winget_dir.is_none() {
        return usage("--winget-test needs --winget-dir");
    }
    if args.winget_only && args.winget_dir.is_none() {
        return usage("--winget-only needs --winget-dir");
    }
    if args.winget_only && (args.scoop_only || args.desktop || args.placeholder_hashes) {
        return usage("--winget-only writes only the winget manifests");
    }
    if args.winget_dir.is_some() && args.placeholder_hashes {
        return usage("winget manifests need the real checksums, not placeholders");
    }
    if args.winget_dir.is_some() && !args.winget_test && !stable {
        return usage(
            "winget manifests are for stable releases; use --winget-test for a prerelease",
        );
    }
    if !args.winget_only && args.scoop_dir.is_none() {
        return usage("--scoop-dir is required unless --winget-only is set");
    }
    if !(args.scoop_only || args.winget_only) && args.homebrew_dir.is_none() {
        return usage("--homebrew-dir is required unless --scoop-only or --winget-only is set");
    }
    let mut required: BTreeSet<String> = if args.winget_only {
        [MSI_FILE.to_string()].into()
    } else if args.scoop_only {
        [WINDOWS_X86_64, WINDOWS_JOB_X86_64]
            .map(String::from)
            .into()
    } else {
        RELEASE_FILES.map(String::from).into()
    };
    if args.desktop {
        required.insert(desktop_zip(&args.version));
    }
    if args.winget_dir.is_some() {
        required.insert(MSI_FILE.to_string());
    }
    let checksums = read_checksums(&args.checksums, &required)?;
    let sum = |name: &str| checksums.get(name).map(String::as_str).unwrap_or_default();
    let mut winget_paths = Vec::new();
    if let Some(dir) = &args.winget_dir {
        winget_paths = write_winget(
            dir,
            &args.version,
            sum(MSI_FILE),
            args.winget_test,
            root,
            &repo_url,
        )?;
    }
    if args.winget_only {
        return Ok(winget_paths);
    }
    if let Some(dir) = &args.homebrew_dir {
        std::fs::create_dir_all(dir)?;
    }
    let scoop_dir = args.scoop_dir.as_deref().unwrap_or(Path::new(""));
    std::fs::create_dir_all(scoop_dir)?;
    let mut printed = Vec::new();
    if !args.scoop_only {
        let path = args
            .homebrew_dir
            .as_deref()
            .unwrap_or(Path::new(""))
            .join("open-pact.rb");
        std::fs::write(
            &path,
            formula(
                &args.version,
                sum(MAC_ARM64),
                sum(MAC_X86_64),
                args.placeholder_hashes,
                &repo_url,
            ),
        )?;
        printed.push(path);
    }
    let placeholder = |name: &str| {
        if args.placeholder_hashes {
            "PLACEHOLDER"
        } else {
            sum(name)
        }
    };
    let manifest_path = scoop_dir.join("open-pact.json");
    std::fs::write(
        &manifest_path,
        scoop_manifest(
            &args.version,
            placeholder(WINDOWS_X86_64),
            placeholder(WINDOWS_JOB_X86_64),
            args.placeholder_hashes,
            args.scoop_url.as_deref().filter(|u| !u.is_empty()),
            &repo_url,
        ),
    )?;
    printed.push(manifest_path);
    if args.desktop {
        let path = scoop_dir.join("open-pact-desktop.json");
        std::fs::write(
            &path,
            desktop_scoop_manifest(
                &args.version,
                placeholder(&desktop_zip(&args.version)),
                &repo_url,
            ),
        )?;
        printed.push(path);
    }
    printed.extend(winget_paths);
    Ok(printed)
}

pub fn run(args: Args) -> Result<()> {
    let repository = std::env::var("GITHUB_REPOSITORY")
        .ok()
        .filter(|r| !r.is_empty())
        .unwrap_or_else(|| "gaboe/open-pact".to_string());
    match generate(&args, &repository, &crate::repo::root()?) {
        Ok(paths) => {
            for path in paths {
                println!("{}", path.display());
            }
            Ok(())
        }
        Err(error) if error.is::<Usage>() => {
            eprintln!("error: {error}");
            std::process::exit(2);
        }
        Err(error) => Err(error),
    }
}
