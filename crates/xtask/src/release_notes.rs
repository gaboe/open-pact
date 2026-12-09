//! Print the Markdown notes of a client release. They start with a download table.
//!
//! The table links the six installers under the names they have in the dist folder. Nothing here
//! derives a file name from the version, so a rename in the packaging tools cannot leave a dead
//! link. The command exits 1 and names each installer that is missing or ambiguous. When
//! docs/release-notes/<tag>.md exists, its text follows the download table.

use anyhow::Result;
use std::path::{Path, PathBuf};

#[derive(clap::Args)]
pub struct Args {
    pub tag: String,
    #[arg(value_name = "OWNER/REPO")]
    pub repo: String,
    /// Folder that holds the release files
    #[arg(long)]
    pub dist: PathBuf,
}

const RC_LINE: &str = "This is a release candidate for testing.";

/// key, pattern, pattern the file must not match
const INSTALLERS: [(&str, &str, Option<&str>); 6] = [
    ("deb", "open-pact-client*.deb", None),
    ("rpm", "open-pact-client*.rpm", None),
    ("msi", "open-pact-client-x86_64-pc-windows-msvc.msi", None),
    ("zip", "open-pact-desktop-*-windows-x64.zip", None),
    (
        "pkg",
        "open-pact-desktop-*-macos.pkg",
        Some("open-pact-desktop-admin-*"),
    ),
    ("pkg_admin", "open-pact-desktop-admin-*-macos.pkg", None),
];

/// vX.Y.Z or vX.Y.Z-suffix, the suffix of letters, digits and dots.
fn is_tag(tag: &str) -> bool {
    let Some(rest) = tag.strip_prefix('v') else {
        return false;
    };
    let (core, suffix) = match rest.split_once('-') {
        Some((core, suffix)) => (core, Some(suffix)),
        None => (rest, None),
    };
    let numbers: Vec<&str> = core.split('.').collect();
    numbers.len() == 3
        && numbers
            .iter()
            .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        && suffix.is_none_or(|s| {
            !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.')
        })
}

fn is_name(text: &str, slash: bool) -> bool {
    !text.is_empty()
        && text.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-') || (slash && b == b'/')
        })
}

/// owner/repo, each part of letters, digits, dots, underscores and hyphens.
fn is_repo(repo: &str) -> bool {
    matches!(repo.split_once('/'), Some((owner, name)) if is_name(owner, false) && is_name(name, false))
}

/// fnmatch with "*" only, case sensitive.
fn glob(pattern: &str, name: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == name,
        Some((head, tail)) => {
            let Some(rest) = name.strip_prefix(head) else {
                return false;
            };
            (0..=rest.len()).any(|at| rest.is_char_boundary(at) && glob(tail, &rest[at..]))
        }
    }
}

/// The name of each installer in dist, or an error that names every missing or ambiguous one.
pub fn pick_installers(dist: &Path) -> Result<Vec<(&'static str, String)>, String> {
    let mut present: Vec<String> = std::fs::read_dir(dist)
        .map_err(|e| e.to_string())?
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_file())
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    present.sort();
    let mut picked = Vec::new();
    let mut problems = Vec::new();
    for (key, pattern, exclude) in INSTALLERS {
        let found: Vec<&String> = present
            .iter()
            .filter(|name| glob(pattern, name) && !exclude.is_some_and(|x| glob(x, name)))
            .collect();
        let dist = dist.display();
        match found.as_slice() {
            [] => problems.push(format!("missing: no file matches {pattern} in {dist}")),
            [one] if is_name(one, false) => picked.push((key, (*one).clone())),
            [one] => problems.push(format!(
                "bad name: '{one}' has characters GitHub rewrites in an asset name"
            )),
            many => problems.push(format!(
                "ambiguous: {} files match {pattern} in {dist}: {}",
                many.len(),
                many.iter()
                    .map(|n| n.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        }
    }
    if problems.is_empty() {
        Ok(picked)
    } else {
        Err(problems.join("\n"))
    }
}

pub fn notes(tag: &str, repo: &str, files: &[(&'static str, String)]) -> String {
    let get = |key: &str| {
        files
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.as_str())
            .unwrap_or_default()
    };
    let base = format!("https://github.com/{repo}/releases/download/{tag}/");
    let link = |name: &str| format!("[{name}]({base}{name})");
    let (pkg, pkg_admin, msi, zip, deb, rpm) = (
        get("pkg"),
        get("pkg_admin"),
        get("msi"),
        get("zip"),
        get("deb"),
        get("rpm"),
    );
    let mut lines = vec![
        "## Download".to_string(),
        String::new(),
        "| System | Employee app (`open-pact`) | Admin app (`open-pact-admin`) |".to_string(),
        "| --- | --- | --- |".to_string(),
        format!("| **macOS** (Apple Silicon and Intel) | {} | {} |", link(pkg), link(pkg_admin)),
        format!("| **Windows** x64 | {} | {} (both apps) |", link(msi), link(zip)),
        format!(
            "| **Linux** x64, command line only | Debian, Ubuntu: {} · Fedora: {} | none |",
            link(deb),
            link(rpm)
        ),
        String::new(),
        "- **macOS:** open the `.pkg` and follow the installer. The employee package also installs the command `open-pact-client`.".to_string(),
        "- **Windows:** open the `.msi` and approve one administrator prompt. It installs the employee app and the client for the whole computer. Without administrator rights, extract the zip instead.".to_string(),
        format!("- **Linux:** `sudo apt install ./{deb}` or `sudo dnf install ./{rpm}`."),
        String::new(),
    ];
    if tag.contains('-') {
        lines.push(RC_LINE.to_string());
        lines.push(String::new());
    }
    lines.push(format!(
        "The other files are the bare command-line binaries, the zips, a Sigstore bundle (`.sigstore.json`) for each file, and `SHA256SUMS`. Verify them as in [Verify a release](https://github.com/{repo}/blob/{tag}/docs/client.md#verify-a-release)."
    ));
    lines.join("\n") + "\n"
}

pub fn run(args: Args) -> Result<()> {
    let fail = |code: i32, message: String| -> ! {
        eprintln!("{message}");
        std::process::exit(code)
    };
    if !is_tag(&args.tag) {
        fail(
            2,
            format!(
                "not a release tag: {:?} (want vX.Y.Z or vX.Y.Z-suffix)",
                args.tag
            ),
        );
    }
    if !is_repo(&args.repo) {
        fail(
            2,
            format!("not a repository: {:?} (want owner/repo)", args.repo),
        );
    }
    if !args.dist.is_dir() {
        fail(2, format!("not a folder: {}", args.dist.display()));
    }
    let files = pick_installers(&args.dist).unwrap_or_else(|problems| fail(1, problems));
    print!("{}", notes(&args.tag, &args.repo, &files));
    let changes = crate::repo::root()?
        .join("docs")
        .join("release-notes")
        .join(format!("{}.md", args.tag));
    if changes.is_file() {
        print!("\n{}", std::fs::read_to_string(changes)?);
    }
    Ok(())
}
