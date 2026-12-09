//! Check that a release tag names the version of both Cargo workspaces, or derive the MSI ids.
//!
//! The ProductVersion of an MSI is the release version X.Y.Z. The ProductCode comes from the full
//! version, so a rebuild of the same version keeps it and each rc differs. The release order ranks
//! the releases of one X.Y.Z: rc.N is N and the stable release is 99. The package records it and
//! refuses to replace a higher order of the same ProductVersion.

use anyhow::{Result, anyhow, bail};
use sha1::{Digest, Sha1};
use std::path::{Path, PathBuf};

const MAX_MAJOR_MINOR: u128 = 255;
const MAX_PATCH: u128 = 65535;
const STABLE_ORDER: u32 = 99;
const MAX_RC: u128 = (STABLE_ORDER - 1) as u128;

#[derive(clap::Args)]
pub struct Args {
    /// Release tag, such as v0.12.0
    #[arg(required_unless_present = "msi", conflicts_with = "msi")]
    pub tag: Option<String>,
    /// Repository root (default: the checkout that holds xtask)
    pub root: Option<PathBuf>,
    /// Print "ProductVersion ProductCode ReleaseOrder" for a version and a WiX UpgradeCode
    #[arg(long, num_args = 2, value_names = ["VERSION", "UPGRADE_CODE"])]
    pub msi: Option<Vec<String>>,
}

/// The ids that one MSI version and UpgradeCode give.
pub struct MsiIds {
    pub product_version: String,
    pub product_code: String,
    pub release_order: String,
}

/// X.Y.Z or X.Y.Z-rc.N, each number without a leading zero (rc.N from 1).
fn parse_semver(version: &str) -> Option<(u128, u128, u128, Option<u128>)> {
    fn number(part: &str, from_one: bool) -> Option<u128> {
        let digits = !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
        if !digits || (part.len() > 1 && part.starts_with('0')) || (from_one && part == "0") {
            return None;
        }
        // A number beyond u128 is beyond every limit as well.
        Some(part.parse().unwrap_or(u128::MAX))
    }
    let (core, rc) = match version.split_once("-rc.") {
        Some((core, rc)) => (core, Some(number(rc, true)?)),
        None => (version, None),
    };
    let mut parts = core.split('.');
    let major = number(parts.next()?, false)?;
    let minor = number(parts.next()?, false)?;
    let patch = number(parts.next()?, false)?;
    parts.next().is_none().then_some((major, minor, patch, rc))
}

/// The Windows Installer ProductVersion of a release: its X.Y.Z. An rc of X.Y.Z gets the same
/// ProductVersion as its stable release. The ProductCode tells them apart.
pub fn msi_version(version: &str) -> Result<String> {
    let Some((major, minor, patch, _)) = parse_semver(version) else {
        bail!("The version {version} is not X.Y.Z or X.Y.Z-rc.N.");
    };
    if major > MAX_MAJOR_MINOR || minor > MAX_MAJOR_MINOR {
        bail!("The version {version} has a major or minor number above {MAX_MAJOR_MINOR}.");
    }
    if patch > MAX_PATCH {
        bail!("The version {version} has a patch number above {MAX_PATCH}.");
    }
    Ok(format!("{major}.{minor}.{patch}"))
}

/// Ranks a release among the releases that share its ProductVersion: rc.N is N, stable is 99.
pub fn release_order(version: &str) -> Result<u32> {
    msi_version(version)?;
    match parse_semver(version).and_then(|v| v.3) {
        None => Ok(STABLE_ORDER),
        Some(rc) if rc > MAX_RC => bail!("The version {version} has an rc number above {MAX_RC}."),
        Some(rc) => Ok(rc as u32),
    }
}

/// Names the ProductCode after the version (a UUIDv5 of the UpgradeCode), so a rebuild keeps it.
pub fn msi_product_code(upgrade_code: &str, version: &str) -> Result<String> {
    let hex: String = upgrade_code
        .trim_start_matches("urn:uuid:")
        .chars()
        .filter(|c| !matches!(c, '{' | '}' | '-'))
        .collect();
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("badly formed hexadecimal UUID string: {upgrade_code}");
    }
    let mut hasher = Sha1::new();
    for pair in hex.as_bytes().chunks(2) {
        hasher.update([u8::from_str_radix(std::str::from_utf8(pair)?, 16)?]);
    }
    hasher.update(version.as_bytes());
    let mut id: [u8; 16] = hasher.finalize()[..16].try_into()?;
    id[6] = (id[6] & 0x0f) | 0x50;
    id[8] = (id[8] & 0x3f) | 0x80;
    let hex: String = id.iter().map(|b| format!("{b:02X}")).collect();
    Ok(format!(
        "{{{}-{}-{}-{}-{}}}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}

/// The three ids that the MSI of one version carries.
pub fn msi_ids(version: &str, upgrade_code: &str) -> Result<MsiIds> {
    Ok(MsiIds {
        product_version: msi_version(version)?,
        product_code: msi_product_code(upgrade_code, version)?,
        release_order: release_order(version)?.to_string(),
    })
}

/// The [workspace.package] version of a manifest.
pub fn workspace_version(manifest: &Path) -> Result<String> {
    let text =
        std::fs::read_to_string(manifest).map_err(|e| anyhow!("{}: {e}", manifest.display()))?;
    let data: toml::Table = text
        .parse()
        .map_err(|e| anyhow!("{}: {e}", manifest.display()))?;
    data.get("workspace")
        .and_then(|v| v.get("package"))
        .and_then(|v| v.get("version"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .ok_or_else(|| anyhow!("{}: no [workspace.package] version", manifest.display()))
}

/// Returns the version of the tag when both manifests carry it.
pub fn check(tag: &str, root: &Path) -> Result<String> {
    let Some(expected) = tag.strip_prefix('v') else {
        bail!("The tag {tag} does not start with v.");
    };
    release_order(expected)?;
    for (manifest, shown) in [
        (root.join("Cargo.toml"), "Cargo.toml"),
        (
            root.join("desktop").join("Cargo.toml"),
            "desktop/Cargo.toml",
        ),
    ] {
        let version = workspace_version(&manifest)?;
        if version != expected {
            bail!("The tag {tag} does not match the version {version} in {shown}.");
        }
    }
    Ok(expected.to_string())
}

pub fn run(args: Args) -> Result<()> {
    // The script printed its failures bare, with exit code 1.
    let result = (|| -> Result<()> {
        if let Some(msi) = args.msi {
            let ids = msi_ids(&msi[0], &msi[1])?;
            println!(
                "{} {} {}",
                ids.product_version, ids.product_code, ids.release_order
            );
            return Ok(());
        }
        let root = match args.root {
            Some(root) => root,
            None => crate::repo::root()?,
        };
        println!("{}", check(args.tag.as_deref().unwrap_or_default(), &root)?);
        Ok(())
    })();
    if let Err(error) = result {
        eprintln!("{error}");
        std::process::exit(1);
    }
    Ok(())
}
