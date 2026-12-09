use std::path::PathBuf;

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

pub fn run(_args: Args) -> anyhow::Result<()> {
    crate::not_implemented("release-metadata")
}
