use std::path::PathBuf;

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

/// Slice 1 fills this in; `release_metadata` calls it.
pub fn msi_ids(_version: &str, _upgrade_code: &str) -> anyhow::Result<MsiIds> {
    crate::not_implemented("release-version")
}

pub fn run(_args: Args) -> anyhow::Result<()> {
    crate::not_implemented("release-version")
}
