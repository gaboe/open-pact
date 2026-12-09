use std::path::PathBuf;

#[derive(clap::Args)]
pub struct Args {
    pub tag: String,
    #[arg(value_name = "OWNER/REPO")]
    pub repo: String,
    /// Folder that holds the release files
    #[arg(long)]
    pub dist: PathBuf,
}

pub fn run(_args: Args) -> anyhow::Result<()> {
    crate::not_implemented("release-notes")
}
