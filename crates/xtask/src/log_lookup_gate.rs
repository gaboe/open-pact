use std::path::PathBuf;

#[derive(clap::Args)]
pub struct Args {
    pub previous_bin_dir: PathBuf,
    pub new_bin_dir: PathBuf,
}

pub fn run(_args: Args) -> anyhow::Result<()> {
    crate::not_implemented("log-lookup-gate")
}
