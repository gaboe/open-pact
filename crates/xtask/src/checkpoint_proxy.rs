use std::path::PathBuf;

#[derive(clap::Args)]
pub struct Args {
    pub port_file: PathBuf,
    pub gateway_url: String,
    pub checkpoint_file: PathBuf,
}

pub fn run(_args: Args) -> anyhow::Result<()> {
    crate::not_implemented("checkpoint-proxy")
}
