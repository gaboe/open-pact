#[derive(clap::Args)]
pub struct Args {
    /// Release tag, such as v0.12.0
    pub tag: String,
    /// Run the checks without a push
    #[arg(long)]
    pub dry_run: bool,
}

pub fn run(_args: Args) -> anyhow::Result<()> {
    crate::not_implemented("publish-winget")
}
