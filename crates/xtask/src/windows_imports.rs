use std::path::PathBuf;

#[derive(Clone, Copy, clap::ValueEnum)]
pub enum Subsystem {
    Console,
    Gui,
}

#[derive(clap::Args)]
pub struct Args {
    /// The .exe to check
    pub image: PathBuf,
    /// Also require this PE subsystem
    #[arg(long, value_enum)]
    pub subsystem: Option<Subsystem>,
}

pub fn run(_args: Args) -> anyhow::Result<()> {
    crate::not_implemented("windows-imports")
}
