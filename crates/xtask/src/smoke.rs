#[derive(clap::Args)]
pub struct Args {
    /// Gateway URL, such as http://localhost:8080
    pub gateway_url: String,
}

pub fn run(_args: Args) -> anyhow::Result<()> {
    crate::not_implemented("smoke")
}
