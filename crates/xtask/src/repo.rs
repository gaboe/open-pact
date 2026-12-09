use anyhow::{Context, Result, bail};
use std::path::PathBuf;

/// The repository root: the nearest folder above the current one that holds `crates/xtask`.
pub fn root() -> Result<PathBuf> {
    let start = std::env::current_dir().context("read the current folder")?;
    for folder in start.ancestors() {
        if folder.join("crates/xtask/Cargo.toml").is_file() {
            return Ok(folder.to_path_buf());
        }
    }
    bail!("{} is not inside the open-pact repository", start.display())
}
