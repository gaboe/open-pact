//! Rasterizes the menu bar icons into `OUT_DIR` at 36 pixels, so the item can load them
//! without a runtime SVG parser. The SVG files stay the source.

use resvg::{tiny_skia, usvg};
use std::path::{Path, PathBuf};

/// The icon files: the four states, each in a light and a dark variant.
const ICONS: [&str; 8] = [
    "menubar-ok",
    "menubar-ok-dark",
    "menubar-off",
    "menubar-off-dark",
    "menubar-stale",
    "menubar-stale-dark",
    "menubar-blocked",
    "menubar-blocked-dark",
];

/// The pixel size of a menu bar icon: the Retina size of an 18 point icon. The item shows it at 18
/// points, and a screen with one pixel per point scales it down.
const SIZES: [u32; 1] = [36];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?);
    let out = PathBuf::from(std::env::var("OUT_DIR")?);
    for name in ICONS {
        let source = manifest.join("icons").join(format!("{name}.svg"));
        println!("cargo:rerun-if-changed={}", source.display());
        rasterize(&source, &out, name)?;
    }
    Ok(())
}

/// Writes `<name>-<px>.png` for each size of the icon at `source`.
fn rasterize(source: &Path, out: &Path, name: &str) -> Result<(), Box<dyn std::error::Error>> {
    let tree = usvg::Tree::from_data(&std::fs::read(source)?, &usvg::Options::default())?;
    let width = tree.size().width();
    for px in SIZES {
        let mut pixmap = tiny_skia::Pixmap::new(px, px).ok_or("an icon size of zero")?;
        let scale = px as f32 / width;
        resvg::render(
            &tree,
            tiny_skia::Transform::from_scale(scale, scale),
            &mut pixmap.as_mut(),
        );
        pixmap.save_png(out.join(format!("{name}-{px}.png")))?;
    }
    Ok(())
}
